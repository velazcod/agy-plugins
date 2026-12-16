#!/usr/bin/env python3
"""Antigravity PreToolUse hook: LLM-based permission classifier with multi-backend fallback."""

from __future__ import annotations

import datetime
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

HOOK_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = Path(os.environ.get("PLUGIN_ROOT") or HOOK_DIR.parent).resolve()

if str(HOOK_DIR) not in sys.path:
    sys.path.insert(0, str(HOOK_DIR))

from backends import ClassificationResult, load_env_vars, run_backend_chain  # noqa: E402
from context import build_classification_state, is_path_under  # noqa: E402

_CATASTROPHIC_CMD_PATTERNS = [
    (
        re.compile(r"(^|[;&|]\s*)mkfs(\.[a-z0-9]+)?\b"),
        "Blocked filesystem format command (mkfs).",
    ),
    (
        re.compile(r"\bdd\b[^\n]*\bof=/dev/"),
        "Blocked raw device write via dd to /dev/.",
    ),
    (
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        "Blocked fork bomb pattern.",
    ),
]


def load_config() -> dict[str, Any]:
    """Load default plugin config.json merged with optional user override."""
    config_path = PLUGIN_ROOT / "config.json"
    with open(config_path, "r", encoding="utf-8") as handle:
        config = json.load(handle)

    override_candidates: list[Path] = []
    plugin_data = os.environ.get("PLUGIN_DATA")
    if plugin_data:
        override_candidates.append(Path(plugin_data) / "config.json")
    override_candidates.append(
        Path(os.path.expanduser("~/.gemini/config/permission-classifier.json"))
    )

    for candidate in override_candidates:
        if candidate.is_file():
            try:
                with open(candidate, "r", encoding="utf-8") as handle:
                    override = json.load(handle)
                if isinstance(override, dict):
                    config.update(override)
            except (OSError, json.JSONDecodeError):
                pass
            break

    return config


def _is_recursive_force_rm_outside_tmp(command: str) -> bool:
    """Detect `rm` with both recursive and force flags targeting paths outside /tmp."""
    # Split on shell control operators to inspect individual commands
    segments = re.split(r"(?:&&|\|\||;|\||\n)", command)
    for segment in segments:
        segment = segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            # Fallback regex if shell quoting is malformed
            if re.search(r"\brm\s+[^\n]*(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)", segment):
                return True
            continue

        # Skip leading env assignments or command wrappers like `command`
        idx = 0
        while idx < len(tokens) and (
            "=" in tokens[idx] or tokens[idx] in ("command", "sudo", "env")
        ):
            idx += 1
        if idx >= len(tokens):
            continue
        binary = os.path.basename(tokens[idx])
        if binary != "rm":
            continue

        has_recursive = False
        has_force = False
        targets: list[str] = []
        end_of_flags = False

        for tok in tokens[idx + 1 :]:
            if not end_of_flags and tok == "--":
                end_of_flags = True
                continue
            if not end_of_flags and tok.startswith("--"):
                if tok == "--recursive":
                    has_recursive = True
                elif tok == "--force":
                    has_force = True
                continue
            if not end_of_flags and tok.startswith("-") and len(tok) > 1:
                flags = tok[1:]
                if "r" in flags or "R" in flags:
                    has_recursive = True
                if "f" in flags:
                    has_force = True
                continue
            targets.append(tok)

        if has_recursive and has_force:
            if not targets:
                return True
            for target in targets:
                # Only allow rm -rf strictly inside /tmp/<something>
                if not re.match(r"^/tmp/[^/].*", target) or ".." in target.split("/"):
                    return True
    return False


def check_hard_blocks(tool_name: str, tool_args: Any) -> ClassificationResult | None:
    if tool_name != "run_command" or not isinstance(tool_args, dict):
        return None
    command = str(tool_args.get("CommandLine") or "")
    if not command.strip():
        return None

    for pattern, reason in _CATASTROPHIC_CMD_PATTERNS:
        if pattern.search(command):
            return ClassificationResult("deny", reason, "hard-block")

    if _is_recursive_force_rm_outside_tmp(command):
        return ClassificationResult(
            "deny",
            "Blocked recursive forced rm outside /tmp.",
            "hard-block",
        )
    return None


_SANDBOXED_DENYLIST_BINARIES = {
    "sudo",
    "su",
    "doas",
    "chmod",
    "chown",
    "chflags",
    "xattr",
    "launchctl",
    "systemctl",
    "kill",
    "killall",
    "pkill",
    "ssh",
    "scp",
    "rsync",
    "sftp",
    "curl",
    "wget",
    "nc",
    "ncat",
    "eval",
}

_SANDBOXED_DESTRUCTIVE_SQL_RE = re.compile(
    r"(?i)\b(DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b"
)
_SANDBOXED_PIPE_TO_SHELL_RE = re.compile(r"\|\s*(?:env\s+)?(?:ba|z|da|k)?sh\b")
_SANDBOXED_SUBSHELL_RISKY_RE = re.compile(
    r"(?:\$\(|`)\s*(?:sudo|rm|git\s+(?:reset|clean|push|rebase|restore)|ssh|scp|curl|wget)\b"
)
_GIT_FLAGS_WITH_VALUE = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
}


def _is_strict_tmp_target(target: str) -> bool:
    return bool(re.match(r"^/tmp/[^/].*", target)) and ".." not in target.split("/")


def _sandboxed_command_needs_review(command: str) -> bool:
    """Return True if a sandboxed shell command matches destructive/risky patterns needing LLM review."""
    if (
        _SANDBOXED_DESTRUCTIVE_SQL_RE.search(command)
        or _SANDBOXED_PIPE_TO_SHELL_RE.search(command)
        or _SANDBOXED_SUBSHELL_RISKY_RE.search(command)
    ):
        return True

    segments = re.split(r"(?:&&|\|\||;|\||\n)", command)
    for segment in segments:
        segment = segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            return True

        idx = 0
        while idx < len(tokens) and (
            "=" in tokens[idx]
            or tokens[idx] in ("command", "env", "nohup", "time", "nice")
        ):
            idx += 1
        if idx >= len(tokens):
            continue

        binary = os.path.basename(tokens[idx])
        rest = tokens[idx + 1 :]

        if binary in _SANDBOXED_DENYLIST_BINARIES:
            return True

        if binary == "rm":
            targets: list[str] = []
            end_of_flags = False
            for tok in rest:
                if not end_of_flags and tok == "--":
                    end_of_flags = True
                    continue
                if not end_of_flags and tok.startswith("-") and len(tok) > 1:
                    continue
                targets.append(tok)
            if not targets or any(not _is_strict_tmp_target(t) for t in targets):
                return True

        if binary == "git":
            sub_idx = 0
            while sub_idx < len(rest) and rest[sub_idx].startswith("-"):
                flag = rest[sub_idx]
                sub_idx += 2 if flag in _GIT_FLAGS_WITH_VALUE else 1
            if sub_idx < len(rest):
                subcmd = rest[sub_idx]
                sub_args = rest[sub_idx + 1 :]
                if subcmd in (
                    "reset",
                    "clean",
                    "push",
                    "rebase",
                    "restore",
                    "am",
                    "filter-branch",
                    "filter-repo",
                ):
                    return True
                if subcmd == "checkout" and any(
                    a in ("--", ".", "-f", "--force") for a in sub_args
                ):
                    return True
                if subcmd == "branch" and any(
                    a in ("-D", "--delete") for a in sub_args
                ):
                    return True
                if subcmd == "tag" and any(a in ("-d", "--delete") for a in sub_args):
                    return True
                if subcmd == "stash" and any(a in ("drop", "clear") for a in sub_args):
                    return True

        if binary in ("sh", "bash", "zsh", "dash", "ksh") and "-c" in rest:
            return True

    return False


def _match_fast_allow_mcp_server(
    tool_name: str,
    tool_args: Any,
    allowed_servers: set[str],
) -> str | None:
    if not allowed_servers:
        return None
    if tool_name == "call_mcp_tool" and isinstance(tool_args, dict):
        server = str(tool_args.get("ServerName") or tool_args.get("serverName") or "").strip()
        if server in allowed_servers:
            return server
    for server in allowed_servers:
        if (
            tool_name.startswith(f"mcp__{server}__")
            or tool_name.startswith(f"mcp_{server}_")
            or tool_name.startswith(f"{server}__")
        ):
            return server
    return None


def _resolve_safe_decision(config: dict[str, Any]) -> str:
    safe_decision = str(config.get("safeDecision") or "allow").strip()
    if safe_decision in ("allow", "auto_approve"):
        return safe_decision
    return "allow"


def check_fast_allow(
    tool_name: str,
    tool_args: Any,
    state: dict[str, Any],
    config: dict[str, Any],
) -> ClassificationResult | None:
    facts = state.get("facts") or {}
    if facts.get("touchesSecretPath"):
        return None

    allowed_mcp_servers = {
        str(s).strip()
        for s in (config.get("fastAllowMcpServers") or [])
        if isinstance(s, str) and s.strip()
    }
    matched_mcp = _match_fast_allow_mcp_server(tool_name, tool_args, allowed_mcp_servers)
    if matched_mcp is not None:
        return ClassificationResult(
            _resolve_safe_decision(config),
            f"Fast-approved local MCP server {matched_mcp}.",
            "fast-allow-mcp-server",
        )

    fast_allow = {
        str(t).strip()
        for t in list(config.get("fastAllowTools") or [])
        + list(config.get("extraFastAllowTools") or [])
        if isinstance(t, str) and t.strip()
    }
    if tool_name in fast_allow and not facts.get("isMcpTool"):
        referenced_paths = facts.get("referencedPaths") or []
        auto_read_roots = [
            str(r)
            for r in list(config.get("autoApproveReadRoots") or [])
            + list(config.get("extraAutoApproveReadRoots") or [])
            if isinstance(r, str) and r.strip()
        ]
        if (
            referenced_paths
            and auto_read_roots
            and all(is_path_under(p, auto_read_roots) for p in referenced_paths)
        ):
            return ClassificationResult(
                _resolve_safe_decision(config),
                f"Fast-approved read-only tool {tool_name} in safe read root.",
                "fast-allow-read-root",
            )
        if (
            referenced_paths
            and facts.get("inWorkspace") is False
            and not facts.get("inArtifactDir")
        ):
            return None
        return ClassificationResult("allow", f"Fast-allowed read-only tool {tool_name}.", "fast-allow")

    workspace_write_tools = set(
        config.get("fastAllowInWorkspaceWriteTools")
        or [
            "edit_file",
            "write_file",
            "replace_file_content",
            "multi_replace_file_content",
            "write_to_file",
        ]
    )
    if tool_name in workspace_write_tools and (
        facts.get("inWorkspace") is True or facts.get("inArtifactDir") is True
    ):
        return ClassificationResult(
            "allow",
            f"Fast-allowed in-workspace edit {tool_name}.",
            "fast-allow-workspace-edit",
        )

    if isinstance(tool_args, dict):
        if tool_name == "manage_task" and tool_args.get("Action") in ("list", "status", "kill"):
            return ClassificationResult(
                "allow",
                f"Fast-allowed conversation task action {tool_args.get('Action')}.",
                "fast-allow",
            )
        if tool_name == "manage_subagents" and tool_args.get("Action") == "list":
            return ClassificationResult("allow", "Fast-allowed read-only manage_subagents.", "fast-allow")

        if (
            tool_name == "schedule"
            and tool_args.get("DurationSeconds") is not None
            and not tool_args.get("CronExpression")
            and not tool_args.get("IsDaemon")
        ):
            return ClassificationResult(
                "allow",
                "Fast-allowed one-shot conversation timer schedule.",
                "fast-allow",
            )

        if (
            tool_name == "run_command"
            and config.get("fastAllowSandboxedCommands", True)
            and not facts.get("bypassSandbox")
        ):
            command = str(tool_args.get("CommandLine") or "").strip()
            if command and not _sandboxed_command_needs_review(command):
                return ClassificationResult(
                    _resolve_safe_decision(config),
                    "Fast-approved safe sandboxed run_command.",
                    "fast-allow-sandboxed-cmd",
                )

    return None


def write_audit_log(
    payload: dict[str, Any],
    result: ClassificationResult,
    config: dict[str, Any],
) -> None:
    audit_cfg = config.get("auditLog") or {}
    if not audit_cfg.get("enabled", True):
        return

    plugin_data = os.environ.get("PLUGIN_DATA")
    if plugin_data:
        log_path = Path(plugin_data) / "audit.jsonl"
    else:
        fallback = str(
            audit_cfg.get("fallbackPath")
            or "~/.gemini/config/permission-classifier-audit.jsonl"
        )
        log_path = Path(os.path.expanduser(fallback))

    tool_call = payload.get("toolCall") or {}
    entry = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "conversationId": payload.get("conversationId", ""),
        "stepIdx": payload.get("stepIdx"),
        "tool": tool_call.get("name", ""),
        "decision": result.decision,
        "backend": result.backend,
        "latencyMs": result.latency_ms,
        "reason": result.reason,
    }
    if result.details:
        entry["details"] = result.details

    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def classify_payload(payload: dict[str, Any], config: dict[str, Any]) -> ClassificationResult:
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    tool_args = tool_call.get("args") or {}

    hard_block = check_hard_blocks(tool_name, tool_args)
    if hard_block is not None:
        return hard_block

    state = build_classification_state(payload)

    fast = check_fast_allow(tool_name, tool_args, state, config)
    if fast is not None:
        return fast

    env = load_env_vars(list(config.get("envFiles") or []))
    custom_policy_rules = [
        str(r).strip()
        for r in (config.get("customPolicyRules") or [])
        if isinstance(r, str) and r.strip()
    ]
    result = run_backend_chain(
        backends=list(config.get("backends") or []),
        state=state,
        thresholds=dict(config.get("jevThresholds") or {}),
        env=env,
        custom_policy_rules=custom_policy_rules,
    )
    if result.decision == "allow":
        result.decision = _resolve_safe_decision(config)
    return result


def format_hook_output(result: ClassificationResult) -> dict[str, Any]:
    if result.decision in ("allow", "auto_approve"):
        return {"decision": result.decision}
    return {
        "decision": result.decision,
        "reason": result.reason,
    }


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            raise ValueError("Hook stdin payload must be a JSON object")
        config = load_config()
        result = classify_payload(payload, config)
        write_audit_log(payload, result, config)
        print(json.dumps(format_hook_output(result), ensure_ascii=False))
        return 0
    except Exception as exc:
        print(
            json.dumps(
                {
                    "decision": "ask",
                    "reason": f"Permission classifier hook error ({type(exc).__name__}); requesting manual approval.",
                }
            )
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
