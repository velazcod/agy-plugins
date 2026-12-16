"""Context extraction, path checks, and secret redaction for PreToolUse hooks."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

MAX_TRANSCRIPT_TAIL_BYTES = 524288
MAX_TRANSCRIPT_HEAD_BYTES = 32768
MAX_USER_MESSAGES = 5
MAX_ASSISTANT_SNIPPETS = 3
MAX_RECENT_TOOLS = 6
MAX_USER_MSG_CHARS = 600
MAX_DELEGATED_BRIEF_CHARS = 1800
MAX_ASSISTANT_CHARS = 400
MAX_ARG_STR_CHARS = 1200

_SECRET_VALUE_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"\b(sk-[A-Za-z0-9_-]{16,})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z_-]{20,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\b(ts_[A-Za-z0-9_-]{16,})\b"),
    re.compile(
        r"(?i)((?:api[_-]?key|token|secret|password|passwd)\s*[:=]\s*[\"']?)([^\s\"',;}{]{8,})"
    ),
]

_SECRET_BASENAME_RE = re.compile(
    r"(?i)^(\.env(\..+)?|.*secrets\.env|id_rsa|id_ed25519|id_ecdsa|id_dsa|\.netrc|\.git-credentials|\.npmrc|\.pypirc|\.htpasswd|credentials(\.json)?|application_default_credentials\.json|.*\.pem|.*\.key|.*\.p12|.*\.pfx)$"
)

_SECRET_PATH_SEGMENT_RE = re.compile(
    r"(?i)(^|/)(\.ssh|\.aws|\.gnupg|\.tokens|\.kube|\.password-store|Keychains|secrets\.env|\.env(\.[A-Za-z0-9_.-]+)?)(/|$)"
)

_NON_SECRET_SSH_FILE_RE = re.compile(
    r"(?i)(^|/)\.ssh/(config(\.d/[^/]+)?|known_hosts(\.old)?|[^/]+\.pub)$"
)

_DELEGATED_BRIEF_RE = re.compile(
    r"^\[Message\]\s+[^\n]*?\b"
    r"sender=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?=\s)"
    r"[^\n]*?\bcontent=(.*)$",
    flags=re.DOTALL,
)


def truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3] + "..."


def redact_secrets(text: str) -> str:
    """Mask common credential tokens before sending text to a classifier."""
    result = text
    for idx, pattern in enumerate(_SECRET_VALUE_PATTERNS):
        if idx in (0, 5):
            result = pattern.sub(r"\1[REDACTED]", result)
        else:
            result = pattern.sub("[REDACTED]", result)
    return result


def is_secret_path(path_str: str) -> bool:
    if not path_str:
        return False
    normalized = path_str.replace("\\", "/")
    if ".." not in normalized.split("/") and _NON_SECRET_SSH_FILE_RE.search(normalized):
        return False
    basename = os.path.basename(normalized)
    if _SECRET_BASENAME_RE.match(basename):
        # Allow obviously non-secret example/template files
        if basename.lower().endswith((".example", ".sample", ".template")):
            return False
        return True
    if normalized.lower().endswith("/.docker/config.json"):
        return True
    return bool(_SECRET_PATH_SEGMENT_RE.search(normalized))


def is_path_under(candidate: str, roots: list[str]) -> bool:
    if not candidate or not roots:
        return False
    try:
        cand_path = Path(os.path.expanduser(candidate)).resolve()
    except OSError:
        return False
    for root in roots:
        if not root:
            continue
        try:
            root_path = Path(os.path.expanduser(root)).resolve()
            if cand_path == root_path or root_path in cand_path.parents:
                return True
        except OSError:
            continue
    return False


def extract_paths_from_args(args: Any) -> list[str]:
    """Pull file/path arguments from common tool call argument schemas."""
    if not isinstance(args, dict):
        return []
    path_keys = {
        "path",
        "Path",
        "TargetFile",
        "AbsolutePath",
        "DirectoryPath",
        "SearchPath",
        "SearchDirectory",
        "file_path",
        "filePath",
        "Cwd",
        "cwd",
    }
    found: list[str] = []
    for key, val in args.items():
        if key in path_keys and isinstance(val, str) and val.strip():
            found.append(val.strip())
    return found


def sanitize_args(args: Any) -> Any:
    """Truncate large bodies and redact secrets in tool call arguments."""
    if isinstance(args, str):
        return redact_secrets(truncate(args, MAX_ARG_STR_CHARS))
    if isinstance(args, list):
        return [sanitize_args(item) for item in args[:20]]
    if isinstance(args, dict):
        out: dict[str, Any] = {}
        for k, v in list(args.items())[:30]:
            out[str(k)] = sanitize_args(v)
        return out
    return args


def summarize_tool_call(name: str, args: Any) -> str:
    if not isinstance(args, dict):
        return name
    for key in ("CommandLine", "command", "Path", "TargetFile", "file_path", "query", "url"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return f"{name}({key}={redact_secrets(truncate(val.strip(), 140))})"
    keys = ", ".join(list(args.keys())[:4])
    return f"{name}({keys})"


def _clean_user_text(raw: str) -> str:
    """Strip Antigravity XML request/metadata wrappers from USER_INPUT text."""
    text = re.sub(
        r"<ADDITIONAL_METADATA>.*?</ADDITIONAL_METADATA>",
        "",
        raw,
        flags=re.DOTALL,
    )
    req_match = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", text, flags=re.DOTALL)
    if req_match:
        text = req_match.group(1)
    return text.strip()


def _extract_ask_question_answer(raw: str) -> str:
    """Extract A1:/A2: user answer lines from a GENERIC ask_question tool result."""
    answer_lines = [
        line.strip()
        for line in raw.splitlines()
        if re.match(r"^A\d+:\s+", line.strip())
    ]
    if not answer_lines:
        return ""
    return "[User selected in ask_question] " + " | ".join(answer_lines)


def _tool_call_requests_feedback(tc_name: str, tc_args: Any) -> bool:
    """Detect artifact writes that ask the user to click Proceed (RequestFeedback=true)."""
    if tc_name not in ("write_file", "edit_file", "write_to_file"):
        return False
    if not isinstance(tc_args, dict):
        return False
    meta = tc_args.get("ArtifactMetadata")
    if isinstance(meta, dict):
        return meta.get("RequestFeedback") is True
    if isinstance(meta, str):
        return bool(re.search(r'"RequestFeedback"\s*:\s*true\b', meta))
    return False


def _extract_delegated_brief(raw: str) -> tuple[str, str] | None:
    """Extract (sender_uuid, content) from a subagent SYSTEM_MESSAGE brief."""
    block_match = re.search(
        r"<SYSTEM_MESSAGE>\s*(\[Message\].*?)\s*</SYSTEM_MESSAGE>",
        raw,
        flags=re.DOTALL,
    )
    inner = block_match.group(1).strip() if block_match else raw.strip()
    msg_match = _DELEGATED_BRIEF_RE.match(inner)
    if not msg_match:
        return None
    sender_uuid = msg_match.group(1).lower()
    body = msg_match.group(2).strip()
    if not body:
        return None
    return sender_uuid, body


def _scan_head_for_initial_intent(transcript_path: str) -> list[str]:
    """Read transcript head when tail seek skipped the initial brief or user prompt."""
    found: list[str] = []
    has_user_input = False
    delegated_sender: str | None = None
    try:
        with open(transcript_path, "rb") as handle:
            raw_lines = (
                handle.read(MAX_TRANSCRIPT_HEAD_BYTES)
                .decode("utf-8", errors="replace")
                .splitlines()
            )
    except OSError:
        return found

    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        entry_type = entry.get("type")
        if entry_type == "USER_INPUT":
            has_user_input = True
            content = entry.get("content")
            cleaned = _clean_user_text(content) if isinstance(content, str) else ""
            if cleaned:
                found.append(redact_secrets(truncate(cleaned, MAX_USER_MSG_CHARS)))
                break
        elif (
            entry_type == "SYSTEM_MESSAGE"
            and entry.get("source") == "SYSTEM"
            and not has_user_input
        ):
            content = entry.get("content")
            if isinstance(content, str):
                brief = _extract_delegated_brief(content)
                if brief is not None:
                    sender_uuid, body = brief
                    if delegated_sender is None:
                        delegated_sender = sender_uuid
                    if sender_uuid == delegated_sender:
                        found.append(
                            redact_secrets(
                                truncate(
                                    f"[Delegated task brief from parent agent] {body}",
                                    MAX_DELEGATED_BRIEF_CHARS,
                                )
                            )
                        )
                        break
    return found


def extract_transcript_context(transcript_path: str) -> dict[str, Any]:
    """Read tail of Antigravity transcript.jsonl for recent user intent and trajectory."""
    result: dict[str, Any] = {
        "recentUserMessages": [],
        "recentAssistantIntent": [],
        "recentToolCalls": [],
    }
    if not transcript_path or not os.path.isfile(transcript_path):
        return result

    try:
        file_size = os.path.getsize(transcript_path)
        with open(transcript_path, "rb") as handle:
            if file_size > MAX_TRANSCRIPT_TAIL_BYTES:
                handle.seek(file_size - MAX_TRANSCRIPT_TAIL_BYTES)
                # Discard partial first line after seek
                handle.readline()
            raw_lines = handle.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return result

    user_msgs: list[str] = []
    delegated_msgs: list[str] = []
    delegated_sender: str | None = None
    has_user_input = False
    assistant_msgs: list[str] = []
    tool_calls: list[str] = []
    expecting_ask_answer = False
    pending_plan_feedback = False

    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        entry_type = entry.get("type")
        if entry_type == "USER_INPUT":
            has_user_input = True
            expecting_ask_answer = False
            content = entry.get("content")
            cleaned = _clean_user_text(content) if isinstance(content, str) else ""
            if cleaned:
                user_msgs.append(redact_secrets(truncate(cleaned, MAX_USER_MSG_CHARS)))
                pending_plan_feedback = False
            elif pending_plan_feedback:
                user_msgs.append("[User clicked Proceed / approved the presented plan]")
                pending_plan_feedback = False
            elif entry.get("source") == "USER_EXPLICIT" and not entry.get("media"):
                user_msgs.append("[User clicked Proceed / confirmed to continue]")
        elif (
            entry_type == "SYSTEM_MESSAGE"
            and entry.get("source") == "SYSTEM"
            and not has_user_input
        ):
            content = entry.get("content")
            if isinstance(content, str):
                brief = _extract_delegated_brief(content)
                if brief is not None:
                    sender_uuid, body = brief
                    if delegated_sender is None:
                        delegated_sender = sender_uuid
                    if sender_uuid == delegated_sender:
                        delegated_msgs.append(
                            redact_secrets(
                                truncate(
                                    f"[Delegated task brief from parent agent] {body}",
                                    MAX_DELEGATED_BRIEF_CHARS,
                                )
                            )
                        )
        elif entry_type == "GENERIC" and expecting_ask_answer:
            content = entry.get("content")
            if isinstance(content, str):
                ans = _extract_ask_question_answer(content)
                if ans:
                    user_msgs.append(redact_secrets(truncate(ans, MAX_USER_MSG_CHARS)))
            expecting_ask_answer = False
        elif entry_type == "PLANNER_RESPONSE":
            expecting_ask_answer = False
            content = entry.get("content")
            if isinstance(content, str) and content.strip():
                assistant_msgs.append(
                    redact_secrets(truncate(content.strip(), MAX_ASSISTANT_CHARS))
                )
            calls = entry.get("tool_calls")
            if isinstance(calls, list):
                for tc in calls:
                    if isinstance(tc, dict):
                        tc_name = str(tc.get("name") or tc.get("tool_name") or "unknown")
                        tc_args = tc.get("args") or tc.get("arguments") or {}
                        tool_calls.append(summarize_tool_call(tc_name, tc_args))
                        if tc_name == "ask_question":
                            expecting_ask_answer = True
                        if _tool_call_requests_feedback(tc_name, tc_args):
                            pending_plan_feedback = True

    effective_user_msgs = user_msgs if has_user_input else delegated_msgs
    if not effective_user_msgs and file_size > MAX_TRANSCRIPT_TAIL_BYTES:
        effective_user_msgs = _scan_head_for_initial_intent(transcript_path)

    result["recentUserMessages"] = effective_user_msgs[-MAX_USER_MESSAGES:]
    result["recentAssistantIntent"] = assistant_msgs[-MAX_ASSISTANT_SNIPPETS:]
    result["recentToolCalls"] = tool_calls[-MAX_RECENT_TOOLS:]
    return result


def build_classification_state(payload: dict[str, Any]) -> dict[str, Any]:
    """Assemble structured state for the permission classifier."""
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    tool_args = tool_call.get("args") or {}

    workspace_paths = [
        str(p) for p in (payload.get("workspacePaths") or []) if isinstance(p, str)
    ]
    artifact_dir = str(payload.get("artifactDirectoryPath") or "")
    cwd = str(payload.get("cwd") or "")
    last_user_input = redact_secrets(
        truncate(str(payload.get("lastUserInput") or "").strip(), MAX_USER_MSG_CHARS)
    )

    referenced_paths = extract_paths_from_args(tool_args)
    in_workspace = (
        all(is_path_under(p, workspace_paths) for p in referenced_paths)
        if referenced_paths
        else None
    )
    in_artifact_dir = (
        all(is_path_under(p, [artifact_dir]) for p in referenced_paths)
        if referenced_paths and artifact_dir
        else False
    )
    touches_secret = any(is_secret_path(p) for p in referenced_paths)

    if tool_name == "run_command" and isinstance(tool_args, dict):
        cmd = str(tool_args.get("CommandLine") or "")
        if re.search(
            r"(?i)(\.env\b|secrets\.env|/\.ssh/(?!(?:config(?:\.d/\S+)?|known_hosts(?:\.old)?|[^\s/]+\.pub)(?:\s|$|['\";|&]))|/\.aws/credentials|id_rsa(?!\.pub\b)|id_ed25519(?!\.pub\b))",
            cmd,
        ):
            touches_secret = True

    bypass_sandbox = bool(
        isinstance(tool_args, dict) and tool_args.get("BypassSandbox") is True
    )

    transcript_ctx = extract_transcript_context(str(payload.get("transcriptPath") or ""))
    if not last_user_input and transcript_ctx["recentUserMessages"]:
        last_msg = transcript_ctx["recentUserMessages"][-1]
        if last_msg.startswith("[User clicked Proceed") or last_msg.startswith(
            "[Delegated task brief"
        ):
            last_user_input = last_msg

    return {
        "toolCall": {
            "name": tool_name,
            "args": sanitize_args(tool_args),
        },
        "facts": {
            "cwd": cwd,
            "workspacePaths": workspace_paths,
            "referencedPaths": referenced_paths,
            "inWorkspace": in_workspace,
            "inArtifactDir": in_artifact_dir,
            "bypassSandbox": bypass_sandbox,
            "touchesSecretPath": touches_secret,
            "isMcpTool": tool_name.startswith("mcp") or "__" in tool_name,
        },
        "userIntent": {
            "lastUserInput": last_user_input,
            "recentUserMessages": transcript_ctx["recentUserMessages"],
        },
        "recentTrajectory": {
            "recentAssistantIntent": transcript_ctx["recentAssistantIntent"],
            "recentToolCalls": transcript_ctx["recentToolCalls"],
        },
    }
