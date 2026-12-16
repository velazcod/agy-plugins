# Permission Classifier (Antigravity Plugin)

`PreToolUse` lifecycle hook plugin that classifies tool calls using recent conversation context, user intent, and computed safety facts.

## Decision Pipeline

1. **Deterministic hard-blocks (`deny`, 0ms)**: Immediately blocks unmistakable catastrophes (`mkfs`, `dd` to `/dev/`, fork bombs, and recursive forced `rm` outside `/tmp/`).
2. **Deterministic fast-allow (`allow` / `auto_approve`, 0ms)**:
   - Immediately allows in-workspace or artifact-directory read-only tools, Antigravity UI/task/coordination tools (`update_focus`, `update_steps`, `list_permissions`, `enter_plan_mode`, `send_message`, `post_message`, one-shot non-daemon `schedule` timers, `manage_task` `list`/`status`/`kill`, `manage_subagents` `list`), and in-workspace or artifact-directory file edits.
   - Auto-approves non-secret reads inside `autoApproveReadRoots` (skills and plugins) and safe sandboxed `run_command` calls (excluding destructive or risky commands such as `rm` outside `/tmp`, `git reset`/`clean`/`push`/`rebase`/`restore`, `sudo`, `ssh`, `curl`, or pipe-to-shell).
   - Never fast-allows any call that touches a secret path (`.env`, `secrets.env`, `~/.ssh/` private keys and `authorized_keys`, `.aws/credentials`, `.git-credentials`, `.npmrc`, `.docker/config.json`, `Keychains`, `*.pem`, `*.key`, etc., excluding `.example`/`.sample`/`.template` and non-secret SSH metadata like `~/.ssh/config`, `known_hosts`, and `*.pub`).
   - Routes out-of-workspace reads outside `autoApproveReadRoots`, `read_url_content`, unsandboxed commands (`BypassSandbox: true`), denylisted sandboxed commands, out-of-workspace edits, unconfigured MCP calls, recurring/daemon `schedule` jobs, and secret-path operations to the LLM classifier.
3. **Configurable LLM fallback chain**: Evaluates configured backends in order with a permissive-by-default policy, including subagent delegated briefs (`[Delegated task brief from parent agent]`) and silent in-command authentication (reading an API key into a variable to authenticate to a localhost, LAN, or requested service without printing or exfiltrating it). Intervenes only for destructive/irreversible actions, direct secret exposure/editing, and unrequested remote or external writes. Maps `"allow"` verdicts to `safeDecision` (`"auto_approve"` by default).
4. **Fail-closed (`ask`)**: When `backends` is empty or every configured backend fails, times out, or returns invalid output, returns `ask` so you confirm manually.

## Antigravity Mode Synergy

- Pair with **Default** mode so the terminal sandbox remains active as defense-in-depth while this hook classifies `BypassSandbox: true` and risky commands.
- Avoid **Auto** mode: Antigravity's built-in risk classifier still runs on `BypassSandbox: true` calls after `PreToolUse` returns `auto_approve`, adding latency and duplicate prompts.
- Do not rely on this plugin in **Turbo** mode (disables the terminal sandbox) or with `--dangerously-skip-permissions` (bypasses `PreToolUse` hooks).

## Requirements

- Python 3 (standard library only; no third-party packages).
- `hooks.json` invokes `python3 ./hooks/classify.py` (tested on macOS and Linux; Windows users may need `python hooks/classify.py`).

## Setup

### Global install via `agy` CLI

```bash
agy plugin install https://github.com/velazcod/agy-plugins/tree/main/plugins/permission-classifier
```

To stay synced with a local clone without reinstalling after `git pull`, symlink the plugin folder instead:

```bash
mkdir -p ~/.gemini/config/plugins
ln -sfn "$(pwd)/plugins/permission-classifier" ~/.gemini/config/plugins/permission-classifier
```

### Project-scoped install

Copy `plugins/permission-classifier` to `.agents/plugins/permission-classifier` in any repository to share the hook without global setup.

Toggle the plugin on or off from Antigravity's Customizations UI.

## Configuring Backends & Credentials

By default, `config.json` ships with `"backends": []`. Deterministic hard-blocks and fast-allow rules work immediately, and any call routed to the LLM chain fails closed to `ask` until you configure one or more backends in an override file (`$PLUGIN_DATA/config.json` or `~/.gemini/config/permission-classifier.json`).

API keys are loaded from `os.environ` first, then from any file listed in `envFiles` (default: `["~/.gemini/config/permission-classifier.env"]`). Never commit API keys to git.

Keep the sum of backend `timeoutSeconds` below the `hooks.json` hook timeout (`28` seconds) so every fallback can run cleanly before Antigravity kills the process.

### Example override: OpenAI + TypeSafe Jev fallback

```json
{
  "safeDecision": "auto_approve",
  "backends": [
    {
      "name": "openai",
      "type": "openai_compat",
      "baseURL": "https://api.openai.com/v1",
      "model": "gpt-4.1-mini",
      "apiKeyEnv": "OPENAI_API_KEY",
      "timeoutSeconds": 8
    },
    {
      "name": "jev",
      "type": "jev",
      "url": "https://api.typesafe.ai/v1/systemone",
      "model": "jev-latest",
      "apiKeyEnv": "TYPESAFE_AI_API_KEY",
      "timeoutSeconds": 4
    }
  ]
}
```

### Example override: Local Ollama / LM Studio (no API key required)

Omit `apiKeyEnv` (or set it to `""`) for local OpenAI-compatible servers that do not require authentication:

```json
{
  "backends": [
    {
      "name": "ollama-local",
      "type": "openai_compat",
      "baseURL": "http://127.0.0.1:11434/v1",
      "model": "qwen2.5:7b",
      "timeoutSeconds": 10
    }
  ]
}
```

### Example override: Anthropic Messages API

```json
{
  "backends": [
    {
      "name": "anthropic",
      "type": "anthropic",
      "baseURL": "https://api.anthropic.com/v1",
      "model": "claude-haiku-4-5",
      "apiKeyEnv": "ANTHROPIC_API_KEY",
      "timeoutSeconds": 8
    }
  ]
}
```

Place keys in `~/.gemini/config/permission-classifier.env` (mode `600`) when not already exported in your environment:

```sh
OPENAI_API_KEY=...
ANTHROPIC_API_KEY=...
TYPESAFE_AI_API_KEY=...
```

## Custom Overrides & Audit Log

- Top-level keys in `$PLUGIN_DATA/config.json` or `~/.gemini/config/permission-classifier.json` shallow-merge over `config.json`.
- Supported override keys include `safeDecision` (`"auto_approve"` or `"allow"`), `envFiles`, `fastAllowTools`, `extraFastAllowTools`, `fastAllowSandboxedCommands`, `fastAllowInWorkspaceWriteTools`, `autoApproveReadRoots`, `extraAutoApproveReadRoots`, `fastAllowMcpServers`, `customPolicyRules`, `jevThresholds`, `backends`, and `auditLog`.
- Use `extraFastAllowTools` and `extraAutoApproveReadRoots` to extend the default lists without copying them, and `customPolicyRules` (array of plain-English rules) to add local whitelisting guidance to the classifier prompt without editing plugin code.
- Every decision appends one JSONL record (metadata and scores only, no file bodies or secrets) to `$PLUGIN_DATA/audit.jsonl` (fallback: `~/.gemini/config/permission-classifier-audit.jsonl`).
- Inspect `details` (`p_safe`, `p_ask`, `p_hard_block`, `p_intent_align`, `p_secret_risk`, `p_destructive`) in `audit.jsonl` before adjusting `jevThresholds`: lowering `allowMinSafeProb` (default `0.62`) reduces prompts on user-requested unsandboxed scripts, while raising it enforces stricter confirmation.

Watch decisions live:

```bash
tail -f ~/.gemini/antigravity/plugin_data/permission-classifier/audit.jsonl | jq .
```

## Smoke Test & Unit Tests

Run the stdin/stdout hook smoke test from the plugin directory:

```bash
python3 ./hooks/classify.py <<'EOF'
{"conversationId":"smoke-test","stepIdx":1,"workspacePaths":["/tmp/ws"],"cwd":"/tmp/ws","lastUserInput":"Check git status","hookEventName":"PreToolUse","toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":"git status"}}}
EOF
```

Expected: `{"decision": "auto_approve"}` (or `{"decision": "allow"}` if `safeDecision` is `"allow"`).

Run the offline unit test suite from the plugin directory:

```bash
python3 -B -m unittest discover -s tests -v
```
