---
title: "Web, Docker, and PII Redaction Architecture"
summary: "How OpenClaw works as a Dockerized web app, its UI/native stack (no Electron), and how to implement custom PII redaction equivalent to LangChain PIIMiddleware."
read_when:
  - Deploying OpenClaw as a Dockerized web application
  - Integrating custom organization and PII redaction middleware via plugin hooks
  - Checking OpenClaw UI, desktop, and LLM runtime frameworks
---

# Web, Docker, and PII Redaction Architecture

This page explains how OpenClaw is structured, how to run its browser-based UI in Docker, and how to build organization-specific PII redaction (equivalent to LangChain's `PIIMiddleware`) using OpenClaw's native plugin hook system.

## How OpenClaw works

OpenClaw is a **Node.js / TypeScript** AI assistant platform built around a single central daemon called the **Gateway** ([Gateway architecture](/concepts/architecture)):

- **Gateway (`src/gateway/`)**: A long-lived HTTP + WebSocket server (default port `18789`) that owns sessions, SQLite/Postgres state, model provider calls, tool execution, and plugin hooks.
- **Control UI / WebChat (`ui/`)**: A **Vite + SolidJS 2** single-page web application (`ui/package.json`) served directly by the Gateway at `http://<host>:18789/` ([Control UI](/web/control-ui)). Users opening that URL in any browser communicate with the Gateway over WebSocket.
- **Plugins (`extensions/`)**: Messaging channels (Slack, Discord, Telegram, Teams, etc.), model providers (OpenAI, Anthropic, Google, Ollama, etc.), and capabilities (such as the managed Chromium browser plugin in `extensions/browser/`) are modular plugins built on `openclaw/plugin-sdk` ([Plugin internals](/plugins/architecture)).

## UI and desktop stack (no Electron)

OpenClaw does **not** use Electron:

- **Web UI**: Pure browser SPA built with **Vite + SolidJS 2** (`ui/package.json`), served by the Node.js Gateway.
- **Desktop and mobile companion apps (`apps/`)**: Optional native clients built with **Swift** on macOS/iOS (`apps/macos/`, `apps/ios/`), **Tauri v2 (Rust)** on Linux/Windows (`apps/linux/`), and **Kotlin / Jetpack Compose** on Android (`apps/android/`).

You do not need any desktop companion app to run and access the Dockerized web version in a browser.

## Building and running the web version with Docker

Docker support for both the Gateway and the Control UI web app is built in ([Docker](/install/docker)):

- The multi-stage `Dockerfile` compiles the Gateway (`pnpm build:docker`) and the web Control UI (`pnpm ui:build`), serving the web app from the Gateway container on port `18789`.
- `docker-compose.yml` configures `openclaw-gateway` and `openclaw-cli` services.
- Build and onboard locally from the repository root:

  ```bash
  ./scripts/docker/setup.sh
  ```

- Once started, open `http://127.0.0.1:18789/` in your browser and enter the Gateway token written to `.env` (or retrieve the dashboard URL with `docker compose run --rm openclaw-cli dashboard --no-open`).

### Optional Gateway-controlled Chromium browser panel

If you want users to view and interact with a remote Chromium browser inside the Control UI Browser panel, include Chromium inside the Gateway container:

```bash
OPENCLAW_IMAGE=openclaw:local OPENCLAW_INSTALL_BROWSER=1 ./scripts/docker/setup.sh
```

Alternatively, use a pre-built `-browser` tag (such as `ghcr.io/openclaw/openclaw:latest-browser`).

## LangChain vs. OpenClaw runtime and custom PII redaction

OpenClaw does **not** use LangChain. It is 100% TypeScript/Node.js and runs its own model adapter and agent loop (`packages/ai/`, `packages/agent-core/`). Because LangChain's `PIIMiddleware` is a Python class for LangChain agents, you cannot import it directly into the Gateway Node.js process.

However, OpenClaw provides a **typed plugin hook system** ([Plugin hooks](/plugins/hooks), [Hook reference](/plugins/hooks/reference)) that covers the same lifecycle stages (`redact`, `mask`, `hash`, or `block`) for both standard PII and custom organization rules.

### Mapping `PIIMiddleware` to OpenClaw plugin hooks

| `PIIMiddleware` concept | OpenClaw plugin hook | Behavior |
| :--- | :--- | :--- |
| `apply_to_input` (block) | `before_agent_run` / `before_channel_ingress` | Inspect user input before LLM submission; block with a safe replacement message without storing raw PII in transcripts ([Prompt and session hooks](/plugins/hooks/prompt-and-session)). |
| `apply_to_input` (redact / mask) | `before_model_request` | Last-mile gate before any LLM provider request (including compaction and side questions). Rewrites `payload` so PII and custom org identifiers never leave the server ([Prompt and session hooks](/plugins/hooks/prompt-and-session)). |
| Tool arguments | `before_tool_call` | Rewrite `params`, block execution, or trigger interactive user approval (`requireApproval`) when sensitive data is detected ([Tool policy hooks](/plugins/hooks/tool-policy)). |
| `apply_to_tool_results` and storage | `tool_result_persist` / `before_message_write` | Synchronously redact tool outputs and messages before they are written to SQLite transcripts ([Tool policy hooks](/plugins/hooks/tool-policy)). |
| `apply_to_output` | `reply_payload_sending` / `message_sending` | Redact or cancel assistant replies before delivery to the web UI or chat channels ([Message hooks](/plugins/hooks/messages)). |

> **Note:** OpenClaw also includes a built-in secret redaction engine for logs and diagnostics (`src/logging/redact.ts`), which redacts at log/diagnostics egress. To prevent PII or custom organization secrets from reaching external LLM providers or being saved in transcripts, enforce redaction in the plugin hooks listed above.

### Enabling conversation and model-request hooks

Plugins that read conversation prompts or rewrite final provider requests must enable `allowConversationAccess` and `allowModelRequest` in `openclaw.json` ([Permissions and scope](/plugins/hooks)):

```json validate=false
{
  "plugins": {
    "entries": {
      "org-pii-redactor": {
        "enabled": true,
        "hooks": {
          "allowConversationAccess": true,
          "allowModelRequest": true
        }
      }
    }
  }
}
```

### Implementation patterns

1. **Pure TypeScript OpenClaw plugin (single container)**:
   - Implement an extension (for example, `extensions/org-pii-redactor`) with custom regexes, dictionaries, and checksum/validator functions.
   - Optionally extend the Control UI (`ui/`) to show a redaction preview or toggle directly in the browser chat composer before messages are sent.
2. **TypeScript plugin + Python sidecar in `docker-compose.yml`**:
   - If you require Python NLP detectors (such as Microsoft Presidio or GLiNER), run a Python redaction microservice alongside `openclaw-gateway` in `docker-compose.yml`.
   - Because `before_model_request`, `before_tool_call`, `before_agent_run`, and `reply_payload_sending` support `async` handlers, your TypeScript plugin can call the internal container endpoint (for example `http://pii-service:8000/redact`) before data leaves the Gateway. Note that `tool_result_persist` and `before_message_write` are synchronous hooks.

## PrivacyClaw Compose Overlay Quick Start

This repository includes a ready-to-run Compose overlay (`docker-compose.privacyclaw.yml`), Python FastAPI PII & multi-document engine (`services/pii-sidecar/`), and fail-closed OpenClaw plugin (`plugins/privacyclaw-pii/`):

```bash
./scripts/privacyclaw-up.sh
```

This starts three services without rebuilding the OpenClaw Gateway image:

- **OpenClaw Web UI**: `http://127.0.0.1:18789/`
- **PrivacyClaw Rule Studio & Un-redact Vault UI**: `http://127.0.0.1:8000/`
- **Arize Phoenix OTel Tracing UI**: `http://127.0.0.1:6006/`
