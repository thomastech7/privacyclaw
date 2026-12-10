#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: docker is required." >&2
  exit 1
fi
if ! command -v node >/dev/null 2>&1; then
  echo "Error: node is required to prepare openclaw.json." >&2
  exit 1
fi

random_hex() {
  node -e "process.stdout.write(require('node:crypto').randomBytes($1).toString('hex'))"
}

ENV_FILE="$ROOT_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
  cat >"$ENV_FILE" <<EOF
OPENCLAW_IMAGE=openclaw/openclaw:latest
OPENCLAW_CONFIG_DIR=${HOME}/.openclaw
OPENCLAW_WORKSPACE_DIR=${HOME}/.openclaw/workspace
OPENCLAW_AUTH_PROFILE_SECRET_DIR=${HOME}/.openclaw-auth-profile-secrets
OPENCLAW_GATEWAY_PORT=18789
OPENCLAW_GATEWAY_BIND=lan
OPENCLAW_GATEWAY_TOKEN=$(random_hex 24)
PII_VAULT_SECRET=$(random_hex 32)
PHOENIX_PORT=6006
PII_SIDECAR_PORT=8000
EOF
  echo "Created $ENV_FILE with generated gateway token and PII vault secret."
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

if [ -z "${PII_VAULT_SECRET:-}" ]; then
  PII_VAULT_SECRET="$(random_hex 32)"
  printf '\nPII_VAULT_SECRET=%s\n' "$PII_VAULT_SECRET" >>"$ENV_FILE"
  export PII_VAULT_SECRET
fi

CONFIG_DIR="${OPENCLAW_CONFIG_DIR:-$HOME/.openclaw}"
WORKSPACE_DIR="${OPENCLAW_WORKSPACE_DIR:-$HOME/.openclaw/workspace}"
SECRET_DIR="${OPENCLAW_AUTH_PROFILE_SECRET_DIR:-$HOME/.openclaw-auth-profile-secrets}"
mkdir -p "$CONFIG_DIR" "$WORKSPACE_DIR" "$SECRET_DIR"

COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.privacyclaw.yml)
"${COMPOSE[@]}" stop openclaw-gateway >/dev/null 2>&1 || true
"${COMPOSE[@]}" rm -sf openclaw-cli >/dev/null 2>&1 || true

CONFIG_PATH="$CONFIG_DIR/openclaw.json"
PRIVACYCLAW_CONFIG_PATH="$CONFIG_PATH" \
PRIVACYCLAW_GATEWAY_PORT="${OPENCLAW_GATEWAY_PORT:-18789}" \
PRIVACYCLAW_GATEWAY_BIND="${OPENCLAW_GATEWAY_BIND:-lan}" \
node - <<'NODE'
const fs = require("node:fs");
const configPath = process.env.PRIVACYCLAW_CONFIG_PATH;
const gatewayPort = process.env.PRIVACYCLAW_GATEWAY_PORT || "18789";
const gatewayBind = process.env.PRIVACYCLAW_GATEWAY_BIND || "lan";

let cfg = {};
if (fs.existsSync(configPath)) {
  const raw = fs.readFileSync(configPath, "utf8").trim();
  if (raw) {
    try {
      cfg = JSON.parse(raw);
    } catch (err) {
      console.error(
        `Existing ${configPath} is not strict JSON (${err.message}). Please merge privacyclaw-pii, gateway, and diagnostics.otel settings manually.`,
      );
      process.exit(1);
    }
  }
}

cfg.gateway = cfg.gateway || {};
if (!cfg.gateway.mode) {
  cfg.gateway.mode = "local";
}
if (!cfg.gateway.bind) {
  cfg.gateway.bind = gatewayBind;
}
if (!cfg.gateway.auth) {
  cfg.gateway.auth = {
    mode: "token",
    token: {
      source: "env",
      provider: "default",
      id: "OPENCLAW_GATEWAY_TOKEN",
    },
  };
}
if (cfg.gateway.bind !== "loopback") {
  cfg.gateway.controlUi = cfg.gateway.controlUi || {};
  const hasOrigins =
    Array.isArray(cfg.gateway.controlUi.allowedOrigins) &&
    cfg.gateway.controlUi.allowedOrigins.length > 0;
  if (!hasOrigins && !cfg.gateway.publicOrigin) {
    cfg.gateway.controlUi.allowedOrigins = [
      `http://localhost:${gatewayPort}`,
      `http://127.0.0.1:${gatewayPort}`,
    ];
  }
}

cfg.plugins = cfg.plugins || {};
const loadPaths = Array.isArray(cfg.plugins.load?.paths) ? cfg.plugins.load.paths : [];
if (!loadPaths.includes("/home/node/plugins/privacyclaw-pii")) {
  loadPaths.push("/home/node/plugins/privacyclaw-pii");
}
cfg.plugins.load = { ...(cfg.plugins.load || {}), paths: loadPaths };

if (Array.isArray(cfg.plugins.allow)) {
  for (const id of ["privacyclaw-pii", "diagnostics-otel"]) {
    if (!cfg.plugins.allow.includes(id)) {
      cfg.plugins.allow.push(id);
    }
  }
}

cfg.plugins.entries = cfg.plugins.entries || {};
const existingPii = cfg.plugins.entries["privacyclaw-pii"] || {};
cfg.plugins.entries["privacyclaw-pii"] = {
  ...existingPii,
  enabled: true,
  config: {
    mode: "strict_redact",
    sidecarUrl: "http://pii-sidecar:8000",
    failClosed: true,
    ...(existingPii.config || {}),
  },
  hooks: {
    ...(existingPii.hooks || {}),
    allowConversationAccess: true,
    allowModelRequest: true,
  },
};

const existingOtel = cfg.plugins.entries["diagnostics-otel"] || {};
cfg.plugins.entries["diagnostics-otel"] = {
  ...existingOtel,
  enabled: true,
};

cfg.diagnostics = {
  ...(cfg.diagnostics || {}),
  enabled: true,
  otel: {
    ...(cfg.diagnostics?.otel || {}),
    enabled: true,
    tracesEndpoint: "http://phoenix:6006/v1/traces",
    protocol: "http/protobuf",
    serviceName: "openclaw-gateway",
    traces: true,
    metrics: false,
    captureContent: cfg.diagnostics?.otel?.captureContent ?? false,
  },
};

fs.writeFileSync(configPath, JSON.stringify(cfg, null, 2) + "\n", "utf8");
console.log(`Updated ${configPath}`);
NODE

echo "Repairing container volume permissions..."
"${COMPOSE[@]}" run --rm --no-deps --user root --entrypoint sh openclaw-gateway -c \
  'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; \
   /usr/bin/find -P /home/node/.openclaw -xdev \( ! -path /home/node/.openclaw/workspace -o -prune \) -execdir /usr/bin/chown -h node:node {} +; \
   /usr/bin/chown -h node:node /home/node/.config; \
   /usr/bin/find -P /home/node/.config/openclaw -xdev -execdir /usr/bin/chown -h node:node {} + || true'

echo "Building PrivacyClaw PII sidecar..."
"${COMPOSE[@]}" build pii-sidecar

echo "Starting PrivacyClaw services..."
"${COMPOSE[@]}" up -d --no-build phoenix pii-sidecar openclaw-gateway

echo "Waiting for OpenClaw Gateway to become healthy..."
deadline=$((SECONDS + 60))
until "${COMPOSE[@]}" exec -T openclaw-gateway node dist/docker-healthcheck.js >/dev/null 2>&1; do
  if ((SECONDS >= deadline)); then
    echo "ERROR: openclaw-gateway did not pass healthcheck within 60s. Check logs:" >&2
    echo "  docker compose -f docker-compose.yml -f docker-compose.privacyclaw.yml logs --tail 60 openclaw-gateway" >&2
    exit 1
  fi
  sleep 2
done

echo ""
echo "PrivacyClaw stack is healthy:"
echo "  OpenClaw Web UI:              http://127.0.0.1:${OPENCLAW_GATEWAY_PORT:-18789}/"
echo "  PrivacyClaw Rule Studio & UI: http://127.0.0.1:${PII_SIDECAR_PORT:-8000}/"
echo "  Arize Phoenix Traces UI:      http://127.0.0.1:${PHOENIX_PORT:-6006}/"
