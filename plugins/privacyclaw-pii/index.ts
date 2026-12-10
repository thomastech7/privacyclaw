import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { registerPrivacyClawHooks } from "./src/hooks.ts";

export default definePluginEntry({
  id: "privacyclaw-pii",
  name: "PrivacyClaw PII Guardrail",
  description:
    "Enforces custom organization and PII redaction/wrap/unwrap via http://pii-sidecar:8000",
  register(api) {
    registerPrivacyClawHooks(api);
  },
});
