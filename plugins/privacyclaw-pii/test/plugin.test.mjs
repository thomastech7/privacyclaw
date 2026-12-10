import assert from "node:assert/strict";
import test from "node:test";
import { registerPrivacyClawHooks } from "../src/hooks.ts";
import { preparePayloadRedaction } from "../src/payload-walker.ts";
import { buildTraceparentHeader, PiiSidecarClient } from "../src/sidecar-client.ts";
import { makeHmacId, redactTextSync } from "../src/sync-redactor.ts";

test("payload-walker rewrites messages while preserving PROTECTED_KEYS and binary images", () => {
  const payload = {
    model: "gpt-4o",
    tools: [{ type: "function", function: { name: "read", parameters: { type: "object" } } }],
    tool_choice: "auto",
    config: {
      tools: ["secret-tool-name"],
      systemInstruction: "Assist alice@acme.com safely",
    },
    generation_config: {
      tool_choice: "none",
    },
    messages: [
      { role: "system", content: "Helper for EMP-10421" },
      {
        role: "user",
        content: [
          { type: "text", text: "Check Project Apollo for alice@acme.com" },
          { type: "image", mimeType: "image/png", data: "iVBORw0KGgoAAAANSUhEUg==" },
        ],
      },
    ],
  };

  const prepared = preparePayloadRedaction(payload);
  assert.deepEqual(prepared.strings, [
    "Assist alice@acme.com safely",
    "Helper for EMP-10421",
    "Check Project Apollo for alice@acme.com",
  ]);

  const updated = prepared.apply([
    "Assist [[PII:EMAIL:11111111]] safely",
    "Helper for [[PII:ORG_EMPLOYEE_ID:22222222]]",
    "Check [[PII:ORG_PROJECT_CODENAME:33333333]] for [[PII:EMAIL:11111111]]",
  ]);

  assert.equal(updated.model, "gpt-4o");
  assert.deepEqual(updated.tools, payload.tools);
  assert.equal(updated.tool_choice, "auto");
  assert.deepEqual(updated.config.tools, ["secret-tool-name"]);
  assert.equal(updated.generation_config.tool_choice, "none");
  assert.equal(updated.messages[1].content[1].data, "iVBORw0KGgoAAAANSUhEUg==");
  assert.equal(
    updated.messages[1].content[0].text,
    "Check [[PII:ORG_PROJECT_CODENAME:33333333]] for [[PII:EMAIL:11111111]]",
  );
});

test("sync-redactor matches Python HMAC token format, capture_group, Luhn, and idempotency", () => {
  const secret = "test-shared-secret";
  const rules = [
    {
      id: "ORG_SALARY_KV",
      enabled: true,
      priority: 95,
      detector_type: "regex",
      pattern: "(?i)(?:salary|compensation)\\s*[:=]\\s*([$€£]?\\s?[0-9][0-9,.]{2,15})",
      capture_group: 1,
      canonicalize: "none",
      strategy: "tokenize",
      applies_to: ["input"],
    },
    {
      id: "EMAIL",
      enabled: true,
      priority: 60,
      detector_type: "regex",
      pattern: "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b",
      canonicalize: "lowercase",
      strategy: "tokenize",
      applies_to: ["input"],
    },
    {
      id: "CREDIT_CARD",
      enabled: true,
      priority: 80,
      detector_type: "regex",
      pattern: "\\b(?:\\d[ -]*?){13,19}\\b",
      validator: "luhn",
      strategy: "mask",
      mask_char: "*",
      mask_keep_first: 0,
      mask_keep_last: 4,
      applies_to: ["input"],
    },
  ];

  const expectedEmailHex = makeHmacId(secret, "EMAIL", "alice@acme.com");
  const first = redactTextSync(
    "Email Alice@Acme.com salary: $185,000 card 4111-1111-1111-1111",
    rules,
    "input",
    secret,
  );
  assert.equal(first.blocked, false);
  assert.ok(first.text.includes(`[[PII:EMAIL:${expectedEmailHex}]]`));
  assert.ok(first.text.includes("salary: [[PII:ORG_SALARY_KV:"));
  assert.ok(!first.text.includes("4111-1111-1111-1111"));
  assert.ok(first.text.includes("1111"));

  const second = redactTextSync(first.text, rules, "input", secret);
  assert.equal(second.text, first.text);
  assert.equal(second.tokenizedCount, 0);
});

test("sidecar-client propagates W3C traceparent and fails closed on HTTP errors", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, headers: init.headers, body: init.body });
    if (String(url).endsWith("/redact")) {
      return new Response(
        JSON.stringify({
          action: "allow",
          texts: ["[[PII:EMAIL:aaaaaaaa]]"],
          total_matches: 1,
          matched_rules: { EMAIL: 1 },
          blocked_rules: [],
          tokenized_count: 1,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response("sidecar down", { status: 500 });
  };

  const client = new PiiSidecarClient("http://pii-sidecar:8000", 2000, mockFetch);
  const trace = {
    traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
    spanId: "00f067aa0ba902b7",
    traceFlags: "01",
  };
  assert.equal(
    buildTraceparentHeader(trace),
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
  );

  const out = await client.redactTexts(["alice@acme.com"], "model_request", trace);
  assert.equal(out.texts[0], "[[PII:EMAIL:aaaaaaaa]]");
  assert.equal(calls[0].headers.traceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");

  await assert.rejects(() => client.unredactTexts(["[[PII:EMAIL:aaaaaaaa]]"], true, trace));
});

test("hooks enforce fail-closed before_model_request, block raw xlsx read, and handle Mode B vs Mode A", async () => {
  const createHarness = (mode, fetchImpl) => {
    const handlers = new Map();
    const tools = [];
    const client = new PiiSidecarClient("http://pii-sidecar:8000", 2000, fetchImpl);
    registerPrivacyClawHooks(
      {
        pluginConfig: { mode, failClosed: true },
        on: (name, fn) => handlers.set(name, fn),
        registerTool: (tool) => tools.push(tool),
      },
      { client, skipBackgroundRuleSync: true },
    );
    return { handlers, tools };
  };

  // Mode B (strict_redact): blocks direct xlsx read, leaves tokens in outbound reply
  const modeB = createHarness("strict_redact", async (url) => {
    if (String(url).endsWith("/redact")) {
      return new Response(
        JSON.stringify({
          action: "allow",
          texts: ["Hello [[PII:EMAIL:aaaaaaaa]]"],
          total_matches: 1,
          matched_rules: { EMAIL: 1 },
          blocked_rules: [],
          tokenized_count: 1,
        }),
        { status: 200 },
      );
    }
    throw new Error("unexpected endpoint");
  });

  assert.equal(modeB.tools[0].name, "read_document_redacted");
  assert.ok(modeB.handlers.has("before_message_write"));
  assert.ok(modeB.handlers.has("tool_result_persist"));

  const toolBlock = await modeB.handlers.get("before_tool_call")(
    { toolName: "read", params: { path: "/workspace/payroll.xlsx" } },
    {},
  );
  assert.equal(toolBlock.block, true);
  assert.match(toolBlock.blockReason, /read_document_redacted/);

  const modeBReply = await modeB.handlers.get("reply_payload_sending")(
    { payload: { text: "Hello [[PII:EMAIL:aaaaaaaa]]" } },
    {},
  );
  assert.equal(modeBReply.payload.text, "Hello [[PII:EMAIL:aaaaaaaa]]");

  // Mode A (transparent_wrap): unwraps outbound reply via /unredact and fails closed when /redact errors
  const modeA = createHarness("transparent_wrap", async (url) => {
    if (String(url).endsWith("/unredact")) {
      return new Response(
        JSON.stringify({ texts: ["Hello alice@acme.com"], restored_count: 1 }),
        { status: 200 },
      );
    }
    return new Response("blocked", { status: 503 });
  });

  assert.equal(modeA.handlers.has("before_message_write"), false);
  const modeAReply = await modeA.handlers.get("reply_payload_sending")(
    { payload: { text: "Hello [[PII:EMAIL:aaaaaaaa]]" } },
    {},
  );
  assert.equal(modeAReply.payload.text, "Hello alice@acme.com");

  await assert.rejects(() =>
    modeA.handlers.get("before_model_request")(
      { payload: { messages: [{ role: "user", content: "secret" }] } },
      {},
    ),
  );
});

test("sync-redactor wraps VN Public Security abbreviations with Unicode boundaries", () => {
  const secret = "test-shared-secret";
  const rules = [
    {
      id: "VN_CA_PROVINCIAL_UNIT_CODE",
      enabled: true,
      priority: 120,
      detector_type: "regex",
      pattern:
        "(?<![A-Za-z0-9_])(?:PA0[1-9]|PC(?:0[1-9]|1[01])|PV0[1-6]|PX0[1-6]|PH(?:0[1-9]|10)|PK0[12])(?![A-Za-z0-9_])",
      case_sensitive: true,
      canonicalize: "uppercase",
      strategy: "tokenize",
      applies_to: ["input"],
    },
    {
      id: "VN_CA_MINISTRY_UNIT_CODE",
      enabled: true,
      priority: 115,
      detector_type: "regex",
      pattern:
        "(?<![A-Za-z0-9_])(?:A0[1-9]|B0[1-6]|C(?:0[1-9]|1[01])|H(?:0[1-9]|10)|K0[12]|V0[1-6]|X0[1-6]|T(?:0[1-9]|10))(?![A-Za-z0-9_])",
      case_sensitive: true,
      canonicalize: "uppercase",
      strategy: "tokenize",
      applies_to: ["input"],
    },
    {
      id: "VN_CA_AGENCY_ABBR",
      enabled: true,
      priority: 110,
      detector_type: "keyword_list",
      keywords: ["BCA", "CQCSĐT", "CSCĐ"],
      case_sensitive: true,
      canonicalize: "uppercase",
      strategy: "tokenize",
      applies_to: ["input"],
    },
  ];

  const out = redactTextSync(
    "Hồ sơ từ CQCSĐT, CSCĐ, BCA phối hợp PC02, PA05 và C03 (HTTP 200).",
    rules,
    "input",
    secret,
  );
  assert.equal(out.blocked, false);
  assert.equal(out.tokenizedCount, 6);
  assert.ok(!out.text.includes("CQCSĐT"));
  assert.ok(!out.text.includes("CSCĐ"));
  assert.ok(!out.text.includes("PC02"));
  assert.ok(out.text.includes("HTTP 200"));
});
