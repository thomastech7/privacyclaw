import fs from "node:fs/promises";
import path from "node:path";
import { preparePayloadRedaction } from "./payload-walker.ts";
import { PiiSidecarClient, type TraceContextLike } from "./sidecar-client.ts";
import { redactTextSync, type SyncRule } from "./sync-redactor.ts";

const EXTRACTABLE_DOC_EXTS = new Set([
  ".pdf",
  ".docx",
  ".xlsx",
  ".xlsm",
  ".xls",
  ".ods",
  ".csv",
  ".tsv",
]);

const UNSUPPORTED_DOC_BINARY_EXTS = new Set([".pdf", ".docx", ".xlsx", ".xlsm", ".xls", ".ods"]);

const TOKEN_HINT =
  "[PrivacyClaw Policy] Keep any [[PII:TYPE:HEX]] or [[HASH:TYPE:HEX]] placeholders verbatim in your reasoning and replies. Do not alter their brackets or hex identifiers.";

export type PrivacyClawPluginConfig = {
  mode: "strict_redact" | "transparent_wrap";
  sidecarUrl: string;
  timeoutMs: number;
  failClosed: boolean;
  redactOutboundReplies: boolean;
  ruleRefreshIntervalMs: number;
  injectTokenPreservationHint: boolean;
};

export function resolvePluginConfig(raw: Record<string, unknown> | undefined): PrivacyClawPluginConfig {
  const modeRaw = raw?.mode;
  const mode = modeRaw === "transparent_wrap" ? "transparent_wrap" : "strict_redact";
  const envUrl = process.env.PII_SIDECAR_URL?.trim();
  const sidecarUrl =
    envUrl ||
    (typeof raw?.sidecarUrl === "string" && raw.sidecarUrl.trim()) ||
    "http://pii-sidecar:8000";
  return {
    mode,
    sidecarUrl,
    timeoutMs: typeof raw?.timeoutMs === "number" && raw.timeoutMs > 0 ? raw.timeoutMs : 8000,
    failClosed: raw?.failClosed !== false,
    redactOutboundReplies: raw?.redactOutboundReplies !== false,
    ruleRefreshIntervalMs:
      typeof raw?.ruleRefreshIntervalMs === "number" && raw.ruleRefreshIntervalMs >= 1000
        ? raw.ruleRefreshIntervalMs
        : 15000,
    injectTokenPreservationHint: raw?.injectTokenPreservationHint !== false,
  };
}

function findStagedDocumentPaths(prompt: string): string[] {
  const matches = prompt.match(/\/[^\s"'`<>]+\.(?:pdf|docx|xlsx|xlsm|xls|ods|csv|tsv)\b/gi);
  if (!matches) {
    return [];
  }
  return Array.from(new Set(matches));
}

function hasExtractableExtension(filePath: string): boolean {
  return EXTRACTABLE_DOC_EXTS.has(path.extname(filePath).toLowerCase());
}

function isBinaryDocExtension(filePath: string): boolean {
  return UNSUPPORTED_DOC_BINARY_EXTS.has(path.extname(filePath).toLowerCase());
}

function redactMessageContentSync(
  message: unknown,
  rules: SyncRule[],
  stage: string,
  secret: string,
): { message: unknown; blocked: boolean; rawStringsToSeed: string[] } {
  if (!message || typeof message !== "object") {
    return { message, blocked: false, rawStringsToSeed: [] };
  }
  const cloned = structuredClone(message) as Record<string, unknown>;
  const rawStringsToSeed: string[] = [];
  let blocked = false;

  const rewriteString = (val: string): string => {
    const out = redactTextSync(val, rules, stage, secret);
    if (out.blocked) {
      blocked = true;
      return val;
    }
    if (out.tokenizedCount > 0) {
      rawStringsToSeed.push(val);
    }
    return out.text;
  };

  if (typeof cloned.content === "string") {
    cloned.content = rewriteString(cloned.content);
  } else if (Array.isArray(cloned.content)) {
    for (const block of cloned.content) {
      if (block && typeof block === "object") {
        const rec = block as Record<string, unknown>;
        if (typeof rec.text === "string") {
          rec.text = rewriteString(rec.text);
        }
        if (typeof rec.content === "string") {
          rec.content = rewriteString(rec.content);
        }
      }
    }
  }
  if (typeof cloned.text === "string") {
    cloned.text = rewriteString(cloned.text);
  }

  return { message: cloned, blocked, rawStringsToSeed };
}

export function registerPrivacyClawHooks(
  api: {
    pluginConfig?: Record<string, unknown>;
    logger?: { warn?: (msg: string) => void; info?: (msg: string) => void };
    on: (hookName: string, handler: (...args: any[]) => any, opts?: Record<string, unknown>) => void;
    registerTool: (tool: Record<string, unknown>) => void;
  },
  options?: { client?: PiiSidecarClient; skipBackgroundRuleSync?: boolean },
) {
  const cfg = resolvePluginConfig(api.pluginConfig);
  const client = options?.client ?? new PiiSidecarClient(cfg.sidecarUrl, cfg.timeoutMs);
  const vaultSecret = process.env.PII_VAULT_SECRET || "privacyclaw-dev-secret";
  let cachedRules: SyncRule[] = [];

  if (!options?.skipBackgroundRuleSync) {
    const refreshRules = async () => {
      try {
        cachedRules = await client.fetchRules();
      } catch (err) {
        api.logger?.warn?.(`privacyclaw-pii rule sync failed: ${String(err)}`);
      }
    };
    void refreshRules();
    const refreshTimer = setInterval(() => {
      void refreshRules();
    }, cfg.ruleRefreshIntervalMs);
    refreshTimer.unref?.();
  }

  api.registerTool({
    name: "read_document_redacted",
    label: "Read Document (PII Redacted)",
    description:
      "Extract and PII-redact a local PDF, Word (.docx), Excel (.xlsx/.xls/.ods), CSV, or TSV file via PrivacyClaw before reading its contents.",
    parameters: {
      type: "object",
      additionalProperties: false,
      required: ["path"],
      properties: {
        path: {
          type: "string",
          minLength: 1,
          description: "Path to the local document or spreadsheet file.",
        },
      },
    },
    async execute(_toolCallId: string, params: Record<string, unknown>) {
      const targetPath = typeof params?.path === "string" ? params.path.trim() : "";
      if (!targetPath) {
        return {
          content: [{ type: "text", text: "Missing required path parameter." }],
          details: { error: "missing_path" },
        };
      }
      const resolved = path.resolve(targetPath);
      await fs.access(resolved);
      const res = await client.extractAndRedactFile(resolved, "document");
      if (res.action === "block") {
        throw new Error(
          `Document blocked by organization PII policy: ${res.blocked_rules.join(", ")}`,
        );
      }
      return {
        content: [{ type: "text", text: res.extracted_markdown }],
        details: {
          filename: res.filename,
          format: res.format,
          totalMatches: res.total_matches,
          matchedRules: res.matched_rules,
        },
      };
    },
  });

  api.on(
    "before_agent_run",
    async (event: { prompt?: string }, ctx: { trace?: TraceContextLike }) => {
      if (!event?.prompt) {
        return;
      }
      try {
        const res = await client.redactTexts([event.prompt], "input", ctx?.trace);
        if (res.action === "block") {
          return {
            outcome: "block",
            reason: `Blocked by PrivacyClaw rules: ${res.blocked_rules.join(", ")}`,
            message: "Request blocked by organization PII/secret policy.",
          };
        }
      } catch (err) {
        if (cfg.failClosed) {
          return {
            outcome: "block",
            reason: `PrivacyClaw PII sidecar unavailable: ${String(err)}`,
            message: "Request blocked because PII redaction service is unavailable (fail-closed).",
          };
        }
      }
    },
    { priority: 100 },
  );

  if (cfg.mode === "strict_redact") {
    api.on(
      "before_message_write",
      (event: { message?: unknown }) => {
        if (!event?.message || cachedRules.length === 0) {
          return;
        }
        const out = redactMessageContentSync(event.message, cachedRules, "input", vaultSecret);
        if (out.blocked) {
          return { block: true };
        }
        if (out.rawStringsToSeed.length > 0) {
          void client.redactTexts(out.rawStringsToSeed, "input").catch(() => {});
        }
        return { message: out.message };
      },
      { priority: 100 },
    );

    api.on(
      "tool_result_persist",
      (event: { message?: unknown }) => {
        if (!event?.message || cachedRules.length === 0) {
          return;
        }
        const out = redactMessageContentSync(event.message, cachedRules, "tool_call", vaultSecret);
        if (out.rawStringsToSeed.length > 0) {
          void client.redactTexts(out.rawStringsToSeed, "tool_call").catch(() => {});
        }
        return { message: out.message };
      },
      { priority: 100 },
    );
  }

  api.on(
    "before_prompt_build",
    async (event: { prompt?: string }, ctx: { trace?: TraceContextLike }) => {
      const prompt = typeof event?.prompt === "string" ? event.prompt : "";
      const docPaths = findStagedDocumentPaths(prompt).filter(hasExtractableExtension);
      const extractedSections: string[] = [];

      for (const filePath of docPaths) {
        try {
          await fs.access(filePath);
        } catch {
          continue;
        }
        try {
          const res = await client.extractAndRedactFile(filePath, "document", ctx?.trace);
          if (res.action === "block") {
            throw new Error(
              `Attachment ${res.filename} blocked by policy: ${res.blocked_rules.join(", ")}`,
            );
          }
          extractedSections.push(
            `### Redacted Document: ${res.filename} (${res.format})\n\n${res.extracted_markdown}`,
          );
        } catch (err) {
          if (cfg.failClosed) {
            throw err;
          }
        }
      }

      if (extractedSections.length === 0 && !cfg.injectTokenPreservationHint) {
        return;
      }

      return {
        ...(extractedSections.length > 0
          ? { prependContext: extractedSections.join("\n\n---\n\n") }
          : {}),
        ...(cfg.injectTokenPreservationHint ? { appendSystemContext: TOKEN_HINT } : {}),
      };
    },
    { priority: 100 },
  );

  api.on(
    "before_model_request",
    async (event: { payload: unknown }, ctx: { trace?: TraceContextLike }) => {
      const prepared = preparePayloadRedaction(event.payload);
      if (prepared.strings.length === 0) {
        return;
      }
      const res = await client.redactTexts(prepared.strings, "model_request", ctx?.trace);
      if (res.action === "block") {
        throw new Error(
          `Model request blocked by PrivacyClaw rules: ${res.blocked_rules.join(", ")}`,
        );
      }
      return { payload: prepared.apply(res.texts) };
    },
    { priority: 100 },
  );

  api.on(
    "before_tool_call",
    async (
      event: { toolName: string; params: Record<string, unknown> },
      ctx: { trace?: TraceContextLike },
    ) => {
      const toolName = event.toolName;
      const params = event.params ?? {};

      if (toolName === "read" || toolName === "pdf") {
        const candidatePaths: string[] = [];
        for (const key of ["path", "file_path", "pdf"]) {
          if (typeof params[key] === "string") {
            candidatePaths.push(params[key] as string);
          }
        }
        if (Array.isArray(params.pdfs)) {
          for (const item of params.pdfs) {
            if (typeof item === "string") {
              candidatePaths.push(item);
            }
          }
        }
        if (candidatePaths.some(isBinaryDocExtension)) {
          return {
            block: true,
            blockReason:
              "Direct unredacted PDF/Office/Excel reads are disabled by PrivacyClaw. Call read_document_redacted instead.",
          };
        }
      }

      const prepared = preparePayloadRedaction(params);
      if (prepared.strings.length === 0) {
        return;
      }
      try {
        const res = await client.redactTexts(prepared.strings, "tool_call", ctx?.trace);
        if (res.action === "block") {
          return {
            block: true,
            blockReason: `Tool call blocked by PrivacyClaw rules: ${res.blocked_rules.join(", ")}`,
          };
        }
        return { params: prepared.apply(res.texts) as Record<string, unknown> };
      } catch (err) {
        if (cfg.failClosed) {
          return {
            block: true,
            blockReason: `PrivacyClaw PII sidecar unavailable during tool gate: ${String(err)}`,
          };
        }
      }
    },
    { priority: 100 },
  );

  const transformOutboundText = async (
    text: string,
    trace?: TraceContextLike,
  ): Promise<{ text: string; blocked: boolean }> => {
    if (!text) {
      return { text, blocked: false };
    }
    if (cfg.mode === "transparent_wrap") {
      const res = await client.unredactTexts([text], true, trace);
      return { text: res.texts[0] ?? text, blocked: false };
    }
    if (!cfg.redactOutboundReplies) {
      return { text, blocked: false };
    }
    const res = await client.redactTexts([text], "output", trace);
    if (res.action === "block") {
      return { text, blocked: true };
    }
    return { text: res.texts[0] ?? text, blocked: false };
  };

  api.on(
    "reply_payload_sending",
    async (
      event: { payload: Record<string, unknown> },
      ctx: { trace?: TraceContextLike },
    ) => {
      const payloadText = event?.payload?.text;
      if (typeof payloadText !== "string" || payloadText.length === 0) {
        return;
      }
      try {
        const out = await transformOutboundText(payloadText, ctx?.trace);
        if (out.blocked) {
          return { cancel: true, reason: "Blocked by PrivacyClaw outbound policy" };
        }
        return { payload: { ...event.payload, text: out.text } };
      } catch (err) {
        if (cfg.failClosed) {
          return {
            cancel: true,
            reason: `PrivacyClaw sidecar failure on outbound reply: ${String(err)}`,
          };
        }
      }
    },
    { priority: 100 },
  );

  api.on(
    "message_sending",
    async (event: { content?: string }, ctx: { trace?: TraceContextLike }) => {
      if (typeof event?.content !== "string" || event.content.length === 0) {
        return;
      }
      try {
        const out = await transformOutboundText(event.content, ctx?.trace);
        if (out.blocked) {
          return { cancel: true, cancelReason: "Blocked by PrivacyClaw outbound policy" };
        }
        return { content: out.text };
      } catch (err) {
        if (cfg.failClosed) {
          return {
            cancel: true,
            cancelReason: `PrivacyClaw sidecar failure on message delivery: ${String(err)}`,
          };
        }
      }
    },
    { priority: 100 },
  );
}
