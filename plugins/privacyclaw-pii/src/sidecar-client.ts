import fs from "node:fs/promises";
import path from "node:path";
import type { SyncRule } from "./sync-redactor.ts";

export type TraceContextLike = {
  traceId?: string;
  spanId?: string;
  traceFlags?: string;
};

export type RedactResponse = {
  action: "allow" | "block";
  texts: string[];
  total_matches: number;
  matched_rules: Record<string, number>;
  blocked_rules: string[];
  tokenized_count: number;
};

export type UnredactResponse = {
  texts: string[];
  restored_count: number;
};

export type ExtractAndRedactResponse = {
  action: "allow" | "block";
  filename: string;
  format: string;
  extracted_markdown: string;
  stats: Record<string, number | boolean>;
  total_matches: number;
  matched_rules: Record<string, number>;
  blocked_rules: string[];
  tokenized_count: number;
};

export function buildTraceparentHeader(trace?: TraceContextLike): string | undefined {
  if (!trace?.traceId || !/^[0-9a-f]{32}$/.test(trace.traceId) || /^0+$/.test(trace.traceId)) {
    return undefined;
  }
  const spanId =
    trace.spanId && /^[0-9a-f]{16}$/.test(trace.spanId) && !/^0+$/.test(trace.spanId)
      ? trace.spanId
      : "0000000000000001";
  const flags = trace.traceFlags && /^[0-9a-f]{2}$/.test(trace.traceFlags) ? trace.traceFlags : "01";
  return `00-${trace.traceId}-${spanId}-${flags}`;
}

export class PiiSidecarClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(baseUrl: string, timeoutMs = 8000, fetchImpl: typeof fetch = fetch) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
    this.fetchImpl = fetchImpl;
  }

  private headers(trace?: TraceContextLike, contentType?: string): Record<string, string> {
    const out: Record<string, string> = {};
    if (contentType) {
      out["content-type"] = contentType;
    }
    const traceparent = buildTraceparentHeader(trace);
    if (traceparent) {
      out.traceparent = traceparent;
    }
    return out;
  }

  async redactTexts(
    texts: string[],
    stage: "input" | "model_request" | "tool_call" | "document" | "output",
    trace?: TraceContextLike,
  ): Promise<RedactResponse> {
    const res = await this.fetchImpl(`${this.baseUrl}/redact`, {
      method: "POST",
      headers: this.headers(trace, "application/json"),
      body: JSON.stringify({ texts, stage }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      throw new Error(`pii-sidecar /redact failed with HTTP ${res.status}`);
    }
    return (await res.json()) as RedactResponse;
  }

  async unredactTexts(
    texts: string[],
    autoUnwrapOnly: boolean,
    trace?: TraceContextLike,
  ): Promise<UnredactResponse> {
    const res = await this.fetchImpl(`${this.baseUrl}/unredact`, {
      method: "POST",
      headers: this.headers(trace, "application/json"),
      body: JSON.stringify({ texts, auto_unwrap_only: autoUnwrapOnly }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      throw new Error(`pii-sidecar /unredact failed with HTTP ${res.status}`);
    }
    return (await res.json()) as UnredactResponse;
  }

  async extractAndRedactFile(
    filePath: string,
    stage: "document" | "tool_call" = "document",
    trace?: TraceContextLike,
  ): Promise<ExtractAndRedactResponse> {
    const bytes = await fs.readFile(filePath);
    const filename = path.basename(filePath);
    const form = new FormData();
    form.append("file", new Blob([bytes]), filename);
    form.append("stage", stage);

    const res = await this.fetchImpl(`${this.baseUrl}/extract-and-redact`, {
      method: "POST",
      headers: this.headers(trace),
      body: form,
      signal: AbortSignal.timeout(Math.max(this.timeoutMs, 20_000)),
    });
    if (!res.ok) {
      throw new Error(`pii-sidecar /extract-and-redact failed with HTTP ${res.status}`);
    }
    return (await res.json()) as ExtractAndRedactResponse;
  }

  async fetchRules(): Promise<SyncRule[]> {
    const res = await this.fetchImpl(`${this.baseUrl}/api/rules`, {
      method: "GET",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      throw new Error(`pii-sidecar /api/rules failed with HTTP ${res.status}`);
    }
    const body = (await res.json()) as { rules?: SyncRule[] };
    return Array.isArray(body.rules) ? body.rules : [];
  }
}
