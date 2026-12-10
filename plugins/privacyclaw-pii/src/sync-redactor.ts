import crypto from "node:crypto";

export type SyncRule = {
  id: string;
  enabled: boolean;
  priority: number;
  detector_type: "regex" | "keyword_list" | "nlp_entity";
  pattern?: string | null;
  keywords?: string[];
  case_sensitive?: boolean;
  capture_group?: number;
  validator?: "none" | "luhn";
  canonicalize?: "none" | "lowercase" | "uppercase" | "strip_formatting";
  strategy: "tokenize" | "mask" | "hash" | "redact" | "block";
  replacement?: string | null;
  mask_char?: string;
  mask_keep_first?: number;
  mask_keep_last?: number;
  allow_auto_unwrap?: boolean;
  applies_to?: string[];
};

const PROTECTED_TOKEN_RE =
  /\[\[(?:PII|HASH):[A-Za-z0-9_]+:[0-9a-fA-F]{8}\]\]|\[\[REDACTED:[A-Za-z0-9_]+\]\]/g;

export function canonicalizeValue(
  value: string,
  mode: SyncRule["canonicalize"] = "none",
): string {
  if (mode === "lowercase") {
    return value.toLowerCase();
  }
  if (mode === "uppercase") {
    return value.toUpperCase();
  }
  if (mode === "strip_formatting") {
    return value.replace(/[\s().-]+/g, "");
  }
  return value;
}

export function makeHmacId(secret: string, ruleId: string, canonicalValue: string): string {
  return crypto
    .createHmac("sha256", Buffer.from(secret, "utf-8"))
    .update(Buffer.from(`${ruleId}:${canonicalValue}`, "utf-8"))
    .digest("hex")
    .slice(0, 8);
}

export function passesLuhn(value: string): boolean {
  const digits: number[] = [];
  for (const ch of value) {
    if (ch >= "0" && ch <= "9") {
      digits.push(ch.charCodeAt(0) - 48);
    }
  }
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  let checksum = 0;
  const parity = digits.length % 2;
  for (let i = 0; i < digits.length; i++) {
    let d = digits[i];
    if (i % 2 === parity) {
      d *= 2;
      if (d > 9) {
        d -= 9;
      }
    }
    checksum += d;
  }
  return checksum % 10 === 0;
}

function maskValue(value: string, maskChar = "*", keepFirst = 0, keepLast = 4): string {
  const total = value.length;
  if (total === 0) {
    return value;
  }
  if (keepFirst + keepLast >= total) {
    return maskChar.repeat(total);
  }
  const prefix = keepFirst > 0 ? value.slice(0, keepFirst) : "";
  const suffix = keepLast > 0 ? value.slice(total - keepLast) : "";
  const middleLen = Math.max(total - keepFirst - keepLast, 1);
  return `${prefix}${maskChar.repeat(middleLen)}${suffix}`;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function compileRuleRegex(rule: SyncRule): RegExp | null {
  const flags = rule.case_sensitive ? "g" : "gi";
  try {
    if (rule.detector_type === "regex" && rule.pattern) {
      // Translate Python inline case-insensitive prefix (?i) to JS /i flag.
      let src = rule.pattern;
      let extraIgnoreCase = false;
      if (src.startsWith("(?i)")) {
        src = src.slice(4);
        extraIgnoreCase = true;
      }
      const effectiveFlags = extraIgnoreCase && !flags.includes("i") ? `${flags}i` : flags;
      return new RegExp(src, effectiveFlags);
    }
    if (rule.detector_type === "keyword_list" && rule.keywords && rule.keywords.length > 0) {
      const sorted = [...rule.keywords].sort((a, b) => b.length - a.length);
      const alt = sorted.map(escapeRegExp).join("|");
      return new RegExp(`(?<![\\p{L}\\p{N}_])(?:${alt})(?![\\p{L}\\p{N}_])`, `${flags}u`);
    }
  } catch {
    return null;
  }
  return null;
}

function overlapsAny(start: number, end: number, ranges: Array<[number, number]>): boolean {
  for (const [rStart, rEnd] of ranges) {
    if (start < rEnd && end > rStart) {
      return true;
    }
  }
  return false;
}

type SpanCandidate = {
  start: number;
  end: number;
  rule: SyncRule;
  matchedText: string;
};

export type SyncRedactionOutcome = {
  text: string;
  blocked: boolean;
  blockedRules: string[];
  tokenizedCount: number;
};

export function redactTextSync(
  text: string,
  rules: SyncRule[],
  stage: string,
  secret: string,
): SyncRedactionOutcome {
  if (!text || rules.length === 0) {
    return { text, blocked: false, blockedRules: [], tokenizedCount: 0 };
  }

  const protectedRanges: Array<[number, number]> = [];
  PROTECTED_TOKEN_RE.lastIndex = 0;
  let pm: RegExpExecArray | null;
  while ((pm = PROTECTED_TOKEN_RE.exec(text)) !== null) {
    protectedRanges.push([pm.index, pm.index + pm[0].length]);
  }

  const candidates: SpanCandidate[] = [];
  for (const rule of rules) {
    if (!rule.enabled) {
      continue;
    }
    if (rule.applies_to && !rule.applies_to.includes(stage)) {
      continue;
    }
    const re = compileRuleRegex(rule);
    if (!re) {
      continue;
    }
    const groupIdx = rule.capture_group ?? 0;
    let match: RegExpExecArray | null;
    while ((match = re.exec(text)) !== null) {
      if (match[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      const captured = match[groupIdx];
      if (typeof captured !== "string" || captured.length === 0) {
        continue;
      }
      const start =
        groupIdx === 0 ? match.index : match.index + match[0].indexOf(captured);
      if (start < 0) {
        continue;
      }
      const end = start + captured.length;
      if (overlapsAny(start, end, protectedRanges)) {
        continue;
      }
      if (rule.validator === "luhn" && !passesLuhn(captured)) {
        continue;
      }
      candidates.push({ start, end, rule, matchedText: captured });
    }
  }

  const blockedRules = Array.from(
    new Set(candidates.filter((c) => c.rule.strategy === "block").map((c) => c.rule.id)),
  ).sort();
  if (blockedRules.length > 0) {
    return { text, blocked: true, blockedRules, tokenizedCount: 0 };
  }

  candidates.sort(
    (a, b) =>
      b.rule.priority - a.rule.priority ||
      b.end - b.start - (a.end - a.start) ||
      a.start - b.start,
  );

  const accepted: SpanCandidate[] = [];
  const occupied: Array<[number, number]> = [];
  for (const cand of candidates) {
    if (overlapsAny(cand.start, cand.end, occupied)) {
      continue;
    }
    occupied.push([cand.start, cand.end]);
    accepted.push(cand);
  }

  if (accepted.length === 0) {
    return { text, blocked: false, blockedRules: [], tokenizedCount: 0 };
  }

  accepted.sort((a, b) => b.start - a.start);
  let rewritten = text;
  let tokenizedCount = 0;
  for (const span of accepted) {
    const rule = span.rule;
    const canonical = canonicalizeValue(span.matchedText, rule.canonicalize ?? "none");
    let replacement: string;
    if (rule.strategy === "tokenize") {
      replacement = `[[PII:${rule.id}:${makeHmacId(secret, rule.id, canonical)}]]`;
      tokenizedCount += 1;
    } else if (rule.strategy === "mask") {
      replacement = maskValue(
        span.matchedText,
        rule.mask_char ?? "*",
        rule.mask_keep_first ?? 0,
        rule.mask_keep_last ?? 4,
      );
    } else if (rule.strategy === "hash") {
      replacement = `[[HASH:${rule.id}:${makeHmacId(secret, rule.id, canonical)}]]`;
    } else {
      replacement = rule.replacement ?? `[[REDACTED:${rule.id}]]`;
    }
    rewritten = rewritten.slice(0, span.start) + replacement + rewritten.slice(span.end);
  }

  return { text: rewritten, blocked: false, blockedRules: [], tokenizedCount };
}
