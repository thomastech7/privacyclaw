const PROTECTED_KEYS = new Set([
  "tools",
  "tool_choice",
  "toolChoice",
  "toolConfig",
  "functions",
  "function_call",
  "model",
  "access_programs",
]);

const SKIP_STRUCTURAL_KEYS = new Set([
  "id",
  "tool_call_id",
  "call_id",
  "role",
  "type",
  "mimeType",
  "media_type",
  "encoding",
  "format",
  "name",
  "function",
  "finish_reason",
  "stop_reason",
  "response_format",
  "stream",
  "temperature",
  "top_p",
  "max_tokens",
  "max_output_tokens",
]);

type TextSetter = (replacement: string) => void;

export type CollectedPayload = {
  strings: string[];
  apply: (replacements: string[]) => unknown;
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isBinaryMediaHolder(obj: Record<string, unknown>): boolean {
  const typeVal = obj.type;
  const mediaType = obj.mimeType ?? obj.media_type;
  if (typeof mediaType === "string" && mediaType.startsWith("image/")) {
    return true;
  }
  return typeVal === "image" || typeVal === "base64" || typeVal === "image_url";
}

function walkAndCollect(
  node: unknown,
  parentKey: string | undefined,
  inConfigObject: boolean,
  inGenerationConfig: boolean,
  setters: TextSetter[],
  strings: string[],
  assign: (next: unknown) => void,
): void {
  if (typeof node === "string") {
    if (node.length === 0) {
      return;
    }
    const idx = strings.length;
    strings.push(node);
    setters.push((replacement) => {
      if (idx === -1) return;
      assign(replacement);
    });
    return;
  }

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      const index = i;
      walkAndCollect(node[index], parentKey, false, false, setters, strings, (next) => {
        node[index] = next;
      });
    }
    return;
  }

  if (!isPlainObject(node)) {
    return;
  }

  const binaryHolder = isBinaryMediaHolder(node);
  for (const key of Object.keys(node)) {
    if (PROTECTED_KEYS.has(key)) {
      continue;
    }
    if (inGenerationConfig && key === "tool_choice") {
      continue;
    }
    if (SKIP_STRUCTURAL_KEYS.has(key)) {
      continue;
    }
    if (binaryHolder && (key === "data" || key === "url" || key === "image_url")) {
      continue;
    }
    if (key === "data" && typeof node.data === "string" && node.data.startsWith("data:image/")) {
      continue;
    }

    const child = node[key];
    walkAndCollect(
      child,
      key,
      key === "config" && !inConfigObject,
      key === "generation_config" && !inGenerationConfig,
      setters,
      strings,
      (next) => {
        node[key] = next;
      },
    );
  }
}

export function preparePayloadRedaction(payload: unknown): CollectedPayload {
  const cloned = structuredClone(payload);
  const strings: string[] = [];
  const setters: TextSetter[] = [];

  if (isPlainObject(cloned)) {
    walkAndCollect(cloned, undefined, false, false, setters, strings, () => {});
  } else if (typeof cloned === "string" && cloned.length > 0) {
    strings.push(cloned);
    return {
      strings,
      apply: (replacements) => replacements[0] ?? cloned,
    };
  }

  return {
    strings,
    apply: (replacements: string[]) => {
      for (let i = 0; i < setters.length; i++) {
        if (typeof replacements[i] === "string") {
          setters[i](replacements[i]);
        }
      }
      return cloned;
    },
  };
}
