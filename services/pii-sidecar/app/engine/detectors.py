import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from .models import CanonicalizeMode, RuleConfig, RuleSetConfig, Stage
from .vault import TokenVault

PROTECTED_TOKEN_RE = re.compile(
    r"\[\[(?:PII|HASH):[A-Za-z0-9_]+:[0-9a-fA-F]{8}\]\]|\[\[REDACTED:[A-Za-z0-9_]+\]\]"
)


def canonicalize_value(value: str, mode: CanonicalizeMode) -> str:
    if mode == "lowercase":
        return value.lower()
    if mode == "uppercase":
        return value.upper()
    if mode == "strip_formatting":
        return re.sub(r"[\s().-]+", "", value)
    return value


def passes_luhn(value: str) -> bool:
    digits = [int(ch) for ch in value if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


def mask_value(value: str, mask_char: str, keep_first: int, keep_last: int) -> str:
    total = len(value)
    if total == 0:
        return value
    if keep_first + keep_last >= total:
        return mask_char * total
    prefix = value[:keep_first] if keep_first > 0 else ""
    suffix = value[total - keep_last :] if keep_last > 0 else ""
    middle_len = max(total - keep_first - keep_last, 1)
    return f"{prefix}{mask_char * middle_len}{suffix}"


@dataclass(frozen=True)
class SpanMatch:
    start: int
    end: int
    rule: RuleConfig
    matched_text: str


class NlpDetectorAdapter(ABC):
    @abstractmethod
    def detect(self, text: str, rules: list[RuleConfig]) -> list[SpanMatch]:
        raise NotImplementedError


class NoOpNlpDetector(NlpDetectorAdapter):
    def detect(self, text: str, rules: list[RuleConfig]) -> list[SpanMatch]:
        return []


def _compile_rule_pattern(rule: RuleConfig) -> re.Pattern[str] | None:
    flags = 0 if rule.case_sensitive else re.IGNORECASE
    if rule.detector_type == "regex" and rule.pattern:
        return re.compile(rule.pattern, flags)
    if rule.detector_type == "keyword_list" and rule.keywords:
        sorted_keywords = sorted(rule.keywords, key=len, reverse=True)
        alternation = "|".join(re.escape(kw) for kw in sorted_keywords)
        return re.compile(rf"(?<!\w)(?:{alternation})(?!\w)", flags)
    return None


def _overlaps_any(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
    for r_start, r_end in ranges:
        if start < r_end and end > r_start:
            return True
    return False


@dataclass
class RedactionResult:
    action: str
    texts: list[str]
    total_matches: int
    matched_rules: dict[str, int]
    blocked_rules: list[str]
    tokenized_count: int


class RedactionEngine:
    def __init__(
        self,
        vault: TokenVault,
        nlp_adapter: NlpDetectorAdapter | None = None,
    ) -> None:
        self.vault = vault
        self.nlp_adapter = nlp_adapter or NoOpNlpDetector()

    def redact_texts(
        self,
        texts: list[str],
        ruleset: RuleSetConfig,
        stage: Stage,
    ) -> RedactionResult:
        active_rules = [
            rule for rule in ruleset.rules if rule.enabled and stage in rule.applies_to
        ]
        compiled_rules: list[tuple[RuleConfig, re.Pattern[str] | None]] = [
            (rule, _compile_rule_pattern(rule)) for rule in active_rules
        ]
        nlp_rules = [rule for rule in active_rules if rule.detector_type == "nlp_entity"]

        blocked_rules: list[str] = []
        matched_rules: dict[str, int] = {}
        total_matches = 0
        tokenized_count = 0
        vault_entries: list[tuple[str, str, str, bool]] = []
        output_texts: list[str] = []

        for text in texts:
            if not text:
                output_texts.append(text)
                continue

            protected_ranges = [(m.start(), m.end()) for m in PROTECTED_TOKEN_RE.finditer(text)]
            candidates: list[SpanMatch] = []

            for rule, pattern in compiled_rules:
                if pattern is None:
                    continue
                for match in pattern.finditer(text):
                    group_idx = rule.capture_group
                    if group_idx > match.re.groups:
                        continue
                    start, end = match.span(group_idx)
                    if start < 0 or end <= start:
                        continue
                    if _overlaps_any(start, end, protected_ranges):
                        continue
                    matched_text = match.group(group_idx)
                    if rule.validator == "luhn" and not passes_luhn(matched_text):
                        continue
                    candidates.append(
                        SpanMatch(start=start, end=end, rule=rule, matched_text=matched_text)
                    )

            if nlp_rules:
                for nlp_match in self.nlp_adapter.detect(text, nlp_rules):
                    if not _overlaps_any(nlp_match.start, nlp_match.end, protected_ranges):
                        candidates.append(nlp_match)

            block_hits = sorted({c.rule.id for c in candidates if c.rule.strategy == "block"})
            if block_hits:
                for rule_id in block_hits:
                    if rule_id not in blocked_rules:
                        blocked_rules.append(rule_id)
                continue

            if blocked_rules:
                continue

            candidates.sort(key=lambda c: (-c.rule.priority, -(c.end - c.start), c.start))
            accepted: list[SpanMatch] = []
            occupied: list[tuple[int, int]] = []
            for candidate in candidates:
                if _overlaps_any(candidate.start, candidate.end, occupied):
                    continue
                occupied.append((candidate.start, candidate.end))
                accepted.append(candidate)

            if not accepted:
                output_texts.append(text)
                continue

            accepted.sort(key=lambda c: c.start, reverse=True)
            rewritten = text
            for span in accepted:
                rule = span.rule
                canonical = canonicalize_value(span.matched_text, rule.canonicalize)
                if rule.strategy == "tokenize":
                    replacement = self.vault.make_token(rule.id, canonical)
                    vault_entries.append(
                        (replacement, rule.id, span.matched_text, rule.allow_auto_unwrap)
                    )
                    tokenized_count += 1
                elif rule.strategy == "mask":
                    replacement = mask_value(
                        span.matched_text,
                        rule.mask_char,
                        rule.mask_keep_first,
                        rule.mask_keep_last,
                    )
                elif rule.strategy == "hash":
                    replacement = self.vault.make_hash_token(rule.id, canonical)
                else:
                    replacement = rule.replacement or f"[[REDACTED:{rule.id}]]"

                rewritten = rewritten[: span.start] + replacement + rewritten[span.end :]
                matched_rules[rule.id] = matched_rules.get(rule.id, 0) + 1
                total_matches += 1

            output_texts.append(rewritten)

        if blocked_rules:
            return RedactionResult(
                action="block",
                texts=[],
                total_matches=len(blocked_rules),
                matched_rules={rid: 1 for rid in blocked_rules},
                blocked_rules=blocked_rules,
                tokenized_count=0,
            )

        self.vault.store_many(vault_entries, ttl_seconds=ruleset.vault_ttl_seconds)
        return RedactionResult(
            action="allow",
            texts=output_texts,
            total_matches=total_matches,
            matched_rules=matched_rules,
            blocked_rules=[],
            tokenized_count=tokenized_count,
        )
