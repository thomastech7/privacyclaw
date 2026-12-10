import re
from typing import Literal
from pydantic import BaseModel, Field, field_validator, model_validator

Stage = Literal["input", "model_request", "tool_call", "document", "output"]
Strategy = Literal["tokenize", "mask", "hash", "redact", "block"]
DetectorType = Literal["regex", "keyword_list", "nlp_entity"]
Category = Literal["pii", "org_custom", "secret"]
CanonicalizeMode = Literal["none", "lowercase", "uppercase", "strip_formatting"]
ValidatorKind = Literal["none", "luhn"]

ALL_STAGES: list[Stage] = ["input", "model_request", "tool_call", "document", "output"]
RULE_ID_RE = re.compile(r"^[A-Z0-9_]+$")


class RuleConfig(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=120)
    category: Category = "org_custom"
    enabled: bool = True
    priority: int = Field(default=100, ge=0, le=1000)
    detector_type: DetectorType = "regex"
    pattern: str | None = None
    keywords: list[str] = Field(default_factory=list)
    case_sensitive: bool = False
    capture_group: int = Field(default=0, ge=0, le=10)
    validator: ValidatorKind = "none"
    canonicalize: CanonicalizeMode = "none"
    strategy: Strategy = "tokenize"
    replacement: str | None = None
    mask_char: str = Field(default="*", min_length=1, max_length=1)
    mask_keep_first: int = Field(default=0, ge=0, le=32)
    mask_keep_last: int = Field(default=4, ge=0, le=32)
    allow_auto_unwrap: bool = True
    applies_to: list[Stage] = Field(default_factory=lambda: list(ALL_STAGES))

    @field_validator("id")
    @classmethod
    def validate_rule_id(cls, value: str) -> str:
        normalized = value.strip().upper()
        if not RULE_ID_RE.match(normalized):
            raise ValueError("Rule id must contain only A-Z, 0-9, and _")
        return normalized

    @model_validator(mode="after")
    def validate_detector_fields(self) -> "RuleConfig":
        if self.detector_type == "regex":
            if not self.pattern:
                raise ValueError(f"Rule {self.id}: regex detector requires pattern")
            flags = 0 if self.case_sensitive else re.IGNORECASE
            try:
                compiled = re.compile(self.pattern, flags)
            except re.error as exc:
                raise ValueError(f"Rule {self.id}: invalid regex pattern: {exc}") from exc
            if self.capture_group > compiled.groups:
                raise ValueError(
                    f"Rule {self.id}: capture_group={self.capture_group} exceeds groups={compiled.groups}"
                )
        elif self.detector_type == "keyword_list":
            cleaned = [kw.strip() for kw in self.keywords if kw and kw.strip()]
            if not cleaned:
                raise ValueError(f"Rule {self.id}: keyword_list detector requires non-empty keywords")
            self.keywords = cleaned
        return self


class RuleSetConfig(BaseModel):
    version: int = 1
    vault_ttl_seconds: int = Field(default=604800, ge=60, le=31_536_000)
    rules: list[RuleConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_unique_ids(self) -> "RuleSetConfig":
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"Duplicate rule id: {rule.id}")
            seen.add(rule.id)
        return self


class RedactRequest(BaseModel):
    texts: list[str]
    stage: Stage = "model_request"
    metadata: dict[str, str] = Field(default_factory=dict)


class RedactResponse(BaseModel):
    action: Literal["allow", "block"]
    texts: list[str]
    total_matches: int
    matched_rules: dict[str, int]
    blocked_rules: list[str]
    tokenized_count: int


class UnredactRequest(BaseModel):
    texts: list[str]
    auto_unwrap_only: bool = False


class UnredactResponse(BaseModel):
    texts: list[str]
    restored_count: int


class ExtractAndRedactResponse(BaseModel):
    action: Literal["allow", "block"]
    filename: str
    format: str
    extracted_markdown: str
    stats: dict[str, int | bool]
    total_matches: int
    matched_rules: dict[str, int]
    blocked_rules: list[str]
    tokenized_count: int


class VaultStatsResponse(BaseModel):
    active_tokens: int
    total_tokens: int
    expired_tokens: int
