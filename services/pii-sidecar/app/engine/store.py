import json
import os
import threading
from pathlib import Path
from .models import RuleSetConfig


class RuleStore:
    def __init__(self, data_path: Path, default_path: Path) -> None:
        self.data_path = data_path
        self.default_path = default_path
        self._lock = threading.Lock()
        self._ruleset = self._load_or_seed()

    def _read_file(self, path: Path) -> RuleSetConfig:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return RuleSetConfig.model_validate(raw)

    def _write_atomic(self, ruleset: RuleSetConfig) -> None:
        self.data_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.data_path.with_suffix(".json.tmp")
        tmp_path.write_text(
            json.dumps(ruleset.model_dump(mode="json"), indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp_path, self.data_path)

    def _load_or_seed(self) -> RuleSetConfig:
        if self.data_path.exists():
            return self._read_file(self.data_path)
        ruleset = self._read_file(self.default_path)
        self._write_atomic(ruleset)
        return ruleset

    def get(self) -> RuleSetConfig:
        with self._lock:
            return self._ruleset

    def save(self, ruleset: RuleSetConfig) -> RuleSetConfig:
        with self._lock:
            self._write_atomic(ruleset)
            self._ruleset = ruleset
            return self._ruleset

    def reset(self) -> RuleSetConfig:
        with self._lock:
            ruleset = self._read_file(self.default_path)
            self._write_atomic(ruleset)
            self._ruleset = ruleset
            return self._ruleset
