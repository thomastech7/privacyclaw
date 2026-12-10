import base64
import hashlib
import hmac
import re
import sqlite3
import threading
import time
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TOKEN_PATTERN = re.compile(r"\[{1,2}PII:([A-Za-z0-9_]+):([0-9a-fA-F]{8})\]{1,2}", re.IGNORECASE)


class TokenVault:
    def __init__(self, db_path: Path, secret: str, default_ttl_seconds: int = 604800) -> None:
        self.db_path = db_path
        self.secret_bytes = secret.encode("utf-8")
        self.default_ttl_seconds = default_ttl_seconds
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"privacyclaw-vault-v1",
            info=b"fernet-key",
        )
        fernet_key = base64.urlsafe_b64encode(hkdf.derive(self.secret_bytes))
        self._fernet = Fernet(fernet_key)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vault_tokens (
                token TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                allow_auto_unwrap INTEGER NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        self._conn.commit()

    def make_hmac_id(self, rule_id: str, canonical_value: str) -> str:
        payload = f"{rule_id}:{canonical_value}".encode("utf-8")
        return hmac.new(self.secret_bytes, payload, hashlib.sha256).hexdigest()[:8]

    def make_token(self, rule_id: str, canonical_value: str) -> str:
        return f"[[PII:{rule_id}:{self.make_hmac_id(rule_id, canonical_value)}]]"

    def make_hash_token(self, rule_id: str, canonical_value: str) -> str:
        return f"[[HASH:{rule_id}:{self.make_hmac_id(rule_id, canonical_value)}]]"

    def store_many(
        self,
        entries: list[tuple[str, str, str, bool]],
        ttl_seconds: int | None = None,
    ) -> None:
        if not entries:
            return
        now = time.time()
        expires_at = now + (ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds)
        rows = [
            (
                token,
                rule_id,
                self._fernet.encrypt(original_value.encode("utf-8")).decode("ascii"),
                1 if allow_auto_unwrap else 0,
                now,
                expires_at,
            )
            for token, rule_id, original_value, allow_auto_unwrap in entries
        ]
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO vault_tokens (token, rule_id, ciphertext, allow_auto_unwrap, created_at, expires_at, hit_count)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(token) DO UPDATE SET
                    ciphertext = excluded.ciphertext,
                    allow_auto_unwrap = excluded.allow_auto_unwrap,
                    expires_at = excluded.expires_at,
                    hit_count = vault_tokens.hit_count + 1
                """,
                rows,
            )
            self._conn.commit()

    def unredact_texts(
        self, texts: list[str], auto_unwrap_only: bool = False
    ) -> tuple[list[str], int]:
        if not texts:
            return [], 0
        now = time.time()
        candidates: set[str] = set()
        for text in texts:
            for match in TOKEN_PATTERN.finditer(text):
                candidates.add(f"[[PII:{match.group(1).upper()}:{match.group(2).lower()}]]")
        if not candidates:
            return list(texts), 0

        resolved: dict[str, str] = {}
        placeholders = ",".join("?" for _ in candidates)
        with self._lock:
            cursor = self._conn.execute(
                f"""
                SELECT token, ciphertext, allow_auto_unwrap, expires_at
                FROM vault_tokens
                WHERE token IN ({placeholders})
                """,
                tuple(candidates),
            )
            for token, ciphertext, allow_auto_unwrap, expires_at in cursor.fetchall():
                if expires_at < now:
                    continue
                if auto_unwrap_only and not allow_auto_unwrap:
                    continue
                try:
                    resolved[token] = self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
                except InvalidToken:
                    continue

        if not resolved:
            return list(texts), 0

        restored_count = 0

        def _replace(match: re.Match[str]) -> str:
            nonlocal restored_count
            key = f"[[PII:{match.group(1).upper()}:{match.group(2).lower()}]]"
            original = resolved.get(key)
            if original is None:
                return match.group(0)
            restored_count += 1
            return original

        output = [TOKEN_PATTERN.sub(_replace, text) for text in texts]
        return output, restored_count

    def stats(self) -> dict[str, int]:
        now = time.time()
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM vault_tokens").fetchone()[0]
            active = self._conn.execute(
                "SELECT COUNT(*) FROM vault_tokens WHERE expires_at >= ?", (now,)
            ).fetchone()[0]
        return {
            "active_tokens": int(active),
            "total_tokens": int(total),
            "expired_tokens": int(total - active),
        }

    def purge(self, expired_only: bool = False) -> int:
        now = time.time()
        with self._lock:
            if expired_only:
                cur = self._conn.execute("DELETE FROM vault_tokens WHERE expires_at < ?", (now,))
            else:
                cur = self._conn.execute("DELETE FROM vault_tokens")
            self._conn.commit()
            return int(cur.rowcount)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
