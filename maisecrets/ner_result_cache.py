"""Bounded local storage for validated spans of an authorized gateway NER request."""

from __future__ import annotations

import hmac
import json
import math
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

DEFAULT_IDLE = 1800
DEFAULT_MAX_AGE = 7200
MAX_ROWS = 10000
MAX_PAGES = 1920
MAX_VALUE = 8192


def seconds(conf: dict, key: str, default: int) -> int:
    value = conf.get(key)
    return value if type(value) is int and 1 <= value <= 86400 else default


class Cache:
    def __init__(self, home: Path, login_key: bytes, scope: tuple, idle: int, max_age: int):
        self.home = home
        self.secret = login_key
        self.scope = json.dumps((scope, idle, max_age), sort_keys=True, separators=(",", ":")).encode()
        self.idle, self.max_age = idle, max_age

    def _mac(self, *parts: bytes) -> bytes:
        return hmac.digest(self.secret, b"\0".join(parts), "sha256")

    def key(self, wire: bytes) -> bytes:
        return self._mac(b"ner-piece-v1", self.scope, wire)

    @contextmanager
    def _db(self, create: bool = False):
        folder = self.home.absolute() / "ner-results"
        if create:
            folder.mkdir(mode=0o700, exist_ok=True)
        st = folder.lstat()
        if folder.is_symlink() or not folder.is_dir() or (os.name == "posix" and
                                                         (st.st_uid != os.getuid() or st.st_mode & 0o077)):
            raise OSError("unsafe cache directory")
        path = folder / "spans.sqlite"
        if create:
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        st = path.lstat()
        if path.is_symlink() or not path.is_file() or st.st_nlink != 1 or (os.name == "posix" and
                                                                          (st.st_uid != os.getuid() or
                                                                           st.st_mode & 0o077)):
            raise OSError("unsafe cache file")
        db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=0.01)
        try:
            if create:
                db.execute("PRAGMA page_size=4096")
                db.execute(f"PRAGMA max_page_count={MAX_PAGES}")
                db.execute("CREATE TABLE IF NOT EXISTS spans (key BLOB PRIMARY KEY, payload BLOB NOT NULL, "
                           "mac BLOB NOT NULL, touched REAL NOT NULL, created REAL NOT NULL)")
                db.execute("CREATE INDEX IF NOT EXISTS spans_touched ON spans(touched)")
            with db:
                yield db
        finally:
            db.close()

    def _seal(self, key: bytes, payload: bytes, touched: float, created: float) -> bytes:
        clock = f"{float(touched).hex()} {float(created).hex()}".encode()
        return self._mac(b"ner-result-v1", key, clock, payload)

    def lookup(self, piece: tuple[bytes, int], /) -> list | None:
        key, size = piece
        verified = None
        try:
            with self._db() as db:
                row = db.execute("SELECT payload, mac, touched, created FROM spans WHERE key=?", (key,)).fetchone()
                if row is None:
                    return None
                payload, mac, touched, created = row
                now = time.time()  # another reader may have renewed the entry while this lookup started
                if not 0 <= now - touched < self.idle or not 0 <= now - created < self.max_age:
                    return None
                if len(payload) > MAX_VALUE or not hmac.compare_digest(self._seal(key, payload, touched, created), mac):
                    return None
                spans = json.loads(payload)
                validated = []
                for a, b, label, score in spans:
                    if (type(a) is not int or type(b) is not int or not 0 <= a < b <= size or
                            not isinstance(label, str) or not math.isfinite(score) or not 0 <= score <= 1):
                        return None
                    validated.append((a, b, label, score))
                verified = validated
                db.execute("UPDATE spans SET touched=?, mac=? WHERE key=? AND mac=?",
                           (now, self._seal(key, payload, now, created), key, mac))
        except sqlite3.Error:
            # A write lock can prevent renewing the idle timer after a valid read.
            # The verified result still holds for this scan; the original expiry stays in force.
            return verified
        except (OSError, ValueError, TypeError):
            return None
        return verified

    def store(self, piece: tuple[bytes, int], spans: list, /) -> None:
        key, _ = piece
        payload = json.dumps(spans, allow_nan=False, separators=(",", ":")).encode()
        if len(payload) > MAX_VALUE:
            return
        now = time.time()
        try:
            with self._db(create=True) as db:
                db.execute("DELETE FROM spans WHERE created <= ?", (now - 86400,))
                pages = db.execute("PRAGMA page_count").fetchone()[0]
                free = db.execute("PRAGMA freelist_count").fetchone()[0]
                if pages - free > MAX_PAGES - 8:
                    db.execute("DELETE FROM spans WHERE key IN "
                               "(SELECT key FROM spans ORDER BY touched LIMIT 256)")
                db.execute("INSERT OR REPLACE INTO spans VALUES (?, ?, ?, ?, ?)",
                           (key, payload, self._seal(key, payload, now, now), now, now))
                db.execute("DELETE FROM spans WHERE touched <= (SELECT touched FROM spans "
                           "ORDER BY touched DESC LIMIT 1 OFFSET ?)", (MAX_ROWS,))
        except (OSError, sqlite3.Error, ValueError):
            pass
