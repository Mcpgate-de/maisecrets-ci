"""Local piece results never authorize a different login or altered entry."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401
from maisecrets import ner_result_cache  # noqa: E402
from maisecrets.detection.ner_cache import MemoryResultCache  # noqa: E402


class CacheTests(unittest.TestCase):
    def test_memory_cache_preserves_empty_hits_idle_expiry_and_lru(self):
        now = 0.0
        cache = MemoryResultCache(max_entries=2, idle_seconds=10, clock=lambda: now)
        cache.store(b"empty", ())
        cache.store(b"old", ((0, 3, "NAME", 0.9),))
        now = 5.0
        self.assertEqual(cache.lookup(b"empty"), ())
        cache.store(b"new", ())
        self.assertIsNone(cache.lookup(b"old"))
        now = 15.0
        self.assertEqual(cache.count(), 2)
        now = 15.01
        self.assertIsNone(cache.lookup(b"empty"))
        self.assertEqual(cache.count(), 0)

    def test_idle_renews_until_the_hard_limit_and_empty_is_a_hit(self):
        with tempfile.TemporaryDirectory() as home:
            first = ner_result_cache.Cache(Path(home), b"a" * 32, ("scope",), 30, 60)
            second = ner_result_cache.Cache(Path(home), b"a" * 32, ("scope",), 30, 60)
            switched = ner_result_cache.Cache(Path(home), b"b" * 32, ("scope",), 30, 60)
            key = first.key(b"synthetic masked piece")
            with patch.object(ner_result_cache.time, "time", return_value=100):
                first.store((key, 22), [])
            with patch.object(ner_result_cache.time, "time", return_value=125):
                self.assertEqual(second.lookup((key, 22)), [])
                self.assertIsNone(switched.lookup((switched.key(b"synthetic masked piece"), 22)))
            with patch.object(ner_result_cache.time, "time", return_value=150):
                self.assertEqual(second.lookup((key, 22)), [])
            with patch.object(ner_result_cache.time, "time", return_value=161):
                self.assertIsNone(first.lookup((key, 22)))


    def test_page_limit_evicts_old_results_while_admitting_new_ones(self):
        with tempfile.TemporaryDirectory() as home, patch.object(ner_result_cache, "MAX_PAGES", 32):
            cache = ner_result_cache.Cache(Path(home), b"a" * 32, ("scope",), 30, 60)
            spans = [(2, 10, "NAME", 0.9)] * 300
            for i in range(40):
                key = cache.key(str(i).encode())
                cache.store((key, 22), spans)
                self.assertEqual(cache.lookup((key, 22)), spans)
            self.assertIsNone(cache.lookup((cache.key(b"0"), 22)))


    def test_a_writer_lock_does_not_turn_a_verified_result_into_a_miss(self):
        import sqlite3
        from contextlib import closing

        with tempfile.TemporaryDirectory() as home:
            cache = ner_result_cache.Cache(Path(home), b"a" * 32, ("scope",), 30, 60)
            key = cache.key(b"synthetic masked piece")
            spans = [(2, 10, "NAME", 0.9)]
            cache.store((key, 22), spans)
            with closing(sqlite3.connect(Path(home) / "ner-results" / "spans.sqlite")) as db, db:
                db.execute("BEGIN IMMEDIATE")
                self.assertEqual(cache.lookup((key, 22)), spans)

    def test_a_result_renewed_during_database_open_is_current(self):
        from contextlib import contextmanager

        with tempfile.TemporaryDirectory() as home:
            first = ner_result_cache.Cache(Path(home), b"a" * 32, ("scope",), 30, 60)
            second = ner_result_cache.Cache(Path(home), b"a" * 32, ("scope",), 30, 60)
            key = first.key(b"synthetic masked piece")
            original_db = first._db
            now = 100

            @contextmanager
            def renewed_before_read():
                nonlocal now
                now = 101
                self.assertEqual(second.lookup((key, 22)), [])
                with original_db() as db:
                    yield db

            with patch.object(ner_result_cache.time, "time", side_effect=lambda: now):
                first.store((key, 22), [])
                with patch.object(first, "_db", side_effect=renewed_before_read):
                    self.assertEqual(first.lookup((key, 22)), [])

    def test_separate_claude_profiles_share_only_the_same_local_login(self):
        import os
        import subprocess

        script = """
import sys
from pathlib import Path
from maisecrets.ner_result_cache import Cache
cache = Cache(Path(sys.argv[1]), bytes.fromhex(sys.argv[2]), ("scope",), 30, 60)
spans = cache.lookup((cache.key(b"synthetic masked piece"), 22))
print("hit" if spans == [] else "miss")
"""
        with tempfile.TemporaryDirectory() as home:
            secret = b"a" * 32
            cache = ner_result_cache.Cache(Path(home), secret, ("scope",), 30, 60)
            cache.store((cache.key(b"synthetic masked piece"), 22), [])
            for profile, key, expected in (("other-claude-profile", secret, "hit"),
                                           ("same-claude-profile", b"b" * 32, "miss")):
                out = subprocess.check_output(
                    [sys.executable, "-c", script, home, key.hex()],
                    env={**os.environ, "CLAUDE_CONFIG_DIR": str(Path(home) / profile)},
                    text=True,
                )
                self.assertEqual(out.strip(), expected)


class WireTests(unittest.TestCase):
    def test_warm_piece_skips_post_and_refusal_or_revision_change_sends_it(self):
        import http.client
        import json
        import time

        from maisecrets import ner_gateway, remote_layer, sref_client

        origin = "https://gateway.example"
        scope = "names"
        cfg = {"remote_detector": {"gateway": origin, "url": origin, "allow_network": True, "cache": True}}
        found = {"origin": origin, "ner": {"scope": scope, "endpoint": origin + "/ner",
                                          "status": origin + "/ner/status"}}
        login = {"access": "synthetic_access_token_for_tests", "refresh": "synthetic refresh", "scope": scope,
                 "ner_cache_key": "aa" * 32}
        initial = "a" * 64
        probe_revision, post_revision, status = initial, initial, 200
        posts, probes = [], []
        answer = [{"start": 2, "end": 11, "entity_group": "PER", "score": 0.99}]

        def request(_cfg, method, url, headers, body, _deadline):
            probes.append((method, url, body))
            self.assertEqual(headers["Authorization"], "Bearer " + login["access"])
            if status == -1:
                raise http.client.IncompleteRead(b"")
            return status, {"x-ner-cache-revision": probe_revision}, b"{}"

        def exchange(_det, body, _deadline, _gate, revisions=None):
            posts.append(json.loads(body))
            if revisions is not None:
                revisions.append(post_revision)
            return json.dumps(answer).encode()

        with tempfile.TemporaryDirectory() as home, \
                patch.object(ner_gateway, "HOME", Path(home)), \
                patch.object(ner_gateway, "found_for", return_value=found), \
                patch.object(sref_client, "_load_or_refuse", return_value=login), \
                patch.object(sref_client, "_access", return_value=login["access"]), \
                patch.object(sref_client, "_request", side_effect=request), \
                patch("maisecrets.vault.make_backend"), \
                patch("maisecrets.detection.remote.RemoteDetector._exchange", new=exchange):
            def ask():
                det, why = remote_layer.from_config(cfg, deadline=time.monotonic() + 2)
                self.assertIsNotNone(det, why)
                return det.ask("A Dana Test arrived.", [])[0]

            db_path = Path(home) / "ner-results" / "spans.sqlite"
            with patch.dict(cfg["remote_detector"], {"cache": False}), \
                    patch.object(ner_result_cache.Cache, "_db") as db:
                self.assertTrue(ask())
                self.assertFalse(db_path.exists())
                db.assert_not_called()
            self.assertFalse(probes)
            self.assertEqual(len(posts), 1)
            posts.clear()

            cold = ask()
            self.assertTrue(cold)
            self.assertTrue(db_path.is_file())
            self.assertEqual(ask(), cold)
            self.assertEqual(len(posts), 1)
            status = 403
            self.assertEqual(ask(), cold)
            self.assertEqual(len(posts), 2)
            status, probe_revision = 200, "b" * 64
            self.assertEqual(ask(), cold)
            self.assertEqual(ask(), cold)  # POST reported the old revision, so neither result may be stored
            self.assertEqual(len(posts), 4)
            post_revision = probe_revision
            self.assertEqual(ask(), cold)
            self.assertEqual(ask(), cold)
            self.assertEqual(len(posts), 5)
            status = -1
            self.assertEqual(ask(), cold)
            self.assertEqual(len(posts), 6)
            self.assertEqual(probes, [("GET", origin + "/ner/status?cache_probe=1", None)] * 8)
            status = 200
            det, why = remote_layer.from_config(cfg, deadline=time.monotonic() + 2)
            self.assertIsNotNone(det, why)
            _, warm = det.ask("A Dana Test arrived.", [])
            self.assertEqual(warm.cache_counts[:3], (1, 0, len("A Dana Test arrived.")))
            self.assertEqual(len(posts), 6)
            _, repeated = det.ask("A Dana Test arrived.", [])
            self.assertEqual(repeated.cache_counts, ())
            self.assertEqual(len(posts), 7)  # the previous probe authorizes only one ask
            det, why = remote_layer.from_config(cfg, deadline=time.monotonic() + 2)
            self.assertIsNotNone(det, why)
            escaped = r"A Dana Test arrived."
            escaped = escaped.replace("Dana", chr(92) + "u0044ana")
            spans, remapped = det.ask(escaped, [])
            self.assertEqual(remapped.cache_counts[:2], (1, 0))
            self.assertEqual(len(posts), 7)
            self.assertEqual([(a, b) for a, b, _, _ in spans], [(a, b + 5) for a, b, _, _ in cold])

            with patch.dict(cfg["remote_detector"], {"cache": False}), \
                    patch.object(ner_result_cache.Cache, "_db") as db:
                self.assertEqual(ask(), cold)
                db.assert_not_called()
            self.assertEqual(len(posts), 8)

    def test_valid_shape_with_altered_payload_cannot_be_a_hit(self):
        import sqlite3
        from contextlib import closing

        with tempfile.TemporaryDirectory() as home:
            cache = ner_result_cache.Cache(Path(home), b"k" * 32, ("scope",), 30, 60)
            key = cache.key(b"synthetic masked piece")
            cache.store((key, 22), [(2, 10, "NAME", 0.9)])
            self.assertTrue(cache.lookup((key, 22)))
            with closing(sqlite3.connect(Path(home) / "ner-results" / "spans.sqlite")) as db, db:
                db.execute("UPDATE spans SET payload = ? WHERE key = ?", (b"[]", key))
            self.assertIsNone(cache.lookup((key, 22)))
