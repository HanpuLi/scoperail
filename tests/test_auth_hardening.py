"""Network-facing auth hardening (2026-09-17): lockout keyed on the proxy-resolved client IP, global lockout, refresh-token
reuse detection with grace, pruning of unauthenticated-endpoint rows, and security headers on the login pages."""
from __future__ import annotations
import asyncio, os, tempfile, time, unittest
os.environ.setdefault("CLB_STATE_DIR", tempfile.mkdtemp(prefix="clb-auth-test-"))
from pydantic import AnyHttpUrl
from starlette.requests import Request
from mcp.server.auth.provider import RefreshToken
from mcp.shared.auth import OAuthClientInformationFull
from bridge import auth, db
from bridge.config import load_config

unittest.addModuleCleanup(db.close_thread_connection)

CFG = load_config()
CLIENT = OAuthClientInformationFull(client_id="c-test", redirect_uris=[AnyHttpUrl("http://localhost:9/cb")])


def _req(client_host: str, xff: str | None) -> Request:
    headers = [(b"x-forwarded-for", xff.encode())] if xff else []
    return Request({"type": "http", "method": "GET", "path": "/login", "headers": headers, "client": (client_host, 1), "query_string": b""})


class ClientIp(unittest.TestCase):
    def test_raw_xff_header_is_ignored(self):
        # uvicorn already resolved the trusted-proxy chain into request.client; a spoofed header must not win
        self.assertEqual(auth._client_ip(_req("143.58.139.93", "203.0.113.7, 10.0.0.1")), "143.58.139.93")
        self.assertEqual(auth._client_ip(_req("127.0.0.1", None)), "127.0.0.1")


class Lockout(unittest.TestCase):
    def setUp(self):
        db.q("DELETE FROM login_attempts")

    def test_per_ip_lockout(self):
        for _ in range(CFG["login_max_attempts"]):
            db.q("INSERT INTO login_attempts(ts,ip,ok) VALUES(?,?,0)", time.time(), "1.1.1.1")
        self.assertTrue(auth._locked("1.1.1.1", CFG))
        self.assertFalse(auth._locked("2.2.2.2", CFG))

    def test_global_lockout_across_many_ips(self):
        for i in range(CFG["login_global_max_attempts"]):
            db.q("INSERT INTO login_attempts(ts,ip,ok) VALUES(?,?,0)", time.time(), f"203.0.113.{i}")
        self.assertTrue(auth._locked("198.51.100.9", CFG), "a fresh IP must be locked once the global budget is spent")
        db.q("DELETE FROM login_attempts")
        for i in range(3):
            db.q("INSERT INTO login_attempts(ts,ip,ok) VALUES(?,?,0)", time.time(), f"203.0.113.{i}")
        self.assertFalse(auth._locked("198.51.100.9", CFG))

    def test_old_failures_expire(self):
        for i in range(CFG["login_global_max_attempts"] + 5):
            db.q("INSERT INTO login_attempts(ts,ip,ok) VALUES(?,?,0)", time.time() - CFG["login_lockout_seconds"] - 5, f"203.0.113.{i}")
        self.assertFalse(auth._locked("203.0.113.1", CFG))


class RefreshReuse(unittest.TestCase):
    def setUp(self):
        db.q("DELETE FROM tokens"); db.q("DELETE FROM oauth_clients")
        self.p = auth.BridgeAuthProvider("https://example.test/gw")
        asyncio.run(self.p.register_client(CLIENT))

    def _rotate(self, refresh: str):
        rt = asyncio.run(self.p.load_refresh_token(CLIENT, refresh))
        self.assertIsNotNone(rt)
        return asyncio.run(self.p.exchange_refresh_token(CLIENT, rt, rt.scopes))

    def test_immediate_retry_is_idempotent_and_family_survives(self):
        t1 = self.p._issue("c-test", "user", [auth.SCOPE], self.p.resource_url, family="fam1")
        rt1 = asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token))
        rt2 = asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token))
        self.assertIsNotNone(rt1)
        self.assertIsNotNone(rt2)
        t2 = asyncio.run(self.p.exchange_refresh_token(CLIENT, rt1, rt1.scopes))
        retry = asyncio.run(self.p.exchange_refresh_token(CLIENT, rt2, rt2.scopes))
        self.assertEqual(retry.access_token, t2.access_token)
        self.assertEqual(retry.refresh_token, t2.refresh_token)
        replay = asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token))
        self.assertIsNotNone(replay)
        retry2 = asyncio.run(self.p.exchange_refresh_token(CLIENT, replay, replay.scopes))
        self.assertEqual(retry2.refresh_token, t2.refresh_token)
        self.assertIsNotNone(asyncio.run(self.p.load_access_token(t2.access_token)))
        self.assertIsNotNone(asyncio.run(self.p.load_refresh_token(CLIENT, t2.refresh_token)))

    def test_delayed_chatgpt_retry_inside_grace_is_rejected_without_family_kill(self):
        t1 = self.p._issue("c-test", "user", [auth.SCOPE], self.p.resource_url, family="fam-delay")
        t2 = self._rotate(t1.refresh_token)
        self.p._refresh_retry_cache.clear()
        self.p.cfg = {**self.p.cfg, "refresh_reuse_grace_seconds": 600}   # a deployment that widened the window for its client
        db.q("UPDATE tokens SET revoked_at=? WHERE token_hash=?", time.time() - 393, auth._h(t1.refresh_token))
        self.assertIsNone(asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token)))
        self.assertIsNotNone(asyncio.run(self.p.load_access_token(t2.access_token)))
        self.assertIsNotNone(asyncio.run(self.p.load_refresh_token(CLIENT, t2.refresh_token)))

    def test_replay_after_grace_revokes_family_by_default(self):
        self.assertEqual(CFG.get("refresh_reuse_policy", "revoke_family"), "revoke_family")
        t1 = self.p._issue("c-test", "user", [auth.SCOPE], self.p.resource_url, family="fam2d")
        t2 = self._rotate(t1.refresh_token)
        self.p._refresh_retry_cache.clear()
        db.q("UPDATE tokens SET revoked_at=? WHERE token_hash=?",
             time.time() - CFG["refresh_reuse_grace_seconds"] - 1, auth._h(t1.refresh_token))
        self.assertIsNone(asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token)))
        self.assertIsNone(asyncio.run(self.p.load_access_token(t2.access_token)))               # the whole family is gone
        self.assertIsNone(asyncio.run(self.p.load_refresh_token(CLIENT, t2.refresh_token)))
        row = db.one("SELECT summary FROM audit WHERE tool='oauth.refresh_reuse' AND summary LIKE '%family revoked%family=fam2d%'")
        self.assertIsNotNone(row)

    def test_replay_after_grace_is_rejected_without_family_kill_under_reject_policy(self):
        self.p.cfg = {**self.p.cfg, "refresh_reuse_policy": "reject"}
        t1 = self.p._issue("c-test", "user", [auth.SCOPE], self.p.resource_url, family="fam2")
        t2 = self._rotate(t1.refresh_token)
        self.p._refresh_retry_cache.clear()  # simulate a stale/distributed client retry well after rotation
        db.q("UPDATE tokens SET revoked_at=? WHERE token_hash=?",
             time.time() - CFG["refresh_reuse_grace_seconds"] - 1, auth._h(t1.refresh_token))
        self.assertIsNone(asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token)))       # stale token stays dead
        self.assertIsNotNone(asyncio.run(self.p.load_access_token(t2.access_token)))              # live successor survives
        self.assertIsNotNone(asyncio.run(self.p.load_refresh_token(CLIENT, t2.refresh_token)))
        row = db.one("SELECT summary FROM audit WHERE tool='oauth.refresh_reuse' ORDER BY id DESC LIMIT 1")
        self.assertIsNotNone(row)
        self.assertIn("without family revocation", row["summary"])

    def test_legacy_rows_without_revoked_at_are_left_alone(self):
        t1 = self.p._issue("c-test", "user", [auth.SCOPE], self.p.resource_url, family="fam3")
        t2 = self._rotate(t1.refresh_token)
        self.p._refresh_retry_cache.clear()
        db.q("UPDATE tokens SET revoked_at=NULL WHERE token_hash=?", auth._h(t1.refresh_token))
        self.assertIsNone(asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token)))
        self.assertIsNotNone(asyncio.run(self.p.load_access_token(t2.access_token)))

    def test_revoke_all_sets_revoked_at(self):
        self.p._issue("c-test", "user", [auth.SCOPE], self.p.resource_url, family="fam4")
        auth.revoke_all_tokens()
        self.assertEqual(db.one("SELECT COUNT(*) c FROM tokens WHERE revoked=0 OR revoked_at IS NULL")["c"], 0)

    def test_resource_alias_migrates_old_audience_without_accepting_unknown(self):
        old_resource = "https://old.example/mcp"
        self.p.resource_aliases = {old_resource}
        t1 = self.p._issue("c-test", "user", [auth.SCOPE], old_resource, family="fam-alias")
        access = asyncio.run(self.p.load_access_token(t1.access_token))
        refresh = asyncio.run(self.p.load_refresh_token(CLIENT, t1.refresh_token))
        self.assertIsNotNone(access)
        self.assertIsNotNone(refresh)
        self.assertEqual(access.resource, self.p.resource_url)
        self.assertEqual(refresh.resource, self.p.resource_url)

        t2 = self.p._issue("c-test", "user", [auth.SCOPE], "https://unknown.example/mcp", family="fam-unknown")
        self.assertIsNone(asyncio.run(self.p.load_access_token(t2.access_token)))
        self.assertIsNone(asyncio.run(self.p.load_refresh_token(CLIENT, t2.refresh_token)))

    def test_separate_service_can_refuse_configured_aliases(self):
        old_resource = "https://old.example/mcp"
        cfg = {**self.p.cfg, "token_resource_aliases": [old_resource]}
        real_load_config = auth.load_config
        auth.load_config = lambda: cfg
        try:
            scoperail = auth.BridgeAuthProvider("https://new.example")
            reader = auth.BridgeAuthProvider("https://new.example/other-service", "/mcp", resource_aliases=())
        finally:
            auth.load_config = real_load_config
        old = scoperail._issue("c-test", "user", [auth.SCOPE], old_resource, family="fam-old")
        own = reader._issue("c-test", "user", [auth.SCOPE], reader.resource_url, family="fam-reader")
        self.assertIsNotNone(asyncio.run(scoperail.load_access_token(old.access_token)))
        self.assertIsNone(asyncio.run(reader.load_access_token(old.access_token)))
        self.assertIsNone(asyncio.run(reader.load_refresh_token(CLIENT, old.refresh_token)))
        self.assertIsNotNone(asyncio.run(reader.load_access_token(own.access_token)))
        self.assertIsNone(asyncio.run(scoperail.load_access_token(own.access_token)))

    def test_wrong_client_cannot_trigger_replay_family_kill(self):
        t1 = self.p._issue("c-test", "user", [auth.SCOPE], self.p.resource_url, family="fam-client-bind")
        t2 = self._rotate(t1.refresh_token)
        self.p._refresh_retry_cache.clear()
        db.q("UPDATE tokens SET revoked_at=? WHERE token_hash=?",
             time.time() - CFG["refresh_reuse_grace_seconds"] - 1, auth._h(t1.refresh_token))
        other = OAuthClientInformationFull(client_id="c-other", redirect_uris=[AnyHttpUrl("http://localhost:10/cb")])
        self.assertIsNone(asyncio.run(self.p.load_refresh_token(other, t1.refresh_token)))
        self.assertIsNotNone(asyncio.run(self.p.load_access_token(t2.access_token)))


class Prune(unittest.TestCase):
    def test_expired_rows_and_orphan_clients_go(self):
        now = time.time()
        db.q("DELETE FROM pending_auth"); db.q("DELETE FROM auth_codes"); db.q("DELETE FROM oauth_clients"); db.q("DELETE FROM tokens"); db.q("DELETE FROM login_attempts")
        db.q("INSERT INTO pending_auth(id,data,expires_at) VALUES('old','{}',?)", now - 1)
        db.q("INSERT INTO pending_auth(id,data,expires_at) VALUES('new','{}',?)", now + 600)
        db.q("INSERT INTO auth_codes(code,data,expires_at) VALUES('old','{}',?)", now - 1)
        db.q("INSERT INTO login_attempts(ts,ip,ok) VALUES(?,?,0)", now - 2 * 86400, "9.9.9.9")
        db.q("INSERT INTO oauth_clients(client_id,data,created_at) VALUES('probe','{}',?)", now - 8 * 86400)
        db.q("INSERT INTO oauth_clients(client_id,data,created_at) VALUES('fresh','{}',?)", now - 60)
        db.q("INSERT INTO oauth_clients(client_id,data,created_at) VALUES('real','{}',?)", now - 30 * 86400)
        db.q("INSERT INTO tokens(token_hash,kind,client_id,subject,scopes,resource,expires_at,revoked,created_at,family) VALUES('h','refresh','real','cait','[]','r',?,0,?,'f')", now + 100, now)
        auth._prune(CFG)
        self.assertEqual({r["id"] for r in db.all_("SELECT id FROM pending_auth")}, {"new"})
        self.assertEqual(db.one("SELECT COUNT(*) c FROM auth_codes")["c"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) c FROM login_attempts")["c"], 0)
        self.assertEqual({r["client_id"] for r in db.all_("SELECT client_id FROM oauth_clients")}, {"fresh", "real"})


class PageHeaders(unittest.TestCase):
    def test_login_page_headers(self):
        r = auth._page("<p>x</p>", 400)
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertEqual(r.headers["referrer-policy"], "no-referrer")


if __name__ == "__main__":
    unittest.main()
