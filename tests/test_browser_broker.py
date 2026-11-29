"""Several bridge processes share one managed browser through the service. Uses a real browser and a throwaway state dir."""
from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]

SERVICE = """
import asyncio, sys
from bridge import browser_broker, policy
policy.workspace_add(sys.argv[1], "trusted", ["sandboxed", "trusted-host"], network="public", days=None, notes="test")
policy.workspace_add(sys.argv[2], "sandboxed", ["sandboxed"], network="off", days=None, notes="test")
print(",".join(w["id"] for w in policy.workspace_list()), flush=True)
asyncio.run(browser_broker.serve())
"""

CLIENT = """
import asyncio, json, sys
from bridge import browser
from bridge.policy import BridgeError
browser.CLIENT_MODE = True
async def main():
    for line in sys.stdin:
        fn, args = json.loads(line)
        try:
            print(json.dumps({"ok": True, "result": await getattr(browser, fn)(*args)}), flush=True)
        except BridgeError as e:
            print(json.dumps({"ok": False, "code": e.code, "message": e.message}), flush=True)
asyncio.run(main())
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<title>t</title>ok")

    def log_message(self, *args):
        pass


class Client:
    def __init__(self, env):
        self.proc = subprocess.Popen([sys.executable, "-c", CLIENT], cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, fn, *args):
        self.proc.stdin.write(json.dumps([fn, list(args)]) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()


class BrowserBrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state = Path(tempfile.mkdtemp(prefix="sb"))  # short: unix socket paths are limited to 104 bytes
        cls.env = {**os.environ, "SCOPERAIL_STATE_DIR": str(cls.state), "PYTHONPATH": str(ROOT)}
        cls.web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.web.server_address[1]}/"
        cls.workspaces = Path(tempfile.mkdtemp(prefix="sw"))  # the control plane refuses workspaces inside itself
        trusted, sandboxed = cls.workspaces / "a", cls.workspaces / "b"
        trusted.mkdir()
        sandboxed.mkdir()
        cls.service = subprocess.Popen([sys.executable, "-c", SERVICE, str(trusted), str(sandboxed)], cwd=ROOT, env=cls.env, stdout=subprocess.PIPE, text=True)
        cls.trusted, cls.sandboxed = cls.service.stdout.readline().strip().split(",")
        for _ in range(100):
            if (cls.state / "browser-broker.sock").exists():
                break
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.service.terminate()
        try:
            cls.service.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cls.service.kill()
        cls.web.shutdown()
        shutil.rmtree(cls.state, ignore_errors=True)
        shutil.rmtree(cls.workspaces, ignore_errors=True)

    def setUp(self):
        self.a, self.b = Client(self.env), Client(self.env)
        self.addCleanup(self.a.stop)
        self.addCleanup(self.b.stop)

    def open(self, client, workspace=None):
        reply = client("open_page", workspace or self.trusted, self.url)
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["result"]["ok"], reply)
        return reply["result"]["page_id"]

    def browser_pids(self):
        out = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True, text=True).stdout
        profile = str(self.state / "browser-profile")
        return [l.split()[0] for l in out.splitlines() if profile in l and "--type=" not in l and "Playwright" not in l and "browser_broker" not in l]

    def test_two_bridges_share_one_browser(self):
        pa, pb = self.open(self.a), self.open(self.b)
        self.assertEqual(self.a("evaluate", pa, "1+1")["result"]["result"], 2)
        self.assertEqual(self.b("evaluate", pb, "2+2")["result"]["result"], 4)
        self.assertEqual(len(self.browser_pids()), 1, "both bridges must use one browser process")

    def test_sessions_cannot_touch_each_others_tabs(self):
        pa = self.open(self.a)
        reply = self.b("evaluate", pa, "1")
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["code"], "not_found")
        self.assertEqual(self.b("close", pa)["result"]["closed"], [])
        self.assertTrue(self.a("evaluate", pa, "1")["ok"])
        self.assertEqual([p["page_id"] for p in self.b("pages_info")["result"]["pages"]], [])

    def test_bare_close_leaves_other_sessions_running(self):
        pa, pb = self.open(self.a), self.open(self.b)
        closed = self.a("close")["result"]
        self.assertEqual(closed["closed"], [pa])
        self.assertFalse(closed["browser_stopped"])
        self.assertEqual(self.b("evaluate", pb, "3")["result"]["result"], 3)

    def test_private_network_policy_still_applies_through_the_broker(self):
        page = self.open(self.a, self.trusted)
        self.assertEqual(self.a("evaluate", page, "document.title")["result"]["result"], "t")
        reply = self.a("open_page", self.sandboxed, self.url)["result"]
        self.assertFalse(reply["ok"], "a sandboxed workspace's page must not reach a private address")

    def test_tabs_of_a_dead_bridge_are_closed(self):
        self.open(self.a)
        self.a.stop()
        self.open(self.b)   # every call reaps first
        info = self.b("pages_info")["result"]
        self.assertEqual(info["other_session_pages"], 0)

    def test_killed_browser_is_replaced_on_the_next_open(self):
        self.open(self.a)
        for pid in self.browser_pids():
            os.kill(int(pid), signal.SIGKILL)
        for _ in range(50):
            if not self.browser_pids():
                break
            time.sleep(0.1)
        time.sleep(0.5)
        self.assertTrue(self.open(self.b))

    def test_wrong_token_is_refused(self):
        code = textwrap.dedent("""
            import asyncio, json, sys
            async def main():
                r, w = await asyncio.open_unix_connection(sys.argv[1])
                w.write(json.dumps({"token": "wrong", "pid": 1, "fn": "pages_info"}).encode() + b"\\n")
                await w.drain()
                print((await r.readline()).decode())
            asyncio.run(main())
        """)
        out = subprocess.run([sys.executable, "-c", code, str(self.state / "browser-broker.sock")], capture_output=True, text=True, timeout=20).stdout
        self.assertEqual(json.loads(out)["code"], "permission_denied")
        self.assertEqual((self.state / "browser-broker.sock").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.state / "secrets" / "browser-broker.token").stat().st_mode & 0o777, 0o600)


class ProfileConflictTests(unittest.TestCase):
    def test_a_held_profile_gives_a_conflict_instead_of_another_engine(self):
        state = Path(tempfile.mkdtemp(prefix="sb"))
        self.addCleanup(shutil.rmtree, state, True)
        profile = state / "browser-profile"
        profile.mkdir()
        holder = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", str(profile)])
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        os.symlink(f"host-{holder.pid}", profile / "SingletonLock")
        code = textwrap.dedent("""
            import asyncio
            from bridge import browser, policy
            ws = policy.workspace_add(__import__("sys").argv[1], "w", ["sandboxed"], network="off", days=None, notes="test")
            async def main():
                try:
                    await browser.open_page_local(policy.workspace_list()[0]["id"], "http://example.invalid/")
                except policy.BridgeError as e:
                    print(e.code)
            asyncio.run(main())
        """)
        workspace = Path(tempfile.mkdtemp(prefix="sw"))
        self.addCleanup(shutil.rmtree, workspace, True)
        env = {**os.environ, "SCOPERAIL_STATE_DIR": str(state), "PYTHONPATH": str(ROOT)}
        out = subprocess.run([sys.executable, "-c", code, str(workspace)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.stdout.strip(), "conflict", out.stderr)


if __name__ == "__main__":
    unittest.main()
