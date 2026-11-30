"""Window settings for the managed browser (window.py) and the window calls the broker serves to local clients. Headless,
so no window appears; what needs a real window (minimised tabs that still paint, focus handed back) was measured by hand on
2026-11-30 and is described in window.py."""
from __future__ import annotations

import http.server
import os
import tempfile
import threading
import unittest

os.environ.setdefault("SCOPERAIL_STATE_DIR", tempfile.mkdtemp(prefix="scoperail-window-test-"))

from bridge import browser, policy, window  # noqa: E402
from bridge.policy import BridgeError  # noqa: E402


class PureTest(unittest.TestCase):
    def test_size_parsing(self):
        self.assertEqual(window.parse_size([1440, 900]), (1440, 900))
        self.assertEqual(window.parse_size("1600x1000"), (1600, 1000))
        self.assertEqual(window.parse_size(["1280", "800"]), (1280, 800))
        for bad in (None, [], [1440], [100, 100], [1440, 90000], "big", ["a", "b"], 1440):
            self.assertIsNone(window.parse_size(bad), bad)

    def test_mode_and_background(self):
        self.assertEqual(window.mode({}), "normal")
        self.assertEqual(window.mode({"browser_window_mode": "offscreen"}), "normal")
        self.assertEqual(window.mode({"browser_window_mode": "minimized"}), "minimized")
        self.assertFalse(window.background({"browser_window_mode": "minimized"}))   # headless by default: no window to keep away
        self.assertTrue(window.background({"browser_window_mode": "minimized", "browser_headless": False}))
        self.assertFalse(window.background({"browser_window_mode": "normal", "browser_headless": False}))

    def test_launch_args_and_keep_alive(self):
        self.assertEqual(window.launch_args({}), [])
        self.assertEqual(window.launch_args({"browser_window_size": [1440, 900]}), ["--window-size=1440,900"])
        self.assertEqual(window.launch_args({"browser_window_size": [10, 10]}), [])
        self.assertFalse(window.keep_alive({}))
        self.assertTrue(window.keep_alive({"browser_keep_alive": True}))

    def test_focus_helpers_tolerate_no_process(self):
        self.assertFalse(window.give_focus_back(None))
        self.assertFalse(window.bring_forward(None))
        self.assertFalse(window.give_focus_back(2 ** 30))   # no such pid: nothing to do, no exception


class ServiceSideTest(unittest.IsolatedAsyncioTestCase):
    """The window functions local clients reach through the broker, on a headless browser."""

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="scoperail-window-ws-")
        cls.ws = policy.workspace_add(cls.root, "w", ["sandboxed", "trusted-host"], network="public", days=None, notes="test")["id"]

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b"<title>t</title>ok")

            def log_message(self, *a):
                pass
        cls.web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.web.server_address[1]}/"

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()

    async def asyncSetUp(self):
        self.saved = {k: browser.CFG.get(k) for k in ("browser_window_mode", "browser_window_size", "browser_keep_alive", "browser_headless")}
        browser.CFG["browser_headless"] = True

    async def asyncTearDown(self):
        browser.CFG.update(self.saved)
        browser.CFG["browser_keep_alive"] = False
        await browser.close()

    async def test_state_does_not_start_the_browser(self):
        await browser.close()
        st = await browser.window_state()
        self.assertFalse(st["running"])
        self.assertIsNone(browser._ctx)
        self.assertEqual(st["mode"], window.mode(browser.CFG))

    async def test_settings_validate_and_follow(self):
        with self.assertRaises(BridgeError):
            await browser.window_settings(mode="offscreen")
        with self.assertRaises(BridgeError):
            await browser.window_settings(size=[100, 100])
        st = await browser.window_settings(mode="minimized", size=[1440, 900], keep_alive=True)
        self.assertEqual((st["mode"], st["size"], st["keep_alive"]), ("minimized", [1440, 900], True))
        st = await browser.window_settings(mode="normal", size=[], keep_alive=False)
        self.assertEqual((st["mode"], st["size"], st["keep_alive"]), ("normal", None, False))

    async def test_keep_alive_keeps_the_browser_between_sessions(self):
        browser.CFG["browser_keep_alive"] = True
        opened = await browser.open_page(self.ws, self.url)
        out = await browser.close()
        self.assertIn(opened["page_id"], out["closed"])
        self.assertTrue(out.get("kept_alive"))
        self.assertIsNotNone(browser._ctx)
        browser.CFG["browser_keep_alive"] = False
        opened = await browser.open_page(self.ws, self.url)
        out = await browser.close()
        self.assertTrue(out.get("browser_stopped"))
        self.assertIsNone(browser._ctx)

    async def test_window_state_lists_the_callers_tabs(self):
        opened = await browser.open_page(self.ws, self.url)
        st = await browser.window_state()
        self.assertTrue(st["running"])
        self.assertEqual([p["page_id"] for p in st["own_pages"]], [opened["page_id"]])
        with self.assertRaises(BridgeError):   # no window to show in a headless browser
            await browser.window_show(opened["page_id"])
        st = await browser.window_hide()          # nothing to minimise: harmless
        self.assertTrue(st["running"])

    async def test_background_tab_is_the_new_one(self):
        await browser.open_page(self.ws, self.url)    # starts the browser
        try:
            page = await window.new_background_page(browser._ctx)
        except Exception as e:   # some headless builds refuse background targets; open_page then falls back
            self.skipTest(f"background targets unsupported here: {e}")
        self.assertIn(page, browser._ctx.pages)
        await page.goto("data:text/html,<title>bg</title>")
        self.assertEqual(await page.title(), "bg")
        await page.close()


if __name__ == "__main__":
    unittest.main()
