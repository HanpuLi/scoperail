"""Hand-like input (humanize.py), undoable tab sizes (viewport.py) and the takeover page going back to a real window."""
from __future__ import annotations

import math
import os
import tempfile
import unittest

os.environ.setdefault("SCOPERAIL_STATE_DIR", tempfile.mkdtemp(prefix="scoperail-humanize-test-"))

from playwright.async_api import async_playwright  # noqa: E402

from bridge import browser, humanize, takeover, viewport  # noqa: E402

PAGE = """<!doctype html><meta charset=utf-8>
<button id=b style="position:absolute;left:300px;top:400px;width:120px;height:40px">b</button>
<input id=i style="position:absolute;left:300px;top:200px;width:200px;height:30px" value="old">
<div id=ce contenteditable style="position:absolute;left:300px;top:100px;width:200px;height:30px"></div>
<button id=covered style="position:absolute;left:600px;top:400px;width:80px;height:40px">c</button>
<div style="position:absolute;left:590px;top:390px;width:120px;height:70px;background:#eee"></div>
<script>
window.ev = [];
for (const t of ['mousemove', 'mousedown', 'mouseup', 'click', 'dblclick', 'keydown', 'wheel'])
  document.addEventListener(t, e => ev.push({t, x: e.clientX, y: e.clientY, ts: performance.now(), trusted: e.isTrusted, d: e.detail}), true);
</script>"""
SIZE = "() => [innerWidth, innerHeight]"


class PureTest(unittest.TestCase):
    def test_click_point_stays_inside_the_middle_of_the_box(self):
        box = {"x": 100, "y": 50, "width": 200, "height": 40}
        for _ in range(500):
            x, y = humanize.click_point(box)
            self.assertTrue(130 <= x <= 270 and 56 <= y <= 84, (x, y))

    def test_path_ends_exactly_on_target_and_bows(self):
        pts = humanize.path((0, 0), (600, 300))
        self.assertEqual(pts[-1], (600, 300))
        self.assertGreaterEqual(len(pts), 8)
        off = max(abs(-300 * x + 600 * y) / math.hypot(600, 300) for x, y in pts)   # distance from the straight line
        self.assertLess(off, 160)
        self.assertEqual(humanize.path((5, 5), (5.5, 5)), [(5.5, 5)])

    def test_wheel_steps_add_up(self):
        for dx, dy in ((0, 950), (0, -333), (120, 0), (0, 40)):
            steps = humanize.wheel_steps(dx, dy)
            self.assertAlmostEqual(sum(s[0] for s in steps), dx)
            self.assertAlmostEqual(sum(s[1] for s in steps), dy)
            self.assertLessEqual(max(abs(s[1]) for s in steps), 140)

    def test_key_gap_range(self):
        gaps = [humanize.key_gap() for _ in range(2000)]
        self.assertTrue(all(0.045 <= g <= 0.5 for g in gaps))


class BrowserTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.pw = await async_playwright().start()
        self.browser = await self.pw.chromium.launch()
        self.page = await self.browser.new_page(no_viewport=True)
        await self.page.set_content(PAGE)
        self.state = {}

    async def asyncTearDown(self):
        await self.browser.close()
        await self.pw.stop()

    async def test_click_moves_along_a_path_and_holds_the_button(self):
        ok = await humanize.click(self.page, self.state, self.page.locator("#b"), 5000)
        self.assertTrue(ok)
        ev = await self.page.evaluate("ev")
        moves = [e for e in ev if e["t"] == "mousemove"]
        down = next(e for e in ev if e["t"] == "mousedown")
        up = next(e for e in ev if e["t"] == "mouseup")
        self.assertGreaterEqual(len(moves), 8)
        self.assertGreaterEqual(up["ts"] - down["ts"], 40)
        self.assertTrue(all(e["trusted"] for e in ev))
        self.assertTrue(any(e["t"] == "click" for e in ev))
        self.assertTrue(318 <= down["x"] <= 402 and 406 <= down["y"] <= 434, down)

    async def test_click_lands_off_centre(self):
        points = set()
        for _ in range(6):
            await humanize.click(self.page, self.state, self.page.locator("#b"), 5000)
        for e in await self.page.evaluate("ev"):
            if e["t"] == "mousedown":
                points.add((e["x"], e["y"]))
        self.assertGreater(len(points), 1)
        self.assertNotEqual(points, {(360, 420)})

    async def test_double_click(self):
        self.assertTrue(await humanize.click(self.page, self.state, self.page.locator("#b"), 5000, count=2))
        self.assertTrue(any(e["t"] == "dblclick" for e in await self.page.evaluate("ev")))

    async def test_covered_element_is_left_to_playwright(self):
        self.assertIsNone(await humanize.target(self.page.locator("#covered"), 5000))
        self.assertFalse(await humanize.click(self.page, self.state, self.page.locator("#covered"), 5000))

    async def test_type_replaces_value_key_by_key(self):
        self.assertTrue(await humanize.type_text(self.page, self.state, self.page.locator("#i"), "héllo 你好", 5000))
        self.assertEqual(await self.page.locator("#i").input_value(), "héllo 你好")
        keys = [e for e in await self.page.evaluate("ev") if e["t"] == "keydown"]
        self.assertGreaterEqual(len(keys), 6)

    async def test_long_or_rich_text_is_not_hand_typed(self):
        self.assertFalse(await humanize.type_text(self.page, self.state, self.page.locator("#i"), "x" * 200, 5000))
        self.assertFalse(await humanize.type_text(self.page, self.state, self.page.locator("#i"), "a\nb", 5000))
        self.assertFalse(await humanize.type_text(self.page, self.state, self.page.locator("#ce"), "hi", 5000))

    async def test_wheel_in_notches(self):
        await self.page.set_content(PAGE + "<div style='height:5000px'></div>")
        await humanize.wheel(self.page, self.state, 0, 600)
        await self.page.wait_for_timeout(300)
        wheels = [e for e in await self.page.evaluate("ev") if e["t"] == "wheel"]
        self.assertGreaterEqual(len(wheels), 5)
        self.assertGreater(await self.page.evaluate("scrollY"), 0)

    async def test_act_uses_the_hand_and_falls_back(self):
        browser._pages["page_t1"] = {"page": self.page, "workspace_id": "ws_t", "owner": None, "human": {}}
        try:
            await browser.act("page_t1", "click", "#b")
            self.assertGreaterEqual(len([e for e in await self.page.evaluate("ev") if e["t"] == "mousemove"]), 8)
            await browser.act("page_t1", "type", "#ce", text="rich")          # contenteditable: Playwright's fill()
            self.assertEqual(await self.page.locator("#ce").inner_text(), "rich")
            with self.assertRaises(Exception) as cm:
                await browser.act("page_t1", "click", "#missing", timeout_ms=500)
            self.assertEqual(type(cm.exception).__name__, "TimeoutError")
        finally:
            browser._pages.pop("page_t1", None)


    async def test_own_network_pages_get_plain_playwright_input(self):
        await self.page.route("http://127.0.0.1:9/**", lambda r: r.fulfill(body=PAGE, content_type="text/html"))
        await self.page.goto("http://127.0.0.1:9/dash")
        browser._pages["page_t2"] = {"page": self.page, "workspace_id": "ws_t", "owner": None, "human": {}}
        try:
            await browser.act("page_t2", "click", "#b")
            ev = await self.page.evaluate("ev")
            self.assertTrue(any(e["t"] == "click" for e in ev))
            self.assertLessEqual(len([e for e in ev if e["t"] == "mousemove"]), 2)
        finally:
            browser._pages.pop("page_t2", None)

    def test_own_network_hosts(self):
        for url in ("http://127.0.0.1:8787/", "http://localhost:3000", "https://node.example-tailnet.ts.net/x",
                    "http://192.168.1.1/WLANStationStatus", "http://100.64.0.7:8787", "http://[::1]:8080/", "http://nas.local/"):
            self.assertTrue(browser._own_network(url), url)
        for url in ("https://www.taobao.com/", "https://8.8.8.8/", "about:blank", "https://chatgpt.com/"):
            self.assertFalse(browser._own_network(url), url)


class ViewportTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.pw = await async_playwright().start()
        self.browser = await self.pw.chromium.launch()

    async def asyncTearDown(self):
        await self.browser.close()
        await self.pw.stop()

    async def test_real_window_tab_can_be_resized_and_given_back(self):
        page = await self.browser.new_page(no_viewport=True)
        await page.set_content("<p>x</p>")
        real = await page.evaluate(SIZE)
        self.assertIsNone(viewport.size(page))
        await viewport.set_size(page, 390, 844)
        self.assertEqual(await page.evaluate(SIZE), [390, 844])
        self.assertEqual(viewport.size(page), {"width": 390, "height": 844})
        await page.set_content("<p>y</p>")
        self.assertEqual(await page.evaluate(SIZE), [390, 844])
        self.assertTrue(await viewport.clear(page))
        self.assertEqual(await page.evaluate(SIZE), real)
        self.assertIsNone(viewport.size(page))

    async def test_playwright_emulated_tab_keeps_playwright_emulation(self):
        page = await self.browser.new_page(viewport={"width": 1000, "height": 700})
        await viewport.set_size(page, 500, 600)
        self.assertEqual(page.viewport_size, {"width": 500, "height": 600})
        self.assertFalse(await viewport.clear(page))
        await viewport.restore(page, {"width": 1000, "height": 700})
        self.assertEqual(await page.evaluate(SIZE), [1000, 700])


class TakeoverRealWindowTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.pw = await async_playwright().start()
        self.browser = await self.pw.chromium.launch()
        takeover.CFG["takeover_public_url"] = "https://phone.example.test:8446"
        takeover.SERVING["on"] = True
        takeover._sessions.clear()

    async def asyncTearDown(self):
        await self.browser.close()
        await self.pw.stop()

    async def test_takeover_gives_the_real_window_back(self):
        page = await self.browser.new_page(no_viewport=True)
        await page.set_content("<p>login</p>")
        real = await page.evaluate(SIZE)
        out = await takeover.start("page_rw", {"page": page}, 120, True)
        s = takeover._sessions[out["url"].rsplit("/", 1)[-1]]
        self.assertEqual((await page.evaluate(SIZE))[0], takeover.MOBILE_VIEWPORT["width"])
        await takeover._end(s, "done")
        self.assertEqual(await page.evaluate(SIZE), real)

    async def test_desktop_takeover_maps_taps_to_the_real_window(self):
        page = await self.browser.new_page(no_viewport=True)
        await page.set_content("<p>x</p>")
        real = await page.evaluate(SIZE)
        out = await takeover.start("page_rw2", {"page": page}, 120, False)
        s = takeover._sessions[out["url"].rsplit("/", 1)[-1]]
        self.assertEqual(takeover._vp(s, page), {"width": real[0], "height": real[1]})
        await takeover._end(s, "done")


if __name__ == "__main__":
    unittest.main()
