"""The phone takeover page: the user's taps and typing reach the tab, the caller never sees them, and the link dies when it should."""
from __future__ import annotations

import asyncio
import os
import tempfile
import time
import unittest

os.environ.setdefault("SCOPERAIL_STATE_DIR", tempfile.mkdtemp(prefix="scoperail-takeover-test-"))

import httpx  # noqa: E402
from playwright.async_api import async_playwright  # noqa: E402

from bridge import takeover  # noqa: E402
from bridge.policy import BridgeError  # noqa: E402

LOGIN = """<!doctype html><meta charset=utf-8>
<form onsubmit="event.preventDefault();document.body.dataset.who=document.getElementById('u').value;document.body.dataset.pw=document.getElementById('p').value.length">
<input id=u style="position:absolute;left:20px;top:40px;width:300px;height:40px">
<input id=p type=password style="position:absolute;left:20px;top:120px;width:300px;height:40px">
<button style="position:absolute;left:20px;top:200px">go</button></form>"""
SECRET = "hunter2-秘密"


class TakeoverTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.pw = await async_playwright().start()
        self.browser = await self.pw.chromium.launch()
        self.page = await self.browser.new_page(viewport={"width": 1280, "height": 900})
        await self.page.set_content(LOGIN)
        takeover.CFG["takeover_public_url"] = "https://phone.example.test:8446"
        takeover.SERVING["on"] = True
        takeover._sessions.clear()
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=takeover.build_app()), base_url="http://t")

    async def asyncTearDown(self):
        await self.http.aclose()
        await self.browser.close()
        await self.pw.stop()

    async def _start(self, **kw) -> str:
        out = await takeover.start("page_x", {"page": self.page}, **kw)
        self.assertTrue(out["url"].startswith("https://phone.example.test:8446/t/"))
        return out["url"].rsplit("/t/", 1)[1]

    async def _tap(self, tok: str, selector: str):
        box = await self.page.locator(selector).bounding_box()
        vp = self.page.viewport_size
        r = await self.http.post(f"/t/{tok}/input", json={"kind": "tap", "x": (box["x"] + 5) / vp["width"], "y": (box["y"] + 5) / vp["height"]})
        self.assertEqual(r.status_code, 200, r.text)

    async def test_user_signs_in_and_caller_sees_only_state(self):
        tok = await self._start()
        self.assertEqual(self.page.viewport_size, {"width": 412, "height": takeover.MIN_VIEW_H})
        r = await self.http.get(f"/t/{tok}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Sign-in handoff", r.text)
        self.assertEqual(r.headers["referrer-policy"], "no-referrer")
        r = await self.http.get(f"/t/{tok}/frame")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["content-type"], "image/jpeg")
        self.assertEqual(r.headers["x-viewport"], f"412x{takeover.MIN_VIEW_H}")
        r = await self.http.get(f"/t/{tok}/frame?fmt=png")
        self.assertEqual(r.headers["content-type"], "image/png")

        await self._tap(tok, "#u")
        r = await self.http.post(f"/t/{tok}/input", json={"kind": "text", "text": "alex"})
        self.assertEqual(r.status_code, 200)
        await self._tap(tok, "#p")
        await self.http.post(f"/t/{tok}/input", json={"kind": "text", "text": SECRET})
        await self.http.post(f"/t/{tok}/input", json={"kind": "key", "key": "Enter"})
        self.assertEqual(await self.page.evaluate("document.body.dataset.who"), "alex")
        self.assertEqual(await self.page.evaluate("document.body.dataset.pw"), str(len(SECRET)))

        st = await takeover.status("page_x")
        self.assertEqual(st["state"], "active")
        self.assertEqual(st["inputs"], 5)
        self.assertNotIn(SECRET, repr(st))
        self.assertNotIn(SECRET, repr(takeover._sessions))

        r = await self.http.post(f"/t/{tok}/done")
        self.assertEqual(r.status_code, 200)
        self.assertEqual((await takeover.status("page_x"))["state"], "done")
        self.assertEqual(self.page.viewport_size, {"width": 1280, "height": 900})
        for path in (f"/t/{tok}", f"/t/{tok}/frame"):
            self.assertEqual((await self.http.get(path)).status_code, 410)
        self.assertEqual((await self.http.post(f"/t/{tok}/input", json={"kind": "key", "key": "Enter"})).status_code, 410)

    async def test_fit_and_drag_replay_the_path(self):
        await self.page.set_content("""<!doctype html><body style="margin:0"><div id=k style="position:absolute;left:10px;top:100px;width:40px;height:40px;background:#08f"></div>
        <script>window.moves=[];let down=false;
        k.onmousedown=()=>down=true;document.onmousemove=e=>{if(down)moves.push([e.clientX,e.clientY,Math.round(performance.now())])};
        document.onmouseup=e=>{down=false;window.endX=e.clientX}</script>""")
        tok = await self._start()
        r = await self.http.post(f"/t/{tok}/input", json={"kind": "fit", "w": 390, "h": 600})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.page.viewport_size, {"width": 390, "height": takeover.MIN_VIEW_H})   # tall enough for a centred CAPTCHA
        y = 120 / takeover.MIN_VIEW_H
        path = [[30 / 390, y, 0], [80 / 390, y, 120], [150 / 390, y + 0.01, 260], [260 / 390, y, 420]]
        r = await self.http.post(f"/t/{tok}/input", json={"kind": "drag", "path": path})
        self.assertEqual(r.status_code, 200, r.text)
        moves = await self.page.evaluate("window.moves")
        self.assertGreaterEqual(len(moves), 3)
        self.assertEqual(await self.page.evaluate("window.endX"), 260)
        self.assertGreaterEqual(moves[-1][2] - moves[0][2], 250)   # the phone's timing is kept, not one instant jump
        st = await takeover.status("page_x")
        self.assertEqual(st["inputs"], 1)                            # fit is layout, not user input
        for bad in ([[0.1, 0.1, 0]], [[0.1, 0.1, 0], [0.2, 0.1, 9000]], [[0.1, 0.1, 50], [0.2, 0.1, 10]], [[0.1, 1.5, 0], [0.2, 0.1, 10]]):
            self.assertEqual((await self.http.post(f"/t/{tok}/input", json={"kind": "drag", "path": bad})).status_code, 400)
        await self.http.post(f"/t/{tok}/done")
        self.assertEqual(self.page.viewport_size, {"width": 1280, "height": 900})

    async def test_live_drag_slider_with_its_own_ratio(self):
        # A slider whose puzzle piece moves 0.7x the handle: the user has to watch the piece, so moves must land live and in order.
        await self.page.set_content("""<!doctype html><body style="margin:0">
        <div id=piece style="position:absolute;left:0;top:20px;width:30px;height:30px;background:#f80"></div>
        <div id=h style="position:absolute;left:0;top:200px;width:40px;height:40px;background:#08f"></div>
        <script>let x0=null;window.log=[];h.onmousedown=e=>{x0=e.clientX;log.push('down')};
        document.onmousemove=e=>{if(x0!==null){const d=e.clientX-x0;h.style.left=d+'px';piece.style.left=(0.7*d)+'px';log.push('move')}};
        document.onmouseup=e=>{if(x0!==null){log.push('up');window.final=parseFloat(piece.style.left);x0=null}}</script>""")
        tok = await self._start()
        await self.http.post(f"/t/{tok}/input", json={"kind": "fit", "w": 400, "h": 600})
        pt = lambda x, y: {"x": x / 400, "y": y / takeover.MIN_VIEW_H}
        self.assertEqual((await self.http.post(f"/t/{tok}/input", json={"kind": "down", **pt(20, 220)})).status_code, 200)
        for x in (60, 120, 200, 180):   # overshoots, then corrects after seeing the piece
            self.assertEqual((await self.http.post(f"/t/{tok}/input", json={"kind": "move", **pt(x, 222)})).status_code, 200)
            self.assertTrue(takeover._sessions[tok]["mouse_down"])
            piece = await self.page.evaluate("parseFloat(piece.style.left)")
            self.assertAlmostEqual(piece, 0.7 * (x - 20), delta=1.5)   # what the next frame shows
        await self.http.post(f"/t/{tok}/input", json={"kind": "up", **pt(180, 222)})
        self.assertAlmostEqual(await self.page.evaluate("window.final"), 112, delta=1.5)
        log = await self.page.evaluate("window.log")
        self.assertEqual((log[0], log[-1]), ("down", "up"))
        self.assertFalse(takeover._sessions[tok]["mouse_down"])
        self.assertEqual((await takeover.status("page_x"))["inputs"], 2)   # down + up; moves are not counted

    async def test_stream_replays_phone_timing_not_network_bursts(self):
        await self.page.set_content("""<!doctype html><body style="margin:0;height:600px">
        <script>window.ev=[];document.onmousedown=e=>ev.push(['d',e.clientX,performance.now()]);
        document.onmousemove=e=>ev.push(['m',e.clientX,performance.now()]);document.onmouseup=e=>ev.push(['u',e.clientX,performance.now()])</script>""")
        tok = await self._start()
        await self.http.post(f"/t/{tok}/input", json={"kind": "fit", "w": 400, "h": 600})
        samples = [{"k": "down", "x": 0.1, "y": 0.5, "t": 0}] + \
                  [{"k": "m", "x": 0.1 + 0.002 * i, "y": 0.5, "t": 16 * i} for i in range(1, 26)] + \
                  [{"k": "up", "x": 0.15, "y": 0.5, "t": 420}]
        for chunk in (samples[:9], samples[9:18], samples[18:]):   # three bursts, back to back, like a phone on a slow link
            r = await self.http.post(f"/t/{tok}/input", json={"kind": "stream", "events": chunk})
            self.assertEqual(r.status_code, 200, r.text)
        for _ in range(100):
            ev = await self.page.evaluate("window.ev")
            if ev and ev[-1][0] == "u":
                break
            await asyncio.sleep(0.05)
        self.assertEqual([e[0] for e in ev if e[0] != "m"], ["d", "u"])   # the pointer travels to the start first, as a hand does
        moves = [e for e in ev if e[0] == "m" and e[2] > ev[[x[0] for x in ev].index("d")][2]]
        self.assertGreaterEqual(len(moves), 25)
        self.assertGreater(moves[-1][2] - moves[0][2], 300)            # spread over the ~400 ms, not fired at once
        gaps = [b[2] - a[2] for a, b in zip(moves, moves[1:])]
        self.assertLess(sum(g < 4 for g in gaps), len(gaps) // 4)      # no bursts of back-to-back moves
        self.assertEqual(ev[-1][1], 60)
        self.assertEqual((await takeover.status("page_x"))["inputs"], 2)
        for bad in ([{"k": "m", "x": 0.1, "y": 0.1, "t": 50}, {"k": "m", "x": 0.1, "y": 0.1, "t": 10}],
                    [{"k": "m", "x": 1.2, "y": 0.1, "t": 0}], [{"k": "click", "x": 0.1, "y": 0.1, "t": 0}], []):
            self.assertEqual((await self.http.post(f"/t/{tok}/input", json={"kind": "stream", "events": bad})).status_code, 400)

    async def test_phone_page_fine_drag_on_desktop_width_slider(self):
        """The real phone page in a browser: drag mode, a desktop-only slider page, one finger point = one page px."""
        import socket
        import uvicorn
        sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
        server = uvicorn.Server(uvicorn.Config(takeover.build_app(), host="127.0.0.1", port=port, log_level="warning"))
        serving = asyncio.create_task(server.serve())
        try:
            for _ in range(100):
                if server.started:
                    break
                await asyncio.sleep(0.05)
            await self.page.set_content("""<!doctype html><body style="margin:0;min-width:1190px;height:900px">
            <div id=k style="position:absolute;left:100px;top:300px;width:40px;height:40px;background:#08f"></div>
            <script>let x0=null;window.done=null;k.onmousedown=e=>{x0=e.clientX};
            document.onmousemove=e=>{if(x0!==null)k.style.left=(100+e.clientX-x0)+'px'};
            document.onmouseup=e=>{if(x0!==null){window.done=e.clientX-x0;x0=null}}</script>""")
            tok = await self._start()
            phone = await self.browser.new_page(viewport={"width": 390, "height": 700})
            await phone.goto(f"http://127.0.0.1:{port}/t/{tok}")
            for _ in range(100):
                if (self.page.viewport_size or {}).get("width") == 1190 and await phone.evaluate("document.getElementById('screen').naturalWidth") == 1190:
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(self.page.viewport_size["width"], 1190)
            await phone.click("#mode")
            r = await phone.evaluate("(()=>{const b=document.getElementById('screen').getBoundingClientRect();return [b.left,b.top,b.width]})()")
            scale = r[2] / 1190
            sx, sy = r[0] + 120 * scale, r[1] + 320 * scale
            await phone.mouse.move(sx, sy)
            await phone.mouse.down()
            for i in range(1, 31):
                await phone.mouse.move(sx + 5 * i, sy + (i % 3) - 1)
                await asyncio.sleep(0.02)
            await phone.mouse.up()
            for _ in range(100):
                if await self.page.evaluate("window.done") is not None:
                    break
                await asyncio.sleep(0.05)
            self.assertAlmostEqual(await self.page.evaluate("window.done"), 150, delta=3)   # 150 finger px -> 150 page px, not 150/0.33
            self.assertIn("Fine drag", await phone.inner_text("#msg"))
        finally:
            server.should_exit = True
            await serving

    async def test_held_mouse_is_released_when_session_ends(self):
        await self.page.set_content("<body><script>window.ups=0;document.onmouseup=()=>ups++</script></body>")
        tok = await self._start()
        await self.http.post(f"/t/{tok}/input", json={"kind": "down", "x": 0.5, "y": 0.5})
        await self.http.post(f"/t/{tok}/done")
        self.assertEqual(await self.page.evaluate("window.ups"), 1)

    async def test_follows_popup_and_returns(self):
        await self.page.set_content("<a id=w href='about:blank' target=_blank>wechat</a>")
        tok = await self._start()
        async with self.page.expect_popup() as info:
            await self.page.click("#w")
        popup = await info.value
        await popup.set_content("<title>wx</title><div id=qr style='width:200px;height:200px;background:#000'></div>")
        for _ in range(50):
            if takeover._page(takeover._sessions[tok]) is popup:
                break
            await asyncio.sleep(0.05)
        r = await self.http.get(f"/t/{tok}/frame")
        self.assertEqual(r.headers["x-popup"], "1")
        st = await takeover.status("page_x")
        self.assertTrue(st["in_popup"])
        self.assertEqual(st["page_title"], "wx")
        await popup.close()
        r = await self.http.get(f"/t/{tok}/frame")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["x-popup"], "0")
        self.assertEqual((await takeover.status("page_x"))["state"], "active")

    async def test_centred_captcha_taller_than_phone_fits_whole(self):
        await self.page.set_content("""<body style="margin:0"><div id=cap style="position:fixed;left:50%;top:50%;width:340px;height:620px;
        transform:translate(-50%,-50%);background:#0a0"></div></body>""")
        tok = await self._start()
        await self.http.post(f"/t/{tok}/input", json={"kind": "fit", "w": 390, "h": 520})
        box = await self.page.locator("#cap").bounding_box()
        vp = self.page.viewport_size
        self.assertGreaterEqual(box["y"], 0)
        self.assertLessEqual(box["y"] + box["height"], vp["height"])   # the whole popup is in the screenshot the user scrolls

    async def test_desktop_only_page_gets_desktop_width(self):
        await self.page.set_content("<body style='margin:0'><div style='width:1190px;height:50px'>passport</div></body>")
        tok = await self._start()
        await self.http.post(f"/t/{tok}/input", json={"kind": "fit", "w": 390, "h": 650})
        vp = self.page.viewport_size
        self.assertEqual(vp["width"], 1190)
        self.assertEqual(vp["height"], int(1190 * 650 / 390))
        r = await self.http.get(f"/t/{tok}/frame")
        self.assertEqual(r.headers["x-wide"], "1")
        await self.http.post(f"/t/{tok}/done")
        self.assertEqual(self.page.viewport_size, {"width": 1280, "height": 900})

    async def test_page_language(self):
        tok = await self._start()
        try:
            for lang, title, gone in (("en", "Sign-in handoff", "has ended or expired"), ("zh", "登录接管", "已经结束或失效")):
                takeover.CFG["takeover_language"] = lang
                r = await self.http.get(f"/t/{tok}")
                self.assertIn(f"<title>{title}</title>", r.text)
                self.assertIn(f"<html lang={lang}>", r.text)
                self.assertNotIn("__T_", r.text)
                self.assertNotIn("__L_JSON__", r.text)
                self.assertEqual(r.text.count("</script>"), 1)   # the injected strings cannot close the script tag
                self.assertIn(gone, (await self.http.get("/t/" + "x" * 32)).text)
        finally:
            takeover.CFG.pop("takeover_language", None)

    async def test_link_with_chat_junk_glued_on_still_opens(self):
        tok = await self._start()
        for junk in ("**", "%EF%BC%8815%20%E5%88%86", ")", "%E3%80%82"):
            self.assertEqual((await self.http.get(f"/t/{tok}{junk}")).status_code, 200, junk)
            self.assertEqual((await self.http.get(f"/t/{tok}{junk}/frame")).status_code, 200, junk)
        self.assertEqual((await self.http.get(f"/t/{tok[:-1]}")).status_code, 410)
        st = await takeover.status("page_x")
        self.assertEqual((st["phone_views"], st["phone_frames"]), (4, 4))
        self.assertGreaterEqual(st["dead_link_hits"], 1)

    async def test_bad_tokens_inputs_and_expiry(self):
        self.assertEqual((await self.http.get("/t/nope/frame")).status_code, 410)
        tok = await self._start(mobile=False)
        self.assertEqual(self.page.viewport_size, {"width": 1280, "height": 900})
        for bad in ({"kind": "key", "key": "Meta+Q"}, {"kind": "tap", "x": 2, "y": 0}, {"kind": "eval", "js": "1"}):
            self.assertEqual((await self.http.post(f"/t/{tok}/input", json=bad)).status_code, 400)
        r = await self.http.post(f"/t/{tok}/input", content=b"kind=key", headers={"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status_code, 415)
        takeover._sessions[tok]["expires"] = time.time() - 1
        self.assertEqual((await self.http.get(f"/t/{tok}/frame")).status_code, 410)
        self.assertEqual((await takeover.status("page_x"))["state"], "expired")

    async def test_new_link_replaces_old_and_closed_tab_ends_it(self):
        first = await self._start()
        second = await self._start()
        self.assertEqual((await self.http.get(f"/t/{first}/frame")).status_code, 410)
        self.assertEqual(takeover._sessions[first]["state"], "replaced")
        self.assertEqual(self.page.viewport_size, {"width": 412, "height": takeover.MIN_VIEW_H})
        await self.page.close()
        self.assertEqual((await self.http.get(f"/t/{second}/frame")).status_code, 410)
        self.assertEqual(takeover._sessions[second]["state"], "closed")

    async def test_cdp_tab_restore_clears_emulation(self):
        # Tabs of the user's own browser had no emulated size; ending must drop ours, not leave the tab phone-sized.
        await takeover._restore(self.page, None)
        self.assertGreater(await self.page.evaluate("innerWidth"), 0)

    async def test_refuses_outside_the_service(self):
        takeover.SERVING["on"] = False
        with self.assertRaises(BridgeError):
            await takeover.start("page_x", {"page": self.page})


if __name__ == "__main__":
    unittest.main()
