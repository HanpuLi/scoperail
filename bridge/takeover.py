"""Hand one browser tab to the user so they sign in or pass a human check themselves, from their phone.

The caller (an MCP client such as Claude Code or ChatGPT) gets a one-time link. The user opens it on a device in their
tailnet, sees the live tab as an image, taps and types into it, drags live (slider puzzles whose piece moves at a
different rate than the handle: they watch the piece and correct as they go), solves a reCAPTCHA / hCaptcha /
Turnstile, or saves a login QR code and scans it from their photo album. Popups and new tabs the page opens (WeChat
login, OAuth windows) are followed and dropped again when they close. A page that does not fit a phone is shown at
desktop width to pinch-zoom.

The page is in English; config "takeover_language": "zh" switches it to Chinese.

Taps, keys and text go from the phone to the page through Playwright: they never pass through a tool call, the audit log
or a model. The caller only learns the session state, the page URL and title, and how many inputs arrived.

Runs inside the launchd service (it owns the browser), on 127.0.0.1:<takeover_port>. Publish it tailnet-only with
`tailscale serve --bg --https=<port> http://127.0.0.1:<takeover_port>`, never with Funnel. The token is the only
credential: 192 random bits, held in memory, one live session per tab, ended by the page's done button, by expiry or by closing the tab.
"""
from __future__ import annotations

import asyncio
import html
import json
import math
import re
import secrets
import subprocess
import time
import urllib.parse

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from . import viewport
from .config import load_config
from .policy import BridgeError

CFG = load_config()
PORT = int(CFG.get("takeover_port", 8809))
DEFAULT_TTL = 900
MAX_TTL = 3600
MOBILE_VIEWPORT = {"width": 412, "height": 860}
MAX_WIDE = 1440
MIN_VIEW_H = 1000   # taller than a phone screen: a centred CAPTCHA popup must fit whole; the user scrolls the image locally
FRAME_MIN_INTERVAL = 0.3
FRAME_FAST_INTERVAL = 0.08       # while a finger is down, and just after
MAX_TEXT = 2000
MAX_DRAG_POINTS = 400
MAX_DRAG_MS = 8000
PLAYBACK_DELAY = 0.15          # jitter buffer: finger samples are replayed this much later, at their own spacing
MAX_STREAM_EVENTS = 300
MAX_HOLD_SECONDS = 20            # a "down" with no "up" (the phone's connection dropped) is released after this
KEYS = frozenset({"Enter", "Backspace", "Tab", "Escape", "Delete", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Space"})

_sessions: dict[str, dict] = {}     # token -> session
_TOKEN = re.compile(r"[A-Za-z0-9_-]{32}")   # secrets.token_urlsafe(24)
MISSES = {"count": 0, "last": 0.0}   # requests whose link matched no live session (diagnostics, nothing about the requester)
SERVING = {"on": False}             # set by serve(); a stdio bridge has no takeover server of its own


def public_base() -> str:
    url = CFG.get("takeover_public_url")
    if url:
        return str(url).rstrip("/")
    for exe in ("/Applications/Tailscale.app/Contents/MacOS/Tailscale", "tailscale"):
        try:
            out = subprocess.run([exe, "status", "--json"], capture_output=True, text=True, timeout=5).stdout
            dns = json.loads(out)["Self"]["DNSName"].rstrip(".")
            return f"https://{dns}:{int(CFG.get('takeover_tailnet_port', 8446))}"
        except Exception:
            continue
    raise BridgeError("missing_dependency", "set takeover_public_url in config.json (tailnet-only https URL of the takeover port)")


# ---------- session bookkeeping ----------

def _page(s: dict):
    """The tab the user is looking at: the newest popup still open, else the tab that was handed over."""
    stack = s["stack"]
    while len(stack) > 1 and stack[-1].is_closed():
        stack.pop()
        s["frame_ts"] = 0.0
    return stack[-1]


def _summary(s: dict) -> dict:
    page = _page(s)
    try:
        url = page.url
    except Exception:
        url = None
    return {"page_id": s["page_id"], "state": s["state"], "expires_at": int(s["expires"]),
            "seconds_left": max(0, int(s["expires"] - time.time())) if s["state"] == "active" else 0,
            "inputs": s["inputs"], "last_input_at": int(s["last_input"]) if s["last_input"] else None,
            "page_url": url, "in_popup": len(s["stack"]) > 1, "phone_views": s["views"], "phone_frames": s["frames"],
            "dead_link_hits": MISSES["count"]}


async def _restore(page, size) -> None:
    """Back to the size the tab had before the takeover: its real window when it had no emulated size (a tab of the
    user's own browser, or a managed tab under browser_real_viewport). viewport.py sets the phone shape on a CDP session
    of its own so that this works; clearing from a fresh session did not undo Playwright's emulation."""
    try:
        await viewport.restore(page, size)
    except Exception:
        pass


def _vp(s: dict, page) -> dict:
    """The tab's size in CSS pixels, for turning the phone's 0..1 coordinates into page coordinates."""
    return viewport.size(page) or s.get("real_vp") or MOBILE_VIEWPORT


async def _end(s: dict, state: str) -> None:
    if s["state"] != "active":
        return
    s["state"] = state
    s["ended"] = time.time()
    page = _page(s)
    if s["mouse_down"] and not page.is_closed():
        try:
            await page.mouse.up()
        except Exception:
            pass
    s["mouse_down"] = False
    if s["mobile"]:
        await _restore(s["stack"][0], s["restore"])


def _token(raw: str) -> str:
    """Chat apps glue the next characters onto a link (`**`, a full-width bracket). The token is the first 32 url-safe chars."""
    m = _TOKEN.match(urllib.parse.unquote(raw or ""))
    return m.group(0) if m else ""


async def _live(token: str) -> dict | None:
    s = _sessions.get(_token(token))
    if not s:
        MISSES.update(count=MISSES["count"] + 1, last=time.time())
        return None
    if s["state"] == "active":
        if s["stack"][0].is_closed():
            await _end(s, "closed")
        elif time.time() > s["expires"]:
            await _end(s, "expired")
        elif s["mouse_down"] and time.time() - s["down_ts"] > MAX_HOLD_SECONDS:
            s["mouse_down"] = False
            try:
                await _page(s).mouse.up()
            except Exception:
                pass
    return s if s["state"] == "active" else None


def _latest(page_id: str) -> dict | None:
    found = [s for s in _sessions.values() if s["page_id"] == page_id]
    return max(found, key=lambda s: s["created"]) if found else None


async def _fit(s: dict, page) -> None:
    """Phone-sized viewport; if the page will not fit that (a desktop-only login page), desktop width at the phone screen's shape."""
    if not s["mobile"] or page.is_closed():
        return
    w, h = s["phone"]
    try:
        await viewport.set_size(page, w, max(h, MIN_VIEW_H))
        sw = await page.evaluate("Math.max(document.documentElement.scrollWidth, document.body ? document.body.scrollWidth : 0)")
        if isinstance(sw, (int, float)) and sw > w + 16:
            nw = int(min(sw, MAX_WIDE))
            await viewport.set_size(page, nw, int(min(max(nw * h / w, MIN_VIEW_H), 3000)))
    except Exception:
        pass
    s["frame_ts"] = 0.0


def _watch(s: dict, page) -> None:
    def on_popup(popup):
        if s["state"] == "active":
            asyncio.ensure_future(_follow(s, popup))

    def on_load(*_):
        if s["state"] == "active" and _page(s) is page:
            asyncio.ensure_future(_fit(s, page))

    page.on("popup", on_popup)
    page.on("load", on_load)


async def _follow(s: dict, popup) -> None:
    s["stack"].append(popup)
    s["frame_ts"] = 0.0
    _watch(s, popup)
    try:
        await popup.wait_for_load_state("domcontentloaded", timeout=15000)
    except Exception:
        pass
    await _fit(s, popup)


async def _player(s: dict) -> None:
    """Replay drag samples on the phone's own clock. Network batches arrive in bursts; the page must not see them that way
    (slider CAPTCHAs score the timing of mousemove events), so every sample waits for its own moment: down + its t."""
    loop = asyncio.get_running_loop()
    base = None
    try:
        while s["state"] == "active":
            if not s["queue"]:
                s["queue_event"].clear()
                try:
                    await asyncio.wait_for(s["queue_event"].wait(), 5)
                except asyncio.TimeoutError:
                    if not s["mouse_down"]:
                        return
                    continue
                continue
            ev = s["queue"].pop(0)
            if ev["k"] == "down" or base is None:
                base = loop.time() + PLAYBACK_DELAY - ev["t"] / 1000
            target = base + ev["t"] / 1000
            now = loop.time()
            if target > now:
                await asyncio.sleep(target - now)
            elif now - target > 0.08:   # a network stall: shift the clock instead of firing the backlog at once
                base += now - target
            page = _page(s)
            vp = _vp(s, page)
            x, y = ev["x"] * vp["width"], ev["y"] * vp["height"]
            if ev["k"] == "down":
                await page.mouse.move(x, y)
                await page.mouse.down()
                s.update(mouse_down=True, down_ts=time.time())
            elif ev["k"] == "m":
                if s["mouse_down"]:
                    await page.mouse.move(x, y)
                    s["down_ts"] = time.time()
            else:
                if s["mouse_down"]:
                    await page.mouse.move(x, y)
                    await page.mouse.up()
                s["mouse_down"] = False
                base = None
            s["fast_until"] = time.time() + 1.5
    except Exception:
        if s["mouse_down"]:
            try:
                await _page(s).mouse.up()
            except Exception:
                pass
            s["mouse_down"] = False
    finally:
        s["player"] = None


def _stream_events(raw) -> list[dict]:
    if not isinstance(raw, list) or not (1 <= len(raw) <= MAX_STREAM_EVENTS):
        raise ValueError
    out, last = [], -1.0
    for e in raw:
        k, x, y, t = e["k"], float(e["x"]), float(e["y"]), float(e["t"])
        if k not in ("down", "m", "up") or not (0 <= x <= 1 and 0 <= y <= 1) or not (0 <= t <= 60000) or t < last:
            raise ValueError
        out.append({"k": k, "x": x, "y": y, "t": t})
        last = t
    return out


async def start(page_id: str, entry: dict, ttl_seconds: int = DEFAULT_TTL, mobile: bool = True) -> dict:
    if not SERVING["on"]:
        raise BridgeError("offline", "the takeover page is served by the ScopeRail launchd service only; this tab was opened outside it")
    page = entry["page"]
    if page.is_closed():
        raise BridgeError("not_found", f"page {page_id} is closed")
    ttl = max(60, min(int(ttl_seconds or DEFAULT_TTL), MAX_TTL))
    for old in list(_sessions.values()):
        if old["page_id"] == page_id:
            await _end(old, "replaced")
    for tok, old in list(_sessions.items()):   # forget sessions that ended a day ago
        if old["state"] != "active" and time.time() - old.get("ended", 0) > 86400:
            _sessions.pop(tok, None)
    token = secrets.token_urlsafe(24)
    s = {"token": token, "page_id": page_id, "stack": [page], "created": time.time(), "expires": time.time() + ttl,
         "state": "active", "inputs": 0, "last_input": None, "mobile": bool(mobile), "restore": viewport.size(page),
         "phone": (MOBILE_VIEWPORT["width"], MOBILE_VIEWPORT["height"]),
         "views": 0, "frames": 0, "queue": [], "queue_event": asyncio.Event(), "player": None, "mouse_down": False, "down_ts": 0.0, "fast_until": 0.0, "frame": None, "frame_ts": 0.0, "lock": asyncio.Lock()}
    try:
        s["real_vp"] = await viewport.measured(page)
    except Exception:
        pass
    _sessions[token] = s
    _watch(s, page)
    await _fit(s, page)
    out = _summary(s)
    out.update(url=f"{public_base()}/t/{token}", ttl_seconds=ttl,
               note="Send this link to the user; they sign in on their phone. Poll browser_takeover_status until state is done.")
    return out


async def status(page_id: str) -> dict:
    s = _latest(page_id)
    if not s:
        return {"page_id": page_id, "state": "none"}
    if s["state"] == "active":
        await _live(s["token"])
    out = _summary(s)
    try:
        page = _page(s)
        out["page_title"] = (await page.title())[:300] if not page.is_closed() else None
    except Exception:
        out["page_title"] = None
    return out


# ---------- HTTP side (the user's phone) ----------

_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; img-src 'self' blob:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
}

_STRINGS = {  # key: (English, Chinese)
    'title': ('Sign-in handoff', '登录接管'),
    'popup': ('Popup', '弹窗'),
    'loading': ('Loading…', '载入中…'),
    'screen': ('Browser view', '浏览器画面'),
    'placeholder': ('Tap a field on the page first, then type here', '先点网页里的输入框，再在这里输入'),
    'show': ('Show', '显示'),
    'hide': ('Hide', '隐藏'),
    'type': ('Type', '输入'),
    'enter': ('Enter', '回车'),
    'backspace': ('Delete', '退格'),
    'up': ('Scroll up', '上滚'),
    'down': ('Scroll down', '下滚'),
    'back': ('Back', '后退'),
    'reload': ('Reload', '刷新'),
    'drag': ('Drag', '拖动'),
    'dragging': ('Dragging', '拖动中'),
    'save': ('Save QR image', '存二维码图'),
    'done': ("I'm done", '登好了'),
    'gone': ('This sign-in link has ended or expired.', '这个登录链接已经结束或失效。'),
    'drag_help': ('Drag mode: one finger drives the page live; move the puzzle piece slowly while you watch it. Tap “Dragging” to go back to browsing.', '拖动模式：单指拖动实时传到网页，看着拼图块慢慢拖。拖完点「拖动中」回到浏览'),
    'browse_help': ('Browse mode: swipe to see the whole page, pinch to zoom; taps work as usual.', '浏览模式：单指滑动看全图、双指放大，点击照常'),
    'retry': ("That didn't work, try again.", '没成功，再试一次'),
    'net': ('Network dropped, try again.', '网络断了，再试一次'),
    'net_drag': ('Network dropped; lift your finger and start again.', '网络断了，松手重来'),
    'fine': ('Fine drag: one finger point moves the page one pixel; the blue ring is the mouse on the page.', '精细拖动：手指走 1 点，网页走 1 像素；蓝圈是网页上鼠标的位置'),
    'save_help': ("Long-press the image in the new tab to save it to Photos, then pick it from Photos in the app's QR scanner.", '新页面里长按图片存到相册，再到 App 的扫一扫里从相册选'),
    'handed_back': ('Handed back. You can close this page.', '已交回。可以关掉这个页面了。'),
}


def _lang() -> str:
    return "zh" if str(CFG.get("takeover_language") or "en").lower().startswith("zh") else "en"


def _t(key: str) -> str:
    en, zh = _STRINGS[key]
    return zh if _lang() == "zh" else en


def _gone() -> HTMLResponse:
    return HTMLResponse("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
                        f"<body style='font:16px -apple-system,system-ui;padding:24px'>{html.escape(_t('gone'))}</body>",
                        410, headers=_HEADERS)


def _render_page() -> str:
    out = _PAGE.replace("__LANG__", _lang())
    for key in _STRINGS:
        out = out.replace(f"__T_{key}__", html.escape(_t(key), quote=True))
    # JSON inside <script>: escape "<" so no string can close the tag.
    return out.replace("__L_JSON__", json.dumps({k: _t(k) for k in _STRINGS}, ensure_ascii=False).replace("<", "\\u003c"))


async def _frame(s: dict, fmt: str) -> bytes:
    page = _page(s)
    async with s["lock"]:
        if fmt == "png":
            return await page.screenshot(type="png", scale="css", timeout=15000)
        interval = FRAME_FAST_INTERVAL if (s["mouse_down"] or time.time() < s["fast_until"]) else FRAME_MIN_INTERVAL
        if s["frame"] is None or s.get("frame_page") is not page or time.time() - s["frame_ts"] >= interval:
            s["frame"] = await page.screenshot(type="jpeg", quality=60, scale="css", timeout=15000)
            s["frame_ts"] = time.time()
            s["frame_page"] = page
            if viewport.size(page) is None:   # a real-window tab (desktop takeover): the user may resize it, keep the mapping true
                try:
                    s["real_vp"] = await viewport.measured(page)
                except Exception:
                    pass
        return s["frame"]


async def page_view(request: Request) -> Response:
    s = await _live(request.path_params["token"])
    if not s:
        return _gone()
    s["views"] += 1
    return HTMLResponse(_render_page(), headers=_HEADERS)


async def frame_view(request: Request) -> Response:
    s = await _live(request.path_params["token"])
    if not s:
        return Response(status_code=410, headers=_HEADERS)
    fmt = "png" if request.query_params.get("fmt") == "png" else "jpeg"
    s["frames"] += 1
    try:
        data = await _frame(s, fmt)
    except Exception:
        return Response(status_code=503, headers=_HEADERS)
    page = _page(s)
    vp = _vp(s, page)
    headers = dict(_HEADERS, **{
        "X-Page-Url": urllib.parse.quote(page.url[:500], safe=""),
        "X-Viewport": f"{vp.get('width', 0)}x{vp.get('height', 0)}",
        "X-Wide": "1" if s["mobile"] and vp.get("width", 0) > s["phone"][0] + 16 else "0",
        "X-Popup": "1" if len(s["stack"]) > 1 else "0",
        "X-Seconds-Left": str(max(0, int(s["expires"] - time.time()))),
    })
    return Response(data, media_type=f"image/{fmt}", headers=headers)


def _point(ev: dict, vp: dict) -> tuple[float, float]:
    x, y = float(ev["x"]), float(ev["y"])
    if not (0 <= x <= 1 and 0 <= y <= 1):
        raise ValueError
    return x * vp["width"], y * vp["height"]


async def input_view(request: Request) -> Response:
    """The user's taps, drags and typing. Nothing here is logged or stored: only a counter and a timestamp."""
    s = await _live(request.path_params["token"])
    if not s:
        return JSONResponse({"ok": False, "state": "ended"}, 410, headers=_HEADERS)
    if not request.headers.get("content-type", "").startswith("application/json"):
        return JSONResponse({"ok": False}, 415, headers=_HEADERS)
    counted = True
    try:
        ev = await request.json()
        page = _page(s)
        kind = ev.get("kind")
        vp = _vp(s, page)
        if kind == "fit":   # the phone screen: the tab takes the shape the image has there
            counted = False
            if s["mobile"]:
                s["phone"] = (max(320, min(int(float(ev["w"])), 1000)), max(400, min(int(float(ev["h"])), 1400)))
                await _fit(s, page)
        elif kind == "tap":
            await page.mouse.click(*_point(ev, vp))
        elif kind == "stream":   # live drag with the phone's timestamps; returns at once, _player replays on that clock
            evs = _stream_events(ev.get("events"))
            counted = any(e["k"] in ("down", "up") for e in evs)
            s["queue"].extend(evs)
            s["queue_event"].set()
            if s["player"] is None:
                s["player"] = asyncio.ensure_future(_player(s))
        elif kind == "down":   # live drag (no timestamps): down, a stream of moves, up; the user watches the frames and corrects as they go
            x, y = _point(ev, vp)
            await page.mouse.move(x, y)
            await page.mouse.down()
            s.update(mouse_down=True, down_ts=time.time(), mouse_xy=(x, y))
        elif kind == "move":
            counted = False
            if s["mouse_down"]:
                x, y = _point(ev, vp)
                px, py = s.get("mouse_xy", (x, y))
                await page.mouse.move(x, y, steps=max(1, min(12, int(math.hypot(x - px, y - py) / 6))))
                s["mouse_xy"] = (x, y)
                s["down_ts"] = time.time()
        elif kind == "up":
            if s["mouse_down"]:
                x, y = _point(ev, vp)
                await page.mouse.move(x, y)
                await page.mouse.up()
            s["mouse_down"] = False
        elif kind == "drag":
            # Whole path in one request, replayed with the phone's timing (kept for callers that cannot stream).
            path = [(float(x), float(y), float(t)) for x, y, t in ev["path"]]
            if not (2 <= len(path) <= MAX_DRAG_POINTS) or path[-1][2] > MAX_DRAG_MS:
                raise ValueError
            if any(not (0 <= x <= 1 and 0 <= y <= 1) for x, y, _ in path) or any(b[2] < a[2] for a, b in zip(path, path[1:])):
                raise ValueError
            await page.mouse.move(path[0][0] * vp["width"], path[0][1] * vp["height"])
            await page.mouse.down()
            for (_, _, t0), (x, y, t1) in zip(path, path[1:]):
                await asyncio.sleep((t1 - t0) / 1000)
                await page.mouse.move(x * vp["width"], y * vp["height"])
            await page.mouse.up()
        elif kind == "text":
            await page.keyboard.type(str(ev.get("text") or "")[:MAX_TEXT], delay=15)
        elif kind == "key":
            key = str(ev.get("key"))
            if key not in KEYS:
                raise ValueError
            await page.keyboard.press(key)
        elif kind == "scroll":
            await page.mouse.wheel(0, max(-3000, min(3000, float(ev.get("dy", 0)))))
        elif kind == "back":
            await page.go_back(wait_until="domcontentloaded", timeout=15000)
        elif kind == "reload":
            await page.reload(wait_until="domcontentloaded", timeout=30000)
        else:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return JSONResponse({"ok": False, "error": "bad input"}, 400, headers=_HEADERS)
    except Exception:
        return JSONResponse({"ok": False, "error": "page did not accept it"}, 409, headers=_HEADERS)
    if counted:
        s["inputs"] += 1
        s["last_input"] = time.time()
    s["fast_until"] = time.time() + 1.5
    if kind not in ("move",):
        s["frame_ts"] = 0.0
    return JSONResponse({"ok": True}, headers=_HEADERS)


async def done_view(request: Request) -> Response:
    s = await _live(request.path_params["token"])
    if s:
        await _end(s, "done")
    return JSONResponse({"ok": True}, headers=_HEADERS)


def build_app() -> Starlette:
    return Starlette(routes=[
        Route("/t/{token}", page_view, methods=["GET"]),
        Route("/t/{token}/frame", frame_view, methods=["GET"]),
        Route("/t/{token}/input", input_view, methods=["POST"]),
        Route("/t/{token}/done", done_view, methods=["POST"]),
    ])


async def serve() -> None:
    import uvicorn
    server = uvicorn.Server(uvicorn.Config(build_app(), host="127.0.0.1", port=PORT, log_level="warning", access_log=False))
    SERVING["on"] = True
    try:
        await server.serve()
    finally:
        SERVING["on"] = False


_PAGE = """<!doctype html><html lang=__LANG__><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>__T_title__</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
html,body{height:100%;overflow:hidden}
body{margin:0;background:#111;color:#eee;font:15px -apple-system,system-ui,sans-serif;display:flex;flex-direction:column}
header{flex:0 0 auto;display:flex;gap:8px;align-items:center;padding:8px 12px;background:#1c1c1e;font-size:12px}
#url{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#9a9a9f}
#tag{color:#ffd60a;display:none}
#left{color:#9a9a9f;font-variant-numeric:tabular-nums}
main{flex:1 1 auto;min-height:0;position:relative;overflow-y:auto;overflow-x:hidden;-webkit-overflow-scrolling:touch;overscroll-behavior:contain}
#screen{display:block;width:100%;height:auto;background:#fff;touch-action:none;-webkit-user-select:none;user-select:none;-webkit-touch-callout:none}
body.browse #screen{touch-action:pan-x pan-y pinch-zoom}
footer{flex:0 0 auto;background:#1c1c1e;padding:8px 8px calc(8px + env(safe-area-inset-bottom));display:grid;gap:6px}
.row{display:flex;gap:6px}
input{flex:1;min-width:0;font-size:16px;padding:9px 10px;border-radius:8px;border:1px solid #3a3a3c;background:#000;color:#fff}
button{font:inherit;font-size:14px;padding:9px 8px;border-radius:8px;border:0;background:#2c2c2e;color:#fff;flex:1;white-space:nowrap}
button.go{background:#0a84ff;flex:0 0 auto}
button.done{background:#30d158;color:#000}
button.on{background:#ff9f0a;color:#000}
body.drag .opt{display:none}
#msg{font-size:12px;color:#9a9a9f;min-height:1em;padding:0 4px}
#tap{position:absolute;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;border:2px solid #0a84ff;pointer-events:none;display:none}
</style></head><body>
<header><span id=tag>__T_popup__</span><span id=url>__T_loading__</span><span id=left></span></header>
<main><img id=screen alt="__T_screen__"><div id=tap></div></main>
<footer>
<div class="row opt"><input id=t type=password autocomplete=off autocapitalize=off autocorrect=off spellcheck=false placeholder="__T_placeholder__"><button id=eye class=go type=button>__T_show__</button><button id=send class=go type=button>__T_type__</button></div>
<div class="row opt"><button data-k=Enter>__T_enter__</button><button data-k=Backspace>__T_backspace__</button><button data-s=-300>__T_up__</button><button data-s=300>__T_down__</button><button id=back>__T_back__</button><button id=reload>__T_reload__</button></div>
<div class=row><button id=mode>__T_drag__</button><button id=save>__T_save__</button><button id=done class=done>__T_done__</button></div>
<div id=msg></div>
</footer>
<script>
const L=__L_JSON__;
const tok=(decodeURIComponent(location.pathname.split('/')[2]||'').match(/^[A-Za-z0-9_-]{32}/)||[''])[0], base='/t/'+tok, img=document.getElementById('screen'), msg=document.getElementById('msg'), modeBtn=document.getElementById('mode');
let ended=false, timer=null, dragging=false, userMode=null, wide=false;
function over(t){ended=true;clearTimeout(timer);document.body.innerHTML='<p style="padding:24px">'+t+'</p>'}
// drag mode: one finger drives the page (sliders); browse mode: pinch to zoom and pan a desktop-width page, taps still go through
function setMode(m){document.body.classList.toggle('browse',m==='browse');document.body.classList.toggle('drag',m==='drag');modeBtn.classList.toggle('on',m==='drag');modeBtn.textContent=m==='drag'?L.dragging:L.drag}
function mode(){return userMode||'browse'}
modeBtn.onclick=()=>{userMode=mode()==='drag'?'browse':'drag';setMode(mode());msg.textContent=mode()==='drag'?L.drag_help:L.browse_help};
async function frame(){
  clearTimeout(timer);
  if(ended)return;
  if(document.hidden){timer=setTimeout(frame,1000);return}
  try{
    const r=await fetch(base+'/frame',{cache:'no-store'});
    if(r.status===410){over(L.gone);return}
    if(r.ok){
      const u=URL.createObjectURL(await r.blob());
      img.onload=()=>URL.revokeObjectURL(u); img.src=u;
      document.getElementById('url').textContent=decodeURIComponent(r.headers.get('X-Page-Url')||'');
      document.getElementById('tag').style.display=r.headers.get('X-Popup')==='1'?'inline':'none';
      const w=r.headers.get('X-Wide')==='1'; if(w!==wide){wide=w;setMode(mode())}
      const s=+r.headers.get('X-Seconds-Left'); document.getElementById('left').textContent=Math.floor(s/60)+':'+String(s%60).padStart(2,'0');
    }
  }catch(e){}
  timer=setTimeout(frame,dragging?100:600);
}
async function send(ev,quiet){
  try{
    const r=await fetch(base+'/input',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(ev)});
    if(r.status===410){over(L.gone);return false}
    const j=await r.json(); if(!quiet||!j.ok)msg.textContent=j.ok?'':(j.error||L.retry);
    if(!quiet)setTimeout(frame,250); return j.ok;
  }catch(e){msg.textContent=L.net;return false}
}
// Drag: every finger sample goes out with its own timestamp; the server replays them at the same spacing, so the page sees
// the real motion, not network-sized bursts. Batches are sent one at a time, in order.
let buf=[], inflight=false, pump=null;
function flush(){
  if(inflight||!buf.length)return; const evs=buf; buf=[]; inflight=true;
  fetch(base+'/input',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind:'stream',events:evs})})
    .then(r=>{if(r.status===410)over(L.gone)}).catch(()=>{msg.textContent=L.net_drag})
    .finally(()=>{inflight=false;if(buf.length)flush()});
}
// The image is drawn with object-fit:contain, so map the finger onto the drawn picture, not the element box.
function drawn(){const b=img.getBoundingClientRect(), nw=img.naturalWidth||b.width, nh=img.naturalHeight||b.height, k=Math.min(b.width/nw,b.height/nh);
  return {left:b.left+(b.width-nw*k)/2, top:b.top, width:nw*k, height:nh*k, box:b, vw:nw, vh:nh}}
// Gain: when the page is drawn shrunk (desktop-width page on a phone), following the finger would move the page 2-3 px
// per finger point and overshoot; then one finger point = one page px instead. Pinch-zoom in first to get 1:1 again.
function gain(r){const z=(window.visualViewport&&visualViewport.scale)||1, natural=r.vw/(r.width*z);
  return natural<=1.25?{kx:1/r.width,ky:1/r.height,fine:false}:{kx:z/r.vw,ky:z/r.vh,fine:true}}
const dot=document.getElementById('tap');
function show(p,r){dot.style.left=(r.left-r.box.left+p[0]*r.width)+'px';dot.style.top=(r.top-r.box.top+p[1]*r.height)+'px';dot.style.display='block'}
function norm(e,r){const c=v=>Math.min(1,Math.max(0,v));return [c((e.clientX-r.left)/r.width),c((e.clientY-r.top)/r.height)]}
let st=null;
function at(e){const c=v=>Math.min(1,Math.max(0,v));return [c(st.a[0]+(e.clientX-st.cx)*st.g.kx),c(st.a[1]+(e.clientY-st.cy)*st.g.ky)]}
img.addEventListener('pointerdown',e=>{
  const r=drawn(); st={r:r,a:norm(e,r),cx:e.clientX,cy:e.clientY,ts:e.timeStamp,t0:performance.now(),started:false,g:gain(r),pre:[],last:null};
  st.last=st.a;
  if(mode()==='drag'){e.preventDefault();img.setPointerCapture(e.pointerId)}
  show(st.a,r);
});
img.addEventListener('pointermove',e=>{
  if(!st)return;
  const list=(e.getCoalescedEvents&&e.getCoalescedEvents().length)?e.getCoalescedEvents():[e];
  for(const ce of list){
    const p=at(ce), t=Math.max(0,Math.round(ce.timeStamp-st.ts)); st.last=p;
    if(!st.started){st.pre.push({k:'m',x:p[0],y:p[1],t:t})}
    else if(!buf.length||t-buf[buf.length-1].t>=6){buf.push({k:'m',x:p[0],y:p[1],t:t})}
  }
  show(st.last,st.r);
  if(mode()!=='drag'||st.started)return;
  if(Math.hypot(e.clientX-st.cx,e.clientY-st.cy)>=6){
    st.started=true; dragging=true; buf.push({k:'down',x:st.a[0],y:st.a[1],t:0}); buf.push(...st.pre); st.pre=[];
    if(st.g.fine)msg.textContent=L.fine;
    pump=setInterval(flush,40); frame();
  }
});
function finish(cancel){
  if(!st)return; const s=st; st=null; setTimeout(()=>dot.style.display='none',600);
  if(s.started){
    const t=Math.max(buf.length?buf[buf.length-1].t:0,Math.round(performance.now()-s.t0));
    buf.push({k:'up',x:s.last[0],y:s.last[1],t:t}); flush();
    const wait=setInterval(()=>{if(!buf.length&&!inflight){clearInterval(wait);clearInterval(pump);setTimeout(()=>{dragging=false;frame()},600)}},50);
  }
  else if(!cancel&&performance.now()-s.t0<700)send({kind:'tap',x:s.a[0],y:s.a[1]});
}
img.addEventListener('pointerup',()=>finish(false));
img.addEventListener('pointercancel',()=>finish(true));
function fit(){const m=document.querySelector('main');send({kind:'fit',w:m.clientWidth,h:m.clientHeight},true)}
window.addEventListener('orientationchange',()=>setTimeout(fit,400));
const t=document.getElementById('t');
document.getElementById('send').onclick=async()=>{if(!t.value)return; if(await send({kind:'text',text:t.value}))t.value=''};
t.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();document.getElementById('send').click()}});
document.getElementById('eye').onclick=e=>{const p=t.type==='password';t.type=p?'text':'password';e.target.textContent=p?L.hide:L.show};
document.querySelectorAll('[data-k]').forEach(b=>b.onclick=()=>send({kind:'key',key:b.dataset.k}));
document.querySelectorAll('[data-s]').forEach(b=>b.onclick=()=>send({kind:'scroll',dy:+b.dataset.s}));
document.getElementById('back').onclick=()=>send({kind:'back'});
document.getElementById('reload').onclick=()=>send({kind:'reload'});
document.getElementById('save').onclick=()=>{window.open(base+'/frame?fmt=png&ts='+Date.now(),'_blank');msg.textContent=L.save_help};
document.getElementById('done').onclick=async()=>{await fetch(base+'/done',{method:'POST'});over(L.handed_back)};
document.addEventListener('visibilitychange',()=>{if(!document.hidden)frame()});
setMode(mode()); fit(); frame();
</script></body></html>"""
