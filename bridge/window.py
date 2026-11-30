"""Where the managed browser's window sits, and keeping it out of the user's way.

The browser has a real window on the user's own screen (a cloned profile needs the user's Keychain and a desktop session,
and a real window is what sites expect). Measured 2026-11-30 on macOS with two displays, Playwright's Chromium 153 and
patchright 1.63:

  * A window cannot be parked off-screen. Browser.setWindowBounds and --window-position are clamped so 40 px stay on a
    display (asked for -3000 and -50000, got -1240). "Out of the way" therefore means minimised to the Dock.
  * A minimised window keeps working, because Playwright starts Chromium with --disable-backgrounding-occluded-windows
    and --disable-renderer-backgrounding: requestAnimationFrame keeps running, visibilityState stays "visible",
    screenshots (the phone takeover view) and clicks work.
  * Hiding the app instead (NSRunningApplication.hide) is worse: screenshots time out, so the takeover page would freeze.
  * context.new_page() (Target.createTarget in the foreground) de-minimises the window and activates the app: every
    browser_open used to take keyboard focus away from whatever the user was typing in. Target.createTarget with
    background: true opens the tab behind the current one instead. The window stays minimised, focus stays where it was,
    and the tab still paints and takes input.
  * Launching activates the browser too. Hiding it and at once un-hiding it hands focus back to the app that had it.
  * Page.bringToFront does not reliably make it the front app again (a "show window" request stayed behind once);
    NSRunningApplication activateWithOptions from the service process does.

Settings (config.json, all optional; a local client may also change them at run time through the broker's
window_settings call):
  browser_window_mode   "normal" (default: the window stays where it is and new tabs come to the front) or
                        "minimized" (kept in the Dock, tabs open in the background, launching gives focus back)
  browser_window_size   [width, height] of the window in screen points, or null for the old behaviour (a tab's content
                        area is grown to at least 1280x900)
  browser_keep_alive    true keeps the browser running when no session has a tab open. Closing it normally makes the
                        next start drop session cookies, which is where some sites keep their sign-in.
"""
from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import sys
import time

MODES = ("normal", "minimized")
MIN_SIZE, MAX_SIZE = 600, 8000


def mode(cfg: dict) -> str:
    m = cfg.get("browser_window_mode") or "normal"
    return m if m in MODES else "normal"


def background(cfg: dict) -> bool:
    """New tabs open behind the current one and nothing takes focus. Only in a real (headed) window."""
    return mode(cfg) == "minimized" and not cfg.get("browser_headless", True)


def parse_size(value) -> tuple[int, int] | None:
    """[w, h] (or "WxH") within sane bounds, else None. Bad values are ignored rather than fatal: the browser must start."""
    if isinstance(value, str) and "x" in value:
        value = value.lower().split("x", 1)
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        return None
    try:
        w, h = int(value[0]), int(value[1])
    except (TypeError, ValueError):
        return None
    if not (MIN_SIZE <= w <= MAX_SIZE and MIN_SIZE <= h <= MAX_SIZE):
        return None
    return w, h


def size(cfg: dict) -> tuple[int, int] | None:
    return parse_size(cfg.get("browser_window_size"))


def keep_alive(cfg: dict) -> bool:
    return bool(cfg.get("browser_keep_alive", False))


def launch_args(cfg: dict) -> list[str]:
    s = size(cfg)
    return [f"--window-size={s[0]},{s[1]}"] if s else []


async def _browser_session(ctx):
    browser = getattr(ctx, "browser", None)
    if browser is None:
        raise RuntimeError("no browser-level CDP session for this context")
    return await browser.new_browser_cdp_session()


async def _target_id(page) -> str | None:
    cdp = await page.context.new_cdp_session(page)
    try:
        return (await cdp.send("Target.getTargetInfo"))["targetInfo"]["targetId"]
    finally:
        try:
            await cdp.detach()
        except Exception:
            pass


async def new_background_page(ctx, timeout: float = 10.0):
    """A new tab behind the current one, without de-minimising the window or taking focus."""
    before = set(ctx.pages)
    cdp = await _browser_session(ctx)
    try:
        tid = (await cdp.send("Target.createTarget", {"url": "about:blank", "background": True}))["targetId"]
    finally:
        try:
            await cdp.detach()
        except Exception:
            pass
    checked: set = set()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for p in ctx.pages:
            if p in before or p in checked:
                continue
            checked.add(p)
            try:
                if await _target_id(p) == tid:
                    return p
            except Exception:
                pass
        await asyncio.sleep(0.05)
    raise RuntimeError("the background tab did not show up")


async def windows(ctx) -> list[dict]:
    """The browser's windows (one per distinct window of its tabs)."""
    out: dict[int, dict] = {}
    for p in list(ctx.pages):
        try:
            cdp = await ctx.new_cdp_session(p)
        except Exception:
            continue
        try:
            w = await cdp.send("Browser.getWindowForTarget")
            b = w.get("bounds") or {}
            out.setdefault(w["windowId"], {"window_id": w["windowId"], "left": b.get("left"), "top": b.get("top"),
                                           "width": b.get("width"), "height": b.get("height"),
                                           "state": b.get("windowState", "normal"), "tabs": 0})
            out[w["windowId"]]["tabs"] += 1
        except Exception:
            pass
        finally:
            try:
                await cdp.detach()
            except Exception:
                pass
    return list(out.values())


async def _set_bounds(ctx, window_id: int, bounds: dict) -> None:
    cdp = await _browser_session(ctx)
    try:
        await cdp.send("Browser.setWindowBounds", {"windowId": window_id, "bounds": bounds})
    finally:
        try:
            await cdp.detach()
        except Exception:
            pass


async def minimize(ctx) -> int:
    n = 0
    for w in await windows(ctx):
        if w["state"] != "minimized":
            await _set_bounds(ctx, w["window_id"], {"windowState": "minimized"})
            n += 1
    return n


async def restore(ctx) -> int:
    """Back to a normal window, without activating it."""
    n = 0
    for w in await windows(ctx):
        if w["state"] != "normal":
            await _set_bounds(ctx, w["window_id"], {"windowState": "normal"})
            n += 1
    return n


async def _bounds(ctx, window_id: int) -> dict:
    cdp = await _browser_session(ctx)
    try:
        return (await cdp.send("Browser.getWindowBounds", {"windowId": window_id}))["bounds"]
    finally:
        try:
            await cdp.detach()
        except Exception:
            pass


async def _until(ctx, window_id: int, done, tries: int = 40) -> dict:
    """Window changes land a moment after the call returns (the Dock animation): wait, bounded (about 2 s)."""
    b = {}
    for _ in range(tries):
        b = await _bounds(ctx, window_id)
        if done(b):
            break
        await asyncio.sleep(0.05)
    return b


async def resize(ctx, width: int, height: int) -> int:
    """Chromium ignores a size on a minimised window, and one sent while it is still coming out of the Dock, so such a
    window is restored, resized once it is back and minimised again."""
    n = 0
    for w in await windows(ctx):
        if (w["width"], w["height"]) == (width, height):
            continue
        wid, was = w["window_id"], w["state"]
        if was != "normal":
            await _set_bounds(ctx, wid, {"windowState": "normal"})
            await _until(ctx, wid, lambda b: b.get("windowState") == "normal")
        for _ in range(3):
            await _set_bounds(ctx, wid, {"width": width, "height": height})
            b = await _until(ctx, wid, lambda b: (b.get("width"), b.get("height")) == (width, height), tries=10)
            if (b.get("width"), b.get("height")) == (width, height):
                break
        if was == "minimized":
            await _set_bounds(ctx, wid, {"windowState": "minimized"})
        n += 1
    return n


# --- giving keyboard focus back (macOS) -------------------------------------------------------------------------------

def _objc():
    objc = ctypes.cdll.LoadLibrary(ctypes.util.find_library("objc"))
    ctypes.cdll.LoadLibrary("/System/Library/Frameworks/AppKit.framework/AppKit")
    objc.objc_getClass.restype = ctypes.c_void_p
    objc.objc_getClass.argtypes = [ctypes.c_char_p]
    objc.sel_registerName.restype = ctypes.c_void_p
    objc.sel_registerName.argtypes = [ctypes.c_char_p]
    addr = ctypes.cast(objc.objc_msgSend, ctypes.c_void_p).value

    def send(restype, receiver, selector: bytes, *args):
        argtypes = [type(a) for a in args]
        fn = ctypes.CFUNCTYPE(restype, ctypes.c_void_p, ctypes.c_void_p, *argtypes)(addr)
        return fn(receiver, objc.sel_registerName(selector), *args)
    return objc, send


def give_focus_back(pid: int | None) -> bool:
    """If the browser process is the active app, hide it and un-hide it at once: macOS activates the app the user was
    in, and the browser's windows come back where they were (a minimised one stays minimised). Blocks about 0.3 s."""
    if not pid or sys.platform != "darwin":
        return False
    try:
        objc, send = _objc()
        pool = send(ctypes.c_void_p, send(ctypes.c_void_p, objc.objc_getClass(b"NSAutoreleasePool"), b"alloc"), b"init")
        try:
            app = send(ctypes.c_void_p, objc.objc_getClass(b"NSRunningApplication"),
                       b"runningApplicationWithProcessIdentifier:", ctypes.c_int(int(pid)))
            if not app or not send(ctypes.c_bool, app, b"isActive"):
                return False
            send(ctypes.c_bool, app, b"hide")
            time.sleep(0.3)
            send(ctypes.c_bool, app, b"unhide")
            return True
        finally:
            send(None, pool, b"drain")
    except Exception:
        return False


def bring_forward(pid: int | None) -> bool:
    """Make the browser the active app with all its windows (the user asked to see it). Page.bringToFront alone does not
    always do it on recent macOS, where an app that is not active may be refused focus."""
    if not pid or sys.platform != "darwin":
        return False
    try:
        objc, send = _objc()
        pool = send(ctypes.c_void_p, send(ctypes.c_void_p, objc.objc_getClass(b"NSAutoreleasePool"), b"alloc"), b"init")
        try:
            app = send(ctypes.c_void_p, objc.objc_getClass(b"NSRunningApplication"),
                       b"runningApplicationWithProcessIdentifier:", ctypes.c_int(int(pid)))
            if not app:
                return False
            send(ctypes.c_bool, app, b"unhide")
            return bool(send(ctypes.c_bool, app, b"activateWithOptions:", ctypes.c_ulong(3)))   # all windows | ignoring other apps
        finally:
            send(None, pool, b"drain")
    except Exception:
        return False
