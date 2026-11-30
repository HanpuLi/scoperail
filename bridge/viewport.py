"""Tab sizes that can be undone.

By default the managed browser runs without Playwright's viewport emulation, so a tab is exactly its real window: real
screen size, real devicePixelRatio, outerHeight larger than innerHeight by the real toolbar. Playwright's emulation made
screen equal the viewport (1280x900 on a 1920x1080 display, DPR 1 on a Retina Mac, the window taller than the screen),
which fingerprinting scripts can see, and it cannot be switched off again once set: a second CDP session's
Emulation.clearDeviceMetricsOverride does not undo it (checked 2026-11-29 on Comet 157).

So a size we do need (a phone-shaped tab for the takeover page, an explicit browser_set_viewport) is set on a CDP session
of our own. It keeps the real screen and DPR, survives navigations, and clearing it on the same session returns the tab to
its real window. Tabs that Playwright already emulates (the bridge configured with browser_real_viewport=false, or tests
that open pages with a viewport) keep using Playwright's own emulation, as before."""
from __future__ import annotations

import weakref

_own: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()   # page -> {"cdp": CDPSession, "size": {"width", "height"}}


async def _settle(page, done, tries: int = 30) -> None:
    """Newer Chromium (159) applies a metrics override, or its removal, a frame or more after the CDP call returns.
    Wait (bounded, about 1.5 s) until the page shows it, so a caller never reads the old size."""
    import asyncio
    for _ in range(tries):
        try:
            w, h = await page.evaluate("() => [innerWidth, innerHeight]")
        except Exception:   # navigating or closed: nothing to wait for
            return
        if done(int(w), int(h)):
            return
        await asyncio.sleep(0.05)


def size(page) -> dict | None:
    """The emulated size of the tab, or None when it shows its real window."""
    own = _own.get(page)
    if own:
        return dict(own["size"])
    return page.viewport_size


async def measured(page) -> dict:
    """What the tab shows right now, in CSS pixels."""
    known = size(page)
    if known:
        return known
    w, h = await page.evaluate("() => [innerWidth, innerHeight]")
    return {"width": int(w), "height": int(h)}


async def set_size(page, width: int, height: int) -> None:
    width, height = int(width), int(height)
    if page not in _own and page.viewport_size is not None:
        await page.set_viewport_size({"width": width, "height": height})
        return
    own = _own.get(page)
    if own is None:
        cdp = await page.context.new_cdp_session(page)
        own = _own[page] = {"cdp": cdp, "size": None}
    # deviceScaleFactor 0 keeps the display's own DPR; screen* left out keeps the real screen.
    await own["cdp"].send("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 0, "mobile": False})
    own["size"] = {"width": width, "height": height}
    await _settle(page, lambda w, h: (w, h) == (width, height))


async def clear(page) -> bool:
    """Back to the real window. False when the size came from Playwright's emulation, which cannot be dropped."""
    own = _own.pop(page, None)
    if own is None:
        return page.viewport_size is None
    try:
        await own["cdp"].send("Emulation.clearDeviceMetricsOverride")
        await own["cdp"].detach()
    except Exception:   # page already closed: the override went with it
        return True
    if own["size"]:
        await _settle(page, lambda w, h: (w, h) != (own["size"]["width"], own["size"]["height"]))
    return True


async def fit_window(page, width: int, height: int, restore: bool = True) -> dict | None:
    """Grow the tab's real OS window so its content area is about width x height (never past the screen). Unlike
    emulation it stays a real window: screen, outer size and DPR remain true. A window that is already big enough is
    left as it is. Returns the new outer size, or None when nothing changed. restore=False leaves a minimised or
    maximised window alone (resizing needs it back to normal, which would pop it up on the user's screen)."""
    cdp = await page.context.new_cdp_session(page)
    try:
        win = await cdp.send("Browser.getWindowForTarget")
        if not restore and (win.get("bounds") or {}).get("windowState", "normal") != "normal":
            return None
        sw, sh, dw, dh, iw, ih = await page.evaluate(
            "() => [screen.availWidth, screen.availHeight, outerWidth - innerWidth, outerHeight - innerHeight, innerWidth, innerHeight]")
        if iw >= min(width, sw - dw) - 8 and ih >= min(height, sh - dh) - 8:
            return None
        w, h = int(min(width + dw, sw)), int(min(height + dh, sh))
        if (win.get("bounds") or {}).get("windowState", "normal") != "normal":   # minimised/maximised windows ignore a size
            await cdp.send("Browser.setWindowBounds", {"windowId": win["windowId"], "bounds": {"windowState": "normal"}})
        await cdp.send("Browser.setWindowBounds", {"windowId": win["windowId"], "bounds": {"width": w, "height": h}})
        return {"width": w, "height": h}
    finally:
        try:
            await cdp.detach()
        except Exception:
            pass


async def restore(page, previous: dict | None) -> None:
    """Put back what `size(page)` returned before a temporary resize."""
    if page.is_closed():
        return
    if previous:
        await set_size(page, previous["width"], previous["height"])
    else:
        await clear(page)
