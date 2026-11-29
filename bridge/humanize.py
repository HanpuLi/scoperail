"""Pointer and keyboard input that moves the way a hand does.

Playwright's own click teleports the cursor to the exact centre of the element and presses and releases in the same
millisecond; fill() sets a value with no key events at all. Behaviour-scoring checks (reCAPTCHA v3, Cloudflare, shop
sliders) score that as a script even when the browser itself is the user's real, logged-in Comet. Here a click travels
along a curved path with uneven speed, lands near (not on) the centre, and holds the button for a human moment; short
text is typed key by key with uneven gaps; a wheel scroll comes in notches.

Every helper returns False (or None) when it cannot do the job safely, and the caller then falls back to Playwright's own
action, which keeps its waiting and error semantics: an element with no box, one covered by something else at the chosen
point, one inside a frame, a field that is not a plain input. Nothing here is logged."""
from __future__ import annotations

import asyncio
import math
import random

_rng = random.SystemRandom()

MAX_TYPED = 80          # longer text is filled at once; nobody hand-types a pasted paragraph either
NOTCH = 100             # one mouse-wheel notch in Chrome, in CSS pixels
TYPED_INPUTS = {"", "text", "search", "email", "url", "tel", "number"}

# The element itself (or something inside it) is what a real click at x,y would land on. Coordinates from
# bounding_box() are main-frame coordinates, so for an element inside a frame this is false and the caller falls back.
_HIT_JS = """(el, [x, y]) => {
  if (el.ownerDocument !== document) return false;
  const t = document.elementFromPoint(x, y);
  return !!t && (t === el || el.contains(t) || (t.closest && t.closest('label') && t.closest('label').control === el));
}"""
_FIELD_JS = """el => {
  if (el.isContentEditable) return 'editable';
  if (el.tagName === 'TEXTAREA') return 'text';
  if (el.tagName === 'INPUT') return (el.getAttribute('type') || '').toLowerCase();
  return 'other';
}"""


def click_point(box: dict) -> tuple[float, float]:
    """A point inside the box, normally distributed around the centre, never in the outer 15% on any side."""
    w, h = box["width"], box["height"]
    x = box["x"] + w / 2 + _rng.gauss(0, w / 8)
    y = box["y"] + h / 2 + _rng.gauss(0, h / 8)
    x = min(max(x, box["x"] + w * 0.15), box["x"] + w * 0.85)
    y = min(max(y, box["y"] + h * 0.15), box["y"] + h * 0.85)
    return x, y


def path(start: tuple[float, float], end: tuple[float, float], steps: int | None = None) -> list[tuple[float, float]]:
    """Points along a cubic Bézier from start to end whose control points bow off the straight line, spaced with an
    ease-in-out so the cursor speeds up and slows down. The last point is exactly `end`."""
    (x0, y0), (x3, y3) = start, end
    dist = math.hypot(x3 - x0, y3 - y0)
    if dist < 2:
        return [(x3, y3)]
    if steps is None:
        steps = max(8, min(45, int(dist / 18) + _rng.randint(4, 9)))
    nx, ny = -(y3 - y0) / dist, (x3 - x0) / dist      # unit normal to the straight line
    bow = min(dist * 0.25, 120.0)
    a, b = _rng.uniform(0.2, 0.4), _rng.uniform(0.6, 0.8)
    o1, o2 = _rng.uniform(-bow, bow), _rng.uniform(-bow, bow)
    x1, y1 = x0 + (x3 - x0) * a + nx * o1, y0 + (y3 - y0) * a + ny * o1
    x2, y2 = x0 + (x3 - x0) * b + nx * o2, y0 + (y3 - y0) * b + ny * o2
    pts = []
    for i in range(1, steps + 1):
        t = i / steps
        t = t * t * (3 - 2 * t)
        m = 1 - t
        pts.append((m ** 3 * x0 + 3 * m * m * t * x1 + 3 * m * t * t * x2 + t ** 3 * x3,
                    m ** 3 * y0 + 3 * m * m * t * y1 + 3 * m * t * t * y2 + t ** 3 * y3))
    pts[-1] = (x3, y3)
    return pts


def wheel_steps(dx: float, dy: float) -> list[tuple[float, float]]:
    """Split one scroll into notch-sized wheel events (a little uneven) that add up to exactly dx, dy."""
    n = max(1, min(60, math.ceil(max(abs(dx), abs(dy)) / NOTCH)))
    weights = [_rng.uniform(0.8, 1.2) for _ in range(n)]
    total = sum(weights)
    out, sx, sy = [], 0.0, 0.0
    for i, w in enumerate(weights):
        if i == n - 1:
            out.append((dx - sx, dy - sy))
        else:
            step = (round(dx * w / total), round(dy * w / total))
            out.append(step)
            sx += step[0]
            sy += step[1]
    return out


def key_gap() -> float:
    """Seconds between two keystrokes: mostly 60-200 ms, now and then a longer pause."""
    if _rng.random() < 0.07:
        return _rng.uniform(0.25, 0.5)
    return min(max(_rng.gauss(0.11, 0.035), 0.045), 0.22)


async def _viewport(page) -> tuple[float, float]:
    from . import viewport
    vp = await viewport.measured(page)
    return vp["width"], vp["height"]


async def move(page, state: dict, x: float, y: float) -> None:
    """Glide the cursor to x, y. `state` is the tab's own dict; it remembers where the cursor was left."""
    start = state.get("mouse")
    if start is None:   # the page has not seen the cursor yet: it comes in from a plausible spot, not from 0,0
        w, h = await _viewport(page)
        start = (_rng.uniform(w * 0.3, w * 0.7), _rng.uniform(h * 0.15, h * 0.5))
    for px, py in path(start, (x, y)):
        await page.mouse.move(px, py)
        await asyncio.sleep(_rng.uniform(0.004, 0.014))
    state["mouse"] = (x, y)


async def target(loc, timeout_ms: int) -> tuple[float, float] | None:
    """Where a person would press on this element, or None to leave it to Playwright."""
    await loc.wait_for(state="visible", timeout=timeout_ms)
    await loc.scroll_into_view_if_needed(timeout=timeout_ms)
    box = await loc.bounding_box(timeout=timeout_ms)
    if not box or box["width"] < 2 or box["height"] < 2:
        return None
    centre = (box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    for x, y in (click_point(box), centre):
        try:
            if await loc.evaluate(_HIT_JS, [x, y]):
                return x, y
        except Exception:
            return None
    return None


async def click(page, state: dict, loc, timeout_ms: int, count: int = 1) -> bool:
    pt = await target(loc, timeout_ms)
    if pt is None:
        return False
    await move(page, state, *pt)
    await asyncio.sleep(_rng.uniform(0.05, 0.16))
    for i in range(1, count + 1):
        await page.mouse.down(click_count=i)
        await asyncio.sleep(_rng.uniform(0.05, 0.12))
        await page.mouse.up(click_count=i)
        if i < count:
            await asyncio.sleep(_rng.uniform(0.07, 0.14))
    return True


async def hover(page, state: dict, loc, timeout_ms: int) -> bool:
    pt = await target(loc, timeout_ms)
    if pt is None:
        return False
    await move(page, state, *pt)
    return True


async def type_text(page, state: dict, loc, text: str, timeout_ms: int) -> bool:
    """Replace the field's value by typing. Only for short single-line text into plain inputs and textareas; rich editors
    (ProseMirror, the ChatGPT composer) keep their own input rules and are left to fill()."""
    if not text or len(text) > MAX_TYPED or "\n" in text:
        return False
    await loc.wait_for(state="visible", timeout=timeout_ms)
    kind = await loc.evaluate(_FIELD_JS)
    if kind not in TYPED_INPUTS:
        return False
    if not await click(page, state, loc, timeout_ms):
        return False
    await asyncio.sleep(_rng.uniform(0.08, 0.2))
    if await loc.input_value(timeout=timeout_ms):
        await page.keyboard.press("ControlOrMeta+a")
        await asyncio.sleep(_rng.uniform(0.05, 0.12))
        await page.keyboard.press("Backspace")
        await asyncio.sleep(_rng.uniform(0.06, 0.15))
    for ch in text:
        await page.keyboard.type(ch)
        await asyncio.sleep(key_gap())
    if await loc.input_value(timeout=timeout_ms) != text:   # an input mask, autocomplete or maxlength rewrote it
        await loc.fill(text, timeout=timeout_ms)
    return True


async def wheel(page, state: dict, dx: float, dy: float) -> None:
    if state.get("mouse") is None:
        w, h = await _viewport(page)
        await move(page, state, _rng.uniform(w * 0.3, w * 0.7), _rng.uniform(h * 0.3, h * 0.6))
    for sx, sy in wheel_steps(dx, dy):
        await page.mouse.wheel(sx, sy)
        await asyncio.sleep(_rng.uniform(0.02, 0.07))
