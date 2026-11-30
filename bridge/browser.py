"""Managed headless browser (Playwright, dedicated profile under the control-plane dir, never the user's Chrome profile).
Every action is an explicit primitive chosen by ChatGPT; there is no internal vision model or web agent. Sub-requests,
redirects and DNS are policed by a route handler: private / tailnet / localhost destinations are blocked unless the
page's workspace registered that dev port; the bridge's own admin port is always blocked.

The bridge drives real, logged-in sites on the user's behalf, so it should not look like a test harness. Three things
did (measured 2026-11-29 on deviceandbrowserinfo.com, browserscan.net and bot.incolumitas.com with the cloned Comet):
  * Playwright's CDP Runtime/Console domains are visible to page scripts ("isAutomatedWithCDP"). The default driver is
    patchright, a drop-in Playwright build that evaluates in isolated worlds instead; that check then passes.
  * Viewport emulation made screen == viewport, DPR 1 on a Retina display and the window taller than the screen. Tabs now
    show their real window (viewport.py); explicit sizes go through an override that can be undone.
  * Clicks teleported to the exact centre with a zero-length press. act() now moves and types like a hand (humanize.py).
Each is a config switch (browser_driver / browser_real_viewport / browser_humanize)."""
from __future__ import annotations
import asyncio, base64, contextvars, functools, ipaddress, os, subprocess, time, urllib.parse, uuid
from collections import deque
from pathlib import Path
from . import browser_broker, humanize, viewport, window
from .config import BROWSER_PROFILE_DIR, ARTIFACTS_DIR, load_config
from .policy import BridgeError, host_is_private, dev_port_allowed, workspace_get

CFG = load_config()
_pw = None
_ctx = None
_pages: dict[str, dict] = {}      # page_id -> {"page": Page, "workspace_id": str, "console": deque, "failed": deque}
_lock = asyncio.Lock()
_engine = {"channel": None, "driver": None}
DEFAULT_SIZE = (1280, 900)        # browser_open's default size: with a real viewport it means "the tab's own window"
# Set by stdio.py: managed-browser calls go to the launchd service, which owns the one logged-in profile (see browser_broker).
CLIENT_MODE = False
# Inside the service: the pid of the stdio bridge a call came from. None means the service's own tools and agents.
_caller: contextvars.ContextVar[int | None] = contextvars.ContextVar("browser_caller", default=None)
MAX_PAGES_PER_OWNER = 8
MAX_PAGES_TOTAL = 32


def _over_ssh() -> bool:
    return bool(os.environ.get("SSH_CONNECTION"))


def _service_only() -> bool:
    """May this client process open the browser profile itself when the broker is down? Never for a configured (cloned,
    signed-in) executable; never for a process started over ssh unless browser_service_only is explicitly false; always
    no when browser_service_only is true."""
    if CFG.get("browser_executable"):
        return True
    flag = CFG.get("browser_service_only")
    return bool(flag) if flag is not None else _over_ssh()


def _brokered(fn):
    """First positional argument is a page_id unless the call opens something new."""
    name = fn.__name__

    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        if not CLIENT_MODE:
            return await fn(*args, **kwargs)
        target = kwargs.get("page_id", args[0] if args else None)
        if name not in ("open_page", "pages_info") and target in _pages:   # a local tab from when the service was down, or a CDP attach
            return await fn(*args, **kwargs)
        try:
            return await browser_broker.call(name, list(args), kwargs)
        except browser_broker.BrokerUnavailable as e:
            if name == "open_page" and _service_only():
                # Only the service may open the profile. A second process opening it (an ssh session without Keychain
                # access, a stdio bridge racing a restart) has dropped a cloned profile's cookies before (2026-11-04),
                # leaves the service unable to get the profile back, and over ssh its browser dies with the connection.
                where = "on that Mac (over ssh: you are connected from another machine)" if _over_ssh() else "on this Mac"
                raise BridgeError("offline", f"the ScopeRail browser service is not running ({e}), and its browser profile "
                                  f"is opened only by the service. Start it yourself from your own shell {where} with "
                                  "`scoperailctl start` (it only starts the service; where scoperailctl is not installed, "
                                  "`launchctl kickstart gui/$(id -u)/io.github.hanpuli.scoperail`), then retry and tell the user what you did.")
            if name in ("open_page", "pages_info"):
                return await fn(*args, **kwargs)
            raise BridgeError("offline", f"browser service is not running, and page {target} was opened through it: {e}")
    return wrapper


def _profile_holder() -> int | None:
    """Pid of a live browser already using the profile. Launching against it would only open a stray window there and exit."""
    try:
        pid = os.readlink(BROWSER_PROFILE_DIR / "SingletonLock").rsplit("-", 1)[-1]
    except OSError:
        return None
    if not pid.isdigit():
        return None
    out = subprocess.run(["ps", "-o", "command=", "-p", pid], capture_output=True, text=True, timeout=5).stdout
    return int(pid) if str(BROWSER_PROFILE_DIR) in out else None


def _real_viewport() -> bool:
    return bool(CFG.get("browser_real_viewport", True))


def _humanize() -> bool:
    return bool(CFG.get("browser_humanize", True))


_CGNAT = ipaddress.ip_network("100.64.0.0/10")   # Tailscale addresses


def _own_network(url: str) -> bool:
    """The user's own services (loopback, LAN, tailnet: a home dashboard, a HomeLab) run no bot checks, so hand-like input
    there would only cost time. Judged from the URL alone, without a DNS lookup on the service's event loop."""
    h = (urllib.parse.urlsplit(url).hostname or "").lower()
    if not h:
        return False
    if h == "localhost" or h.endswith((".localhost", ".local", ".lan", ".home.arpa", ".ts.net")):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local or ip in _CGNAT


async def _pw_start() -> None:
    global _pw
    if _pw is not None:
        return
    async_playwright = None
    if (CFG.get("browser_driver") or "patchright") == "patchright":
        try:
            from patchright.async_api import async_playwright
            _engine["driver"] = "patchright"
        except ImportError:   # not installed: plain Playwright still works, it is just visible to CDP checks
            async_playwright = None
    if async_playwright is None:
        try:
            from playwright.async_api import async_playwright
            _engine["driver"] = "playwright"
        except ImportError:
            raise BridgeError("missing_dependency", "playwright not installed in the bridge venv")
    _pw = await async_playwright().start()


async def _ensure() -> None:
    global _pw, _ctx
    if _ctx is not None:
        return
    await _pw_start()
    BROWSER_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    holder = _profile_holder()
    if holder:
        raise BridgeError("conflict", f"the browser profile is held by pid {holder}, a process other than this bridge. "
                          "Sub-agents run from a local stdio bridge need the profile to themselves; run them through the service. "
                          "A bridge started before the browser service existed keeps the profile until its browser closes.")
    last = None
    exe = CFG.get("browser_executable")
    headless = bool(CFG.get("browser_headless", True))
    # A configured executable (Comet with the user's cloned profile, set by `scoperailctl browser use-comet`) is the only
    # engine tried: falling back to Chrome or Chromium would open that cloned profile with a mock keychain, which cannot
    # decrypt its cookies and may drop them from the profile on first start. Without one: Google Chrome, then Playwright's
    # bundled Chromium, on the bridge's own empty profile.
    engines = [("custom", exe)] if exe else [("chrome", None), (None, None)]
    for channel, path in engines:
        try:
            # --enable-automation (a Playwright default) sets navigator.webdriver=true, which Cloudflare's managed challenge
            # on chatgpt.com turns into an endless "Just a moment..." page (seen 2026-09-17). The bridge drives real,
            # logged-in sites on the user's behalf, so it must not announce itself as a bot.
            kw = dict(headless=headless, accept_downloads=True, service_workers="block",
                      args=["--disable-background-networking"], ignore_default_args=["--enable-automation"])
            if _engine["driver"] != "patchright":   # patchright adds this itself
                kw["args"].append("--disable-blink-features=AutomationControlled")
            else:
                # Playwright passes --disable-extensions and patchright drops it. With the cloned Comet profile that wakes
                # Perplexity's own agent extensions ("Comet", "comet-agent": debugger, cookies and scripting on every
                # site) inside the browser that holds the user's logins. Pages cannot list extensions, so this costs
                # nothing in detectability; it keeps them off as before. Same for Comet's built-in Dark Reader, which
                # would restyle every page and leave darkreader nodes in the DOM.
                kw["args"] += ["--disable-extensions", "--disable-component-extensions-with-background-pages"]
            kw["args"] += window.launch_args(CFG)   # browser_window_size, if set
            if _real_viewport():
                kw["no_viewport"] = True
            else:
                kw["viewport"] = {"width": DEFAULT_SIZE[0], "height": DEFAULT_SIZE[1]}
            if path:
                # Playwright adds --use-mock-keychain by default; with the user's cloned Comet profile the cookies are
                # encrypted with the real "Comet Safe Storage" Keychain key, so the mock keychain must be disabled.
                kw["executable_path"] = path
                kw["ignore_default_args"].append("--use-mock-keychain")
            else:
                kw["channel"] = channel
            _ctx = await _pw.chromium.launch_persistent_context(str(BROWSER_PROFILE_DIR), **kw)
            _engine["channel"] = path or channel or "chromium"
            break
        except Exception as e:  # engine missing / failed to start
            last = e
    if _ctx is None:
        if exe:
            raise BridgeError("missing_dependency", f"the configured browser {exe} did not start: {last}. Not falling back to another "
                              "browser, which could wipe the cloned profile's sign-ins. Ask the user to check that browser.")
        raise BridgeError("missing_dependency", f"no browser engine available: {last}")
    _ctx.on("close", _context_closed)
    await _ctx.route("**/*", _route)
    await _after_launch()


async def _after_launch() -> None:
    """Give the first window the chosen size and, in the minimised mode, put it in the Dock and hand keyboard focus back
    (launching activates the browser). Best effort: a window that cannot be arranged must not stop the browser."""
    if CFG.get("browser_headless", True):
        return
    try:
        s = window.size(CFG)
        if s:
            await window.resize(_ctx, *s)
        if window.background(CFG):
            if not s and _ctx.pages:   # tabs will not grow a minimised window, so give it the default size first
                await viewport.fit_window(_ctx.pages[0], *DEFAULT_SIZE)
            await window.minimize(_ctx)
            await asyncio.to_thread(window.give_focus_back, _profile_holder())
    except Exception:
        pass


def _context_closed(ctx) -> None:
    """The browser quit or was killed. A dead context left in place would fail every later call until the process restarts."""
    global _ctx
    if ctx is _ctx:
        _ctx = None
    _engine["channel"] = None
    for pid in [k for k, e in _pages.items() if not e.get("cdp")]:
        del _pages[pid]


async def _route(route, request) -> None:
    url = request.url
    u = urllib.parse.urlsplit(url)
    try:  # service-worker requests (cloned profiles carry SW registrations) have no frame; policy still applies below
        page = request.frame.page if request.frame else None
    except Exception:
        page = None
    entry = next((e for e in _pages.values() if e["page"] is page), None)
    ws_id = entry["workspace_id"] if entry else None
    if u.scheme in ("data", "blob", "about"):
        return await route.continue_()
    if u.scheme not in ("http", "https"):
        return await route.abort("blockedbyclient")
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    if port in (CFG["admin_port"], CFG["listen_port"]) and host_is_private(host):
        return await route.abort("blockedbyclient")
    if host_is_private(host):
        if host in ("localhost", "127.0.0.1", "::1", "[::1]") and ws_id and dev_port_allowed(ws_id, port):
            return await route.continue_()
        # A trusted-host workspace already runs arbitrary shell as the user (curl to the tailnet included), so its pages
        # may browse private/tailnet services too (dashboard :8787, Forgejo, Paperless). Sandboxed-only workspaces stay
        # blocked; the bridge's own admin/listen ports are blocked above regardless of profile.
        if ws_id:
            try:
                if "trusted-host" in workspace_get(ws_id)["profiles"]:
                    return await route.continue_()
            except BridgeError:
                pass
        if entry is not None:
            entry["failed"].append({"url": url[:300], "reason": "blocked_by_bridge_policy: private/tailnet destination", "ts": time.time()})
        return await route.abort("blockedbyclient")
    await route.continue_()


_cdp: dict[str, dict] = {}   # cdp_url -> {"browser": Browser}


def _validate_cdp_workspace(workspace_id: str, cdp_url: str) -> None:
    ws = workspace_get(workspace_id)
    if "trusted-host" not in ws["profiles"]:
        raise BridgeError("permission_denied", "attaching to the user's own browser requires a trusted-host workspace")
    u = urllib.parse.urlsplit(cdp_url)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise BridgeError("permission_denied", "cdp_url must be a loopback http://127.0.0.1:<port> DevTools endpoint")


async def _connect_cdp(workspace_id: str, cdp_url: str, timeout_ms: int = 10000):
    _validate_cdp_workspace(workspace_id, cdp_url)
    await _pw_start()
    ent = _cdp.get(cdp_url)
    if ent is None or not ent["browser"].is_connected():
        try:
            br = await _pw.chromium.connect_over_cdp(cdp_url, timeout=timeout_ms)
        except Exception as e:
            raise BridgeError("offline", f"no DevTools browser at {cdp_url}: {str(e)[:200]}")
        ent = _cdp[cdp_url] = {"browser": br}
    return ent["browser"]


def _wire_page(pid: str, page, workspace_id: str, cdp_url: str | None = None, external: bool = False) -> dict:
    entry = {
        "page": page, "workspace_id": workspace_id,
        "console": deque(maxlen=500), "failed": deque(maxlen=200),
        "opened": time.time(), "external": external,
    }
    if cdp_url:
        entry["cdp"] = cdp_url
    _pages[pid] = entry
    page.on("console", lambda m: entry["console"].append({"type": m.type, "text": m.text[:1000], "ts": time.time()}))
    page.on("pageerror", lambda e: entry["console"].append({"type": "pageerror", "text": str(e)[:1000], "ts": time.time()}))
    page.on("requestfailed", lambda r: entry["failed"].append({"url": r.url[:300], "reason": (r.failure or "")[:200], "ts": time.time()}))
    page.on("response", lambda r: entry["failed"].append({"url": r.url[:300], "reason": f"http_{r.status}", "ts": time.time()}) if r.status >= 400 else None)
    return entry


async def cdp_pages(workspace_id: str, cdp_url: str = "http://127.0.0.1:9222", timeout_ms: int = 10000) -> dict:
    """List existing tabs in a loopback DevTools browser without creating or navigating anything."""
    async with _lock:
        browser = await _connect_cdp(workspace_id, cdp_url, timeout_ms)
        pages = []
        index = 0
        for context_index, ctx in enumerate(browser.contexts):
            for page in ctx.pages:
                try:
                    title = await page.title()
                except Exception:
                    title = ""
                existing = next((pid for pid, e in _pages.items() if e["page"] is page), None)
                pages.append({
                    "page_index": index,
                    "context_index": context_index,
                    "url": page.url,
                    "title": title,
                    "attached_page_id": existing,
                    "closed": page.is_closed(),
                })
                index += 1
        return {"cdp_url": cdp_url, "pages": pages, "count": len(pages)}


async def attach_existing_cdp(
    workspace_id: str,
    cdp_url: str = "http://127.0.0.1:9222",
    page_index: int | None = None,
    url_contains: str | None = None,
    title_contains: str | None = None,
    timeout_ms: int = 10000,
) -> dict:
    """Attach to one tab that is already open in the user's DevTools-enabled browser.

    This does not navigate and marks the tab as external: browser_close unregisters
    the MCP page without closing the user's pre-existing tab.
    """
    async with _lock:
        browser = await _connect_cdp(workspace_id, cdp_url, timeout_ms)
        candidates = []
        index = 0
        for ctx in browser.contexts:
            for page in ctx.pages:
                try:
                    title = await page.title()
                except Exception:
                    title = ""
                item = (index, page, title)
                if page_index is not None and index != int(page_index):
                    index += 1
                    continue
                if url_contains is not None and url_contains.lower() not in page.url.lower():
                    index += 1
                    continue
                if title_contains is not None and title_contains.lower() not in title.lower():
                    index += 1
                    continue
                candidates.append(item)
                index += 1

        if not candidates:
            raise BridgeError("not_found", "no existing CDP tab matched; call browser_cdp_pages first")
        if len(candidates) > 1:
            preview = [{"page_index": i, "url": p.url, "title": t} for i, p, t in candidates[:20]]
            raise BridgeError("conflict", f"multiple existing tabs matched; choose page_index. candidates={preview}")

        idx, page, title = candidates[0]
        existing = next((pid for pid, e in _pages.items() if e["page"] is page), None)
        if existing:
            return {"page_id": existing, "page_index": idx, "url": page.url, "title": title, "cdp_url": cdp_url, "reused": True, "external": True}
        if len(_pages) >= 8:
            raise BridgeError("rate_limited", "too many open pages; close/detach some with browser_close")
        pid = "page_" + uuid.uuid4().hex[:8]
        _wire_page(pid, page, workspace_id, cdp_url, external=True)
        return {"page_id": pid, "page_index": idx, "url": page.url, "title": title, "cdp_url": cdp_url, "reused": False, "external": True}


async def attach_cdp(workspace_id: str, cdp_url: str, url: str, wait_until: str = "domcontentloaded", timeout_ms: int = 30000) -> dict:
    """Open a tab in one of the user's OWN already-running Chromium browsers that exposes a loopback DevTools port.
    Trusted-host workspaces only: it is the user's real browser with existing sessions; no managed-browser route policing is
    applied because the externally launched profile already has the user's normal network access."""
    ws = workspace_get(workspace_id)
    if "trusted-host" not in ws["profiles"]:
        raise BridgeError("permission_denied", "attaching to the user's own browser requires a trusted-host workspace")
    u = urllib.parse.urlsplit(cdp_url)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise BridgeError("permission_denied", "cdp_url must be a loopback http://127.0.0.1:<port> DevTools endpoint")
    async with _lock:
        await _pw_start()
        if len(_pages) >= 8:
            raise BridgeError("rate_limited", "too many open pages; close some with browser_close")
        ent = _cdp.get(cdp_url)
        if ent is None or not ent["browser"].is_connected():
            try:
                br = await _pw.chromium.connect_over_cdp(cdp_url, timeout=timeout_ms)
            except Exception as e:
                raise BridgeError("offline", f"no DevTools browser at {cdp_url}: {str(e)[:200]}")
            ent = _cdp[cdp_url] = {"browser": br}
        ctx = ent["browser"].contexts[0] if ent["browser"].contexts else await ent["browser"].new_context()
        page = await ctx.new_page()
        pid = "page_" + uuid.uuid4().hex[:8]
        entry = {"page": page, "workspace_id": workspace_id, "console": deque(maxlen=500), "failed": deque(maxlen=200), "opened": time.time(), "cdp": cdp_url,
                 "owner": _caller.get()}   # None in a stdio bridge as before; the calling bridge's pid when the service opens it (takeover_cdp_open)
        _pages[pid] = entry
        page.on("console", lambda m: entry["console"].append({"type": m.type, "text": m.text[:1000], "ts": time.time()}))
        page.on("pageerror", lambda e: entry["console"].append({"type": "pageerror", "text": str(e)[:1000], "ts": time.time()}))
        page.on("requestfailed", lambda r: entry["failed"].append({"url": r.url[:300], "reason": (r.failure or "")[:200], "ts": time.time()}))
    return await navigate(pid, url, wait_until, timeout_ms)


def _entry(page_id: str) -> dict:
    e = _pages.get(page_id)
    if not e or e.get("owner") != _caller.get():   # other sessions' tabs do not exist as far as this caller is concerned
        raise BridgeError("not_found", f"unknown page {page_id}; call browser_open first")
    return e


@_brokered
async def open_page(workspace_id: str, url: str, width: int = 1280, height: int = 900, color_scheme: str = "light",
                    wait_until: str = "domcontentloaded", timeout_ms: int = 30000, init_script: str | None = None) -> dict:
    workspace_get(workspace_id)
    async with _lock:
        await _ensure()
        owner = _caller.get()
        if sum(e.get("owner") == owner for e in _pages.values()) >= MAX_PAGES_PER_OWNER or len(_pages) >= MAX_PAGES_TOTAL:
            raise BridgeError("rate_limited", "too many open pages; close some with browser_close")
        page = None
        if window.background(CFG):   # behind the current tab: the window stays where it is and nobody loses focus
            try:
                page = await window.new_background_page(_ctx)
            except Exception:
                page = None
        if page is None:
            page = await _ctx.new_page()
        pid = "page_" + uuid.uuid4().hex[:8]
        entry = {"page": page, "workspace_id": workspace_id, "console": deque(maxlen=500), "failed": deque(maxlen=200), "opened": time.time(), "owner": owner,
                 "human": {}}
        _pages[pid] = entry
        page.on("console", lambda m: entry["console"].append({"type": m.type, "text": m.text[:1000], "ts": time.time()}))
        page.on("pageerror", lambda e: entry["console"].append({"type": "pageerror", "text": str(e)[:1000], "ts": time.time()}))
        page.on("requestfailed", lambda r: entry["failed"].append({"url": r.url[:300], "reason": (r.failure or "")[:200], "ts": time.time()}))
        page.on("response", lambda r: entry["failed"].append({"url": r.url[:300], "reason": f"http_{r.status}", "ts": time.time()}) if r.status >= 400 else None)
    if not _real_viewport() or (width, height) != DEFAULT_SIZE:
        await viewport.set_size(page, width, height)
    elif not window.size(CFG):   # the profile restores whatever window size it last had (seen: 495 px wide); give it a desktop-sized real window
        try:   # a minimised window is left alone in the minimised mode: growing it would pop it up on the user's screen
            await viewport.fit_window(page, width, height, restore=not window.background(CFG))
        except Exception:
            pass
    await page.emulate_media(color_scheme=color_scheme)
    if init_script:   # runs before any page script on every navigation of this page only (used by agents.py)
        await page.add_init_script(init_script)
    return await navigate(pid, url, wait_until, timeout_ms)


@_brokered
async def navigate(page_id: str, url: str, wait_until: str = "domcontentloaded", timeout_ms: int = 30000) -> dict:
    e = _entry(page_id); page = e["page"]
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https"):
        raise BridgeError("permission_denied", "only http(s) URLs")
    try:
        resp = await page.goto(url, wait_until=wait_until, timeout=timeout_ms)
    except Exception as ex:
        return {"page_id": page_id, "url": page.url, "ok": False, "error": str(ex)[:500], "blocked": any("blocked_by_bridge" in f["reason"] for f in e["failed"])}
    return {"page_id": page_id, "url": page.url, "ok": True, "status": resp.status if resp else None, "title": await page.title()}


@_brokered
async def snapshot(page_id: str, mode: str = "aria", max_chars: int = 30000, selector: str = "body") -> dict:
    e = _entry(page_id); page = e["page"]
    if mode == "aria":
        text = await page.locator(selector).first.aria_snapshot()
    elif mode == "text":
        text = await page.locator(selector).first.inner_text()
    elif mode == "html":
        text = await page.locator(selector).first.inner_html()
    else:
        raise BridgeError("invalid_argument", "mode must be aria|text|html")
    return {"page_id": page_id, "url": page.url, "title": await page.title(), "mode": mode, "content": text[:max_chars], "truncated": len(text) > max_chars}


@_brokered
async def act(page_id: str, action: str, selector: str | None = None, text: str | None = None, key: str | None = None,
              dx: int = 0, dy: int = 0, timeout_ms: int = 10000, value: str | None = None) -> dict:
    e = _entry(page_id); page = e["page"]
    loc = page.locator(selector).first if selector else None
    if _humanize() and not _own_network(page.url) and await _act_human(e, action, loc, text, dx, dy, timeout_ms):
        return {"page_id": page_id, "action": action, "url": page.url, "title": await page.title()}
    if action == "click":
        await loc.click(timeout=timeout_ms)
    elif action == "dblclick":
        await loc.dblclick(timeout=timeout_ms)
    elif action == "type":
        await loc.fill(text or "", timeout=timeout_ms)
    elif action == "press":
        await (loc.press(key, timeout=timeout_ms) if loc else page.keyboard.press(key))
    elif action == "hover":
        await loc.hover(timeout=timeout_ms)
    elif action == "select":
        await loc.select_option(value, timeout=timeout_ms)
    elif action == "check":
        await loc.check(timeout=timeout_ms)
    elif action == "scroll":
        await (loc.scroll_into_view_if_needed(timeout=timeout_ms) if loc else page.mouse.wheel(dx, dy))
    elif action == "wait":
        await (loc.wait_for(timeout=timeout_ms) if loc else page.wait_for_timeout(min(timeout_ms, 10000)))
    elif action == "back":
        await page.go_back(timeout=timeout_ms)
    elif action == "reload":
        await page.reload(timeout=timeout_ms)
    else:
        raise BridgeError("invalid_argument", "action must be click|dblclick|type|press|hover|select|check|scroll|wait|back|reload")
    return {"page_id": page_id, "action": action, "url": page.url, "title": await page.title()}


async def _evaluate_main(page, expression: str):
    """browser_evaluate runs in the page's own JS world, as it always has, so page globals stay readable. patchright
    evaluates in an isolated world by default (that is what keeps it invisible); asking for the main world is explicit."""
    if _engine.get("driver") == "patchright":
        try:
            return await page.evaluate(expression, isolated_context=False)
        except TypeError:   # a page object from plain Playwright (tests)
            pass
    return await page.evaluate(expression)


async def _act_human(e: dict, action: str, loc, text: str | None, dx: int, dy: int, timeout_ms: int) -> bool:
    """The hand-like version of an action, or False to let Playwright do it (no selector, no box, covered, in a frame,
    a rich editor). A timeout waiting for the element is the same error Playwright's own action would raise."""
    page, state = e["page"], e.setdefault("human", {})
    try:
        if action in ("click", "dblclick") and loc is not None:
            return await humanize.click(page, state, loc, timeout_ms, 2 if action == "dblclick" else 1)
        if action == "hover" and loc is not None:
            return await humanize.hover(page, state, loc, timeout_ms)
        if action == "type" and loc is not None:
            return await humanize.type_text(page, state, loc, text or "", timeout_ms)
        if action == "scroll" and loc is None and (dx or dy):
            await humanize.wheel(page, state, dx, dy)
            return True
    except Exception as ex:
        if type(ex).__name__ == "TimeoutError":
            raise
        state.pop("mouse", None)   # the page may have navigated mid-move; start the next path afresh
    return False


@_brokered
async def evaluate(page_id: str, expression: str) -> dict:
    e = _entry(page_id)
    try:
        val = await _evaluate_main(e["page"], expression)
    except Exception as ex:
        return {"page_id": page_id, "ok": False, "error": str(ex)[:1000]}
    s = val if isinstance(val, (int, float, bool, type(None))) else str(val)
    return {"page_id": page_id, "ok": True, "result": s if not isinstance(s, str) else s[:50000], "truncated": isinstance(s, str) and len(s) > 50000}


@_brokered
async def screenshot(page_id: str, full_page: bool = False, selector: str | None = None, fmt: str = "png", quality: int = 80,
                     save_as: str | None = None) -> dict:
    e = _entry(page_id); page = e["page"]
    kw = {"type": fmt, "full_page": full_page, "scale": "css"}   # CSS pixels: a Retina tab is not four times the bytes
    if fmt == "jpeg":
        kw["quality"] = quality
    data = await (page.locator(selector).first.screenshot(**{k: v for k, v in kw.items() if k != "full_page"}) if selector else page.screenshot(**kw))
    out = ARTIFACTS_DIR / e["workspace_id"] / "screenshots"
    out.mkdir(parents=True, exist_ok=True)
    name = save_as or f"{int(time.time())}-{uuid.uuid4().hex[:6]}.{'jpg' if fmt == 'jpeg' else 'png'}"
    p = out / Path(name).name
    p.write_bytes(data)
    return {"page_id": page_id, "url": page.url, "path": str(p), "bytes": len(data), "mime": f"image/{fmt}", "base64": base64.b64encode(data).decode()}


@_brokered
async def console(page_id: str, clear: bool = False) -> dict:
    e = _entry(page_id)
    out = {"page_id": page_id, "console": list(e["console"]), "network_failures": list(e["failed"])}
    if clear:
        e["console"].clear(); e["failed"].clear()
    return out


@_brokered
async def set_viewport(page_id: str, width: int, height: int, color_scheme: str | None = None) -> dict:
    """width or height 0 (or less) drops any emulated size: the tab goes back to its real window."""
    e = _entry(page_id); page = e["page"]
    if width <= 0 or height <= 0:
        if not await viewport.clear(page):
            raise BridgeError("conflict", "this tab's size comes from Playwright's own viewport emulation, which cannot be dropped; set a size instead")
    else:
        await viewport.set_size(page, width, height)
    if color_scheme:
        await page.emulate_media(color_scheme=color_scheme)
    now = await viewport.measured(page)
    return {"page_id": page_id, "width": now["width"], "height": now["height"], "emulated": viewport.size(page) is not None, "color_scheme": color_scheme}


@_brokered
async def takeover_start(page_id: str, ttl_seconds: int = 900, mobile: bool = True) -> dict:
    """One-time link that lets the user drive this tab from their phone to sign in themselves (see takeover.py)."""
    from . import takeover
    return await takeover.start(page_id, _entry(page_id), ttl_seconds, mobile)


@_brokered
async def takeover_cdp_open(workspace_id: str, cdp_url: str, url: str, ttl_seconds: int = 900, mobile: bool = True) -> dict:
    """Open `url` in a new tab of the user's own DevTools browser (e.g. a Chrome started with --remote-debugging-port=9222) from inside the
    service, and hand that tab over. A CDP tab attached by a stdio bridge lives in that process, out of the takeover
    server's reach, so the service opens it. Keep using the returned page_id: every brokered call reaches it."""
    opened = await attach_cdp(workspace_id, cdp_url, url)
    pid = opened["page_id"]
    try:
        await _pages[pid]["page"].bring_to_front()   # a background tab may not paint, and the takeover view is screenshots
    except Exception:
        pass
    from . import takeover
    out = await takeover.start(pid, _entry(pid), ttl_seconds, mobile)
    out["opened"] = {k: opened.get(k) for k in ("ok", "status", "title", "error")}
    return out


@_brokered
async def takeover_status(page_id: str) -> dict:
    _entry(page_id)
    from . import takeover
    return await takeover.status(page_id)


async def close(page_id: str | None = None, protected: set[str] | None = None) -> dict:
    """Close one page, or everything. `protected` page_ids (tabs of sub-agent runs still in progress) are never closed and keep the
    browser alive — a bare browser_close from the main session used to kill running sub-agents (TargetClosedError, 2026-09-17)."""
    global _ctx, _pw
    protected = protected or set()
    if CLIENT_MODE and not (page_id and page_id in _pages):
        try:
            remote = await browser_broker.call("close", [page_id], {})
        except browser_broker.BrokerUnavailable as e:
            if page_id:
                raise BridgeError("offline", f"browser service is not running, and page {page_id} was opened through it: {e}")
            remote = {"closed": []}
        if page_id:
            return remote
        if not _pages and not _cdp and not _ctx:
            return remote
        local = await _close_local(None, protected)
        return {**local, "closed": remote.get("closed", []) + local.get("closed", [])}
    return await _close_local(page_id, protected)


async def _close_local(page_id: str | None, protected: set[str]) -> dict:
    global _ctx, _pw
    owner = _caller.get()
    if page_id:
        if page_id in protected:
            return {"closed": [], "protected": [page_id]}
        e = _pages.get(page_id)
        if e and e.get("owner") != owner:
            e = None
        if e:
            del _pages[page_id]
        if e and not e.get("external"):
            await e["page"].close()
        return {"closed": [page_id] if e else [], "detached_external": bool(e and e.get("external"))}
    ids = [pid for pid, e in _pages.items() if pid not in protected and e.get("owner") == owner]
    detached_external = []
    for pid in ids:
        try:
            entry = _pages.pop(pid)
            if entry.get("external"):
                detached_external.append(pid)
            else:
                await entry["page"].close()
        except Exception:
            pass
    if protected & set(_pages):
        return {"closed": ids, "detached_external": detached_external,
                "protected": sorted(protected & set(_pages)), "browser_stopped": False}
    if _pages:   # other sessions still have tabs open
        return {"closed": ids, "detached_external": detached_external, "browser_stopped": False}
    if _ctx and window.keep_alive(CFG):   # kept running so session cookies (some sites' sign-in) survive between sessions
        return {"closed": ids, "detached_external": detached_external, "browser_stopped": False, "kept_alive": True}
    # Do not call Browser.close() on CDP connections: that can close the user's
    # real browser, not merely our transport.  Stopping Playwright drops the
    # client connection while leaving external browser processes/tabs untouched.
    _cdp.clear()
    if _ctx:
        await _ctx.close(); _ctx = None
    if _pw:
        await _pw.stop(); _pw = None
    return {"closed": ids, "browser_stopped": True}


async def reap_dead_owners() -> list[str]:
    """Close the tabs of stdio bridges that exited without closing them, then release the browser if nothing is left."""
    global _ctx
    reaped = []
    for pid, e in list(_pages.items()):
        owner = e.get("owner")
        if not owner:
            continue
        try:
            os.kill(owner, 0)
        except ProcessLookupError:
            _pages.pop(pid, None)
            reaped.append(pid)
            try:
                await e["page"].close()
            except Exception:
                pass
        except PermissionError:
            pass
    if reaped and not _pages and _ctx and not window.keep_alive(CFG):
        await _ctx.close()
        _ctx = None
    return reaped


@_brokered
async def pages_info() -> dict:
    owner = _caller.get()
    return {"pages": list_pages(), "engine": engine(), "other_session_pages": sum(e.get("owner") != owner for e in _pages.values())}


# Sub-agents drive the Page object directly, so they cannot go through the broker.
open_page_local = open_page.__wrapped__


# --- The window, for local clients of the broker -----------------------------------------------------------------------
# Reached only through the broker socket (a local client speaks its line protocol directly); no MCP tool exposes these.

def _headed() -> bool:
    return _ctx is not None and not CFG.get("browser_headless", True)


async def window_state() -> dict:
    """The window settings and what is open. Never starts the browser."""
    wins = []
    if _headed():
        try:
            wins = await window.windows(_ctx)
        except Exception:
            wins = []
    return {"running": _ctx is not None, "headless": bool(CFG.get("browser_headless", True)),
            "mode": window.mode(CFG), "size": list(window.size(CFG) or []) or None, "keep_alive": window.keep_alive(CFG),
            "windows": wins, "pages": len(_pages), "own_pages": list_pages(), "pid": _profile_holder() if _ctx is not None else None}


async def window_settings(mode: str | None = None, size: list | None = None, keep_alive: bool | None = None) -> dict:
    """Apply window settings at run time (e.g. after a local client has written them to config.json), without a
    restart. size [] clears it."""
    if mode is not None and mode not in window.MODES:
        raise BridgeError("invalid_argument", f"window mode must be one of {window.MODES}")
    parsed = None
    if size is not None and list(size) not in ([], [0, 0]):
        parsed = window.parse_size(size)
        if not parsed:
            raise BridgeError("invalid_argument", f"window size must be [width, height] between {window.MIN_SIZE} and {window.MAX_SIZE}")
    if mode is not None:
        CFG["browser_window_mode"] = mode
    if size is not None:
        CFG["browser_window_size"] = list(parsed) if parsed else None
    if keep_alive is not None:
        CFG["browser_keep_alive"] = bool(keep_alive)
    if _headed():
        if parsed:
            await window.resize(_ctx, *parsed)
        if mode == "minimized":
            await window.minimize(_ctx)
            await asyncio.to_thread(window.give_focus_back, _profile_holder())
        elif mode == "normal":
            await window.restore(_ctx)
    return await window_state()


async def window_show(page_id: str | None = None) -> dict:
    """Bring the browser to the front for the user, e.g. to sign in on this Mac. page_id: one of the caller's tabs."""
    if not _headed():
        raise BridgeError("offline", "the browser is not running in a window")
    await window.restore(_ctx)
    page = _entry(page_id)["page"] if page_id else (_ctx.pages[-1] if _ctx.pages else None)
    if page is not None:
        await page.bring_to_front()
    await asyncio.to_thread(window.bring_forward, _profile_holder())
    return await window_state()


async def window_hide() -> dict:
    """Minimise every window and hand keyboard focus back to the app the user was in."""
    if _headed():
        await window.minimize(_ctx)
        await asyncio.to_thread(window.give_focus_back, _profile_holder())
    return await window_state()


def list_pages() -> list[dict]:
    owner = _caller.get()
    return [{
        "page_id": k, "workspace_id": v["workspace_id"], "url": v["page"].url,
        "opened": v["opened"], "browser": v.get("cdp") or "managed",
        "external": bool(v.get("external")),
    } for k, v in _pages.items() if v.get("owner") == owner]


def engine() -> dict:
    """Configured engine (known before the lazy launch) plus whether it is currently running."""
    exe = CFG.get("browser_executable")
    return {"configured": exe or "chrome/chromium (bundled)", "headless": bool(CFG.get("browser_headless", True)),
            "running": _engine["channel"] is not None, "profile": "cloned-comet" if exe and "Comet" in exe else "empty",
            "driver": _engine["driver"] or (CFG.get("browser_driver") or "patchright"),
            "real_viewport": _real_viewport(), "humanize": _humanize(),
            "window": window.mode(CFG), "window_size": window.size(CFG), "keep_alive": window.keep_alive(CFG)}
