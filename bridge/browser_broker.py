"""Share the one logged-in managed browser between every bridge process.

A Chromium profile can only be open in one process, and every local stdio bridge (one per Claude session) plus the
launchd service wanted it. The service now owns the browser and the stdio bridges forward their browser calls to it.

Why not simply give the browser a --remote-debugging-port and let everybody connect: a sandboxed job may connect to
localhost:* even with network=off, so that port would hand it the user's logged-in sessions. The browser stays on
Playwright's private pipe. This socket needs a token kept in SECRETS_DIR, which the sandbox profile cannot read.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
from pathlib import Path

from .config import SECRETS_DIR, STATE_DIR
from .policy import BridgeError

SOCKET_PATH = STATE_DIR / "browser-broker.sock"
TOKEN_PATH = SECRETS_DIR / "browser-broker.token"
STREAM_LIMIT = 128 * 1024 * 1024  # screenshots come back as base64
CALL_TIMEOUT_SECONDS = 300
REAP_INTERVAL_SECONDS = 60
ALLOWED = frozenset({"open_page", "navigate", "snapshot", "act", "evaluate", "screenshot", "console", "set_viewport", "close", "pages_info",
                     "takeover_start", "takeover_status", "takeover_cdp_open",
                     "window_state", "window_settings", "window_show", "window_hide"})   # the window ones: local clients only, no MCP tool
log = logging.getLogger("scoperail.browser_broker")


class BrokerUnavailable(Exception):
    """Nothing is serving the socket, so the caller may fall back to a browser of its own."""


async def call(fn: str, args: list, kwargs: dict) -> dict:
    try:
        token = TOKEN_PATH.read_text().strip()
        reader, writer = await asyncio.open_unix_connection(str(SOCKET_PATH), limit=STREAM_LIMIT)
    except (FileNotFoundError, ConnectionRefusedError, NotADirectoryError) as e:
        raise BrokerUnavailable(str(e)) from e
    try:
        writer.write(json.dumps({"token": token, "pid": os.getpid(), "fn": fn, "args": args, "kwargs": kwargs}).encode() + b"\n")
        await writer.drain()
        try:
            line = await asyncio.wait_for(reader.readline(), CALL_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            raise BridgeError("timeout", f"browser service did not answer {fn} within {CALL_TIMEOUT_SECONDS}s")
    finally:
        writer.close()
    if not line:
        raise BridgeError("offline", f"browser service closed the connection during {fn}")
    reply = json.loads(line)
    if reply.get("ok"):
        return reply["result"]
    raise BridgeError(reply.get("code") or "internal", reply.get("message") or "browser service error")


def _write_token() -> str:
    token = secrets.token_urlsafe(32)
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    tmp = TOKEN_PATH.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token)
    tmp.replace(TOKEN_PATH)
    return token


async def _dispatch(req: dict, token: str) -> dict:
    from . import browser

    if not hmac.compare_digest(str(req.get("token") or ""), token):
        return {"ok": False, "code": "permission_denied", "message": "bad browser service token"}
    fn, pid = req.get("fn"), req.get("pid")
    if fn not in ALLOWED or not isinstance(pid, int) or pid <= 0:
        return {"ok": False, "code": "invalid_argument", "message": f"unsupported browser call {fn!r}"}
    await browser.reap_dead_owners()
    scope = browser._caller.set(pid)
    try:
        return {"ok": True, "result": await getattr(browser, fn)(*req.get("args", []), **req.get("kwargs", {}))}
    except BridgeError as e:
        return {"ok": False, "code": e.code, "message": e.message}
    except Exception as e:
        return {"ok": False, "code": "internal", "message": f"{type(e).__name__}: {e}"}
    finally:
        browser._caller.reset(scope)


async def serve(socket_path: Path = SOCKET_PATH) -> None:
    """Runs on the service's event loop, because Playwright objects belong to the loop that created them."""
    from . import browser

    token = _write_token()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), 10)
            reply = await _dispatch(json.loads(line), token)
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
        except (asyncio.TimeoutError, ValueError, ConnectionError) as e:
            log.warning("browser broker request dropped: %s", type(e).__name__)
        finally:
            writer.close()

    socket_path.unlink(missing_ok=True)
    previous = os.umask(0o177)  # the socket must never exist with looser permissions, not even briefly
    try:
        server = await asyncio.start_unix_server(handle, str(socket_path), limit=STREAM_LIMIT)
    finally:
        os.umask(previous)
    log.info("browser broker listening on %s", socket_path)
    async with server:
        while True:
            await asyncio.sleep(REAP_INTERVAL_SECONDS)
            try:
                await browser.reap_dead_owners()
            except Exception:
                log.exception("browser broker reap failed")
