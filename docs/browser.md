# Managed browser

ScopeRail runs one managed Chromium-family browser on the Mac and lends tabs to every client that calls `browser_*`.
The launchd service owns that browser; other ScopeRail processes (each local stdio client is one) reach it through a
broker on a 0600 unix socket in the state directory, so several coding-agent sessions share one signed-in profile
without starting browsers of their own. Tabs are isolated per calling process.

## Coding agents: a browser-only tool surface

A stdio client gets every ScopeRail tool unless told otherwise, because clients such as Claude Desktop have no shell or
file tools of their own. A coding agent that already has those (Claude Code, Codex CLI and similar) can ask for a subset:

```json
{"mcpServers": {"scoperail": {"command": "scoperail-stdio", "env": {"SCOPERAIL_TOOL_GROUPS": "browser"}}}}
```

or set `"stdio_tool_groups": ["browser"]` in `config.json` for every stdio client (`SCOPERAIL_TOOL_GROUPS=all` overrides
it for one). `core` (bridge_info, workspace_list/inspect/doctor) is always included. Groups: `browser`, `schedule`,
`exec`, `desktop`, `homelab`, `files`, `shells`, `git`, `state`, `skills`, `agents`. With a subset the client also gets
short browser-first instructions that only name tools it can call, and `bridge_info.mode` is
`local_stdio_for_coding_agent`. Unknown group names are ignored with a warning. The HTTP service always serves every tool.

## Driver, window size and input

- **Driver.** `browser_driver` defaults to `patchright`, a Playwright build that does not enable the CDP Runtime and
  Console domains page scripts can detect. `"playwright"` switches back. Two consequences: `browser_console` gets page
  errors and failed requests but not `console.*` messages; and without Google Chrome installed, patchright needs its own
  Chromium (`python -m patchright install chromium`). If neither is available, opening a page fails with
  `missing_dependency` rather than falling back to Playwright.
- **Window size.** Tabs show their real window instead of Playwright's viewport emulation, so the page sees the real
  screen size and devicePixelRatio. `browser_set_viewport` applies an explicit size through a CDP override that can be
  undone; width/height 0 drops it.
- **Input.** With `browser_humanize` on, `browser_act` clicks, hovers, short typing and wheel scrolls move like a hand:
  a curved cursor path, a held button, uneven key gaps. Long or rich text is still filled directly, and pages on the
  user's own network (loopback, private LAN ranges, `.local`/`.lan`/`.home.arpa`, Tailscale addresses and `.ts.net`
  names) always get plain Playwright input. Each humanized action takes longer than a plain one.
  `browser_humanize: false` turns it off everywhere. Using an agent on a third-party site is subject to that site's
  terms; this setting does not change what you are allowed to do there.

## Keeping the window out of the way

These apply to a headed browser (`browser_headless: false`); all are optional `config.json` keys.

- `browser_window_mode` is `"normal"` (default: new tabs come to the front) or `"minimized"`. Minimized keeps the window
  in the Dock, opens new tabs behind the current one and hands keyboard focus back after a launch, so `browser_open`
  never takes focus from what the user is typing in. Minimised tabs keep painting: screenshots, clicks and the takeover
  page work. Chromium does not allow a window fully off-screen, which is why the Dock is used.
- `browser_window_size: [width, height]` fixes the window size in screen points (600 to 8000 per side). Unset, a tab's
  content area is grown to at least 1280x900 as before.
- `browser_keep_alive: true` keeps the browser running when no session has a tab open. Closing it normally makes the
  next start drop session cookies, which is where some sites keep their sign-in.

A local client can change these at run time through the broker socket (`window_settings`; `window_state`,
`window_show` and `window_hide` read the state, bring the window forward or minimise it). No MCP tool exposes them.

## Handing a tab to the user's phone

Sign-in walls, QR-code logins and CAPTCHAs are for the user, not the agent. `browser_takeover(page_id)` returns a one-time
link to a page that shows the live tab; the user taps, drags and types there and the input goes straight to the tab,
never through the MCP client or the audit log. The caller polls `browser_takeover_status` until `done` and continues in
the same tab. Popups opened by the page (OAuth, WeChat login) are followed.

The takeover server listens on `127.0.0.1:<takeover_port>` (default 8809) inside the launchd service. Publish it to your
tailnet only, never with Funnel:

```sh
tailscale serve --bg --https=8446 http://127.0.0.1:8809
```

Links use the Mac's tailnet DNS name on port `takeover_tailnet_port` (default 8446); set `takeover_public_url` to
override. The token in the link is the only credential (192 random bits, in memory, one live session per tab). The page
is in English; `"takeover_language": "zh"` switches it to Chinese.

## Using a profile you are already signed in to

`scoperailctl browser clone-profile --executable <browser-binary> --profile <profile-dir>` copies an existing
Chromium-family profile and points the managed browser at that executable (`use-comet` is a shortcut for Comet). It is a
copy, not a live share: sites the user later signs in to inside the managed browser (for example through a takeover)
live only there. To protect those sign-ins:

- An existing managed profile is never replaced unless you add `--overwrite`, and even then it is moved to
  `backups/` rather than deleted. `browser reset` moves it aside the same way.
- The command refuses while the managed profile is in use; stop the service and any browser using it first.
- With `browser_executable` configured, only that browser is launched; ScopeRail does not fall back to another engine
  with the same profile, and a stdio client whose broker is unavailable gets `offline` instead of opening the profile
  itself. Start the service (`scoperailctl start`) and retry.
- A stdio client started over ssh (`SSH_CONNECTION` set) is treated the same way even with the default empty profile:
  it has no Keychain access there and its browser would die with the connection, so it gets `offline` and the service
  has to be started on the machine that runs it. `browser_service_only: true` makes every client service-only;
  `false` allows the local fallback over ssh too.
