# Changelog

All notable public changes are recorded here. The project follows Semantic Versioning once a public release exists.

## [0.4.0] - 2026-11-30

The managed browser's window can stay out of the user's way, and a client started over ssh no longer opens the browser
profile itself.

### Browser window
- `browser_window_mode: "minimized"` keeps the managed browser's window in the Dock and opens new tabs in the background
  (Target.createTarget with `background: true`), so `browser_open` no longer de-minimises the window or takes keyboard
  focus; after a launch, focus is handed back to the app that had it. Minimised tabs keep painting, so screenshots,
  clicks and the takeover page work. Chromium will not park a window fully off-screen (it keeps 40 px visible), hence
  the Dock. The default, `"normal"`, behaves as before.
- `browser_window_size: [width, height]` fixes the window size in screen points (600 to 8000 per side; other values are
  ignored so the browser still starts).
- `browser_keep_alive: true` keeps the browser running when no session has a tab open, so session cookies survive
  between sessions (closing the browser normally drops them at the next start).
- The broker socket serves `window_state`, `window_settings`, `window_show` and `window_hide` to local clients, so a
  settings UI can apply these at run time without a restart. No MCP tool exposes them. The browser engine report
  (`bridge_info`, `browser_pages`) includes the window mode, size and keep-alive setting.

### Signed-in profile safety
- A client process started over ssh (`SSH_CONNECTION` set) whose broker is unavailable gets `offline` instead of opening
  the browser profile itself: over ssh it has no Keychain access, and its browser would die with the connection. The
  error says the service has to be started on the machine that runs it. `browser_service_only: true` makes every client
  service-only; `false` allows the local fallback over ssh too. A configured `browser_executable` stays service-only
  regardless.
- The `offline` error also names `launchctl kickstart gui/$(id -u)/io.github.hanpuli.scoperail` for machines where
  `scoperailctl` is not installed.

## [0.3.0] - 2026-11-29

Shared managed browser, phone hand-off for sign-ins, and an opt-in browser-only surface for coding agents.

### Browser
- The launchd service owns one managed browser and lends it to every other ScopeRail process (each stdio client) through
  a token-protected unix-socket broker, so several sessions share one signed-in profile instead of starting their own.
- `browser_takeover` / `browser_takeover_status`: hand a tab to the user's phone through a one-time, tailnet-only link
  to sign in, scan a QR code or pass a CAPTCHA. Input goes straight to the tab, never through the client or the audit
  log. Popups are followed; desktop-only pages are shown at desktop width. The page is English by default
  (`takeover_language: "zh"` for Chinese). Setup is in docs/browser.md.
- The managed browser is driven by patchright by default (`browser_driver: "playwright"` switches back). Upgrade notes:
  with patchright, `browser_console` no longer receives `console.*` messages (page errors and failed requests are still
  collected); and on a Mac without Google Chrome patchright needs its own Chromium (`python -m patchright install
  chromium`, which `scripts/install.sh` now runs). If it is missing, opening a page fails with `missing_dependency`;
  ScopeRail does not silently switch to Playwright.
- Tabs show their real window instead of Playwright's viewport emulation (real screen size and devicePixelRatio).
  Explicit sizes from `browser_set_viewport` and the takeover page go through a CDP override that can be undone;
  `browser_set_viewport` with width/height 0 drops it.
- `browser_act` clicks, hovers, short typing and wheel scrolls move like a hand (curved cursor path, held button,
  uneven key gaps), except on the user's own network. This makes each action slower; `browser_humanize: false` switches
  it off. Use it only on sites whose terms allow automated use.
- Screenshots are taken in CSS pixels.

### Signed-in profile safety
- `scoperailctl browser clone-profile` / `use-comet` refuse to replace an existing managed profile without
  `--overwrite`, and then move it to `backups/` instead of deleting it; `browser reset` moves it aside too. Both refuse
  while the profile is in use.
- With `browser_executable` configured, only that browser is launched (no fallback to another engine with the same
  profile), and a client whose broker is unavailable gets `offline` instead of opening the profile itself.

### Tool surface
- Tools are grouped (`core`, `browser`, `schedule`, `exec`, `desktop`, `homelab`, `files`, `shells`, `git`, `state`,
  `skills`, `agents`). A stdio client can ask for a subset with `SCOPERAIL_TOOL_GROUPS` or config `stdio_tool_groups`
  and then gets browser-first instructions naming only tools it can call. Without either, stdio is unchanged: every
  tool and the general instructions.

### Execution, agents and auth
- Long command output is kept out of the conversation by default: `exec_run` returns small output inline and large
  output through `execution_output` (list/read); `execution_summary` reports process records only. Separation and
  redaction rules are adapted from codex-with-chatgpt (MIT; see THIRD_PARTY_NOTICES.md).
- A sub-agent run that times out just after ChatGPT finished its final turn is reconciled against the backend
  conversation once before being recorded as a failure. Job output readers now record whether each stream reached EOF,
  separately from the process exit status.
- OAuth refresh rotation is serialized and a duplicate inside the idempotency window gets the same successor. A
  rotated token replayed within `refresh_reuse_grace_seconds` (default 30, unchanged) is rejected without touching the
  live family; a later replay still revokes the whole family by default, as in 0.2.2. New `refresh_reuse_policy: "reject"` never revokes,
  for clients whose stale workers replay old tokens long after rotation; its cost is that a thief who used a stolen
  token first keeps that family until it expires (see SECURITY.md). `token_resource_aliases` accepts old resource URLs
  during a migration. `/token` responses log their status and OAuth error fields (never request bodies,
  codes, verifiers or token values).
- Forgejo credentials from the Git credential helper are sent as HTTP Basic auth (a Git password is not an API token).
- Hyphenated `scoperailctl` subcommands (for example `public-url`) work again, and the launchd template uses
  `ProcessType Interactive`.

## [0.2.2] - 2026-09-19

Workspace-policy, diagnostics and audit-export hardening.

- Reject C0/C1 control characters, parent traversal, and nested or broken symlink ancestors that resolve outside a workspace; document the remaining same-user TOCTOU boundary honestly.
- Add `scoperail workspace doctor` for read-only workspace/path diagnostics.
- Add `scoperail audit export` as a local-only, deterministic JSON/JSONL audit view with conservative redaction and fail-closed handling for unknown event types.
- Stop persisting raw scheduled commands in new audit summaries and redact command tails from compatible historical schedule rows.
- Extend path-policy and audit-export regression coverage while retaining the existing public-tree, gitleaks and CodeQL checks.

## [0.2.1] - 2026-09-19

Security and release-engineering hardening.

- Paperless HomeLab credentials now use macOS Keychain; ScopeRail stores only non-secret lookup metadata for new configurations.
- Forgejo credentials are resolved through Git credential helpers rather than parsing `~/.git-credentials`.
- OAuth end-to-end evidence no longer serializes access/refresh tokens, and the standalone test client no longer persists them.
- Release asset handoffs verify `SHA256SUMS`; release reruns preserve existing assets instead of clobbering them.
- The MCP Registry publisher download is version-pinned and verified by upstream SHA-256 before execution.
- CodeQL scanning and Dependabot security updates are enabled on the public repository.

## [0.2.0] - 2026-09-19

Renamed the public project from Cait Local Bridge to **ScopeRail**.

- New public repository, package, CLI and MCP Registry identity: `scoperail`.
- New primary local control command: `scoperailctl`.
- New public environment prefix: `SCOPERAIL_*`.
- Existing `~/.cait-local-bridge`, `CLB_*`, `bridgectl` and the legacy launchd label remain upgrade-compatible where needed.
- Linux CI now runs only platform-neutral tests; macOS-only Quartz/AppKit coverage remains on macOS runners.
- Release recovery verifies and reuses exact published artifacts instead of rebuilding the same version from a later commit.

## [0.1.0] - 2026-09-19

Initial public release under the former project name.

- Workspace-scoped filesystem operations with retry-safe writes and conflict detection.
- Sandboxed and explicitly trusted-host process execution, PTY jobs and persistent shell sessions.
- OAuth-protected remote MCP service plus a local stdio transport.
- Managed Chromium/Playwright control and explicit attachment to loopback CDP sessions.
- macOS Accessibility-first semantic UI control with stable element references and coordinate fallback.
- Parameter-bound grants for sensitive actions such as desktop control and Git publishing.
- Audit records, persistent state, schedules and deterministic orchestration primitives.
- Fresh-history public export pipeline with private-marker checks and gitleaks integration.
