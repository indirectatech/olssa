# Changelog

## v5.0.0 (2026-12-16)

A full rewrite. v4 had grown into one 4,000-line file. v5 is split into
focused modules under `src/` and bundled by a Lune build into the same kind
of paste-ready file (`dist/olssa.luau`).

### Structure
- Modular sources (`src/core`, `src/env`, `src/services`). The modules share
  one internals table, and their load order is fixed in `build.luau`.
- The configuration lives in one place, `src/config.luau`. It is inlined at
  the top of the bundle for editing and also embedded unchanged as the
  defaults. Edits are deep-merged over the defaults.
- New self-test (`tests/selftest.luau`, bundled as
  `dist/olssa.selftest.luau`). It is mostly differential, comparing native
  results with guest results, and every category runs in isolation.
- Removed the in-tree v3 alpha, v4 "rewrite" and v4.12 sources (they stay in
  git history). v4.20 is archived under `legacy/`.

### Configuration changes from v4
- `wrapper`, `performance`, `debug` and `globals` are gone. Their behaviour
  is now built in, set by `stack.mode` and `stealth.typecheck`, or available
  through `plugins.hooks.on_init(api)` (`api.hook`, `api.override`).
- New: `compat.tonumber` (the v4 hex-float/`inf` extension, now **off** by
  default because it is detectable), `selftest.halt_on_fail`, `logs.sink`,
  `logs.output`, `logs.frame_cap`.
- HTTP middlewares now receive `(request, next)` and must return a response,
  `next(request)`, or `false` to block. Middleware and mock responses are
  normalised (`Success`, `StatusMessage` and `Headers` are filled in).

### Stealth
- Errors from hooks are re-raised at the guest's call site with the native
  text, including dot-call misuse ("Expected ':' not '.' calling member
  function X") and argument errors.
- `debug.info`, `debug.traceback`, `getfenv` and `setfenv` hide hypervisor
  frames, and that includes inside `task.spawn`, `coroutine.wrap`, signal
  callbacks, `xpcall` handlers and `table.sort` comparators. Hooks report as
  `[C]` functions with native names.
- Proxies of non-Instance types (signals, `RaycastResult`…) compare equal
  like native ones (`RunService.Heartbeat == RunService.Heartbeat`).
- OLSSA never runs guest metamethods while auditing. Index keys, `require`
  targets, `getfenv` targets, Marketplace ids and HTTP URLs are rendered
  without `__tostring`/`__concat`.
- Log stealth works even though signals are fresh userdata on every read:
  filters are matched with native `==` rather than table keys. The same fix
  applies to RunService step signals for time dilation.

### Behaviour
- The throttle yields through a sentinel that OLSSA's own `coroutine.resume`
  absorbs, so a forced pause is invisible to the guest's resume results. The
  execution lock and the clock freeze keep paused code looking atomic.
- One dilated master clock drives every time source and wait.
- `require`: asset redirect into a `Model > MainModule` copy, optional
  absorb objects for unknown ids, path rewrite/intercept, and membranes that
  keep module results translated.
- With `isolate_globals = false`, the guest now shares the live `_G`/`shared`
  through a membrane instead of receiving a copy.
- `pairs`, `ipairs`, `unpack`, `table.unpack`, `rawget`, `rawset` and `rawlen`
  always understand membranes. `stealth.typecheck` now only controls whether
  misuse with an Instance says "got Instance" (native) or "got userdata".

### Test expectations corrected against native Roblox
Several v4 self-test expectations did not match an unhooked script.
Measured in Studio, native behaviour is:
- `rawget(getfenv(), "game")` is `nil`: the environment only holds `_G`,
  `shared` (and `script`) as raw keys.
- `table.clear(getfenv())` succeeds.
- `Heartbeat.Connect ~= Heartbeat.Connect`: signal methods are fresh on
  every read.
- `unpack ~= table.unpack` and `ypcall == pcall`.
