# 🐧 OLSSA
### Obfuscated Luau Script Security Auditor

![License](https://img.shields.io/badge/License-GPLv3-yellow)
![Version](https://img.shields.io/badge/version-v5.0.0-blue)

OLSSA is a sandbox for auditing untrusted (usually obfuscated) Roblox scripts.
Paste it above the code you want to inspect. It forks the script's
environment and logs every interaction between that **guest** code and the
engine: service calls, HTTP requests, `require`s, `loadstring`, member access
and spoofed values. It is built to stay invisible to the anti-tamper checks
obfuscators ship: hooks look like C functions, OLSSA's frames never appear in
the stack, and errors read exactly like native ones.

---

## Quick start

1. Take **`dist/olssa.luau`** (paste-ready, ~113 KB).
2. Paste it at the very top of the script you want to audit, above the
   guest code.
3. Adjust `OLSSA_CONFIG` at the top of the pasted block if needed. Every key
   is optional, and the defaults are documented in
   [`src/config.luau`](src/config.luau).
4. Run the script. The audit is printed to the output window as `[OLSSA]`
   lines.

```lua
--==OLSSABEGIN==--
do
	local OLSSA_CONFIG = (function() return { --[[ your settings ]] } end)()
	-- ... hypervisor ...
	local OLSSA = OLSSA_BOOT(OLSSA_CONFIG); setfenv(1, OLSSA.fenv); OLSSA.start()
end
--===OLSSAEND===--

-- guest code from here on runs inside the sandbox
print(game.PlaceId) --> 123456789 (spoofed)
```

> Only audit code you are authorised to analyse. Run unknown samples in an
> isolated place, keep `httpservice.passthrough = false` unless you
> deliberately want requests to leave, and prefer `require.absorb = true` so
> unknown asset requires are recorded instead of fetched.

---

## Reading the logs

```
[OLSSA] l1 0.69ms :: SPOOF game.PlaceId -> 123456789 (original: 1168449…) :: %3f9c…% [$1]
[OLSSA] l3 0.78ms :: CALL HttpService:JSONEncode(table{2}) :: %3f9c…% [$1]
                | (script):3844 <- Workspace.Sample:12 |
[OLSSA] l1 0.83ms :: HTTP POST https://webhook.invalid/api -> [BLOCKED] :: %3f9c…% [$1.2]
```

| Field | Meaning |
| :--- | :--- |
| `l1`…`l4` | Level. 1 key events (HTTP, require, spoofs, teleports, loadstring). 2 environment (getfenv/setfenv, connections, `Instance.new`). 3 member access and calls, with the guest stack. 4 full table dumps. |
| `0.69ms` | Time since OLSSA started (real time). |
| `%3f9c…%` | Session ID. It also marks the line so log stealth can hide it from the guest. |
| `[$1.2]` | Thread ancestry: `$1` is the main guest thread, `$1.2` its second child, and so on. |
| `(xN)` | Repeated identical lines are collapsed. |

`logs.verbose` selects the level. `logs.sink = function(entry, text)` receives
every line (for saving or filtering). `logs.frame_cap` limits how many
distinct level-3 lines can be printed per frame.

---

## What it does

| Area | Behaviour |
| :--- | :--- |
| **Environment** | Guest code runs in a forked environment. `_G` and `shared` are private, audited tables (`environment.isolate_globals`). |
| **Instances** | Every Instance, signal, `RaycastResult`, `RaycastParams` and `OverlapParams` reaches the guest as a proxy. Identity, `==`, `tostring`, `typeof` and every error message match native. |
| **Identity spoofing** | `PlaceId`, `GameId`, `CreatorId`/`CreatorType`, RunService `Is*()`, LocalPlayer name/id. These hold on every path, e.g. `workspace.Parent.PlaceId`. |
| **HttpService** | `RequestAsync`/`GetAsync`/`PostAsync` go through middlewares, then mocks, then `intercept`, then the network (only if `passthrough`). Blocked requests fail like a real connection failure. |
| **require** | Asset ids are redirected to local copies (`<folder>.<prefix><id>`). Unknown ids can be *absorbed* into a recording object that logs everything done with it. Module results cross a membrane so values stay translated. |
| **Commerce / Teleport / Policy** | Rule-based ownership answers, teleport blocking or interception, policy overrides. |
| **Time** | One master clock with optional dilation (`time.dilation`). It drives `os.clock`, `tick`, `time`, `os.time`, `DateTime.now`, `elapsedTime`, `GetServerTimeNow`, `task.wait`/`wait`/`delay` and RunService step `dt`. |
| **Throttle** | A CPU token bucket. A guest that runs too long without yielding is paused at the next yieldable hook point. Its clock is frozen while paused, and the lock stops other guest threads from running, so the pause is invisible to the guest. |
| **Stealth** | Hooks report as `[C]` functions with native names. `debug.info`, `debug.traceback`, `getfenv` and `setfenv` skip OLSSA frames. Errors are re-raised at the guest's position with the native text. `LogService`/`ScriptContext.Error` never show OLSSA output. OLSSA never runs guest metamethods while logging, and is immune to string-metatable poisoning. |
| **Plugins** | `plugins.services` overrides members by ClassName. `plugins.hooks.on_init(api)` and `on_require(target, result)` allow custom tooling. |

---

## Self-test

`dist/olssa.selftest.luau` is the same bundle with the test suite appended
(`tests/selftest.luau`). Most of its checks are **differential**: each probe
is built twice from the same source lines, once in the real environment and
once in the guest environment. Results, error messages and error positions
must then match byte for byte. Network checks use mocked `.invalid` URLs
only.

Run it the same way as the main bundle. The last line
summarises the run:

```
[OLSSA·TEST] PASS: 164/164 passed, 0 failed, 6 limits, 20 categories, 1.40s
```

`LIMIT` lines are the known limitations listed below. They are reported, not
failed. Set `selftest.halt_on_fail = true` to make a failing run raise an
error.

---

## Building

Sources are plain Luau modules. Each returns `function(O) ... end` and adds
its part to the shared internals table `O`. [Lune](https://lune-org.github.io/docs)
bundles them into one paste-ready file:

```sh
lune run build              # writes dist/olssa.luau and dist/olssa.selftest.luau
lune run build -- --check   # also fail when a bundle does not compile
```

```
src/
  config.luau            user-facing config (also embedded as the defaults)
  core/
    snapshot.luau        captures the real builtins before anything is hooked
    stack.luau           frame classification, native-faithful errors, masks
    threads.luau         thread ids ($1.2.1)
    logger.luau          formatting, dedup, per-frame caps, value rendering
    clock.luau           master clock, dilation, freeze/thaw
    scheduler.luau       CPU throttle, forced yields, execution lock
    membrane.luau        proxies, guest/host translation, overrides
    finalize.luau        start(): seals the stack boundary
  env/
    builtins.luau        typeof, metatables, raw*/pairs/unpack, loadstring
    reflection.luau      getfenv/setfenv, debug.info, debug.traceback
    timing.luau          clocks, task.*, wait/delay/spawn, coroutines
    libraries.luau       Instance.new, RaycastParams/OverlapParams, settings
    require.luau         redirect, absorb, membranes
    globals.luau         assembles the guest environment
    plugins.luau         plugin services and hooks
  services/
    identity.luau        game ids, RunService, LocalPlayer
    http.luau            HttpService pipeline
    commerce.luau        Marketplace, Teleport, Policy
    logstealth.luau      LogService / ScriptContext filtering
tests/selftest.luau      the self-test suite
build.luau               the bundler (module order lives here)
legacy/                  frozen v4.20 for reference
```

### Studio loop with Rojo

`rojo serve dev.project.json` syncs both bundles into
`ServerStorage.OLSSA_Dev` as ModuleScripts (`Main` and `SelfTest`). A command
bar or plugin can then run `loadstring(ServerStorage.OLSSA_Dev.SelfTest.Source)()`.
The rest of `ServerStorage` is left alone. While connected, Rojo renames the
DataModel to the project name. `olssa.project.json` exists only for the
luau-lsp sourcemap (`rojo sourcemap olssa.project.json -o sourcemap.json`).

---

## Known limitations

- **Pure library functions see proxies as userdata.** `math`, `string`,
  `table` (except `table.unpack`), `bit32`, `buffer` and `utf8` stay native
  for speed. Passing an Instance to one of them raises "… got userdata"
  where native says "… got Instance". `newproxy` objects cannot carry a
  `__type`, so this can only be fixed by hooking those functions.
- **Most `table.*` functions do not see through `require` membranes.** The
  exceptions are `unpack`/`table.unpack`, `pairs`, `ipairs`, `rawget`,
  `rawset`, `rawlen` and `#`.
- **Line numbers are offset.** Guest code sits below OLSSA in the same
  script, so its line numbers in errors and tracebacks are shifted by the
  length of the bundle (~3,800 lines).
- **The throttle needs a hook point.** It can only pause guest code at a
  yieldable hook (method call, hooked builtin, task/coroutine call). Pure
  computation, metamethods and `table.sort` comparators cannot be
  pre-empted from Luau.

---

## Ethical disclaimer

**Use responsibly.** OLSSA is a tool for **educational research, security
auditing and malware analysis**.
* Only use OLSSA on code you are authorised to audit.
* Respect the licence agreements of the software you inspect.
* OLSSA is a passive auditor. It is not designed to help with unauthorised
  access or service disruption.

The developers of OLSSA are not responsible for any misuse of this tool.

## License

OLSSA is open-source software licensed under the **GNU General Public
License v3.0**. See [LICENSE](LICENSE).
