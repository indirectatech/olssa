--!native
--!nonstrict
--[[

    `/shdmmmmmmmmmd-`ymmmddyo:`       //                sm- /h/                        --
  `yNMMMMMMMMMMMMm-.dMMMMMMMMMN+     `MN  `-:::.`   .-:-hM- -o-  .-::.  .::-.   `.:::` MN--. `-::-.
  yMMMMMMMMMMMMMd.:NMMMMMMMMMMMM+    `MN  yMs+oNh  oNy++mM- +Mo -Mm++:`hmo+yN+ .dmo++- MNoo/ `o+odN:
  yMMMMMMMMMMMMy`+NMMMMMMMMMMMMM+    `MN  yM:  dM. MN   yM- +Mo -Mh   /Mmss    sM+     MN    +h ohMo
  `yNMMMMMMMMMo`sMMMMMMMMMMMMMNo     `MN  yM:  dM. oNy//dM- +Mo -Mh   `dNs++o. -mm+//- dM+/+ mN+/sMo
    `/shddddd/ odddddddddddho:`       ::  .:`  -:   `:///-` .:. `:-     .://:`  `-///. `-//: `-///:.
   ___  _     ____ ____    _
  / _ \| |   / ___/ ___|  / \     (v)
 | | | | |   \___ \___ \ / _ \   //-\\
 | |_| | |___ ___) |__) / ___ \  (\_/)
  \___/|_____|____/____/_/   \_\ _v v_  v4.20

  Obfuscated Luau Script Security Auditor
  by ( / ) Indirecta

  (i) Licensed under the GNU General Public License v3.0
      <https://www.gnu.org/licenses/gpl-3.0.html>
]]

-- ⚠️  Paste at the VERY TOP of the target script, before any other code. ⚠️
--================----==OLSSABEGIN==----================--
do
-- ──────────────────────────────────────────────────────────────────
--  §0  SNAPSHOT ALL BUILTINS  (must be absolute first)
-- ──────────────────────────────────────────────────────────────────
local _rawget    = rawget
local _rawset    = rawset
local _rawequal  = rawequal
local _rawlen    = rawlen
local _setmt     = setmetatable
local _getmt     = getmetatable
local _type      = type
local _error     = error
local _pcall     = pcall
local _xpcall    = xpcall
local _tostring  = tostring
local _tonumber  = tonumber   -- snapshotted for hook in §11
local _select    = select
local _unpack    = unpack
local _tpack     = table.pack
local _tunpack   = table.unpack
local _tinsert   = table.insert
local _tremove   = table.remove
local _tconcat   = table.concat
local _tsort     = table.sort
local _tfind     = table.find
local _tfreeze   = table.freeze
local _tisfrz    = table.isfrozen
local _tclear    = table.clear
local _tclone    = table.clone
local _tmove     = table.move
local _tcreate   = table.create
local _tmaxn     = table.maxn
local _next      = next
local _pairs     = pairs
local _ipairs    = ipairs
local _getfenv   = getfenv
local _setfenv   = setfenv
local _newproxy  = newproxy
local _typeof    = typeof      -- ONLY working type-spoof path for newproxy objects
local _print     = print
local _warn      = warn
local _assert    = assert
local _loadstring = loadstring

local _mfloor    = math.floor
local _mceil     = math.ceil
local _mabs      = math.abs
local _msign     = math.sign
local _mround    = math.round
local _mrandom   = math.random
local _mmax      = math.max
local _mmin      = math.min

local _smatch    = string.match
local _sgmatch   = string.gmatch
local _sformat   = string.format
local _srep      = string.rep
local _sgsub     = string.gsub
local _sfind     = string.find
local _ssplit    = string.split   -- Roblox extension
local _ssub      = string.sub
local _supper    = string.upper
local _slower    = string.lower
local _sbyte     = string.byte
local _slen      = string.len

local _game       = game
local _renv       = _getfenv()   -- original VM-readonly global table
local _script     = script
local _workspace  = workspace
local _Instance   = Instance
local _Enum       = Enum

local _os         = os
local _os_clock   = os.clock
local _os_diff    = os.difftime
local _os_time    = os.time

local _tick       = tick
local _timefn     = time
local _wait       = wait
local _delay      = delay
local _spawn      = spawn
local _elapsed    = elapsedTime
local _ypcall     = ypcall
local _DateTime   = DateTime

local _task          = task or { wait = function(s) return s or 0 end, delay = function(s, f, ...) return f(...) end, spawn = function(f, ...) return f(...) end, defer = function(f, ...) return f(...) end, cancel = function() end }
local _task_wait     = _task.wait
local _task_delay    = _task.delay
local _task_spawn    = _task.spawn
local _task_defer    = _task.defer
local _task_cancel   = _task.cancel
local _task_desync   = (_task :: any).desynchronize
local _task_sync     = (_task :: any).synchronize

local _co_wrap     = coroutine.wrap
local _co_create   = coroutine.create
local _co_resume   = coroutine.resume
local _co_yield    = coroutine.yield
local _co_running  = coroutine.running
local _co_status   = coroutine.status
local _co_isyield  = coroutine.isyieldable
local _co_close    = coroutine.close

-- Roblox Luau debug: ONLY traceback and info are available.
-- debug.getmetatable / getupvalues / setmetatable do NOT exist in Roblox Luau.
local _dbg_info      = debug.info
local _dbg_trace     = debug.traceback
local _dbg_setmcat   = debug.setmemorycategory or function() end
local _dbg_resetmcat = debug.resetmemorycategory or function() end

-- Forward declare for shared tables
local _log, _log_debug, _thrMaybeYield
local _HYPERVISOR_MAX_LINE = 4200
local _hypervisor_src_name = _dbg_info(1, "s") or "TaskScript"

-- ──────────────────────────────────────────────────────────────────
--  §1  CONFIGURATION
-- ──────────────────────────────────────────────────────────────────
local CFG = {
    meta = { revision = "v4.20.0", date = "2026-11-03", comment = [[]] },


    -- ──────────────────────────────────────────────────────────────
    -- environment: Global Scope Isolation
    -- ──────────────────────────────────────────────────────────────
    -- wrap: Uses setfenv to fork the environment (stealthier, but disables Luau fastcall).
    --       If false, falls back to rawset injection (faster, but potentially detectable).
    -- light: Minimizes interception by passing through non-key global accesses.
    environment = {
        wrap    = true,
        light   = true,
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- stack: Call Stack Obfuscation
    -- ──────────────────────────────────────────────────────────────
    -- mode: Controls how getfenv() behaves across different stack depths.
    --       "guarded": Returns the spoofed environment up to 'depth' levels. (Recommended)
    --       "strict": Forces the spoofed environment across all stack levels.
    --       "passthrough": Legacy behavior; restricts spoofing to levels 0 and 1.
    -- depth: The maximum call stack level to protect in "guarded" mode.
    stack = {
        mode  = "guarded",
        depth = 12,
    },

    -- ──────────────────────────────────────────────────────────────
    -- wrapper: Passthrough Bindings
    -- ──────────────────────────────────────────────────────────────
    -- Specifies native functions and keys that bypass the proxy wrapper, 
    -- passing directly to the guest environment to optimize performance.
    wrapper = {
        blacklist = {
            enabled = true,
            values  = {
                table.pack, table.unpack, table.insert, table.remove,
                table.sort, table.concat, table.find, table.clear, table.clone,
                table.freeze, table.isfrozen, table.maxn, table.move, table.create
            },
            keys    = {},
        },
        -- pcall: Wraps pcall/xpcall in internal closures to inject throttle yielding.
        --        If false, pcall is executed natively, restoring 9999 depth parity.
        pcall = false,
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- globals: Isolated Identifiers
    -- ──────────────────────────────────────────────────────────────
    -- Defines specific global variables that require strict proxy wrapping.
    globals = { "script", "workspace", "Instance", "tostring" },

    -- ──────────────────────────────────────────────────────────────
    -- performance: Optimization Settings
    -- ──────────────────────────────────────────────────────────────
    -- fast_resolve: Bypasses redundant table lookups by returning proxies immediately.
    -- shared_meta: Reduces memory allocation by reusing metamethods across proxies.
    performance = {
        fast_resolve = true,
        shared_meta  = true,
    },


    -- ──────────────────────────────────────────────────────────────
    -- debug: Reflection & Introspection
    -- ──────────────────────────────────────────────────────────────
    -- hook: Intercepts the debug library to prevent introspection of the hypervisor.
    -- cmask: Masks Lua-wrapped globals as "[C]" frames in debug.info traces.
    -- stealth: Automatically replaces restricted C metamethods with safe proxies.
    debug = {
        hook    = true,
        cmask   = true,
        stealth = true,
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- throttle: Execution Limits & Yielding
    -- ──────────────────────────────────────────────────────────────
    -- Implements a token-bucket rate limiter at pcall/xpcall boundaries to 
    -- prevent the guest from exceeding real CPU time limits per frame.
    --
    -- budget_ms: Maximum CPU milliseconds allowed per Heartbeat frame.
    -- burst_mul: Multiplier for token capacity (budget_ms * burst_mul).
    -- stealth: Freezes the dilated clock during forced yields, erasing the yield
    --          window from the guest's observable timeline. (Requires time.hook = true)
    throttle = {
        enabled   = true,
        budget_ms = 8,
        burst_mul = 4,
        stealth   = true,
        scheduler = true, -- Virtual Task Scheduler for perfect yield isolation
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- time: Clock Dilation
    -- ──────────────────────────────────────────────────────────────
    -- hook: Intercepts os.clock, tick, time, and DateTime.now.
    -- dilation: Multiplier for elapsed time (e.g., 0.15 makes time pass at 15% speed).
    time = {
        hook     = true,
        dilation = 1.0,
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- selftest: Diagnostics
    -- ──────────────────────────────────────────────────────────────
    selftest = {
        enabled      = true,
        halt_on_fail = false,
    },


    -- ──────────────────────────────────────────────────────────────
    -- game: Environment Identity
    -- ──────────────────────────────────────────────────────────────
    game = {
        hook     = true,
        creator  = { spoof = true, type = "User", id = 123456789 },
        universe = { spoof = true, id = 123456789 },
        place    = { spoof = true, id = 123456789 },
        services = {}, -- Populated dynamically during runtime
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- players: LocalPlayer Identity
    -- ──────────────────────────────────────────────────────────────
    players = {
        spoof        = true,
        localplayer  = {
            name        = nil, -- nil = passthrough, string = spoofed override
            displayname = nil,
            userid      = nil, -- nil = passthrough, number = spoofed override
        },
    },

    -- ──────────────────────────────────────────────────────────────
    -- runservice: Execution Context
    -- ──────────────────────────────────────────────────────────────
    runservice = {
        spoof     = true,
        isstudio  = false,
        isclient  = nil,
        isserver  = nil,
        isedit    = nil,
        isrunmode = nil,
        hook_signals = true, -- Hook Heartbeat, Stepped, RenderStepped to the Scheduler
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- httpservice: Network Requests
    -- ──────────────────────────────────────────────────────────────
    httpservice = {
        spoof       = true,
        httpenabled = true,
        mock        = {},  -- URL -> static response table mappings
        intercept   = nil, -- Dynamic intercept handler: function(url, method, headers, body)
    },

    -- ──────────────────────────────────────────────────────────────
    -- marketplaceservice: Asset Ownership
    -- ──────────────────────────────────────────────────────────────
    marketplaceservice = {
        spoof         = true,
        check         = true, -- Validate method signatures before spoofing
        gamepasses    = {},   -- { userid=number, gamepassid=number, owns=boolean }
        assets        = {},   -- { userid=number, assetid=number, owns=boolean }
        subscriptions = {},   -- { userid=number, subscriptionid=string, status=table|string }
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- teleportservice: Place Navigation
    -- ──────────────────────────────────────────────────────────────
    teleportservice = {
        spoof     = true,
        block     = false, -- Silently prevent all teleport attempts
        intercept = nil,   -- Handler: function(method, placeId, ...) -> boolean (true to allow)
    },

    -- ──────────────────────────────────────────────────────────────
    -- policyservice: Regional Compliance
    -- ──────────────────────────────────────────────────────────────
    policyservice = {
        spoof                        = true,
        issubjecttochinapolicies     = nil,
        arePaidRandomItemsRestricted = nil,
        isPaidItemTradingAllowed     = nil,
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- require: Module Interception
    -- ──────────────────────────────────────────────────────────────
    -- spoof: Dynamically maps numerical asset IDs to injected Instance models.
    -- folder: The parent container where dynamically injected modules are located.
    -- prefix: The naming convention used for resolving injected modules.
    -- mock: Automatically returns an empty mock structure for missing MainModules.
    -- absorb: Returns dummy proxies for failed requires to capture subsequent chaining calls.
    require = {
        hook   = true,
        spoof  = true,
        folder = workspace,
        prefix = "OLSSA:",
        mock   = true,
        absorb = false,
        lookup = function(self, id: number)
            local name = _sformat("%s%d", self.prefix, id)
            if self.absorb then
                return self.folder:FindFirstChild(name)
            else
                return self.folder:WaitForChild(name, 15)
            end
        end,
        path   = {
            intercept = nil, -- Handler: function(path) -> nil (passthrough), Instance (redirect), false (block)
            rewrite   = nil, -- Handler: function(path) -> string | nil
        },
    },


    -- ──────────────────────────────────────────────────────────────
    -- plugins: Custom Interceptors & Service Overrides
    -- ──────────────────────────────────────────────────────────────
    -- services: Custom service content maps `{ [ClassName] = { MethodOrProp = ... } }`.
    -- hooks: Lifecycle callbacks (`on_init(CFG, api)`, `on_require(target, result)`).
    plugins = {
        services = {},
        hooks    = {},
    },

    -- ──────────────────────────────────────────────────────────────
    -- audit: Runtime Telemetry Extraction
    -- ──────────────────────────────────────────────────────────────
    audit = {
        threads          = true,  -- Track thread ancestry across callbacks and spawn/defer flows.
        env              = false, -- Intercept getfenv/setfenv to record environmental mutations.
        metatables       = false, -- Intercept getmetatable/setmetatable to record access patterns.
        globals          = false, -- Intercept assignments targeting _G and shared environments.
        instances        = false, -- Intercept Instance.new/Clone to explicitly log object creation.
        connections      = false, -- Intercept signal bindings (.Connect, .Once) to track listeners.
        skip_services    = {},    -- Instance ClassNames to exclude from INDEX/SET logs.
        skip_keys        = {},    -- Property names to exclude from INDEX/SET logs to reduce noise.
    },
    
    -- ──────────────────────────────────────────────────────────────
    -- logs: Observability & Verbosity
    -- ──────────────────────────────────────────────────────────────
    -- verbose: Logging level (0=Off, 1=Critical, 2=Spoofs, 3=Metamethods, 4=Deep Dumps, 5=Trace).
    logs = {
        debug         = true,  -- Output internal hypervisor debug statements.
        verbose       = 5,
        whitelist     = {},    -- Array of patterns to specifically include in the log output.
        blacklist     = {},    -- Array of patterns to drop from the log output.
        prelogs       = false, -- Capture events immediately before guest initialization.
        shadow        = true,  -- Mirror internal log events to the standard output.
        dump          = true,  -- Enable comprehensive state dumping during fatal errors.
        stealth       = true,  -- Redact the hypervisor identifier from ScriptContext.Error traces.
        sink          = nil,   -- Optional custom sink: function(job, formatted_msg)
        skip_services = {},    -- Alias for audit.skip_services (backwards-compatible).
        skip_keys     = {},    -- Alias for audit.skip_keys (backwards-compatible).
    },
}

local _SKIP_SVC_SET = {}
local _SKIP_KEY_SET = {}
local function _rebuild_skip_sets()
    _tclear(_SKIP_SVC_SET)
    _tclear(_SKIP_KEY_SET)
    for _, s in _ipairs(CFG.audit.skip_services) do _SKIP_SVC_SET[s] = true end
    if CFG.logs.skip_services then
        for _, s in _ipairs(CFG.logs.skip_services) do _SKIP_SVC_SET[s] = true end
    end
    for _, sk in _ipairs(CFG.audit.skip_keys) do _SKIP_KEY_SET[sk] = true end
    if CFG.logs.skip_keys then
        for _, sk in _ipairs(CFG.logs.skip_keys) do _SKIP_KEY_SET[sk] = true end
    end
end
_rebuild_skip_sets()

local function _should_skip_service(sname)
    if _SKIP_SVC_SET[sname] then return true end
    for _, s in _ipairs(CFG.audit.skip_services) do
        if sname == s then _SKIP_SVC_SET[s] = true; return true end
    end
    if CFG.logs.skip_services then
        for _, s in _ipairs(CFG.logs.skip_services) do
            if sname == s then _SKIP_SVC_SET[s] = true; return true end
        end
    end
    return false
end

local function _should_skip_key(k)
    if _SKIP_KEY_SET[k] then return true end
    for _, sk in _ipairs(CFG.audit.skip_keys) do
        if k == sk then _SKIP_KEY_SET[sk] = true; return true end
    end
    if CFG.logs.skip_keys then
        for _, sk in _ipairs(CFG.logs.skip_keys) do
            if k == sk then _SKIP_KEY_SET[sk] = true; return true end
        end
    end
    return false
end

-- ──────────────────────────────────────────────────────────────────
--  §2  PROXY STATE
-- ──────────────────────────────────────────────────────────────────
-- _W[original] = proxy       weak-value  (GC'd when proxy unreferenced)
-- _U[proxy]    = original    weak-key    (entry removed when proxy GC'd)
-- _I[guest_fn] = inv_proxy   weak-key    (inverse proxy for callbacks)
-- _KS[k/v]     = wrapped     value-spoof map
-- _SVC         = CFG.game.services   service ClassName -> proxy (strong)
-- _CFNS[fn]    = "name"      Lua-wrapped fns that debug.info should report as [C]
-- _SIGNAL_HOLD = strong refs to filtered signal proxies (prevents GC)
--
-- Private per-instance state — NEVER written to _renv.shared or _G so
-- external non-sandboxed scripts cannot discover or tamper with OLSSA.
local _W        = _setmt({}, { __mode = "v" })
local _U        = _setmt({}, { __mode = "k" })
local _I        = _setmt({}, { __mode = "k" })
local _I_REV    = _setmt({}, { __mode = "k" })
local _CNT      = _setmt({}, { __mode = "k" })
local _FCACHE   = _setmt({}, { __mode = "k" })
local _SHARED_G = {}
local _SHARED_S = {}
local _SVC      = CFG.game.services
local _KS       = {}
local _CFNS = _setmt({}, { __mode = "k" })   -- C-masking table
local _HOOKED_FNS = _setmt({}, { __mode = "k" }) -- Hooked global functions (never unwrapped to raw C)
local _INTERNAL_FRAMES = _setmt({}, { __mode = "k" }) -- Hypervisor internal frames

-- Dynamically capture native C metamethods at initialization
do
    local _probe_fn1 = function() return _game.INVALID_KEY end
    _xpcall(_probe_fn1, function()
        for i = 2, 5 do
            local fn = _dbg_info(i, "f")
            if not fn or fn == _probe_fn1 then break end
            _INTERNAL_FRAMES[fn] = true
        end
    end)
    local _probe_fn2 = function() _game.INVALID_KEY = true end
    _xpcall(_probe_fn2, function()
        for i = 2, 5 do
            local fn = _dbg_info(i, "f")
            if not fn or fn == _probe_fn2 then break end
            _INTERNAL_FRAMES[fn] = true
        end
    end)
    local _probe_fn3 = function() _game:INVALID_METHOD() end
    _xpcall(_probe_fn3, function()
        for i = 2, 5 do
            local fn = _dbg_info(i, "f")
            if not fn or fn == _probe_fn3 then break end
            _INTERNAL_FRAMES[fn] = true
        end
    end)
end
local _SIGNAL_HOLD = {}  -- [V-02] strong refs: prevents GC of filtered signal proxies

-- [T-01] Thread Ancestry Tracking
local _THR_IDS = _setmt({}, { __mode = "k" })
local _THR_CNT = _setmt({}, { __mode = "k" })
local _GLOBAL_ROOT_ID = 0

local function _getThreadId(_th)
    _th = _th or coroutine.running()
    local _id = _THR_IDS[_th]
    if not _id then
        _GLOBAL_ROOT_ID = _GLOBAL_ROOT_ID + 1
        _id = "$" .. _tostring(_GLOBAL_ROOT_ID)
        _THR_IDS[_th] = _id
        _THR_CNT[_id] = 0
    end
    return _id
end

local function _pushThreadId(_parentTh, _currentTh)
    if not CFG.audit.threads then return nil end
    local _parentId = _getThreadId(_parentTh)
    local _count = (_THR_CNT[_parentId] or 0) + 1
    _THR_CNT[_parentId] = _count
    
    local _childId = _parentId .. "." .. _tostring(_count)
    local _prevId = _THR_IDS[_currentTh]
    _THR_IDS[_currentTh] = _childId
    _THR_CNT[_childId] = 0
    
    return _prevId
end

local function _popThreadId(_currentTh, _prevId)
    if not CFG.audit.threads then return end
    _THR_IDS[_currentTh] = _prevId
end

-- Performance flags (cached locals for hot-path access)
local _FAST_RESOLVE = CFG.performance and CFG.performance.fast_resolve
local _SHARED_META  = CFG.performance and CFG.performance.shared_meta

-- Blacklist sets: values/keys that always pass through raw
local _BLV = {}
local _BLK = {}
do
    if CFG.wrapper.blacklist.enabled then
        for _, v in _ipairs(CFG.wrapper.blacklist.values) do
            _BLV[v] = true
        end
        for _, k in _ipairs(CFG.wrapper.blacklist.keys) do
            _BLK[k] = true
        end
    else
        -- Default empty if blacklist disabled (spoofed iterators must NOT be here)
    end
end

-- Forward declarations
local wrap, unwrap, resolve

-- ──────────────────────────────────────────────────────────────────
--  §3  RESOLUTION
-- ──────────────────────────────────────────────────────────────────
-- resolve(v, cnt, light, isgame) -> what the guest should see.
-- isgame: when true, check _SVC for service class name match.
--         Always safe to pass true — gates on typeof(v)=="Instance" first.
resolve = function(v, cnt, light, isgame)
    if v == nil then return nil end
    local t = _type(v)
    if t ~= "userdata" and t ~= "table" and t ~= "function" then return v end
    -- If v is already a proxy, all lookups already happened at construction.
    -- _U[proxy] = raw means v IS a proxy; return it directly.
    if _U[v] ~= nil then return v end
    if _BLV[v] then return v end

    -- Cached proxy takes priority (covers _W-registered service proxies)
    local cached = _W[v]
    if cached ~= nil then return cached end

    -- Key-spoof map
    local ks = _KS[v]
    if ks ~= nil then return ks end

    -- Service registry (Instances only); isgame=true required
    -- Direct _typeof call: typeof does not throw on valid Roblox userdata.
    -- Type metadata lives in the object header, not in instance data.
    -- Ref: Roblox Creator Docs — typeof(value) returns the Roblox type name.
    if isgame and t == "userdata" then
        local ti = _typeof(v)
        if ti == "Instance" then
            local svc = _SVC[(v :: any).ClassName] or _SVC[v]
            if svc ~= nil then return svc end
        end
    end

    if light then return v end
    return wrap(v, cnt, false, isgame)
end

-- ──────────────────────────────────────────────────────────────────
--  §4  PROXY CONSTRUCTORS
-- ──────────────────────────────────────────────────────────────────
--
-- __namecall — INTENTIONALLY NOT SET.  Research confirms:
--   • __namecall IS triggered on newproxy() objects in Roblox
--     Luau (it's a VM optimization, not a deprecated feature).
--   • HOWEVER, the method name is NOT passed as an argument
--     since the ~2020 Luau VM rewrite.  You receive (self, args)
--     with no way to know which method was called.
--   • If __namecall is SET, it intercepts ALL colon-method calls
--     (obj:Anything()) and the handler cannot dispatch correctly
--     without the name -> all method calls break.
--   • If __namecall is NOT SET (our choice), the VM falls back
--     to __index with k = the method name -> correct dispatch.
--   Source: devforum.roblox.com/t/how-do-i-get-namecall-method/
--           luau-lang/luau discussions/230
--
-- __type — NOT USED for newproxy objects.  The Luau spec states:
--   "returns 'userdata' to make sure host-defined types cannot be
--    spoofed."  typeof() spoofing works ONLY via our wrapped
--    typeof global (§11).
--
-- __gc — NOT supported in Luau (removed deliberately; tag-based
--         destructors are host-only and cannot be called from Lua
-- ──────────────────────────────────────────────────────────────────

-- ── Shared metamethods for cnt-free Instance proxies ─────
-- For proxies with no content overrides (cnt==nil), we reuse a single
-- set of pre-allocated functions instead of creating 11 new closures
-- per mk_ud() call.  This is safe because these handlers read obj via
-- _U[self] at call time — they do not close over obj at construction time.
-- Reduces GC pressure dramatically during GetDescendants/GetChildren loops.
local function _strip_prefix(err)
    if _type(err) == "string" then
        return _smatch(err, ":%d+: (.+)$") or err
    end
    return err
end

local function _rethrow_clean(err, level)
    if _type(err) == "string" then
        local clean = _strip_prefix(err)
        if _HYPERVISOR_MAX_LINE then
            for i = 2, 16 do
                local s, l = _dbg_info(i, "sl")
                if not s then break end
                if l and l > _HYPERVISOR_MAX_LINE then
                    _error(clean, i)
                end
            end
        end
        _error(clean, (level or 2) + 1)
    end
    _error(err, 0)
end

local function _resolve_tuple(light, isgame, ...)
    local n = _select("#", ...)
    if n == 0 then return end
    if n == 1 then
        local r1 = ...
        return resolve(r1, nil, light, isgame)
    elseif n == 2 then
        local r1, r2 = ...
        return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame)
    elseif n == 3 then
        local r1, r2, r3 = ...
        return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame)
    elseif n == 4 then
        local r1, r2, r3, r4 = ...
        return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
    else
        local rets = _tpack(...)
        for i = 1, rets.n do
            rets[i] = resolve(rets[i], nil, light, isgame)
        end
        return _tunpack(rets, 1, rets.n)
    end
end
_INTERNAL_FRAMES[_resolve_tuple] = true

local function _pcall_resolve0(fn, light, isgame)
    local ok, r1, r2, r3, r4 = _pcall(fn)
    if not ok then _rethrow_clean(r1, 3) end
    if r1 == nil and r2 == nil and r3 == nil and r4 == nil then return end
    if r2 == nil and r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame) end
    if r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame) end
    return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
end

local function _pcall_resolve1(fn, u1, light, isgame)
    local ok, r1, r2, r3, r4 = _pcall(fn, u1)
    if not ok then _rethrow_clean(r1, 3) end
    if r1 == nil and r2 == nil and r3 == nil and r4 == nil then return end
    if r2 == nil and r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame) end
    if r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame) end
    return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
end

local function _pcall_resolve2(fn, u1, u2, light, isgame)
    local ok, r1, r2, r3, r4 = _pcall(fn, u1, u2)
    if not ok then _rethrow_clean(r1, 3) end
    if r1 == nil and r2 == nil and r3 == nil and r4 == nil then return end
    if r2 == nil and r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame) end
    if r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame) end
    return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
end

local function _pcall_resolve3(fn, u1, u2, u3, light, isgame)
    local ok, r1, r2, r3, r4 = _pcall(fn, u1, u2, u3)
    if not ok then _rethrow_clean(r1, 3) end
    if r1 == nil and r2 == nil and r3 == nil and r4 == nil then return end
    if r2 == nil and r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame) end
    if r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame) end
    return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
end

local function _pcall_resolve_vararg(fn, light, isgame, ...)
    local args = _tpack(...)
    for i = 1, args.n do args[i] = unwrap(args[i]) end
    local rets = _tpack(_pcall(fn, _tunpack(args, 1, args.n)))
    if not rets[1] then _rethrow_clean(rets[2], 3) end
    for i = 2, rets.n do
        rets[i] = resolve(rets[i], nil, light, isgame)
    end
    return _tunpack(rets, 2, rets.n)
end

local function _gen_op(fn)
    local op_fn = function(a, b)
        _thrMaybeYield()
        -- Safely handle unary operators by checking args
        local rawA = _U[a] or a
        local ok, res
        if b ~= nil then
            local rawB = _U[b] or b
            ok, res = _pcall(fn, rawA, rawB)
        else
            ok, res = _pcall(fn, rawA)
        end
        if ok then
            return resolve(res, nil, false, true)
        end
        _rethrow_clean(res, 2)
    end
    _INTERNAL_FRAMES[_strip_prefix] = true
    _INTERNAL_FRAMES[_rethrow_clean] = true
    _INTERNAL_FRAMES[_pcall_resolve0] = true
    _INTERNAL_FRAMES[_pcall_resolve1] = true
    _INTERNAL_FRAMES[_pcall_resolve2] = true
    _INTERNAL_FRAMES[_pcall_resolve3] = true
    _INTERNAL_FRAMES[_pcall_resolve_vararg] = true
    return op_fn
end

local function _mask_metamethods(meta)
    for k, v in _pairs(meta) do
        if _type(v) == "function" then
            if CFG.debug.cmask then
                _CFNS[v] = k
            end
        end
    end
end

local _SH = {}  -- populated below; used by mk_ud shared_meta path

-- ── Userdata proxy (Roblox Instances) ────────────────────────────
local _vts_resume
local _wrap_connection_callback

local function _mk_signal_auditor(real_signal, propName)
    local cached = _W[real_signal]
    if cached ~= nil then return cached end
    local proxy = _newproxy(true)
    local meta = _getmt(proxy)
    
    local _methods = {}
    meta.__index = function(_, k)
        local cf = _methods[k]
        if cf then return cf end
        if k == "Connect" or k == "ConnectParallel" or k == "Once" or k == "connect" then
            cf = function(self_arg, cb)
                if (_U[self_arg] or self_arg) ~= real_signal then
                    _error("Expected ':' not '.' calling member function " .. _tostring(k), 2)
                end
                _log(2, "BIND", propName, "(Method: " .. _tostring(k) .. ")")
                
                local cb_inv
                if _type(cb) == "function" then
                    local unwrapped_cb = unwrap(cb)
                    local inner_cb = function(...)
                        local args = _tpack(...)
                        for i = 1, args.n do args[i] = resolve(args[i], nil, false, true) end
                        unwrapped_cb(_tunpack(args, 1, args.n))
                    end
                    _INTERNAL_FRAMES[inner_cb] = true
                    cb_inv = _wrap_connection_callback(inner_cb)
                else
                    cb_inv = _wrap_connection_callback(unwrap(cb))
                end
                
                return resolve(real_signal[k](real_signal, cb_inv), nil, false, true)
            end
            _INTERNAL_FRAMES[cf] = true
            if CFG.debug.cmask then _CFNS[cf] = k end
            _methods[k] = cf
            return cf
        end
        local res = resolve(real_signal[k], nil, false, true)
        if _type(res) == "function" then
            _methods[k] = res
        end
        return res
    end
    
    meta.__tostring = function() return _tostring(real_signal) end
    meta.__metatable = "The metatable is locked"
    _mask_metamethods(meta)
    
    _W[real_signal] = proxy
    _U[proxy] = real_signal
    
    return proxy
end

local function mk_ud(obj, cnt, light, isgame)
    local proxy = _newproxy(true)
    local meta  = _getmt(proxy)
    local fCache = nil  -- Cache function wrappers per-key

    -- Shared meta fast-path: only for cnt-free, non-light proxies.
    -- cnt=nil means no method overrides needed; all reads go through raw obj.
    -- light=false means we DO wrap return values (correct for game instances).
    -- The shared handlers read _U[self] to get obj at call time.
    if _SHARED_META and cnt == nil and not light then
        meta.__index    = _SH[isgame and "idx_game" or "idx_guest"]
        meta.__newindex = _SH.newindex
        meta.__tostring = _SH.tostring
        meta.__eq       = _SH.eq
        meta.__lt       = _SH.lt
        meta.__le       = _SH.le
        meta.__len      = _SH.len
        meta.__unm      = _SH.unm
        meta.__concat   = _SH.concat
        meta.__add      = _SH.add
        meta.__sub      = _SH.sub
        meta.__mul      = _SH.mul
        meta.__div      = _SH.div
        meta.__mod      = _SH.mod
        meta.__pow      = _SH.pow
        meta.__call     = _SH[isgame and "call_game" or "call_guest"]
        meta.__iter     = _SH.iter
        meta.__metatable = _getmt(obj) or "The metatable is locked"
        _W[obj]   = proxy
        _U[proxy] = obj
        if cnt ~= nil then
            _CNT[proxy] = cnt
            _FCACHE[proxy] = fCache
        end
        return proxy
    end

    local function _idx_fallback(_, k)
        if CFG.logs.verbose >= 3 then
            local sname = _type(obj) == "userdata" and _typeof(obj) == "Instance" and (obj :: any).ClassName or _tostring(obj)
            if not _should_skip_service(sname) and not _should_skip_key(k) then
                _log(3, isgame and "INDEX" or "INDEX_GUEST", sname .. "." .. _tostring(k))
            end
        end
        if _BLK[k] then return obj[k] end

        -- Content override (per-service method / property spoof)
        if cnt then
            local ov = cnt[k]
            if ov ~= nil then
                if _type(ov) == "function" then
                    fCache = fCache or {}
                    local cf = fCache[k]
                    if cf ~= nil then return cf end
                    
                    cf = function(self_arg, ...)
                        -- Self-validation: cnt overrides use Lua closures
                        -- (function(_, ...)) that accept nil self and bypass the
                        -- C-level self-check entirely.  Without this guard, a
                        -- dot-call — service.Method() with no self — SUCCEEDS
                        -- where the native C function errors:
                        --   "Expected ':' not '.' calling member function X"
                        -- Detection scripts (Bypass.safeCall, LST.squabble_pcall)
                        -- exploit exactly this: they wrap dot-calls in pcall and
                        -- check whether pcall returns true (=tampered) or false
                        -- (=native behavior).  If we let it succeed we are exposed.
                        --
                        -- --> if self_arg does not unwrap to obj, forward to the
                        -- raw C property as a dot-call.  The VM produces the exact
                        -- error string natively.
                        -- native error message with no extra wrapper frames.
                        --
                        -- Source for confirmed affected methods:
                        --   GenerateGUID(wrapInCurlyBraces:bool=true) — default
                        --   means GenerateGUID(nil) succeeds and returns a GUID.
                        --   Ref: robloxapi.github.io/ref/class/HttpService.html
                        if (_U[self_arg] or self_arg) ~= obj then
                            local _rfn = obj[k]
                            if _type(_rfn) == "function" then
                                local ok_err, err_msg = _pcall(_rfn)
                                if not ok_err then _rethrow_clean(err_msg, 2) end
                            else
                                _error("Expected ':' not '.' calling member function "
                                    .. _tostring(k), 2)
                            end
                        end
                        local n = _select("#", ...)
                        if n == 0 then
                            local ok, r1, r2, r3, r4 = _pcall(ov, self_arg)
                            if not ok then _rethrow_clean(r1, 2) end
                            if r1 == nil and r2 == nil and r3 == nil and r4 == nil then return end
                            if r2 == nil and r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame) end
                            return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
                        elseif n == 1 then
                            local a1 = ...
                            local ok, r1, r2, r3, r4 = _pcall(ov, self_arg, unwrap(a1))
                            if not ok then _rethrow_clean(r1, 2) end
                            if r1 == nil and r2 == nil and r3 == nil and r4 == nil then return end
                            if r2 == nil and r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame) end
                            return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
                        elseif n == 2 then
                            local a1, a2 = ...
                            local ok, r1, r2, r3, r4 = _pcall(ov, self_arg, unwrap(a1), unwrap(a2))
                            if not ok then _rethrow_clean(r1, 2) end
                            if r1 == nil and r2 == nil and r3 == nil and r4 == nil then return end
                            if r2 == nil and r3 == nil and r4 == nil then return resolve(r1, nil, light, isgame) end
                            return resolve(r1, nil, light, isgame), resolve(r2, nil, light, isgame), resolve(r3, nil, light, isgame), resolve(r4, nil, light, isgame)
                        else
                            local args = _tpack(...)
                            for i = 1, args.n do args[i] = unwrap(args[i]) end
                            local rets = _tpack(_pcall(ov, self_arg, _tunpack(args, 1, args.n)))
                            if not rets[1] then _rethrow_clean(rets[2], 2) end
                            for i = 2, rets.n do
                                rets[i] = resolve(rets[i], nil, light, isgame)
                            end
                            return _tunpack(rets, 2, rets.n)
                        end
                    end
                    
                    _INTERNAL_FRAMES[cf] = true
                    _INTERNAL_FRAMES[ov] = true
                    if CFG.debug.cmask then
                        _CFNS[cf] = _type(k) == "string" and k or ""
                    end
                    fCache[k] = cf
                    return cf
                end
                return resolve(ov, nil, light, isgame)
            end
        end

        -- Real property / method read
        local raw = obj[k]
        if _BLV[raw] then return raw end

        -- Service fast-path (isgame check)
        -- Direct _typeof — no pcall overhead per property read.
        if isgame and _type(raw) == "userdata" then
            local ti = _typeof(raw)
            if ti == "Instance" then
                local svc = _SVC[(raw :: any).ClassName] or _SVC[raw]
                if svc ~= nil then return svc end
            end
        end

        local ks = _KS[raw]
        if ks ~= nil then return ks end

        -- Functions MUST be wrapped in any mode so that proxy self-arguments
        -- are unwrapped before reaching native C code.
        if _type(raw) == "function" then
            return wrap(raw, nil, false, isgame)
        end

        if CFG.audit.connections and _type(raw) == "userdata" and _typeof(raw) == "RBXScriptSignal" then
            return _mk_signal_auditor(raw, k)
        end
        if light then return raw end
        return wrap(raw, nil, false, isgame)
    end
    meta.__index = _idx_fallback

    meta.__newindex = function(_, k, v)
        if CFG.logs.verbose >= 3 then
            local sname = _type(obj) == "userdata" and _typeof(obj) == "Instance" and (obj :: any).ClassName or _tostring(obj)
            if not _should_skip_service(sname) and not _should_skip_key(k) then
                _log(3, "SET", _tostring(obj) .. "." .. _tostring(k), "=", v)
            end
        end
        obj[k] = unwrap(v)
    end

    meta.__tostring = function()
        return _tostring(obj)
    end

    -- Unwrap both operands for comparison metamethods using _gen_op
    meta.__add = _gen_op(function(a,b) return a + b end)
    meta.__sub = _gen_op(function(a,b) return a - b end)
    meta.__mul = _gen_op(function(a,b) return a * b end)
    meta.__div = _gen_op(function(a,b) return a / b end)
    meta.__mod = _gen_op(function(a,b) return a % b end)
    meta.__pow = _gen_op(function(a,b) return a ^ b end)
    meta.__len = _gen_op(function(a) return #a end)
    meta.__unm = _gen_op(function(a) return -a end)
    meta.__concat = _gen_op(function(a,b) return a .. b end)
    meta.__eq = _gen_op(function(a,b) return a == b end)
    meta.__lt = _gen_op(function(a,b) return a < b end)
    meta.__le = _gen_op(function(a,b) return a <= b end)

    meta.__call = function(_, ...)
        if CFG.logs.verbose >= 3 then
            _log(3, isgame and "CALL" or "CALL_GUEST", obj, "(" .. _select(1, ...) .. " ...)")
        end
        return _pcall_resolve_vararg(obj, light, isgame, ...)
    end

    -- Stub iterator: Instances are not iterable; prevent crash on for-in
    meta.__iter = function() return function() end, nil, nil end

    -- Match the locked metatable string that real Roblox Instances expose
    meta.__metatable = _getmt(obj) or "The metatable is locked"

    -- Register BEFORE returning (write cache first to prevent re-entry race)
    _W[obj]   = proxy
    _U[proxy] = obj
    if cnt ~= nil then
        _CNT[proxy] = cnt
        _FCACHE[proxy] = fCache
    end
    _mask_metamethods(meta)

    return proxy
end

-- ── Table proxy (libraries: os, task, coroutine, …) ──────────────
local function mk_tbl(obj, cnt, light, isgame)
    local proxy = {}
    local fCache = nil  -- Cache function wrappers per-key
    
    if cnt ~= nil then
        fCache = {}
        _CNT[proxy] = cnt
        _FCACHE[proxy] = fCache
    end
    
    local mt = {
        __index = function(_, k)
            if _BLK[k] then return obj[k] end
            if cnt then
                local ov = cnt[k]
                if ov ~= nil then
                    if _type(ov) == "function" then
                        fCache = fCache or {}
                        local cf = fCache[k]
                        if cf ~= nil then return cf end
                        
                        cf = function(...)
                            _thrMaybeYield()
                            local n = _select("#", ...)
                            if n == 0 then
                                return _resolve_tuple(light, isgame, ov())
                            elseif n == 1 then
                                local a1 = ...
                                return _resolve_tuple(light, isgame, ov(unwrap(a1)))
                            elseif n == 2 then
                                local a1, a2 = ...
                                return _resolve_tuple(light, isgame, ov(unwrap(a1), unwrap(a2)))
                            elseif n == 3 then
                                local a1, a2, a3 = ...
                                return _resolve_tuple(light, isgame, ov(unwrap(a1), unwrap(a2), unwrap(a3)))
                            else
                                local args = _tpack(...)
                                for i = 1, args.n do args[i] = unwrap(args[i]) end
                                return _resolve_tuple(light, isgame, ov(_tunpack(args, 1, args.n)))
                            end
                        end
                        if CFG.debug.cmask then
                            _CFNS[cf] = _type(k) == "string" and k or ""
                        end
                        _INTERNAL_FRAMES[cf] = true
                        _INTERNAL_FRAMES[ov] = true
                        _HOOKED_FNS[cf] = true
                        _HOOKED_FNS[ov] = true
                        fCache[k] = cf
                        return cf
                    end
                    return resolve(ov, nil, light, isgame)
                end
            end
            local raw = obj[k]
            if _BLV[raw] then return raw end
            local ks = _KS[raw]
            if ks ~= nil then return ks end
            if _type(raw) == "function" then
                return wrap(raw, nil, false, isgame)
            end
            if light then return raw end
            return wrap(raw, nil, false, isgame)
        end,

        __newindex = function(_, k, v)
            if CFG.logs.verbose >= 3 then
                if not _should_skip_key(k) then
                    _log(3, "SET", _tostring(obj) .. "." .. _tostring(k), "=", v)
                end
            end
            obj[k] = unwrap(v)
        end,

        -- Stateless iterator over inner table
        __iter = function()
            return function(_, prev_k)
                local k, v = _next(obj, prev_k)
                if k == nil then return nil end
                return resolve(k, nil, true, false),
                       resolve(v, nil, light, isgame)
            end, proxy, nil
        end,

        __len      = function()  return #obj end,
        __tostring = function()  return _tostring(obj) end,
        __eq = function(a, b)
            return (_U[a] or a) == (_U[b] or b)
        end,
        __metatable = _getmt(obj),
    }
    _mask_metamethods(mt)
    _setmt(proxy, mt)

    _W[obj]   = proxy
    _U[proxy] = obj
    return proxy
end

-- ── Function proxy ────────────────────────────────────────────────
local function mk_fn(fn, light, isgame)
    local proxy
    proxy = function(...)
        _thrMaybeYield()
        local n = _select("#", ...)
        if n == 0 then
            return _pcall_resolve0(fn, light, true)
        elseif n == 1 then
            local a1 = ...
            return _pcall_resolve1(fn, unwrap(a1), light, true)
        elseif n == 2 then
            local a1, a2 = ...
            return _pcall_resolve2(fn, unwrap(a1), unwrap(a2), light, true)
        elseif n == 3 then
            local a1, a2, a3 = ...
            return _pcall_resolve3(fn, unwrap(a1), unwrap(a2), unwrap(a3), light, true)
        else
            return _pcall_resolve_vararg(fn, light, true, ...)
        end
    end

    _INTERNAL_FRAMES[proxy] = true
    -- Dynamic C-Masking for method proxies
    if CFG.debug.cmask and _dbg_info(fn, "s") == "[C]" then
        _CFNS[proxy] = _dbg_info(fn, "n") or ""
    end

    _W[fn]    = proxy
    _U[proxy] = fn
    return proxy
end

-- ── Public interface ──────────────────────────────────────────────
wrap = function(obj, cnt, light, isgame)
    if obj == nil then return nil end
    local t = _type(obj)
    if t ~= "userdata" and t ~= "table" and t ~= "function" then return obj end
    local inner = _U[obj]
    if inner ~= nil then obj = inner end  -- never double-wrap
    local cached = _W[obj]
    if cached ~= nil then return cached end
    if t == "function" then
        if _I[obj] ~= nil then return obj end
        if _I_REV[obj] ~= nil then return _I_REV[obj] end
    end
    if t == "userdata" then return mk_ud(obj, cnt, light, isgame) end
    if t == "table"    then return mk_tbl(obj, cnt, light, isgame) end
    if t == "function" then return mk_fn(obj, light, isgame) end
    return obj
end

unwrap = function(obj)
    if obj == nil then return nil end
    local t = _type(obj)
    if t ~= "userdata" and t ~= "table" and t ~= "function" then return obj end
    if t == "function" and _HOOKED_FNS[obj] then
        local inv = _I[obj]
        if inv ~= nil then return inv end
        local parentTh = coroutine.running()
        inv = function(...)
            local currentTh = coroutine.running()
            local prevId = _pushThreadId(parentTh, currentTh)
            local args = _tpack(...)
            for i = 1, args.n do
                args[i] = resolve(args[i], nil, false, true)
            end
            local rets = _tpack(obj(_tunpack(args, 1, args.n)))
            _popThreadId(currentTh, prevId)
            for i = 1, rets.n do
                rets[i] = unwrap(rets[i])
            end
            return _tunpack(rets, 1, rets.n)
        end
        _INTERNAL_FRAMES[inv] = true
        _I[obj] = inv
        _I_REV[inv] = obj
        return inv
    end
    local u = _U[obj]
    if u ~= nil then return u end

    -- Inverse proxy for guest callbacks passed to native functions.
    -- If a guest function is passed as an argument (e.g. game.ChildAdded:Connect(cb))
    -- we MUST wrap it so that when native code calls `cb(raw_child)`, the callback
    -- intercepts `raw_child` and wraps it before reaching guest code.
    if t == "function" then
        local inv = _I[obj]
        if inv ~= nil then return inv end
        local parentTh = coroutine.running()
        inv = function(...)
            local currentTh = coroutine.running()
            local prevId = _pushThreadId(parentTh, currentTh)
            
            local args = _tpack(...)
            -- isgame=true: ensures service instances are found in _SVC
            -- even on a cold _W cache (e.g. first callback fires before _W is
            -- populated).
            for i = 1, args.n do
                args[i] = resolve(args[i], nil, false, true)
            end
            local rets = _tpack(obj(_tunpack(args, 1, args.n)))
            
            _popThreadId(currentTh, prevId)
            
            for i = 1, rets.n do
                rets[i] = unwrap(rets[i])
            end
            return _tunpack(rets, 1, rets.n)
        end
        _INTERNAL_FRAMES[inv] = true
        _I[obj] = inv
        _I_REV[inv] = obj
        return inv
    end

    return obj
end

-- ── Populate shared metamethod table ─────────────────────
-- Must come AFTER wrap/unwrap/resolve are assigned (they are forward-declared
-- locals whose bodies reference each other, all now fully populated).
do
    _SH.tostring = function(self)  return _tostring(_U[self]) end
    _SH.newindex = function(self, k, v)
        local obj = _U[self]
        if CFG.logs.verbose >= 3 then
            local sname = _type(obj) == "userdata" and _typeof(obj) == "Instance" and (obj :: any).ClassName or _tostring(obj)
            if not _should_skip_service(sname) and not _should_skip_key(k) then
                _log(3, "SET", _tostring(obj) .. "." .. _tostring(k), "=", v)
            end
        end
        obj[k] = unwrap(v)
    end
    _SH.add      = _gen_op(function(a,b) return a + b end)
    _SH.sub      = _gen_op(function(a,b) return a - b end)
    _SH.mul      = _gen_op(function(a,b) return a * b end)
    _SH.div      = _gen_op(function(a,b) return a / b end)
    _SH.mod      = _gen_op(function(a,b) return a % b end)
    _SH.pow      = _gen_op(function(a,b) return a ^ b end)
    _SH.len      = _gen_op(function(a) return #a end)
    _SH.unm      = _gen_op(function(a) return -a end)
    _SH.concat   = _gen_op(function(a,b) return a .. b end)
    _SH.eq       = _gen_op(function(a,b) return a == b end)
    _SH.lt       = _gen_op(function(a,b) return a < b end)
    _SH.le       = _gen_op(function(a,b) return a <= b end)
    _SH.iter     = function()      return function() end, nil, nil end

    _SH.idx_game = function(self, k)
        local obj = _U[self]
        if CFG.logs.verbose >= 3 then
            local sname = _type(obj) == "userdata" and _typeof(obj) == "Instance" and (obj :: any).ClassName or _tostring(obj)
            if not _should_skip_service(sname) and not _should_skip_key(k) then
                _log(3, "INDEX", sname .. "." .. _tostring(k))
            end
        end

        if _BLK[k] then return obj[k] end
        local raw = obj[k]
        if _BLV[raw] then return raw end
        if _type(raw) == "userdata" then
            local ti = _typeof(raw)
            if ti == "Instance" then
                local svc = _SVC[(raw :: any).ClassName] or _SVC[raw]
                if svc ~= nil then return svc end
            end
        end
        local ks = _KS[raw]; if ks ~= nil then return ks end
        if _type(raw) == "function" then return wrap(raw, nil, false, true) end

        if CFG.audit.connections and _type(raw) == "userdata" and _typeof(raw) == "RBXScriptSignal" then
            return _mk_signal_auditor(raw, k)
        end
        return wrap(raw, nil, false, true)
    end

    _SH.idx_guest = function(self, k)
        local obj = _U[self]
        if CFG.logs.verbose >= 3 then
            if not _should_skip_key(k) then
                _log(3, "INDEX_GUEST", _tostring(obj) .. "." .. _tostring(k))
            end
        end
        if _BLK[k] then return obj[k] end
        local raw = obj[k]
        if _BLV[raw] then return raw end
        local ks = _KS[raw]; if ks ~= nil then return ks end
        if _type(raw) == "function" then return wrap(raw, nil, false, false) end

        if CFG.audit.connections and _type(raw) == "userdata" and _typeof(raw) == "RBXScriptSignal" then
            return _mk_signal_auditor(raw, k)
        end
        return wrap(raw, nil, false, false)
    end

    _SH.call_game = function(self, ...)
        local obj = _U[self]
        _log(3, "CALL", obj, "(" .. _select(1, ...) .. " ...)")
        return _pcall_resolve_vararg(obj, false, true, ...)
    end

    _SH.call_guest = function(self, ...)
        local obj = _U[self]
        _log(3, "CALL_GUEST", obj, "(" .. _select(1, ...) .. " ...)")
        return _pcall_resolve_vararg(obj, false, false, ...)
    end
end

do
    local _sh_map = {
        idx_game   = "__index",
        idx_guest  = "__index",
        newindex   = "__newindex",
        tostring   = "__tostring",
        eq         = "__eq",
        lt         = "__lt",
        le         = "__le",
        len        = "__len",
        unm        = "__unm",
        concat     = "__concat",
        add        = "__add",
        sub        = "__sub",
        mul        = "__mul",
        div        = "__div",
        mod        = "__mod",
        pow        = "__pow",
        call_game  = "__call",
        call_guest = "__call",
        iter       = "__iter"
    }
    for sh_k, mm_name in _pairs(_sh_map) do
        local fn = _SH[sh_k]
        if fn then
            if CFG.debug.cmask then
                _CFNS[fn] = mm_name
            end
        end
    end
end

-- ──────────────────────────────────────────────────────────────────
--  §5  FORKED ENVIRONMENT  _fenv
-- ──────────────────────────────────────────────────────────────────
-- The Roblox VM marks each script's global table as VM-readonly:
-- rawset() and setmetatable() on it both throw.  The only way to
-- inject spoofed globals is to create a fresh _fenv table,
-- rawset spoofed keys into it, and install via setfenv(1, _fenv).
-- ──────────────────────────────────────────────────────────────────
-- §12.5 pre-populates _fenv with all known Roblox Luau globals so
-- _next(_fenv,...) returns a native-sized set.  pairs() and next() wrappers
-- short-circuit to _next,_fenv,nil for _fenv, matching generic-for exactly.
-- No __iter needed.  All three iteration methods agree on keys AND values.
local _fenv_mt = {
    -- __index fallback to _renv: handles any globals not in the explicit
    -- pre-pop list (new Roblox APIs, etc.) and also any reads during §8-§12
    -- setup before §12.5 runs.
    __index    = _renv,
    __newindex = function(self, k, v)
        if CFG.audit.globals then
            _log(3, "SET_GLOBAL", k, "->", _type(v) == "table" and "{table}" or _tostring(v))
        end
        _rawset(self, k, v)
    end,
    __metatable = "The metatable is locked",
    -- NO __iter: with pre-population + pairs/next _fenv special-case,
    -- all iteration methods agree without any metamethod dispatch.
}
_INTERNAL_FRAMES[_fenv_mt.__newindex] = true
local _fenv = _setmt({}, _fenv_mt)

-- env_write: register a spoofed global in all relevant maps.
-- cfn_write: same + mark fn as C-masquerade for debug.info.
local function env_write(key, wrapped_v, original_v)
    _KS[key] = wrapped_v
    if original_v ~= nil then
        _KS[original_v] = wrapped_v
        if _U[wrapped_v] == nil then
            _U[wrapped_v] = original_v
        end
        if _W[original_v] == nil then
            _W[original_v] = wrapped_v
        end
    end
    if _type(wrapped_v) == "function" then
        _INTERNAL_FRAMES[wrapped_v] = true
    end
    _rawset(_fenv, key, wrapped_v)
end

local function cfn_write(key, wrapped_v, original_v)
    env_write(key, wrapped_v, original_v)
    if _type(wrapped_v) == "function" then
        if original_v ~= nil and wrapped_v ~= original_v then
            _HOOKED_FNS[wrapped_v] = true
        end
        -- Mark for C-masquerade: debug.info(wrapped_v,"s") -> "[C]"
        if CFG.debug.cmask then
            _CFNS[wrapped_v] = key
        end
    end
end

-- ──────────────────────────────────────────────────────────────────
--  §6  UNIFIED DILATED CLOCK
-- ──────────────────────────────────────────────────────────────────
local _dil = CFG.time.hook and CFG.time.dilation or 1.0
if _dil == 0 then _dil = 1.0 end

local _clocks = {}
local _masterReal = _os_clock()
local _masterElapsed = 0

local function _advanceMasterClock()
    local now = _os_clock()
    local dt = now - _masterReal
    if dt > 0 then
        _masterElapsed += dt * _dil
        _masterReal = now
    end
    return _masterElapsed
end

local function create_clock(real_clock_fn, ...)
    local args = _tpack(...)
    local base = real_clock_fn(_tunpack(args, 1, args.n))
    local baseElapsed = _advanceMasterClock()
    local state = {
        base = base,
        baseElapsed = baseElapsed,
        fn = real_clock_fn,
        args = args
    }
    _tinsert(_clocks, state)
    return function()
        local elapsed = _advanceMasterClock() - state.baseElapsed
        return state.base + elapsed
    end
end

local _fClock      = create_clock(_os_clock)
local _fTick       = create_clock(_tick)
local _fTime       = create_clock(_timefn)
local _fOsTime     = create_clock(_os_time)
local _fServerTime = create_clock(function()
    local ok, res = _pcall(function() return _game:GetService("Workspace"):GetServerTimeNow() end)
    return ok and res or _tick()
end)

-- ──────────────────────────────────────────────────────────────────
--  §6.5  CPU WATCHDOG ENGINE
-- ──────────────────────────────────────────────────────────────────
-- Token-bucket rate limiter injected at pcall/xpcall GUEST paths.
-- Forces _task_wait(0) engine yields to reset the Roblox 10s
-- execution timeout counter.
--
-- Two operating modes (CFG.throttle.stealth):
--
-- stealth = true  (requires CFG.time.hook = true)
--   Clock freeze: the yield window is erased from the guest
--   timeline.  Mechanism:
--     1. Before _task_wait(0): snapshot _fClockReal/_fTickReal
--     2. _task_wait(0) yields (Y real seconds)
--     3. Advance both real anchors by Y, but do NOT touch
--        _fClockFake/_fTickFake.
--     4. Next _fClock() = (now - new_fClockReal) * dil ≈ 0
--   Guest sees: os.clock(), tick(), time() = no gap.
--   Benchmarks match native execution exactly.
--   Detection surface = zero (no guest time fn bypasses hook).
--
-- stealth = false  (or time.hook = false)
--   Yields still happen; the dilated clock advances normally
--   during yield (dilation × yield_duration ≈ small).
--   Guest sees: a small gap in os.clock() proportional to
--   dilation.  At dilation=0.15: 16ms yield ≈ 2.4ms perceived.
--   Detectable only by extremely precise benchmarking.
--
-- Token bucket parameters:
--   _thrBudget  = budget_ms / 1000  (seconds per frame)
--   _thrMax     = _thrBudget × burst_mul  (burst capacity)
--   Heartbeat:  adds _thrBudget tokens/tick, capped at _thrMax
--   Each pcall/xpcall entry: drains elapsed real seconds
--   Tokens ≤ 0: force yield, refill to _thrBudget
-- ──────────────────────────────────────────────────────────────────
local _THR_ENABLED   = false
local _THR_STEALTH   = false   -- whether clock freeze is active
local _thrTokens     = 0       -- current token balance (real seconds)
local _thrMax        = 0       -- max token capacity    (real seconds)
local _thrBudget     = 0       -- tokens added per Heartbeat tick
local _thrLastClock  = 0       -- native _os_clock() at last checkpoint
local _thrConn       = nil     -- Heartbeat connection
local _thrLastYield  = _os_clock() -- wall time of last yield
local _vts_threads   = _setmt({}, {__mode="k"})

-- _thrMaybeYield():
--   Hot-path — called at ALL intensive wrapper entry points.
--   O(1) fast-exit when tokens > 0.
--   Token accounting ALWAYS runs (even in non-yieldable contexts).
--   Actual yield only fires when coroutine.isyieldable() is true.
--
-- ── Virtual Task Scheduler State ─────────────────────────────────────
local _vts_queue = {}
local _IN_WATCHDOG_YIELD = false

local function _vts_flush_queue()
    if _IN_WATCHDOG_YIELD then return end
    local q = _vts_queue
    if #q == 0 then return end
    _vts_queue = {}
    for i = 1, #q do
        _task_spawn(q[i])
    end
end

-- Yield safety: Luau prohibits yielding inside metamethods
--   (__index/__newindex/__call/__iter).  If a guest defines a metatable
--   whose __index calls typeof/pairs/next/etc., _thrMaybeYield would
--   fire from within that metamethod dispatch.  _co_isyield() returns
--   false in that context -> tokens drain, but yield defers to the next
--   pcall/xpcall/typeof/etc. call from a yieldable context.
--   This gives maximum throttle coverage without crash risk.
local _thr_op_count = 0
_thrMaybeYield = function()
    if not _THR_ENABLED then return end
    _thr_op_count = _thr_op_count + 1
    if _thr_op_count % 64 ~= 0 then return end

    local now = _os_clock()
    _thrTokens -= (now - _thrLastClock)
    _thrLastClock = now
    if _thrTokens > 0 then return end   -- budget intact, skip yield

    -- Cannot yield inside metamethods or C-call boundaries.
    -- Tokens remain drained (≤ 0) so the NEXT call from a yieldable
    -- context will yield immediately.
    if not _co_isyield() then return end

    _thrTokens = 0   -- clamp; don't carry negative debt forward

    -- log successful timeout prevention if significant time has elapsed
    local sinceLast = now - _thrLastYield
    if sinceLast > 4.0 then
        _log(1, "THROTTLE yield after %.2fs wall execution", sinceLast)
    elseif CFG.logs.verbose >= 2 then
        _log(2, "THROTTLE YIELD", _sformat("budget refilled, %.2fms wall since last", sinceLast * 1000))
    end

    if CFG.throttle.scheduler and _vts_threads[coroutine.running()] then
        _co_yield("BUDGET_EXHAUSTED")
    elseif _THR_STEALTH then
        -- ── Stealth mode: erase the yield from the dilated clock ──
        _advanceMasterClock()

        _IN_WATCHDOG_YIELD = true
        _task_wait(0)   -- engine yield: resets 10s timeout counter
        _IN_WATCHDOG_YIELD = false

        -- Advance master real anchor past the yield window without advancing _masterElapsed
        _masterReal = _os_clock()
        -- _masterElapsed: NOT touched -> yield invisible to all guest clocks
    else
        -- ── Non-stealth mode: plain yield, dilated clock advances ──
        -- Guest perceives: yield_secs × dilation (small at dilation=0.15)
        _IN_WATCHDOG_YIELD = true
        _task_wait(0)
        _IN_WATCHDOG_YIELD = false
    end

    -- Single post-yield clock read for consistent accounting
    local postYield   = _os_clock()
    _thrLastYield = postYield
    -- Refill to one full budget after yielding
    _thrTokens    = _thrBudget
    _thrLastClock = postYield
end

-- ── Virtual Task Scheduler ─────────────────────────────────────────

_vts_resume = function(thread, ...)
    _vts_threads[thread] = true
    local rets = _tpack(_co_resume(thread, ...))
    while _co_status(thread) == "suspended" and rets[2] == "BUDGET_EXHAUSTED" do
        _IN_WATCHDOG_YIELD = true
        _task_wait(0)
        _IN_WATCHDOG_YIELD = false
        _thrTokens = _thrBudget
        _thrLastClock = _os_clock()
        rets = _tpack(_co_resume(thread))
    end
    _vts_flush_queue()
    return _tunpack(rets, 1, rets.n)
end
_INTERNAL_FRAMES[_vts_resume] = true

_wrap_connection_callback = function(callback)
    if not CFG.throttle.scheduler or not CFG.runservice.hook_signals then return callback end
    local function wrapper(...)
        if _IN_WATCHDOG_YIELD then
            local args = _tpack(...)
            _tinsert(_vts_queue, function() wrapper(_tunpack(args, 1, args.n)) end)
            return
        end
        local thread = _co_create(callback)
        _vts_threads[thread] = true
        local rets = _tpack(_co_resume(thread, ...))
        while _co_status(thread) == "suspended" and rets[2] == "BUDGET_EXHAUSTED" do
            _IN_WATCHDOG_YIELD = true
            _task_wait(0)
            _IN_WATCHDOG_YIELD = false
            _thrTokens = _thrBudget
            _thrLastClock = _os_clock()
            rets = _tpack(_co_resume(thread))
        end
        _vts_flush_queue()
    end
    _INTERNAL_FRAMES[wrapper] = true
    return wrapper
end
_INTERNAL_FRAMES[_wrap_connection_callback] = true

-- Initialise from CFG.throttle
do
    local tcfg = CFG.throttle
    local timecfg = CFG.time
    if tcfg and tcfg.enabled then
        _thrBudget   = (tcfg.budget_ms or 8) / 1000              -- ms -> s
        local mul    = tcfg.burst_mul or 4
        _thrMax      = _thrBudget * mul
        _thrTokens   = _thrMax
        _thrLastClock = _os_clock()
        _THR_ENABLED  = true

        -- Stealth requires time.hook = true (dilated clock must exist).
        -- Validate and degrade gracefully with a warning if misconfigured.
        if tcfg.stealth then
            if timecfg and timecfg.hook then
                _THR_STEALTH = true
            else
                -- time.hook is off — clock freeze has no dilated anchors to
                -- manipulate.  Degrade to non-stealth and warn the operator.
                _THR_STEALTH = false
                _warn("[OLSSA] WARNING throttle.stealth=true requires time.hook=true"
                    .. " — degrading to non-stealth throttle.  Set CFG.time.hook=true"
                    .. " or CFG.throttle.stealth=false to silence this warning.")
            end
        end

        -- Heartbeat refill: fixed budget_ms tokens per tick regardless of
        -- actual frame duration.  This gives a deterministic per-frame
        -- allowance that doesn't inflate on slow frames (which would defeat
        -- the timeout protection on servers under load).
        local _rs_thr = _game:GetService("RunService")
        local _ok_hb, _hb_sig = _pcall(function() return _rs_thr.Heartbeat end)
        if _ok_hb and _hb_sig then
            _pcall(function()
                _thrConn = _hb_sig:Connect(function(_dt: number)
                    if _thrTokens < _thrMax then
                        _thrTokens = _mmin(_thrMax, _thrTokens + _thrBudget)
                    end
                end)
            end)
        end
    end
end

-- ──────────────────────────────────────────────────────────────────
--  §7  LOGGING
-- ──────────────────────────────────────────────────────────────────
local _RS_real = _game:GetService("RunService")

local _ID = _sformat("%%%04x%04x%04x%04x%%",
    _mrandom(0, 0xFFFF), _mrandom(0, 0xFFFF), _mrandom(0, 0xFFFF), _mrandom(0, 0xFFFF))

local _startTs  = -_os_clock()

_dbg_setmcat(_sformat("%s · OLSSA %s %s",
    _script and _script.Name or "(runner)", CFG.meta.revision, _ID))


do
local _logC = nil

-- Recursive value dumper (Professional Pseudo-code style)
local function _dump(val: any, ind: number?, vis: {[any]:boolean}?, force: boolean?): string
    local d = ind or 0
    local v = vis or {}
    local t = _type(val)
    if t == "table" then
        if v[val] then return "<cyclic>" end
        if val == _fenv then return "<_fenv>" end
        v[val] = true
        
        -- Meta-check: is it an OLSSA proxy?
        local inner = _U[val]
        local prefix = inner and "PROXY" or "TABLE"
        
        if not (force or (CFG.logs.dump and CFG.logs.verbose >= 4)) then
            local n = 0; for _ in _pairs(unwrap(val)) do n += 1 end
            return _sformat("%s{%d keys}", prefix, n)
        end
        
        local indentStr = _srep("  ", d)
        local p = { indentStr .. prefix .. " {" }
        for k2, v2 in _pairs(unwrap(val)) do
            local keyStr = _type(k2) == "string" and k2 or _sformat("[%s]", _tostring(k2))
            local valueStr = _dump(v2, d + 1, v)
            _tinsert(p, _srep("  ", d + 1) .. "|-> " .. keyStr .. " = " .. valueStr)
        end
        _tinsert(p, indentStr .. "}")
        return _tconcat(p, "\n")
    elseif t == "function" then
        local nm    = _dbg_info(val, "n") or "anon"
        local src   = _dbg_info(val, "s") or "?"
        local nargs = _dbg_info(val, "a") or 0
        local addr  = _smatch(_tostring(val), "(0x%x+)$") or "0x----"
        return _sformat("f:%s(%d) [%s] @%s", nm, nargs, src, addr)
    elseif t == "string" then
        return _sformat("%q", val)
    elseif t == "userdata" then
        local ti = _typeof(val)
        return _sformat("U:%s(%s)", ti, _tostring(val))
    else
        return _tostring(val)
    end
end

local function _fmtStack(tr: string): string
    local p = {}
    for _, ln in _ipairs(_ssplit(tr, "\n")) do
        ln = _sgsub(_sgsub(ln, "^%s+", ""), "%s+$", "")
        if ln == "" then continue end
        local full, num = _smatch(ln, "^(.+):(%d+)")
        if not num then continue end
        local fn  = _smatch(ln, "function (.+)$")
        local nm  = full and _sgsub(full, _script and _script:GetFullName() or "(runner)", "(script)") or "(main)"
        _tinsert(p, fn and _sformat("%s.%s:%s", nm, fn, num)
                        or  _sformat("%s:%s", nm, num))
    end
    if #p == 0 then return "| Stack Begin >    < Stack End |" end
    return "| Stack Begin >  " .. _tconcat(p, " -> ") .. "  < Stack End |"
end

local function _flushJob(job)
    -- Table-based filtering logic
    if job.lvl <= 2 then -- Critical/Spoofs always pass unless blacklisted
        if #CFG.logs.blacklist > 0 then
            for _, p in _ipairs(CFG.logs.blacklist) do
                if _smatch(job.msg, p) then return end
            end
        end
    else
        -- High verbosity entries must pass whitelist AND not be blacklisted
        if #CFG.logs.whitelist > 0 then
            local pass = false
            for _, p in _ipairs(CFG.logs.whitelist) do
                if _smatch(job.msg, p) then pass = true; break end
            end
            if not pass then return end
        end
        if #CFG.logs.blacklist > 0 then
            for _, p in _ipairs(CFG.logs.blacklist) do
                if _smatch(job.msg, p) then return end
            end
        end
    end

    local ctx = _ID .. (job.tidStr or "")
    local message = _tconcat({ job.header, job.msg, ctx }, " :: ")
    if job.count and job.count > 1 then
        message = message .. " (x" .. _tostring(job.count) .. ")"
    end
    
    if job.trace then
        local indent = _srep(" ", 16)
        return message .. "\n" .. indent .. job.trace
    else
        return message
    end
end

local _lastLogStr = nil
local _lastLogCount = 0
local _lastLogJob = nil
local _frameLogSeen = {}
local _frameLogJobs = {}
local _frameLogOrder = {}
local _frameLogTotal = 0

local function _flushLast()
    if _lastLogCount > 0 and _lastLogJob then
        _lastLogJob.count = _lastLogCount + 1
        local formatted = _flushJob(_lastLogJob)
        if formatted then
            _warn(formatted)
            if CFG.logs.sink then
                _pcall(CFG.logs.sink, _lastLogJob, formatted)
            end
        end
        _lastLogCount = 0
        _lastLogJob = nil
        _lastLogStr = nil
    end
end

local function _flushFrameWindow()
    _flushLast()
    for i = 1, #_frameLogOrder do
        local key = _frameLogOrder[i]
        local cnt = _frameLogSeen[key]
        local job = _frameLogJobs[key]
        if cnt and cnt > 1 and job then
            job.count = cnt
            local formatted = _flushJob(job)
            if formatted then
                _warn(formatted)
                if CFG.logs.sink then
                    _pcall(CFG.logs.sink, job, formatted)
                end
            end
        end
    end
    _tclear(_frameLogSeen)
    _tclear(_frameLogJobs)
    _tclear(_frameLogOrder)
    _frameLogTotal = 0
end

local function _onHB()
    _flushFrameWindow()
end

if CFG.logs.verbose > 0 then
    _log = function(lvl: number, ...: any)
        if lvl > CFG.logs.verbose then return end
        if _msign(_startTs) ~= 1 and not CFG.logs.prelogs then return end
        if _thrTokens < -0.05 and lvl >= 3 then return end -- Shed low-priority logs when the throttle budget is exhausted.
        if lvl >= 3 and _frameLogTotal > 64 then return end -- Cap level 3+ logs per frame to prevent alternating-loop flood attacks.

        local n = _select("#", ...)
        if n == 0 then return end
        
        -- Performance: avoid _dump on hot paths if we can early-match 
        -- but since we now use tables for filtering, we defer the full format 
        -- to the job processor unless we want to avoid the job allocation.
        
        local arg1 = _select(1, ...)
        local arg2 = n >= 2 and _select(2, ...) or nil
        local arg3 = n >= 3 and _select(3, ...) or nil
        
        local msg
        if n == 1 and _type(arg1) == "string" then
            msg = arg1
        elseif n == 2 and _type(arg1) == "string" and _type(arg2) == "string" then
            msg = arg1 .. " " .. arg2
        elseif n == 3 and _type(arg1) == "string" and _type(arg2) == "string" and _type(arg3) == "string" then
            msg = arg1 .. " " .. arg2 .. " " .. arg3
        else
            local p = {}
            for i = 1, n do
                local val = _select(i, ...)
                if _type(val) == "string" then
                    _tinsert(p, val)
                else
                    _tinsert(p, _dump(val))
                end
            end
            msg = _tconcat(p, " ")
        end
        
        if _lastLogStr == msg then
            _lastLogCount = _lastLogCount + 1
            return
        end
        
        if lvl >= 3 then
            local seen = _frameLogSeen[msg]
            if seen then
                _frameLogSeen[msg] = seen + 1
                return
            end
            _frameLogTotal = _frameLogTotal + 1
        end
        
        _flushLast()
        _lastLogStr = msg
        _lastLogCount = 0
        
        local ms  = _msign(_startTs) * (_os_clock() - _mabs(_startTs)) * 1000
        
        local tidStr = ""
        if CFG.audit.threads then
            local tid = _getThreadId(coroutine.running())
            tidStr = _sformat(" [%s]", tid)
        end
        
        local header = _sformat("[OLSSA] l%d %.2fms", lvl, ms)
        
        local job = {
            lvl = lvl, ms = ms,
            header = header,
            msg   = msg,
            tidStr = tidStr,
            trace = (lvl >= 3) and _fmtStack(_dbg_trace()) or nil,
        }
        
        if lvl >= 3 then
            _frameLogSeen[msg] = 1
            _frameLogJobs[msg] = job
            _tinsert(_frameLogOrder, msg)
        end
        
        local formatted = _flushJob(job)
        if formatted then
            _warn(formatted)
            if CFG.logs.sink then
                _pcall(CFG.logs.sink, job, formatted)
            end
        end
        
        _lastLogJob = job
        
        if not _logC then
            _pcall(function()
                _logC = _RS_real.Heartbeat:Connect(_onHB)
            end)
        end
    end
    
    _log_debug = function(...)
        if not CFG.logs.debug then return end

        local n = _select("#", ...)
        if n == 0 then return end
        
        local p = {}
        for i = 1, n do
            local val = _select(i, ...)
            if _type(val) == "string" then
                _tinsert(p, val)
            else
                _tinsert(p, _dump(val))
            end
        end
        
        local msg = _tconcat(p, " ")
        print("[OLSSA·DEBUG] " .. msg)
    end
else
    _log = function() end
    _log_debug = function() end
end
end

-- ──────────────────────────────────────────────────────────────────
--  §8  SERVICE SPOOFS
-- ──────────────────────────────────────────────────────────────────

-- ── RunService ────────────────────────────────────────────────────
if CFG.runservice.spoof then
    local rs  = CFG.runservice
    local _RS = _RS_real
    local function _rs_orig(m, def)
        local ok, v = _pcall(function() return (_RS :: any)[m](_RS) end)
        return if ok then v else def
    end
    _SVC["RunService"] = mk_ud(_RS, {
        IsStudio  = function(_)
            local orig = _rs_orig("IsStudio", false)
            local res = if rs.isstudio  ~= nil then rs.isstudio  else orig
            _log(1, "SPOOF", "RunService.IsStudio() ->", res, _sformat("(Original: %s)", _tostring(orig)))
            return res
        end,
        IsClient  = function(_)
            local orig = _rs_orig("IsClient", false)
            local res = if rs.isclient  ~= nil then rs.isclient  else orig
            _log(1, "SPOOF", "RunService.IsClient() ->", res, _sformat("(Original: %s)", _tostring(orig)))
            return res
        end,
        IsServer  = function(_)
            local orig = _rs_orig("IsServer", true)
            local res = if rs.isserver  ~= nil then rs.isserver  else orig
            _log(1, "SPOOF", "RunService.IsServer() ->", res, _sformat("(Original: %s)", _tostring(orig)))
            return res
        end,
        IsEdit    = function(_)
            local orig = _rs_orig("IsEdit", false)
            local res = if rs.isedit    ~= nil then rs.isedit    else orig
            _log(1, "SPOOF", "RunService.IsEdit() ->", res, _sformat("(Original: %s)", _tostring(orig)))
            return res
        end,
        IsRunMode = function(_)
            local orig = _rs_orig("IsRunMode", false)
            local res = if rs.isrunmode ~= nil then rs.isrunmode else orig
            _log(1, "SPOOF", "RunService.IsRunMode() ->", res, _sformat("(Original: %s)", _tostring(orig)))
            return res
        end,
        IsRunning = function(_) return _rs_orig("IsRunning", true) end,
    }, false, false)
    _log(2, "INIT SVC RunService registered")
end

-- ── HttpService ───────────────────────────────────────────────────
if CFG.httpservice.spoof then
    local _HTTP = _game:GetService("HttpService")
    local hcfg  = CFG.httpservice
    local hcnt  = {}

    if hcfg.httpenabled ~= nil then
        hcnt.HttpEnabled = hcfg.httpenabled
    end

    local function _hresolve(url, method, headers, body)
        if hcfg.mock and hcfg.mock[url] then
            _log(2, "SPOOF HttpService.Mock ->", url)
            return hcfg.mock[url]
        end
        if hcfg.intercept then
            local r = hcfg.intercept(url, method, headers, body)
            if r then
                _log(2, "INTERCEPT HttpService.Request ->", url)
                return r
            end
        end
        return nil
    end

    -- Middleware-based HTTP Pipeline (Perfect Middle-Man)
    -- Allows modular interception, request modification, and response spoofing.
    local function _hpipe(req, index)
        local mw = hcfg.middlewares and hcfg.middlewares[index]
        if mw then
            return mw(req, function(newReq)
                return _hpipe(newReq or req, index + 1)
            end)
        end

        local method = req.Method or "GET"
        -- Terminal Step: check legacy mock/intercept, then perform real request
        local legRes = _hresolve(req.Url, method, req.Headers, req.Body)
        if legRes then
            _log(1, "HttpService:RequestAsync(" .. method .. ", " .. req.Url .. ") ->", (legRes.StatusCode or 200), (legRes.StatusMessage or "OK"), "[SPOOFED]")
            _log(2, "HTTP_SPOOF_DETAIL", req.Url, "\n    [Headers]", _dump(req.Headers, 1, nil, true), "\n    [Body]", _dump(req.Body, 1, nil, true), "\n    [RESPONSE]", legRes.Body)
            return legRes
        end

        local ok, netRes = _pcall(_HTTP.RequestAsync, _HTTP, req)
        if ok then
            _log(1, "HttpService:RequestAsync(" .. method .. ", " .. req.Url .. ") ->", netRes.StatusCode, netRes.StatusMessage)
            _log(2, "HTTP_DETAIL", req.Url, "\n    [Headers]", _dump(req.Headers, 1, nil, true), "\n    [Body]", _dump(req.Body, 1, nil, true), "\n    [RESPONSE]", netRes.Body)
            return netRes
        end

        _log(1, "HttpService:RequestAsync(" .. method .. ", " .. req.Url .. ") -> ERROR:", _tostring(netRes))
        return {
            Success = false,
            StatusCode = 500,
            StatusMessage = _tostring(netRes),
            Body = "",
            Headers = {}
        }
    end

    hcnt.RequestAsync = function(_, opts)
        return _hpipe(opts or {}, 1)
    end

    hcnt.GetAsync = function(_, url, nocache, headers)
        local req = {
            Url     = url,
            Method  = "GET",
            Headers = headers or {}
        }
        local res = _hpipe(req, 1)
        return res.Body
    end

    hcnt.PostAsync = function(_, url, data, ct, compress, headers)
        local req = {
            Url     = url,
            Method  = "POST",
            Body    = data,
            Headers = headers or {}
        }
        if ct then req.Headers["Content-Type"] = ct end
        local res = _hpipe(req, 1)
        return res.Body
    end

    hcnt.JSONEncode   = function(_, v)  _log(3, "CALL", "HttpService.JSONEncode()");   return _HTTP:JSONEncode(v)                  end
    hcnt.JSONDecode   = function(_, v)  _log(3, "CALL", "HttpService.JSONDecode()");   return _HTTP:JSONDecode(v)                  end
    hcnt.GenerateGUID = function(_, w)  return _HTTP:GenerateGUID(w)                                              end
    hcnt.UrlEncode    = function(_, i)  return _HTTP:UrlEncode(i)                                                 end

    _SVC["HttpService"] = mk_ud(_HTTP, hcnt, false, false)
    _log(2, "INIT SVC HttpService registered")
end

-- ── MarketplaceService ────────────────────────────────────────────
if CFG.marketplaceservice.spoof then
    local _MKT = _game:GetService("MarketplaceService")
    local mcfg  = CFG.marketplaceservice

    local _gpM, _asM, _subM = {}, {}, {}
    for _, e in _ipairs(mcfg.gamepasses) do
        if not _gpM[e.gamepassid] then _gpM[e.gamepassid] = {} end
        _gpM[e.gamepassid][e.userid] = e.owns
    end
    for _, e in _ipairs(mcfg.assets) do
        if not _asM[e.assetid] then _asM[e.assetid] = {} end
        _asM[e.assetid][e.userid] = e.owns
    end
    for _, e in _ipairs(mcfg.subscriptions or {}) do
        if not _subM[e.subscriptionid] then _subM[e.subscriptionid] = {} end
        _subM[e.subscriptionid][e.userid] = e.status
    end

    _SVC["MarketplaceService"] = mk_ud(_MKT, {
        UserOwnsGamePassAsync = function(_, player, passid)
            _log(1, "MarketplaceService:UserOwnsGamePassAsync(", player, passid, ")")
            if mcfg.check then
                local ok, err = _pcall(function()
                    return _MKT:UserOwnsGamePassAsync(player, passid)
                end)
                if not ok then _error(err, 0) end
            end
            local uid = _typeof(player) == "Instance"
                and (player :: any).UserId or player
            local row = _gpM[passid]
            if row and row[uid] ~= nil then
                local original = _MKT:UserOwnsGamePassAsync(player, passid)
                _log(2, "MarketplaceService:UserOwnsGamePassAsync() ->", row[uid], _sformat("[Original:%s, Pass:%s]", _tostring(original), _tostring(passid)))
                return row[uid]
            end
            return _MKT:UserOwnsGamePassAsync(player, passid)
        end,
        PlayerOwnsAsset = function(_, player, assetid)
            _log(1, "MarketplaceService:PlayerOwnsAsset(", player, assetid, ")")
            if mcfg.check then
                local ok, err = _pcall(function()
                    return _MKT:PlayerOwnsAsset(player, assetid)
                end)
                if not ok then _error(err, 0) end
            end
            local uid = _typeof(player) == "Instance"
                and (player :: any).UserId or player
            local row = _asM[assetid]
            if row and row[uid] ~= nil then
                local original = _MKT:PlayerOwnsAsset(player, assetid)
                _log(2, "MarketplaceService:PlayerOwnsAsset() ->", row[uid], _sformat("[Original:%s, Asset:%s]", _tostring(original), _tostring(assetid)))
                return row[uid]
            end
            return _MKT:PlayerOwnsAsset(player, assetid)
        end,
        GetUserSubscriptionStatusAsync = function(_, player, subscriptionId)
            _log(1, "MarketplaceService:GetUserSubscriptionStatusAsync(", player, subscriptionId, ")")
            local uid = _typeof(player) == "Instance" and (player :: any).UserId or player
            local row = _subM[subscriptionId]
            if row and row[uid] ~= nil then
                _log(2, "MarketplaceService:GetUserSubscriptionStatusAsync() -> spoofed subscription status")
                return row[uid]
            end
            return _MKT:GetUserSubscriptionStatusAsync(player, subscriptionId)
        end,
        GetSubscriptionProductInfoAsync = function(_, subscriptionId)
            _log(1, "MarketplaceService:GetSubscriptionProductInfoAsync(", subscriptionId, ")")
            return _MKT:GetSubscriptionProductInfoAsync(subscriptionId)
        end,
        PromptSubscriptionPurchase = function(_, player, subscriptionId)
            _log(1, "MarketplaceService:PromptSubscriptionPurchase(", player, subscriptionId, ")")
            return _MKT:PromptSubscriptionPurchase(player, subscriptionId)
        end,
        PromptGamePassPurchase = function(_, player, gamePassId)
            _log(1, "MarketplaceService:PromptGamePassPurchase(", player, gamePassId, ")")
            return _MKT:PromptGamePassPurchase(player, gamePassId)
        end,
        PromptProductPurchase = function(_, player, productId, ...)
            _log(1, "MarketplaceService:PromptProductPurchase(", player, productId, ")")
            return _MKT:PromptProductPurchase(player, productId, ...)
        end,
        GetProductInfo = function(_, assetid, infotype)
            return _MKT:GetProductInfo(assetid, infotype)
        end,
    }, false, false)
    _log(2, "INIT SVC MarketplaceService registered")
end

-- ── Players ───────────────────────────────────────────────────────
if CFG.players.spoof then
    local _PLY  = _game:GetService("Players")
    local pcfg  = CFG.players
    local lpcfg = pcfg.localplayer

    local function _buildLP(realLP)
        if realLP == nil then return nil end
        local lpcnt = {}
        if lpcfg.name        ~= nil then lpcnt.Name        = lpcfg.name        end
        if lpcfg.displayname ~= nil then lpcnt.DisplayName = lpcfg.displayname end
        if lpcfg.userid      ~= nil then lpcnt.UserId      = lpcfg.userid      end
        if _next(lpcnt) == nil then
            return resolve(realLP, nil, false, false)
        end
        _log(2, "Players:LocalPlayer ->", lpcfg.name or realLP.Name, _sformat("[Original:%s]", _tostring(realLP.Name)))
        return mk_ud(realLP, lpcnt, false, false)
    end

    local _lpCache = nil
    _SVC["Players"] = mk_ud(_PLY, {
        LocalPlayer = _pcall(function()
            local lp = _PLY.LocalPlayer
            _lpCache = _buildLP(lp)
            return _lpCache
        end) and _lpCache or nil,
        GetPlayers = function(_)
            _log(1, "Players:GetPlayers()")
            local result = {}
            for _, p in _ipairs(_PLY:GetPlayers()) do
                _tinsert(result, resolve(p, nil, false, false))
            end
            return result
        end,
    }, false, false)
    _log(2, "INIT SVC Players registered")
end

-- ── TeleportService ───────────────────────────────────────────────
if CFG.teleportservice.spoof then
    local _TEL = _game:GetService("TeleportService")
    local tcfg = CFG.teleportservice

    local function _teleportGuard(method, placeId, ...)
        _log(1, "TeleportService:" .. method .. "(", placeId, ")")
        if tcfg.intercept then
            local allow = tcfg.intercept(method, placeId, ...)
            if not allow then _log(2, "TeleportService:BLOCKED:", method, placeId); return end
        end
        if tcfg.block then _log(2, "TeleportService:BLOCKED (CFG):", method); return end
        return (_TEL :: any)[method](_TEL, placeId, ...)
    end

    _SVC["TeleportService"] = mk_ud(_TEL, {
        Teleport               = function(self, placeId, ...) return _teleportGuard("Teleport",               placeId, ...) end,
        TeleportToPrivateServer = function(self, placeId, ...) return _teleportGuard("TeleportToPrivateServer", placeId, ...) end,
        TeleportAsync          = function(self, placeId, ...) return _teleportGuard("TeleportAsync",          placeId, ...) end,
    }, false, false)
    _log(2, "INIT SVC TeleportService registered")
end

-- ── PolicyService ─────────────────────────────────────────────────
if CFG.policyservice.spoof then
    local _POL   = _game:GetService("PolicyService")
    local polcfg = CFG.policyservice
    local polcnt = {}

    polcnt.GetPolicyInfoForPlayerAsync = function(self, player)
        _log(1, "PolicyService:GetPolicyInfoForPlayerAsync(", player, ")")
        local info = _POL:GetPolicyInfoForPlayerAsync(unwrap(player))
        if polcfg.issubjecttochinapolicies ~= nil then
            info = _setmt({}, { __index = function(_, k)
                if k == "IsSubjectToChinaPolicies" then
                    return polcfg.issubjecttochinapolicies
                end
                return (info :: any)[k]
            end })
        end
        return info
    end

    _SVC["PolicyService"] = mk_ud(_POL, polcnt, false, false)
    _log(2, "INIT SVC PolicyService registered")
end

-- ── LogService shadow ─────────────────────────────────────────────
if CFG.logs.shadow then
    cfn_write("print", function(...)
        local p = _tpack(...)
        for i = 1, p.n do p[i] = _tostring(unwrap(p[i])) end
        local s = _tconcat(p, "\t", 1, p.n)
        if not _sfind(s, _ID, 1, true) then _print(...) end
    end, _print)

    cfn_write("warn", function(...)
        local p = _tpack(...)
        for i = 1, p.n do p[i] = _tostring(unwrap(p[i])) end
        local s = _tconcat(p, "\t", 1, p.n)
        if not _sfind(s, _ID, 1, true) then _warn(...) end
    end, _warn)
end

-- ── LogService + ScriptContext stealth  [P-09 / V-02] ────────────
-- Filters OLSSA session ID from:
--   LogService.MessageOut   (log feed visible to subscribed scripts)
--   ScriptContext.Error      (script error events)
--   LogService:GetLogHistory() (buffered log retrieval)
--
-- --> signal proxies are stored in _SIGNAL_HOLD (strong reference)
-- so they cannot be GC-collected.  Previously they were registered only in
-- weak tables (_W/_U) and evaporated on the next GC cycle.
if CFG.logs and CFG.logs.stealth then
    local function _mk_signal_filter(real_signal, msg_argpos)
        -- Build a proxy that intercepts Connect/connect/Once/Wait
        -- and filters out any callbacks whose msg argument contains _ID.
        local proxy = _newproxy(true)
        local meta  = _getmt(proxy)

        local function _wrap_cb(guest_fn)
            local raw_fn = unwrap(guest_fn)
            local cb = function(...)
                local args = _tpack(...)
                local msg  = args[msg_argpos]
                if _type(msg) == "string" and _sfind(msg, _ID, 1, true) then
                    return  -- drop OLSSA log entry
                end
                for i = 1, args.n do args[i] = resolve(args[i], nil, false, true) end
                raw_fn(_tunpack(args, 1, args.n))
            end
            _INTERNAL_FRAMES[cb] = true
            return cb
        end

        local _methods = {}
        meta.__index = function(_, k)
            if _methods[k] then return _methods[k] end
            
            if k == "Connect" or k == "connect" or k == "ConnectParallel" or k == "Once" then
                local fn = function(self_arg, guest_fn)
                    if (_U[self_arg] or self_arg) ~= real_signal then
                        _error("Expected ':' not '.' calling member function " .. _tostring(k), 2)
                    end
                    local conn = real_signal[k](real_signal, _wrap_cb(guest_fn))
                    return resolve(conn, nil, false, true)
                end
                _INTERNAL_FRAMES[fn] = true
                if CFG.debug.cmask then _CFNS[fn] = k end
                _methods[k] = fn
                return fn
            elseif k == "Wait" or k == "wait" then
                local fn = function(self_arg)
                    if (_U[self_arg] or self_arg) ~= real_signal then
                        _error("Expected ':' not '.' calling member function " .. _tostring(k), 2)
                    end
                    while true do
                        local args = _tpack(real_signal:Wait())
                        local msg  = args[msg_argpos]
                        if not (_type(msg) == "string" and _sfind(msg, _ID, 1, true)) then
                            for i = 1, args.n do args[i] = resolve(args[i], nil, false, true) end
                            return _tunpack(args, 1, args.n)
                        end
                    end
                end
                _INTERNAL_FRAMES[fn] = true
                if CFG.debug.cmask then _CFNS[fn] = k end
                _methods[k] = fn
                return fn
            end
            
            local raw = real_signal[k]
            if _type(raw) == "function" then
                local fn = wrap(raw, nil, false, false)
                _methods[k] = fn
                return fn
            end
            return resolve(raw, nil, false, true)
        end

        meta.__tostring  = function() return _tostring(real_signal) end
        meta.__metatable = "The metatable is locked"
        _mask_metamethods(meta)
        -- Register proxy (needed so typeof/rawequal work)
        _U[proxy]        = real_signal
        _W[real_signal]  = proxy
        -- [V-02] Strong reference: prevent GC eviction
        _SIGNAL_HOLD[#_SIGNAL_HOLD + 1] = proxy
        return proxy
    end

    local ok_ls, _LS = _pcall(function() return _game:GetService("LogService") end)
    local ok_sc, _SC = _pcall(function() return _game:GetService("ScriptContext") end)

    if ok_ls and _LS then
        local ok_mo, mo = _pcall(function() return _LS.MessageOut end)
        local mo_proxy = (ok_mo and mo) and _mk_signal_filter(mo, 1) or nil

        _SVC["LogService"] = mk_ud(_LS, {
            GetLogHistory = function(_)
                local history = _LS:GetLogHistory()
                local filtered = {}
                for i = 1, #history do
                    local entry = history[i]
                    if not (entry and _sfind(_tostring(entry.message or ""), _ID, 1, true)) then
                        _tinsert(filtered, entry)
                    end
                end
                return filtered
            end,
            MessageOut = mo_proxy,
        }, false, false)
    end

    if ok_sc and _SC then
        local ok_er, er = _pcall(function() return _SC.Error end)
        local er_proxy = (ok_er and er) and _mk_signal_filter(er, 1) or nil
        _SVC["ScriptContext"] = mk_ud(_SC, {
            Error = er_proxy,
        }, false, false)
    end
end

-- ──────────────────────────────────────────────────────────────────
--  §9  GAME & CORE GLOBAL SPOOFS
-- ──────────────────────────────────────────────────────────────────
if CFG.game.hook then
    local g = CFG.game
    local gcnt = {
        CreatorId   = g.creator.spoof  and g.creator.id   or _game.CreatorId,
        CreatorType = g.creator.spoof
            and (_Enum.CreatorType[g.creator.type] or _Enum.CreatorType.User)
            or  _game.CreatorType,
        GameId  = g.universe.spoof and g.universe.id or _game.GameId,
        PlaceId = g.place.spoof    and g.place.id    or _game.PlaceId,
    }
    env_write("game", mk_ud(_game, gcnt, false, true), _game)
    _log(2, "INIT game creator=" .. gcnt.CreatorId
          .. " universe=" .. gcnt.GameId
          .. " place="    .. gcnt.PlaceId)
end

env_write("workspace", wrap(_workspace, nil, true, true),  _workspace)
env_write("script",    wrap(_script,    nil, true, false), _script)
local _instanceCnt = {
    new = function(className, parent)
        if CFG.audit.instances then
            _log(2, "DEBUG", "Instance.new args:", className, parent)
        end
        local rawParent = unwrap(parent)
        local ok, res = _pcall(_Instance.new, className, rawParent)
        if not ok then _rethrow_clean(res, 2) end
        if CFG.audit.instances then
            _log(2, "CONSTRUCT", className, rawParent and ("(Parent: " .. _tostring(rawParent) .. ")") or "")
        end
        return resolve(res, nil, false, true)
    end
}
if CFG.debug.cmask then _CFNS[_instanceCnt.new] = "new" end
_INTERNAL_FRAMES[_instanceCnt.new] = true
env_write("Instance",  wrap(_Instance,  _instanceCnt, true, false), _Instance)

-- Extra globals from CFG.globals
for _, entry in _ipairs(CFG.globals) do
    if _type(entry) == "string" then
        local orig = _rawget(_renv, entry)
        if orig ~= nil then
            env_write(entry, wrap(orig, nil, true, false), orig)
        end
    elseif _type(entry) == "table" and entry.k then
        local orig = _rawget(_renv, entry.k)
        if orig ~= nil then
            local wv = entry.cnt and wrap(orig, entry.cnt, false, false)
                    or entry.v  and wrap(entry.v, nil, false, false)
                    or           wrap(orig, nil, true, false)
            env_write(entry.k, wv, orig)
        end
    end
end

-- _G does not equal getfenv() natively in Roblox Luau (unlike standard Lua 5.1).
-- _G is a distinct shared table. We provide a proxy-isolated shared table.
_rawset(_fenv, "_G", _SHARED_G)

-- shared: isolated natively so cross-script communication doesn't bypass sandbox
_rawset(_fenv, "shared", _SHARED_S)

-- ──────────────────────────────────────────────────────────────────
--  §10  TIME DILATION
-- ──────────────────────────────────────────────────────────────────
if CFG.time.hook then
    local D = _dil

    cfn_write("os", mk_tbl(_os, {
        clock    = _fClock,
        time     = function(t: any): number
            if t ~= nil then
                local ok, res = _pcall(_os_time, t)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            return _mfloor(_fOsTime())
        end,
        difftime = _os_diff,
    }, false, false), _os)

    cfn_write("tick", _fTick, _tick)
    cfn_write("time", _fTime, _timefn)

    cfn_write("DateTime", mk_tbl(_DateTime, {
        now = function(): DateTime
            return _DateTime.fromUnixTimestampMillis(_mfloor(_fServerTime() * 1000))
        end,
        fromUnixTimestamp = function(ts: number): DateTime
            local ok, res = _pcall(_DateTime.fromUnixTimestamp, ts)
            if not ok then _rethrow_clean(res, 2) end
            return res
        end,
        fromUnixTimestampMillis = function(ms: number): DateTime
            local ok, res = _pcall(_DateTime.fromUnixTimestampMillis, ms)
            if not ok then _rethrow_clean(res, 2) end
            return res
        end,
    }, false, false), _DateTime)
    local _ok_gstn, _native_GetServerTimeNow = _pcall(function() return _game:GetService("Workspace").GetServerTimeNow end)
    local _spoofed_GetServerTimeNow = function(self_arg)
        local unwrapped = _U[self_arg] or self_arg
        if _type(unwrapped) ~= "userdata" or _typeof(unwrapped) ~= "Instance" or unwrapped.ClassName ~= "Workspace" then
            if _native_GetServerTimeNow then
                local ok, err = _pcall(_native_GetServerTimeNow, unwrapped)
                if not ok then _rethrow_clean(err, 2) end
            end
            _error("Expected ':' not '.' calling member function GetServerTimeNow", 2)
        end
        return _fServerTime()
    end
    _INTERNAL_FRAMES[_spoofed_GetServerTimeNow] = true
    if CFG.debug.cmask then _CFNS[_spoofed_GetServerTimeNow] = "GetServerTimeNow" end
    if _ok_gstn and _native_GetServerTimeNow then
        _KS[_native_GetServerTimeNow] = _spoofed_GetServerTimeNow
    end
    _KS["GetServerTimeNow"] = _spoofed_GetServerTimeNow

    if _elapsed then
        cfn_write("elapsedTime", _fClock, _elapsed)
    end

    cfn_write("wait", function(n: number?): (number, number)
        _vts_flush_queue()
        if n ~= nil and _type(n) ~= "number" then
            local ok, err = _pcall(_wait, n)
            if not ok then _rethrow_clean(err, 2) end
        end
        local e1, e2 = _wait(n and (n / D) or nil)
        _fClock()
        return (e1 or 0) * D, (e2 or 0) * D
    end, _wait)

    if _delay then
        cfn_write("delay", function(n: any, fn: any)
            if (n ~= nil and _type(n) ~= "number") or (_type(fn) ~= "function" and _type(fn) ~= "thread") then
                local ok, res = _pcall(_delay, n, fn)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            local parentTh = coroutine.running()
            local inner = function(...)
                local currentTh = coroutine.running()
                local prevId = _pushThreadId(parentTh, currentTh)
                _fClock()
                fn(...)
                _popThreadId(currentTh, prevId)
            end
            _INTERNAL_FRAMES[inner] = true
            return _delay(n and (n / D) or nil, _wrap_connection_callback(inner))
        end, _delay)
    end

    if _spawn then
        cfn_write("spawn", function(fn: any)
            if _type(fn) ~= "function" and _type(fn) ~= "thread" then
                local ok, res = _pcall(_spawn, fn)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            local parentTh = coroutine.running()
            local inner = function(...)
                local currentTh = coroutine.running()
                local prevId = _pushThreadId(parentTh, currentTh)
                _fClock()
                fn(...)
                _popThreadId(currentTh, prevId)
            end
            _INTERNAL_FRAMES[inner] = true
            return _spawn(_wrap_connection_callback(inner))
        end, _spawn)
    end

    cfn_write("task", mk_tbl(_task, {
        wait = function(n: any): number
            _vts_flush_queue()
            if n ~= nil and _type(n) ~= "number" then
                local ok, res = _pcall(_task_wait, n)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            local e = _task_wait(n and (n / D) or nil)
            _fClock()
            return e * D
        end,
        delay = function(n: any, fn: any, ...: any)
            local rawFn = unwrap(fn)
            if (n ~= nil and _type(n) ~= "number") or (_type(rawFn) ~= "function" and _type(rawFn) ~= "thread") then
                local ok, res = _pcall(_task_delay, n, rawFn, ...)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            local a = _tpack(...)
            local parentTh = coroutine.running()
            if _type(rawFn) == "thread" then
                if CFG.throttle.scheduler then
                    local th_cb = function(...) _vts_resume(rawFn, ...) end
                    _INTERNAL_FRAMES[th_cb] = true
                    return _task_delay(n and (n / D) or nil, th_cb, _tunpack(a, 1, a.n))
                end
                return _task_delay(n and (n / D) or nil, rawFn, _tunpack(a, 1, a.n))
            end
            local inner = function(...)
                local currentTh = coroutine.running()
                local prevId = _pushThreadId(parentTh, currentTh)
                _fClock()
                fn(...)
                _popThreadId(currentTh, prevId)
            end
            _INTERNAL_FRAMES[inner] = true
            return _task_delay(n and (n / D) or nil, _wrap_connection_callback(inner), _tunpack(a, 1, a.n))
        end,
        spawn = function(fn: any, ...: any)
            local rawFn = unwrap(fn)
            if _type(rawFn) ~= "function" and _type(rawFn) ~= "thread" then
                local ok, res = _pcall(_task_spawn, rawFn, ...)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            local a = _tpack(...)
            local parentTh = coroutine.running()
            if _type(rawFn) == "thread" then
                if CFG.throttle.scheduler then
                    local th_cb = function(...) _vts_resume(rawFn, ...) end
                    _INTERNAL_FRAMES[th_cb] = true
                    return _task_spawn(th_cb, _tunpack(a, 1, a.n))
                end
                return _task_spawn(rawFn, _tunpack(a, 1, a.n))
            end
            local inner = function(...)
                local currentTh = coroutine.running()
                local prevId = _pushThreadId(parentTh, currentTh)
                fn(...)
                _popThreadId(currentTh, prevId)
            end
            _INTERNAL_FRAMES[inner] = true
            return _task_spawn(_wrap_connection_callback(inner), _tunpack(a, 1, a.n))
        end,
        defer = function(fn: any, ...: any)
            local rawFn = unwrap(fn)
            if _type(rawFn) ~= "function" and _type(rawFn) ~= "thread" then
                local ok, res = _pcall(_task_defer, rawFn, ...)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            local a = _tpack(...)
            local parentTh = coroutine.running()
            if _type(rawFn) == "thread" then
                if CFG.throttle.scheduler then
                    local th_cb = function(...) _vts_resume(rawFn, ...) end
                    _INTERNAL_FRAMES[th_cb] = true
                    return _task_defer(th_cb, _tunpack(a, 1, a.n))
                end
                return _task_defer(rawFn, _tunpack(a, 1, a.n))
            end
            local inner = function(...)
                local currentTh = coroutine.running()
                local prevId = _pushThreadId(parentTh, currentTh)
                fn(...)
                _popThreadId(currentTh, prevId)
            end
            _INTERNAL_FRAMES[inner] = true
            return _task_defer(_wrap_connection_callback(inner), _tunpack(a, 1, a.n))
        end,
        cancel        = function(t)
            local ok, res = _pcall(_task_cancel, t)
            if not ok then _rethrow_clean(res, 2) end
            return res
        end,
        desynchronize = _task_desync and function() return _task_desync() end or nil,
        synchronize   = _task_sync   and function() return _task_sync()   end or nil,
    }, false, false), _task)

    _log(2, "INIT TIME_HOOK dilation=" .. D)
end

-- ──────────────────────────────────────────────────────────────────
--  §11  ITERATION / CALL / ENV / TYPE WRAPPERS
-- ──────────────────────────────────────────────────────────────────

-- ── typeof  ── CRITICAL ───────────────────────────────────────────
cfn_write("typeof", function(...)
    _thrMaybeYield()
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_typeof)
        if not ok then _rethrow_clean(err, 2) end
    end
    local v = ...
    return _typeof(_U[v] or v)
end, _typeof)

-- ── getmetatable ──────────────────────────────────────────────────
cfn_write("getmetatable", function(...)
    _thrMaybeYield()
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_getmt)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t = ...
    if CFG.audit.metatables then
        _log(3, "GETMETATABLE", "Target:", _tostring(t))
    end
    -- Block getmetatable on spoofed global environment
    if t == _fenv then return "The metatable is locked" end
    
    local raw = unwrap(t)
    local mt = _getmt(raw)
    
    if _type(mt) == "table" and mt.__metatable ~= nil then
        return mt.__metatable
    end
    
    return mt
end, _getmt)

-- ── setmetatable ──────────────────────────────────────────────────
cfn_write("setmetatable", function(...)
    _thrMaybeYield()
    local n = _select("#", ...)
    if n < 2 then
        local ok, err = _pcall(_setmt, ...)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t, mt = ...
    if CFG.audit.metatables then
        _log(3, "SETMETATABLE", "Target:", _tostring(t))
    end
    local ok, res = _pcall(_setmt, unwrap(t), unwrap(mt))
    if not ok then _rethrow_clean(res, 2) end
    return res
end, _setmt)

-- ── Iteration value resolver ─────────────────────────────
-- Used by pairs/ipairs/next to avoid wrapping plain guest-created Lua
-- tables in mk_tbl on every iterator step.
--
-- Problem: resolve(v, nil, false, true) for a table v not in _W creates
-- a new mk_tbl proxy every time.  Detection scripts like LST.squabble_pcall
-- store inner tables {Name_str, ProxyInstance} in their loop state.  Each
-- pairs() iteration called resolve() on these inner tables -> mk_tbl every
-- time -> ~10,000 unnecessary proxy creations per squabble_pcall call cycle.
--
-- --> plain Lua tables that are NOT in the proxy registry (_W/_KS) are
-- returned as-is.  Their elements are already correctly typed (scalars or
-- pre-existing proxies), so no __index dispatch is needed.
-- Instances (userdata) and functions still go through the full wrap pipeline
-- for proxy identity and __index / self-unwrapping correctness.
local function _resolveIterVal(v, isgame)
    if v == nil then return nil end
    local t = _type(v)
    if t ~= "userdata" and t ~= "table" and t ~= "function" then return v end
    -- Already a proxy: return immediately
    if _FAST_RESOLVE and _U[v] ~= nil then return v end
    if _BLV[v] then return v end
    -- Registered proxy (instance or function already wrapped by OLSSA)
    local cached = _W[v]; if cached ~= nil then return cached end
    local ks = _KS[v];    if ks ~= nil then return ks end
    -- Plain Lua tables not in registry: pass through (no mk_tbl overhead)
    if t == "table" then return v end
    -- Roblox Instance: service SVC fast-path
    if t == "userdata" then
        if isgame then
            local ti = _typeof(v)
            if ti == "Instance" then
                local svc = _SVC[(v :: any).ClassName] or _SVC[v]
                if svc ~= nil then return svc end
                -- Raw unwrapped instance from a direct game method — wrap it
                return wrap(v, nil, false, true)
            end
        end
        -- Non-Instance userdata (Vector3, CFrame constructors, etc.):
        -- return as-is.  Wrapping them creates new proxy objects whose identity
        -- differs from the rawset value in _fenv, causing DumpTable2 to flag a
        -- mismatch.  These values are never OLSSA-managed; pass through unchanged.
        return v
    end
    -- Unregistered C functions (warn, type, gcinfo, etc.): return as-is.
    -- Same rationale: wrapping creates new objects that don't match pre-pop values.
    -- Registered functions (pairs, next, etc.) are in _W/_KS and handled above.
    return v
end

-- ── pairs ─────────────────────────────────────────────────────────
-- --> only wrap values when iterating an OLSSA-managed
-- proxy table.  For plain guest tables (and _fenv itself), return
-- `_next, raw, nil` directly — the SAME iterator that Luau's VM-builtin
-- generic-for produces.  Both paths are now identical by construction.
--
-- How Luau compiles `for k,v in t do`:
--   • If t has __iter -> calls __iter(t)
--   • Otherwise -> VM uses the environment's `next` function on t.
--     The env's `next` IS our wrapped next, which for non-proxy tables
--     also returns `_next(raw, k)` directly (see next wrapper below).
--     Therefore generic-for and pairs() produce identical (k,v) pairs.
--
-- Proxy detection:
--   _U[t] ~= nil  -> t is an OLSSA proxy (unwrap gives inner raw object)
--   _W[raw] == t  -> confirms raw->proxy registration (double-check)
-- Plain tables, _fenv, guest dump tables: _U[t] = nil -> passthrough.
cfn_write("pairs", function(...)
    _thrMaybeYield()
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_pairs)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t = ...
    local inner = _U[t]
    if inner ~= nil then
        if _type(inner) == "table" then
            -- t is an OLSSA proxy (mk_tbl): iterate inner raw table with wrapping
            return function(_, prev)
                local k, v = _next(inner, prev)
                if k == nil then return nil end
                return resolve(k, nil, true, false), _resolveIterVal(v, true)
            end, t, nil
        end
        local ok, r1, r2, r3 = _pcall(_pairs, inner)
        if not ok then _rethrow_clean(r1, 2) end
        return r1, r2, r3
    end
    -- Plain table (guest table, _fenv, etc.): passthrough to native _next.
    if _type(t) ~= "table" then
        local ok, r1, r2, r3 = _pcall(_pairs, t)
        if not ok then _rethrow_clean(r1, 2) end
        return r1, r2, r3
    end
    return _next, t, nil
end, _pairs)

-- ── ipairs ────────────────────────────────────────────────────────
cfn_write("ipairs", function(...)
    _thrMaybeYield()
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_ipairs)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t = ...
    local inner = _U[t]
    if inner ~= nil then
        if _type(inner) == "table" then
            -- proxy table: wrap values
            local i = 0
            return function()
                i += 1
                local v = inner[i]
                if v == nil then return nil end
                return i, _resolveIterVal(v, true)
            end
        end
        local ok, r1, r2, r3 = _pcall(_ipairs, inner)
        if not ok then _rethrow_clean(r1, 2) end
        return r1, r2, r3
    end
    -- plain table: native behavior, no allocation
    local ok, r1, r2, r3 = _pcall(_ipairs, t)
    if not ok then _rethrow_clean(r1, 2) end
    return r1, r2, r3
end, _ipairs)

-- ── next ──────────────────────────────────────────────────────────
-- Same proxy-detection logic as pairs.  When Luau compiles
-- `for k,v in t` it calls the env's `next` function.  For plain tables
-- we return the raw k,v so generic-for and explicit next() agree exactly.
cfn_write("next", function(...)
    _thrMaybeYield()
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_next)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t, k = ...
    local inner = _U[t]
    if inner ~= nil then
        -- OLSSA proxy: iterate inner table with resolution
        local ok, rk, rv = _pcall(_next, inner, unwrap(k))
        if not ok then _rethrow_clean(rk, 2) end
        if rk == nil then return nil end
        return resolve(rk, nil, true, false), _resolveIterVal(rv, true)
    end
    -- Plain table or _fenv: native passthrough.
    -- Handles DumpTable1 (`for key in next, t do`) correctly.
    local ok, rk, rv = _pcall(_next, t, k)
    if not ok then _rethrow_clean(rk, 2) end
    return rk, rv
end, _next)

-- ── pcall / xpcall ────────────────────────────────────────────────
if CFG.wrapper.pcall then
    cfn_write("pcall", function(fn, ...)
        local rawfn = (not _HOOKED_FNS[fn]) and _U[fn] or nil
        if rawfn ~= nil then
            _thrMaybeYield()
            local args = _tpack(...)
            for i = 1, args.n do args[i] = unwrap(args[i]) end
            local rets = _tpack(_pcall(rawfn, _tunpack(args, 1, args.n)))
            if rets[1] then
                for i = 2, rets.n do rets[i] = resolve(rets[i], nil, false, true) end
            end
            return _tunpack(rets, 1, rets.n)
        else
            _thrMaybeYield()
            local rets = _tpack(_pcall(fn, ...))
            if rets[1] then
                for i = 2, rets.n do rets[i] = resolve(rets[i], nil, false, true) end
            end
            return _tunpack(rets, 1, rets.n)
        end
    end, _pcall)

    cfn_write("xpcall", function(fn, handler, ...)
        local rawfn = (not _HOOKED_FNS[fn]) and _U[fn] or nil
        local rawhandler = (not _HOOKED_FNS[handler]) and _U[handler] or handler
        local safe_handler = function(err)
            return rawhandler(_resolveIterVal(err, true))
        end
        _INTERNAL_FRAMES[safe_handler] = true
        
        if rawfn ~= nil then
            _thrMaybeYield()
            local args = _tpack(...)
            for i = 1, args.n do args[i] = unwrap(args[i]) end
            local rets = _tpack(_xpcall(rawfn, safe_handler, _tunpack(args, 1, args.n)))
            if rets[1] then
                for i = 2, rets.n do rets[i] = resolve(rets[i], nil, false, true) end
            end
            return _tunpack(rets, 1, rets.n)
        else
            _thrMaybeYield()
            local rets = _tpack(_xpcall(fn, safe_handler, ...))
            if rets[1] then
                for i = 2, rets.n do rets[i] = resolve(rets[i], nil, false, true) end
            end
            return _tunpack(rets, 1, rets.n)
        end
    end, _xpcall)
else
    _W[_pcall] = _pcall
    _W[_xpcall] = _xpcall
end

if _ypcall then
    cfn_write("ypcall", function(fn, ...)
        local rawfn = (not _HOOKED_FNS[fn]) and _U[fn] or nil
        if rawfn ~= nil then
            _thrMaybeYield()
            local args = _tpack(...)
            for i = 1, args.n do args[i] = unwrap(args[i]) end
            local rets = _tpack(_ypcall(rawfn, _tunpack(args, 1, args.n)))
            if rets[1] then
                for i = 1, rets.n do rets[i] = resolve(rets[i], nil, false, true) end
            end
            return _tunpack(rets, 1, rets.n)
        else
            _thrMaybeYield()
            local rets = _tpack(_ypcall(fn, ...))
            if rets[1] then
                for i = 1, rets.n do rets[i] = resolve(rets[i], nil, false, true) end
            end
            return _tunpack(rets, 1, rets.n)
        end
    end, _ypcall)
end

-- ── getfenv ───────────────────────────────────────────────────────
cfn_write("getfenv", function(f)
    _thrMaybeYield()
    if CFG.audit.env then
        _log(2, "GETFENV", "Target:", _tostring(f))
    end
    if f == nil then
        local caller_env = _getfenv(2)
        if caller_env == nil or caller_env == _renv then
            return _fenv
        end
        return caller_env
    end

    if _type(f) == "number" then
        if f < 0 then
            local ok, err = _pcall(_getfenv, f)
            if not ok then _rethrow_clean(err, 2) end
        end
        if f == 0 then return _fenv end
        local level = 0
        local current_actual = 0
        local target = f + 1
        local hit_end = false
        while true do
            current_actual = current_actual + 1
            local frame_f = _dbg_info(current_actual, "f")
            if not frame_f then 
                target = f + 1
                hit_end = true
                break
            end
            local is_int = _INTERNAL_FRAMES[frame_f] or _I_REV[frame_f] or _CFNS[frame_f]
            if not is_int and _HYPERVISOR_MAX_LINE then
                local s_frame, l_frame = _dbg_info(current_actual, "sl")
                if s_frame and (s_frame == _hypervisor_src_name or _sfind(s_frame, "TaskScript", 1, true)) and l_frame and l_frame <= _HYPERVISOR_MAX_LINE then
                    is_int = true
                    _INTERNAL_FRAMES[frame_f] = true
                end
            end
            if not is_int then
                level = level + 1
                if level == f then
                    target = current_actual
                    break
                end
            end
        end
        if hit_end then
            if CFG.stack.mode == "strict" or (CFG.stack.mode == "guarded" and f <= CFG.stack.depth) then
                return _fenv
            end
            local ok, err = _pcall(_getfenv, 999999)
            if not ok then _rethrow_clean(err, 2) end
            return err
        end

        local ok_e, res_env = _pcall(_getfenv, target)
        if not ok_e then _rethrow_clean(res_env, 2) end
        if res_env == nil or res_env == _renv then
            return _fenv
        end
        return res_env
    end

    local raw = (_U[f] ~= nil) and _U[f] or unwrap(f)
    if _type(raw) == "function" then
        -- C functions natively return the calling script's env.
        if _dbg_info(raw, "s") == "[C]" then
            return _fenv
        end
        -- Lua functions with env == _renv: map to _fenv for consistency.
        local ok_e, env = _pcall(_getfenv, raw)
        if not ok_e then _rethrow_clean(env, 2) end
        if env == nil or env == _renv then
            return _fenv
        end
        return env
    end
    local ok_e, err_e = _pcall(_getfenv, raw)
    if not ok_e then _rethrow_clean(err_e, 2) end
    return _fenv
end, _getfenv)

-- ── setfenv ───────────────────────────────────────────────────────
cfn_write("setfenv", function(...)
    _thrMaybeYield()
    if _select("#", ...) < 2 then
        local ok, err = _pcall(_setfenv, ...)
        if not ok then _rethrow_clean(err, 2) end
    end
    local f, env_t = ...
    local rf = (_U[f] ~= nil) and _U[f] or unwrap(f)
    if CFG.audit.env then
        _log(2, "SETFENV", "Target:", _tostring(f))
    end
    local target = rf
    if _type(rf) == "number" and rf > 0 then
        local level = 0
        local current_actual = 0
        while true do
            current_actual = current_actual + 1
            local frame_f = _dbg_info(current_actual, "f")
            if not frame_f then 
                target = rf + 1
                break
            end
            local is_int = _INTERNAL_FRAMES[frame_f] or _I_REV[frame_f] or _CFNS[frame_f]
            if not is_int and _HYPERVISOR_MAX_LINE then
                local s_frame, l_frame = _dbg_info(current_actual, "sl")
                if s_frame and (s_frame == _hypervisor_src_name or _sfind(s_frame, "TaskScript", 1, true)) and l_frame and l_frame <= _HYPERVISOR_MAX_LINE then
                    is_int = true
                    _INTERNAL_FRAMES[frame_f] = true
                end
            end
            if not is_int then
                level = level + 1
                if level == rf then
                    target = current_actual
                    break
                end
            end
        end
    end
    local ok, res = _pcall(_setfenv, target, unwrap(env_t))
    if not ok then _rethrow_clean(res, 2) end
    return res
end, _setfenv)

-- ── tostring ──────────────────────────────────────────────────────
cfn_write("tostring", function(...)
    _thrMaybeYield()
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_tostring)
        if not ok then _rethrow_clean(err, 2) end
    end
    local v = ...
    local ok, res = _pcall(_tostring, unwrap(v))
    if not ok then _rethrow_clean(res, 2) end
    return res
end, _tostring)

-- ── rawequal ──────────────────────────────────────────────────────
cfn_write("rawequal", function(...)
    if _select("#", ...) < 2 then
        local ok, err = _pcall(_rawequal, ...)
        if not ok then _rethrow_clean(err, 2) end
    end
    local a, b = ...
    return _rawequal(unwrap(a), unwrap(b))
end, _rawequal)



-- ── rawget ────────────────────────────────────────────────────────
cfn_write("rawget", function(...)
    if _select("#", ...) < 2 then
        local ok, err = _pcall(_rawget, ...)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t, k = ...
    if _CNT[t] ~= nil and _CNT[t][unwrap(k)] ~= nil then
        return t[k]
    end
    local ok, raw_v = _pcall(_rawget, unwrap(t), unwrap(k))
    if not ok then _rethrow_clean(raw_v, 2) end
    if _U[t] ~= nil then
        return resolve(raw_v, nil, false, false)
    end
    return raw_v
end, rawget)

-- ── rawset ────────────────────────────────────────────────────────
cfn_write("rawset", function(...)
    if _select("#", ...) < 3 then
        local ok, err = _pcall(_rawset, ...)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t, k, v = ...
    local ok, err = _pcall(_rawset, unwrap(t), unwrap(k), unwrap(v))
    if not ok then _rethrow_clean(err, 2) end
    return t
end, rawset)

-- ── rawlen ────────────────────────────────────────────────────────
cfn_write("rawlen", function(...)
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_rawlen)
        if not ok then _rethrow_clean(err, 2) end
    end
    local v = ...
    local ok, res = _pcall(_rawlen, unwrap(v))
    if not ok then _rethrow_clean(res, 2) end
    return res
end, _rawlen)

-- ── tonumber ──────────────────────────────────────────────
-- Extended tonumber for obfuscated-script compatibility.
--
-- Luau's native tonumber() rejects formats that Lua 5.2/5.3-targeting
-- obfuscators emit, returning nil.  Subsequent arithmetic on nil gives
-- "attempt to perform arithmetic on nil" (or "malformed number" if the
-- nil came from string coercion elsewhere).  We extend tonumber() to
-- handle:
--   • C99 hex-float literals: "0x1.8p+1", "0xFFp-4", "-0x1p0", etc.
--   • Inf/NaN string aliases:  "inf", "-inf", "nan", "infinity", etc.
--
-- IMPORTANT LIMITATION: the Luau VM's arithmetic string-coercion path
-- ("0x1p8" + 0) is handled entirely in the bytecode interpreter and
-- cannot be intercepted from Lua.  That error requires the obfuscator
-- to target Luau-compatible syntax.  This hook only covers the explicit
-- tonumber() call path.
do
    local _hexN = {
        ["0"]=0,["1"]=1,["2"]=2,["3"]=3,["4"]=4,["5"]=5,["6"]=6,["7"]=7,
        ["8"]=8,["9"]=9,
        ["a"]=10,["b"]=11,["c"]=12,["d"]=13,["e"]=14,["f"]=15,
        ["A"]=10,["B"]=11,["C"]=12,["D"]=13,["E"]=14,["F"]=15,
    }

    -- Parse C99 hex-float: [+-]? 0[xX] <hex-int> [. <hex-frac>]? [pP] [+-]? <dec-exp>
    local function _parseHexFloat(s: string): number?
        -- with fractional part
        local sign, ipart, fpart, esign, epart =
            _smatch(s, "^([+-]?)0[xX](%x*)%.(%x*)[pP]([+-]?)(%d+)$")
        if not ipart then
            -- without fractional part
            sign, ipart, esign, epart =
                _smatch(s, "^([+-]?)0[xX](%x+)[pP]([+-]?)(%d+)$")
            if not ipart then return nil end
            fpart = ""
        end
        local m: number = 0
        for c in ipart:gmatch(".") do m = m * 16 + (_hexN[c] or 0) end
        local f: number = 1 / 16
        for c in (fpart or ""):gmatch(".") do
            m += (_hexN[c] or 0) * f
            f /= 16
        end
        local e = _tonumber(epart) or 0
        if esign == "-" then e = -e end
        local result = m * (2 ^ e)
        return sign == "-" and -result or result
    end

    cfn_write("tonumber", function(...)
        if _select("#", ...) == 0 then
            local ok, err = _pcall(_tonumber)
            if not ok then _rethrow_clean(err, 2) end
        end
        local v, base = ...
        if v == nil then
            if base ~= nil then
                local ok, res = _pcall(_tonumber, v, base)
                if not ok then _rethrow_clean(res, 2) end
                return res
            end
            return nil
        end
        if _type(v) == "number" and base == nil then return v end
        -- Fast path: native handles all Luau-legal inputs and base conversions
        local ok_n, n = _pcall(_tonumber, v, base)
        if not ok_n then _rethrow_clean(n, 2) end
        if n ~= nil then return n end
        -- Extended path: strings only, no explicit base override
        if _type(v) ~= "string" or base ~= nil then return nil end
        -- Trim surrounding whitespace
        local sv = _sgsub(_sgsub(v, "^%s+", ""), "%s+$", "")
        -- Hex-float
        local hf = _parseHexFloat(sv)
        if hf ~= nil then return hf end
        -- Inf / NaN string aliases
        local lv = _slower(sv)
        if lv == "inf"  or lv == "+inf"  or
           lv == "infinity" or lv == "+infinity" then
            return math.huge
        elseif lv == "-inf" or lv == "-infinity" then
            return -math.huge
        elseif lv == "nan" or lv == "-nan" or lv == "+nan" then
            return 0 / 0
        end
        return nil
    end, _tonumber)
    _log(2, "INIT tonumber hook installed (hex-float + Inf/NaN)")
end

-- ── select ────────────────────────────────────────────────────────
cfn_write("select", _select, _select)

-- ── assert / error / loadstring ───────────────────────────────────
if _assert then
    _W[_assert] = _assert
end
if _error then
    _W[_error] = _error
end
if _loadstring then
    cfn_write("loadstring", function(src, chunkname)
        local fn, err = _loadstring(src, chunkname)
        if fn ~= nil and _type(fn) == "function" then
            _pcall(_setfenv, fn, _fenv)
        end
        return fn, err
    end, _loadstring)
end

-- ── gcinfo ────────────────────────────────────────────────────────
local _gcinfo = gcinfo
if _gcinfo then
    cfn_write("gcinfo", function()
        return _gcinfo()
    end, _gcinfo)
end

-- ── unpack / table.unpack ─────────────────────────────────────────
cfn_write("unpack", function(...)
    if _select("#", ...) == 0 then
        local ok, err = _pcall(_tunpack)
        if not ok then _rethrow_clean(err, 2) end
    end
    local t, i, j = ...
    local rets = _tpack(_pcall(_tunpack, unwrap(t), i, j))
    if not rets[1] then _rethrow_clean(rets[2], 2) end
    return _tunpack(rets, 2, rets.n)
end, _unpack)

-- ── table ─────────────────────────────────────────────────────────
do
    local _tbl_clone = function(...)
        if _select("#", ...) == 0 then
            local ok, err = _pcall(_tclone)
            if not ok then _rethrow_clean(err, 2) end
        end
        local t = ...
        local raw = unwrap(t)
        if raw == _fenv or raw == _renv then
            _error("The metatable is locked", 0)
        end
        local ok, res = _pcall(_tclone, raw)
        if not ok then _rethrow_clean(res, 2) end
        return res
    end
    local _tbl_find = function(...)
        if _select("#", ...) < 2 then
            local ok, err = _pcall(_tfind, ...)
            if not ok then _rethrow_clean(err, 2) end
        end
        local t, haystack, init = ...
        local ok, res = _pcall(_tfind, unwrap(t), unwrap(haystack), init)
        if not ok then _rethrow_clean(res, 2) end
        return res
    end
    local _tbl_freeze = function(...)
        if _select("#", ...) == 0 then
            local ok, err = _pcall(_tfreeze)
            if not ok then _rethrow_clean(err, 2) end
        end
        local t = ...
        local raw = unwrap(t)
        if raw == _fenv or raw == _renv then
            _error("Cannot freeze locked environment", 0)
        end
        local ok, res = _pcall(_tfreeze, raw)
        if not ok then _rethrow_clean(res, 2) end
        return res
    end
    local _tbl_isfrozen = function(...)
        if _select("#", ...) == 0 then
            local ok, err = _pcall(_tisfrz)
            if not ok then _rethrow_clean(err, 2) end
        end
        local t = ...
        local ok, res = _pcall(_tisfrz, unwrap(t))
        if not ok then _rethrow_clean(res, 2) end
        return res
    end
    local _tbl_clear = _tclear and function(...)
        if _select("#", ...) == 0 then
            local ok, err = _pcall(_tclear)
            if not ok then _rethrow_clean(err, 2) end
        end
        local t = ...
        local raw = unwrap(t)
        if raw == _fenv or raw == _renv then
            _error("Cannot clear locked environment", 0)
        end
        local ok, res = _pcall(_tclear, raw)
        if not ok then _rethrow_clean(res, 2) end
        return res
    end or nil

    local _tbl_overrides = {
        clone    = _tbl_clone,
        find     = _tbl_find,
        freeze   = _tbl_freeze,
        isfrozen = _tbl_isfrozen,
        clear    = _tbl_clear,
    }
    for k, fn in _pairs(_tbl_overrides) do
        _INTERNAL_FRAMES[fn] = true
        _HOOKED_FNS[fn] = true
        if CFG.debug.cmask then _CFNS[fn] = k end
    end
    for _, v in _pairs(table) do
        if _type(v) == "function" and _W[v] == nil then
            _W[v] = v
        end
    end

    cfn_write("table", mk_tbl(table, {
        clone    = _tbl_clone,
        find     = _tbl_find,
        freeze   = _tbl_freeze,
        isfrozen = _tbl_isfrozen,
        clear    = _tbl_clear,
    }), table)
    -- Override fCache in _FCACHE[table_proxy] with direct functions so table.clone
    -- does not strip proxies inside plain guest tables via mk_tbl's resolve() loop.
    local _tbl_proxy = _W[table]
    if _tbl_proxy and _FCACHE[_tbl_proxy] then
        for k, fn in _pairs(_tbl_overrides) do
            _FCACHE[_tbl_proxy][k] = fn
        end
    end
end

-- ── coroutine ─────────────────────────────────────────────────────
cfn_write("coroutine", mk_tbl(coroutine, {
    wrap = function(fn)
        local raw = unwrap(fn)
        if _type(raw) ~= "function" then
            local ok, res = _pcall(_co_wrap, raw)
            if not ok then _rethrow_clean(res, 2) end
            return res
        end
        local parentTh = coroutine.running()
        local wrapper = function(...)
            local currentTh = coroutine.running()
            local prevId = _pushThreadId(parentTh, currentTh)
            local a = _tpack(...)
            for i = 1, a.n do a[i] = unwrap(a[i]) end
            -- Native coroutine.wrap propagates errors natively.
            local rets = _tpack(raw(_tunpack(a, 1, a.n)))
            _popThreadId(currentTh, prevId)
            
            for i = 1, rets.n do
                rets[i] = resolve(rets[i], nil, false, true)
            end
            return _tunpack(rets, 1, rets.n)
        end
        _INTERNAL_FRAMES[wrapper] = true
        return _co_wrap(wrapper)
    end,
    create = function(fn)
        local raw = unwrap(fn)
        if _type(raw) ~= "function" then
            local ok, res = _pcall(_co_create, raw)
            if not ok then _rethrow_clean(res, 2) end
            return res
        end
        local parentTh = coroutine.running()
        local wrapper = function(...)
            local currentTh = coroutine.running()
            -- For coroutine.create, it doesn't immediately run, so we assign when it starts.
            local prevId = _pushThreadId(parentTh, currentTh)
            local a = _tpack(...)
            for i = 1, a.n do a[i] = unwrap(a[i]) end
            -- Results from the function entry are returned to resume().
            -- We resolve them here to ensure they pass back into native resume()
            -- correctly before the resume() hook resolves them for the guest.
            local rets = _tpack(raw(_tunpack(a, 1, a.n)))
            _popThreadId(currentTh, prevId)
            for i = 1, rets.n do
                rets[i] = resolve(rets[i], nil, false, true)
            end
            return _tunpack(rets, 1, rets.n)
        end
        _INTERNAL_FRAMES[wrapper] = true
        local co = _co_create(wrapper)
        -- Also try assigning immediately so that if it's logged from parent, it has an ID
        _pushThreadId(parentTh, co)
        return co
    end,
    resume = function(co, ...)
        if _type(co) ~= "thread" then
            local ok, res = _pcall(_co_resume, co, ...)
            if not ok then _rethrow_clean(res, 2) end
            return res
        end
        local a = _tpack(...)
        for i = 1, a.n do a[i] = unwrap(a[i]) end
        
        local rets
        if CFG.throttle.scheduler then
            rets = _tpack(_vts_resume(co, _tunpack(a, 1, a.n)))
        else
            rets = _tpack(_co_resume(co, _tunpack(a, 1, a.n)))
        end
        
        if rets[1] then
            for i = 1, rets.n do
                rets[i] = resolve(rets[i], nil, false, true)
            end
        end
        return _tunpack(rets, 1, rets.n)
    end,
    close       = _co_close,
    yield       = coroutine.yield,
    status      = coroutine.status,
    running     = coroutine.running,
    isyieldable = coroutine.isyieldable,
}, false, false), coroutine)

-- ── debug ─────────────────────────────────────────────────────────
do
    local _safe_metamethods = {}
    local _stealth = CFG.debug.stealth

    local _native_index, _native_newindex, _native_tostring
    _xpcall(function() return _game.INVALID_KEY end, function() _native_index = _dbg_info(2, "f") end)
    _xpcall(function() _game.INVALID_KEY = 1 end, function() _native_newindex = _dbg_info(2, "f") end)
    _xpcall(function() return _tostring(_game) end, function() _native_tostring = _dbg_info(2, "f") end)

    local function _cmock_info(fn: any, name: string, fmt: string)
        local display_name = (_ssub(name, 1, 2) == "__") and "" or name
        local res = {}
        local i   = 1
        while i <= #fmt do
            local c = _ssub(fmt, i, i)
            if c == "s" then
                _tinsert(res, "[C]")
            elseif c == "n" then
                _tinsert(res, display_name)
            elseif c == "l" then
                _tinsert(res, -1)
            elseif c == "a" then
                _tinsert(res, 0)
                _tinsert(res, true)
            elseif c == "f" then
                _tinsert(res, (_stealth and _safe_metamethods[name]) and _safe_metamethods[name] or fn)
            end
            i += 1
        end
        return _tunpack(res)
    end

    local function _remap_info_results(results, fmt: string)
        if not _sfind(fmt, "f", 1, true) then
            return _tunpack(results, 1, results.n)
        end
        local fpos = 0
        for j = 1, #fmt do
            local c = _ssub(fmt, j, j)
            if c == "a" then
                fpos += 2
            else
                fpos += 1
                if c == "f" then
                    local ret_fn = results[fpos]
                    if _type(ret_fn) == "function" and _I_REV[ret_fn] ~= nil then
                        results[fpos] = _I_REV[ret_fn]
                    end
                    break
                end
            end
        end
        return _tunpack(results, 1, results.n)
    end

    local function _validate_info_fmt(fmt: any)
        if _type(fmt) ~= "string" then
            local ok, err = _pcall(_dbg_info, 1, fmt)
            if not ok then _rethrow_clean(err, 3) end
        end
        for i = 1, #fmt do
            local c = _ssub(fmt, i, i)
            if c ~= "s" and c ~= "n" and c ~= "l" and c ~= "a" and c ~= "f" then
                local ok, err = _pcall(_dbg_info, 1, fmt)
                if not ok then _rethrow_clean(err, 3) end
            end
        end
    end

    local function _inspect_function(fn_arg: any, fmt: any)
        _validate_info_fmt(fmt)
        local target = _I_REV[fn_arg] or fn_arg
        if CFG.debug.cmask and _CFNS[target] then
            return _cmock_info(target, _CFNS[target], fmt)
        end
        if CFG.debug.cmask and _dbg_info(target, "s") == "[C]" and _W[target] ~= nil then
            return _cmock_info(_W[target], _dbg_info(target, "n") or "", fmt)
        end
        local ok, r1, r2, r3, r4, r5, r6 = _pcall(_dbg_info, target, fmt)
        if not ok then _rethrow_clean(r1, 3) end
        return _remap_info_results(_tpack(r1, r2, r3, r4, r5, r6), fmt)
    end

    _safe_metamethods = {
        __index    = function(inst, k)
            local obj = _U[inst]
            if not obj then
                local s, res = _pcall(_native_index, inst, k)
                if not s then _rethrow_clean(res, 2) end
                return res
            end
            return (inst :: any)[k]
        end,
        __newindex = function(inst, k, v)
            local obj = _U[inst]
            if not obj then
                local s, res = _pcall(_native_newindex, inst, k, v)
                if not s then _rethrow_clean(res, 2) end
                return
            end
            ;(inst :: any)[k] = v
        end,
        __add      = function(a, b) return _pcall_resolve1(function() return unwrap(a) + unwrap(b) end, nil, false, true) end,
        __sub      = function(a, b) return _pcall_resolve1(function() return unwrap(a) - unwrap(b) end, nil, false, true) end,
        __mul      = function(a, b) return _pcall_resolve1(function() return unwrap(a) * unwrap(b) end, nil, false, true) end,
        __div      = function(a, b) return _pcall_resolve1(function() return unwrap(a) / unwrap(b) end, nil, false, true) end,
        __mod      = function(a, b) return _pcall_resolve1(function() return unwrap(a) % unwrap(b) end, nil, false, true) end,
        __pow      = function(a, b) return _pcall_resolve1(function() return unwrap(a) ^ unwrap(b) end, nil, false, true) end,
        __unm      = function(a) return _pcall_resolve1(function() return -unwrap(a) end, nil, false, true) end,
        __eq       = function(a, b) return unwrap(a) == unwrap(b) end,
        __lt       = function(a, b) return _pcall_resolve1(function() return unwrap(a) < unwrap(b) end, nil, false, false) end,
        __le       = function(a, b) return _pcall_resolve1(function() return unwrap(a) <= unwrap(b) end, nil, false, false) end,
        __concat   = function(a, b) return _pcall_resolve1(function() return unwrap(a) .. unwrap(b) end, nil, false, true) end,
        __len      = function(a) return _pcall_resolve1(function() return #unwrap(a) end, nil, false, true) end,
        __call     = function(f, ...)
            local args = _tpack(...)
            for i = 1, args.n do args[i] = unwrap(args[i]) end
            local rets = _tpack(_pcall(unwrap(f), _tunpack(args, 1, args.n)))
            if not rets[1] then _rethrow_clean(rets[2], 2) end
            for i = 2, rets.n do rets[i] = resolve(rets[i], nil, false, true) end
            return _tunpack(rets, 2, rets.n)
        end,
        __tostring = function(inst)
            local obj = _U[inst]
            if not obj then return _native_tostring(inst) end
            return _tostring(obj)
        end,
        __iter     = function(a) return function() end, nil, nil end
    }
    for k, v in _pairs(_safe_metamethods) do
        -- Natively, metamethods don't have a string name representation via debug.info
        _CFNS[v] = k
        _HOOKED_FNS[v] = true
    end

    env_write("debug", mk_tbl(debug, {
        info = function(...)
            if _select("#", ...) < 2 then
                local ok, err = _pcall(_dbg_info, ...)
                if not ok then _rethrow_clean(err, 2) end
            end
            local first = _select(1, ...)
            local fmt   = _select(2, ...)

            if _type(first) == "function" then
                return _inspect_function(first, fmt)
            end

            if _type(first) == "number" then
                _validate_info_fmt(fmt)
                if first < 0 then return nil end
                if first == 0 then
                    return _cmock_info(_dbg_info, "info", fmt)
                end
                local level = 0
                local current_actual = 0
                local f
                while true do
                    current_actual = current_actual + 1
                    f = _dbg_info(current_actual, "f")
                    if not f then 
                        return nil
                    end
                    local is_int = _INTERNAL_FRAMES[f] or _I_REV[f]
                    if not is_int and not _CFNS[f] and _HYPERVISOR_MAX_LINE then
                        local s_frame, l_frame = _dbg_info(current_actual, "sl")
                        if s_frame and (s_frame == _hypervisor_src_name or _sfind(s_frame, "TaskScript", 1, true)) and l_frame and l_frame <= _HYPERVISOR_MAX_LINE then
                            is_int = true
                            _INTERNAL_FRAMES[f] = true
                        end
                    end
                    if not is_int then
                        level = level + 1
                        if level == first then
                            level = current_actual
                            break
                        end
                    end
                end

                if CFG.debug.cmask and _CFNS[f] then
                    return _cmock_info(f, _CFNS[f], fmt)
                end

                return _remap_info_results(_tpack(_dbg_info(level, fmt)), fmt)
            end
            
            if _type(first) == "thread" then
                if _select("#", ...) < 3 then
                    local ok, err = _pcall(_dbg_info, ...)
                    if not ok then _rethrow_clean(err, 2) end
                end
                local lvl_or_fn = _select(2, ...)
                local tfmt = _select(3, ...)
                
                if _type(lvl_or_fn) == "function" then
                    return _inspect_function(lvl_or_fn, tfmt)
                end

                if _type(lvl_or_fn) == "number" then
                    _validate_info_fmt(tfmt)
                    if lvl_or_fn < 0 then return nil end
                    if lvl_or_fn == 0 and first == _co_running() then
                        return _cmock_info(_dbg_info, "info", tfmt)
                    end
                    local level = 0
                    local current_actual = 0
                    if first == _co_running() then
                        current_actual = 1 -- skip this wrapper frame
                    end
                    local f
                    while true do
                        current_actual = current_actual + 1
                        f = _dbg_info(first, current_actual, "f")
                        if not f then 
                            return nil
                        end
                        local is_int = _INTERNAL_FRAMES[f] or _I_REV[f]
                        if not is_int and not _CFNS[f] and _HYPERVISOR_MAX_LINE then
                            local s_frame, l_frame = _dbg_info(first, current_actual, "sl")
                            if s_frame and (s_frame == _hypervisor_src_name or _sfind(s_frame, "TaskScript", 1, true)) and l_frame and l_frame <= _HYPERVISOR_MAX_LINE then
                                is_int = true
                                _INTERNAL_FRAMES[f] = true
                            end
                        end
                        if not is_int then
                            level = level + 1
                            if level == lvl_or_fn then
                                level = current_actual
                                break
                            end
                        end
                    end

                    if CFG.debug.cmask and _CFNS[f] then
                        return _cmock_info(f, _CFNS[f], tfmt)
                    end

                    return _remap_info_results(_tpack(_dbg_info(first, level, tfmt)), tfmt)
                end
            end

            local ok, r1, r2, r3, r4, r5, r6 = _pcall(_dbg_info, ...)
            if not ok then _rethrow_clean(r1, 2) end
            return r1, r2, r3, r4, r5, r6
        end,

        traceback = function(...)
            local a1 = _select(1, ...)
            local raw_tb
            if _type(a1) == "thread" then
                local msg = _select(2, ...)
                local lvl = _select(3, ...)
                if _type(lvl) == "number" and lvl < 0 then return "" end
                raw_tb = _dbg_trace(a1, msg, lvl)
            else
                local msg = a1
                local lvl = _select(2, ...)
                if _type(lvl) == "number" and lvl < 0 then return "" end
                raw_tb = _dbg_trace(msg, lvl)
            end
            if _type(raw_tb) ~= "string" then return raw_tb end
            
            local clean_lines = {}
            local src_prefix = _hypervisor_src_name .. ":"
            for line in _sgmatch(raw_tb, "[^\r\n]+") do
                local s_start, s_end = _sfind(line, src_prefix, 1, true)
                if s_start then
                    local line_num_str = _smatch(_ssub(line, s_end + 1), "^%d+")
                    if line_num_str then
                        local line_num = _tonumber(line_num_str)
                        if line_num and line_num <= _HYPERVISOR_MAX_LINE then
                            continue
                        end
                    end
                end
                _tinsert(clean_lines, line)
            end
            
            return _tconcat(clean_lines, "\n")
        end,
        setmemorycategory   = _dbg_setmcat,
        resetmemorycategory = _dbg_resetmcat,
    }, false, false), debug)
end

-- ──────────────────────────────────────────────────────────────────
--  §12  require HOOK
-- ──────────────────────────────────────────────────────────────────
if CFG.require.hook then
    local _req = require
    local _absorb_cache = {}
    local _req_cache = _setmt({}, { __mode = "k" })
    local _req_id_cache = {}

    local function _sanitize_required(res, visited)
        local t = _type(res)
        if t == "userdata" then
            if _typeof(res) == "Instance" then
                return resolve(res, nil, false, true)
            end
            return res
        elseif t == "function" then
            if _dbg_info(res, "s") ~= "[C]" then
                local ok_e, env = _pcall(_getfenv, res)
                if ok_e and env == _renv then
                    _pcall(_setfenv, res, _fenv)
                end
            end
            return res
        elseif t == "table" then
            if _U[res] ~= nil then return res end
            visited = visited or {}
            if visited[res] then return res end
            visited[res] = true
            local frozen = _tisfrz and _tisfrz(res) or false
            if not frozen then
                for k, val in _next, res do
                    local vt = _type(val)
                    if vt == "userdata" and _typeof(val) == "Instance" then
                        _rawset(res, k, resolve(val, nil, false, true))
                    elseif vt == "function" or vt == "table" then
                        _sanitize_required(val, visited)
                    end
                end
            end
            return res
        end
        return res
    end

    local function create_absorb_proxy(path)
        local proxy = {}
        local data = {}
        local mt = {
            __index = function(_, k)
                if data[k] ~= nil then return data[k] end
                local child_path = path .. "." .. _tostring(k)
                _log(1, "ABSORB INDEX", child_path)
                local child_proxy = create_absorb_proxy(child_path)
                data[k] = child_proxy
                return child_proxy
            end,
            __newindex = function(_, k, val)
                _log(1, "ABSORB SET", path .. "." .. _tostring(k), "=", _tostring(val))
                data[k] = val
            end,
            __call = function(_, ...)
                _log(1, "ABSORB CALL", path .. "()")
                return create_absorb_proxy(path .. "()")
            end,
            __tostring = function() return "MockAsset" end,
            __metatable = "The metatable is locked",
            __len = function() return 0 end,
            __concat = function() return create_absorb_proxy(path .. "..concat") end,
            __add = function() return create_absorb_proxy(path .. "+") end,
            __sub = function() return create_absorb_proxy(path .. "-") end,
            __mul = function() return create_absorb_proxy(path .. "*") end,
            __div = function() return create_absorb_proxy(path .. "/") end,
            __mod = function() return create_absorb_proxy(path .. "%") end,
            __pow = function() return create_absorb_proxy(path .. "^") end,
            __unm = function() return create_absorb_proxy("-" .. path) end,
            __iter = function() return _next, data end
        }
        _mask_metamethods(mt)
        _setmt(proxy, mt)
        return proxy
    end

    cfn_write("require", function(v)
        local vt = _type(v)

        if vt == "number" then
            _log(1, "require(" .. _tostring(v) .. ")")
            if _req_id_cache[v] ~= nil then
                return _req_id_cache[v]
            end
            if CFG.require.spoof then
                local mobj = CFG.require:lookup(v)
                if mobj ~= nil then
                    _log(2, "require(AssetId) spoofed ->", _sformat("Asset:%s", mobj.Name))
                    if CFG.require.mock then
                        local clone = mobj:Clone()
                        local to_require = clone
                        
                        if clone:IsA("Model") or clone:IsA("Folder") then
                            to_require = clone:FindFirstChild("MainModule")
                        else
                            -- If it's just a ModuleScript, wrap it in a dummy Model
                            -- to simulate typical asset structure, although not strictly needed.
                            local model = _Instance.new("Model")
                            model.Name  = _sformat("required_asset_%d", v)
                            clone.Name   = "MainModule"
                            clone.Parent = model
                        end
                        
                        if to_require and to_require:IsA("ModuleScript") then
                            local ok, result = _pcall(_req, to_require)
                            if clone.Parent then clone.Parent:Destroy() else clone:Destroy() end
                            if ok then
                                local sanitized = _sanitize_required(result)
                                if CFG.plugins and CFG.plugins.hooks and CFG.plugins.hooks.on_require then
                                    local ok_h, h_res = _pcall(CFG.plugins.hooks.on_require, v, sanitized)
                                    if ok_h and h_res ~= nil then sanitized = h_res end
                                end
                                _req_id_cache[v] = sanitized
                                return sanitized
                            end
                        else
                            _log(2, "require(AssetId) failed: No MainModule found in asset:", v)
                        end
                    else
                        v = mobj
                    end
                else
                    if CFG.require.absorb then
                        _log(2, "ABSORB require() missing spoof:", v)
                        if _absorb_cache[v] then return _absorb_cache[v] end
                        local new_proxy = create_absorb_proxy("required_asset_" .. _tostring(v))
                        _absorb_cache[v] = new_proxy
                        return new_proxy
                    end
                end
            elseif CFG.require.absorb then
                _log(2, "ABSORB require() number:", v)
                if _absorb_cache[v] then return _absorb_cache[v] end
                local new_proxy = create_absorb_proxy("required_asset_" .. _tostring(v))
                _absorb_cache[v] = new_proxy
                return new_proxy
            end

        elseif vt == "string" then
            _log(1, "require_path", v)
            local pcfg = CFG.require.path
            if pcfg then
                if pcfg.rewrite then
                    local rw = pcfg.rewrite(v)
                    if rw ~= nil then
                        _log(2, "require_rewrite", v, "->", rw)
                        v = rw
                    end
                end
                if pcfg.intercept then
                    local result = pcfg.intercept(v)
                    if result == false then
                        _error("require is not enabled for path: " .. _tostring(v), 2)
                    elseif result ~= nil then
                        _log(2, "require_intercept", v)
                        v = result
                    end
                end
            end

        else
            local raw = unwrap(v)
            if _typeof(raw) == "Instance" then
                _log(1, "require(" .. raw:GetFullName() .. ")")
                v = raw
            end
        end

        if (_type(v) == "table" or _type(v) == "userdata") and _req_cache[v] ~= nil then
            return _req_cache[v]
        end

        local ok, result = _pcall(_req, v)
        if ok then
            if CFG.logs.verbose >= 2 then
                _log(1, "FETCH require() ->", _tostring(result))
            else
                _log(1, "FETCH require() ->", _type(result))
            end
            local sanitized = _sanitize_required(result)
            if CFG.plugins and CFG.plugins.hooks and CFG.plugins.hooks.on_require then
                local ok_h, h_res = _pcall(CFG.plugins.hooks.on_require, v, sanitized)
                if ok_h and h_res ~= nil then sanitized = h_res end
            end
            if _type(v) == "table" or _type(v) == "userdata" then
                _req_cache[v] = sanitized
            end
            return sanitized
        else
            if CFG.require.absorb then
                _log(2, "ABSORB require() failure:", result)
                if _absorb_cache[v] then return _absorb_cache[v] end
                local new_proxy = create_absorb_proxy("required_asset_" .. _tostring(v))
                _absorb_cache[v] = new_proxy
                return new_proxy
            else
                _error(result, 2)
            end
        end
    end, _req)
end

-- ──────────────────────────────────────────────────────────────────
--  §12.3  CUSTOM PLUGIN SERVICES & HOOKS
-- ──────────────────────────────────────────────────────────────────
if CFG.plugins then
    if CFG.plugins.services then
        for svcName, svcCnt in _pairs(CFG.plugins.services) do
            local ok_s, realSvc = _pcall(_game.GetService, _game, svcName)
            if ok_s and realSvc then
                _SVC[svcName] = mk_ud(realSvc, svcCnt, false, false)
                _log(2, "INIT PLUGIN SVC " .. _tostring(svcName) .. " registered")
            end
        end
    end
    if CFG.plugins.hooks and CFG.plugins.hooks.on_init then
        _pcall(CFG.plugins.hooks.on_init, CFG, {
            wrap      = wrap,
            unwrap    = unwrap,
            resolve   = resolve,
            mk_ud     = mk_ud,
            mk_tbl    = mk_tbl,
            mk_fn     = mk_fn,
            env_write = env_write,
            cfn_write = cfn_write,
            log       = _log,
            fenv      = _fenv,
            services  = _SVC,
        })
    end
end

-- ──────────────────────────────────────────────────────────────────
--  §12.5  ENVIRONMENT PRE-POPULATION
-- ──────────────────────────────────────────────────────────────────
-- Snapshot all native globals from _renv into _fenv so iteration
-- perfectly matches indexing, and register _W[fn] = fn for every
-- unhooked C function inside library tables so debug.info(fn, "f") == fn.
for k, v in _pairs(_renv) do
    if _rawget(_fenv, k) == nil then
        env_write(k, resolve(v, nil, false, true), v)
    end
    if _type(v) == "table" and v ~= _renv and v ~= _G and v ~= shared then
        for _, tv in _pairs(v) do
            if _type(tv) == "function" and _W[tv] == nil and _dbg_info(tv, "s") == "[C]" then
                _W[tv] = tv
            end
        end
    end
end

-- ──────────────────────────────────────────────────────────────────
--  §13  INSTALL & FINALISE
-- ──────────────────────────────────────────────────────────────────
_setfenv(1, _fenv)

_dbg_resetmcat()
_startTs = _os_clock()  -- positive -> prelogs gate opens

_log(1, "INIT OLSSA_READY " .. CFG.meta.revision
      .. " [" .. (_script and _script:GetFullName() or "Headless") .. "]"
      .. " dilation=" .. _dil
      .. " stack="    .. CFG.stack.mode)

if CFG.meta.comment and CFG.meta.comment ~= "" then
    _log(1, "INIT METADATA", CFG.meta.comment)
end

_HYPERVISOR_MAX_LINE = _dbg_info(1, "l")

end -- §END OLSSA v4
--================----===OLSSAEND===----================--
