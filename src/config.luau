--!nocheck
-- ════════════════════════════════════════════════════════════════════
--  OLSSA configuration
--  This table is inlined at the top of dist/olssa.luau so it can be
--  edited in place after pasting. Every key is optional: the build also
--  embeds this file unchanged as the defaults, and the edited copy is
--  deep-merged over them (arrays and empty tables replace, dictionaries
--  merge).
-- ════════════════════════════════════════════════════════════════════
return {
	meta = { comment = "" },

	-- ── environment ─────────────────────────────────────────────────
	-- isolate_globals: give the guest private `_G` / `shared` tables so it
	--                  cannot read or poison other scripts' globals.
	environment = {
		isolate_globals = true,
	},

	-- ── stack / debug stealth ───────────────────────────────────────
	-- mode "native": getfenv/setfenv/debug.info/debug.traceback behave
	--                exactly like an unhooked script (hypervisor frames are
	--                hidden, hooks look like [C] functions).
	-- mode "strict": like native, but getfenv(<any level>) always returns
	--                the forked environment.
	stack = {
		mode = "native",
	},

	-- typecheck: when pairs/ipairs/rawget/rawset/rawlen/unpack are misused
	--            with an Instance proxy, raise the exact native error
	--            ("table expected, got Instance") instead of "got userdata".
	--            Ordinary tables always take the native fast path.
	stealth = {
		typecheck = true,
	},

	-- ── compat: non-native conveniences (detectable, off by default) ─
	-- tonumber: accept Lua 5.2-style hex floats ("0x1p4") and "inf"/"nan".
	compat = {
		tonumber = false,
	},

	-- ── throttle: CPU budget for guest code ─────────────────────────
	-- A token bucket refilled every Heartbeat. When the guest spends more
	-- than budget_ms of CPU without yielding, it is force-yielded at the
	-- next yieldable hook point (Instance method call, hooked builtin,
	-- task/coroutine call, require...). Pure computation that never
	-- touches a hook cannot be interrupted from Luau.
	-- stealth: freeze the guest clock while it is force-yielded.
	-- lock:    while one guest thread is force-yielded, no other guest
	--          thread may run (keeps "atomic" code atomic).
	throttle = {
		enabled = true,
		budget_ms = 8,
		burst_mul = 4,
		stealth = true,
		lock = true,
	},

	-- ── time dilation ───────────────────────────────────────────────
	-- dilation: guest clocks advance `dilation` seconds per real second
	--           (0.5 = half speed). Applies to os.clock/tick/time/os.time/
	--           DateTime.now/elapsedTime/GetServerTimeNow and task waits.
	time = {
		hook = true,
		dilation = 1.0,
	},

	-- ── game identity ───────────────────────────────────────────────
	game = {
		creator = { spoof = true, type = "User", id = 123456789 },
		universe = { spoof = true, id = 123456789 },
		place = { spoof = true, id = 123456789 },
	},

	-- ── Players ─────────────────────────────────────────────────────
	-- nil = passthrough, value = spoofed (LocalPlayer only exists on clients)
	players = {
		spoof = true,
		localplayer = { name = nil, displayname = nil, userid = nil },
	},

	-- ── RunService ──────────────────────────────────────────────────
	-- nil = passthrough, boolean = spoofed result
	runservice = {
		spoof = true,
		isstudio = false,
		isclient = nil,
		isserver = nil,
		isedit = nil,
		isrunmode = nil,
	},

	-- ── HttpService ─────────────────────────────────────────────────
	-- mock:        { [url] = response } where response is a body string or
	--              { StatusCode, StatusMessage, Headers, Body }.
	-- intercept:   function(request) -> response | false (block) | nil (pass)
	-- middlewares: array of function(request, next) -> response
	-- passthrough: allow requests that nothing above answered to reach the
	--              network (false = they fail like a blocked request).
	httpservice = {
		spoof = true,
		httpenabled = true,
		mock = {},
		intercept = nil,
		middlewares = {},
		passthrough = true,
	},

	-- ── MarketplaceService ──────────────────────────────────────────
	marketplaceservice = {
		spoof = true,
		gamepasses = {}, -- { userid = number?, gamepassid = number, owns = boolean }
		assets = {}, -- { userid = number?, assetid = number, owns = boolean }
		subscriptions = {}, -- { userid = number?, subscriptionid = string, status = table }
	},

	-- ── TeleportService ─────────────────────────────────────────────
	teleportservice = {
		spoof = true,
		block = false, -- silently drop every teleport
		intercept = nil, -- function(method, placeId, ...) -> boolean (true = allow)
	},

	-- ── PolicyService ───────────────────────────────────────────────
	-- overrides: fields merged into GetPolicyInfoForPlayerAsync results
	policyservice = {
		spoof = true,
		overrides = {},
	},

	-- ── require ─────────────────────────────────────────────────────
	-- Asset-id requires are redirected to `<folder>.<prefix><id>`
	-- (a ModuleScript, or a Model/Folder containing "MainModule").
	-- absorb:  unknown/failed requires return a recording "absorb" object
	--          instead of erroring.
	-- path.rewrite(path) -> string?    path.intercept(path) -> Instance | false | nil
	require = {
		hook = true,
		spoof = true,
		folder = nil, -- nil = workspace
		prefix = "OLSSA:",
		timeout = 15,
		absorb = false,
		path = { rewrite = nil, intercept = nil },
	},

	-- ── plugins ─────────────────────────────────────────────────────
	-- services: { [ClassName] = { Key = value | function(self, ...) } }
	-- hooks:    on_init(api), on_require(target, result) -> result?
	plugins = {
		services = {},
		hooks = {},
	},

	-- ── audit: extra telemetry ──────────────────────────────────────
	audit = {
		threads = true, -- tag log lines with thread ancestry ($1.2.1)
		env = true, -- log getfenv/setfenv
		metatables = false, -- log getmetatable/setmetatable
		globals = true, -- log writes to the guest's globals, _G and shared
		instances = true, -- log Instance.new / Clone
		connections = true, -- log signal connections
		skip_services = {}, -- ClassNames excluded from INDEX/SET/CALL logs
		skip_keys = {}, -- member names excluded from INDEX/SET/CALL logs
	},

	-- ── selftest (only used by dist/olssa.selftest.luau) ────────────
	selftest = {
		halt_on_fail = false,
	},

	-- ── logs ────────────────────────────────────────────────────────
	-- verbose: 0 off
	--          1 key events: HTTP, require, spoofs, teleports, loadstring
	--          2 environment: getfenv/setfenv, connections, Instance.new
	--          3 member access and method calls, with the guest stack
	--          4 full table dumps (HTTP bodies, arguments)
	logs = {
		verbose = 3,
		debug = false, -- internal hypervisor diagnostics
		whitelist = {}, -- Lua patterns; level >= 3 lines must match one
		blacklist = {}, -- Lua patterns; matching lines are dropped
		prelogs = false, -- also log what happens while OLSSA boots
		stealth = true, -- hide OLSSA output from LogService / ScriptContext
		frame_cap = 64, -- max distinct level >= 3 lines per frame
		sink = nil, -- function(entry, text) receives every emitted line
		output = true, -- write lines to the output window (warn)
	},
}
