--!nocheck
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
  \___/|_____|____/____/_/   \_\ _v v_  v5.0.0

  Obfuscated Luau Script Security Auditor
  by ( / ) Indirecta

  (i) Licensed under the GNU General Public License v3.0
      <https://www.gnu.org/licenses/gpl-3.0.html>

  Built from https://github.com/indirectatech/olssa (src/) on 2026-12-16.
  Edit OLSSA_CONFIG below; see README.md for every option.
]]

-- ⚠️  Paste at the VERY TOP of the target script, before any other code. ⚠️
--================----==OLSSABEGIN==----================--
do
local OLSSA_CONFIG = (function()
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
end)()

local function OLSSA_BOOT(userConfig)
local M = {}
M["core/defaults"] = function()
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
end
M["core/snapshot"] = (function()
-- core/snapshot
-- Captures every builtin OLSSA uses before any guest code can run, and
-- resolves the configuration (user table deep-merged over the defaults).
-- Rule for every other module: never read a global at runtime, only `O.B`.
return function(O, userConfig, defaultsFactory)
	local B = {}
	O.B = B

	B.assert, B.error = assert, error
	B.getfenv, B.setfenv = getfenv, setfenv
	B.getmetatable, B.setmetatable = getmetatable, setmetatable
	B.ipairs, B.pairs, B.next = ipairs, pairs, next
	B.pcall, B.xpcall = pcall, xpcall
	B.print, B.warn = print, warn
	B.rawequal, B.rawget, B.rawset, B.rawlen = rawequal, rawget, rawset, rawlen
	B.select, B.unpack = select, unpack or table.unpack
	B.tonumber, B.tostring = tonumber, tostring
	B.type, B.typeof = type, typeof
	B.newproxy, B.loadstring, B.require = newproxy, loadstring, require
	B.gcinfo = gcinfo

	B.tick, B.time, B.elapsedTime = tick, time, elapsedTime
	B.wait, B.delay, B.spawn = wait, delay, spawn

	B.game, B.workspace, B.script = game, workspace, script
	B.Instance, B.DateTime = Instance, DateTime
	B.RaycastParams, B.OverlapParams = RaycastParams, OverlapParams

	B.string, B.table, B.math, B.os = string, table, math, os
	B.task, B.coroutine, B.debug = task, coroutine, debug
	B.buffer, B.bit32, B.utf8 = buffer, bit32, utf8

	-- The real environment of the host chunk (the script's own env).
	O.renv = getfenv(0)

	-- ── configuration ───────────────────────────────────────────────
	local function merge(dst, src)
		for k, v in pairs(src) do
			if type(v) == "table" and type(dst[k]) == "table" and getmetatable(v) == nil and #v == 0 and next(v) ~= nil then
				merge(dst[k], v)
			else
				dst[k] = v
			end
		end
		return dst
	end
	local cfg = defaultsFactory()
	if type(userConfig) == "table" then
		merge(cfg, userConfig)
	end
	cfg.meta = cfg.meta or {}
	cfg.meta.revision = O.REVISION
	cfg.meta.date = O.DATE
	O.cfg = cfg
end
end)()
M["core/stack"] = (function()
-- core/stack
-- Frame classification and native-faithful error plumbing.
--
-- Every OLSSA function lives in the same chunk as the guest, above the
-- "boundary" line. A frame is INTERNAL when its source is the chunk's own
-- source and its current line is <= boundary. Internal frames are invisible
-- to the guest, with two refinements:
--   * MASKED functions (hooks handed to the guest) appear as one [C] frame
--     carrying their native name, exactly like the builtin they replace;
--   * C functions called by internal code are hidden too (they are an
--     implementation detail of the hook that called them).
-- The same walk backs debug.info, debug.traceback, getfenv, setfenv and
-- the position OLSSA gives to errors it re-raises on the guest's behalf.
return function(O)
	local B = O.B
	local info = B.debug.info
	local type, error, pcall, tonumber, tostring = B.type, B.error, B.pcall, B.tonumber, B.tostring
	local setmetatable = B.setmetatable
	local ssub, smatch, sfind, sgsub, gmatch = B.string.sub, B.string.match, B.string.find, B.string.gsub, B.string.gmatch
	local tconcat = B.table.concat

	local SRC = info(1, "s")
	local SRC_COLON = SRC .. ":"
	local SRC_LEN = #SRC_COLON
	local SRC_PAT = sgsub(SRC, "[%^%$%(%)%%%.%[%]%*%+%-%?]", "%%%0")
	local BOUNDARY = math.huge
	O.SRC = SRC

	local MASK = setmetatable({}, { __mode = "k" }) -- guest-facing hook -> native name
	local ALIAS = setmetatable({}, { __mode = "k" }) -- wrapper -> function it stands for
	O.MASK, O.ALIAS = MASK, ALIAS

	function O.mask(fn, name)
		MASK[fn] = name or ""
		return fn
	end
	function O.alias(wrapper, original)
		ALIAS[wrapper] = original
		return wrapper
	end
	function O.seal(line)
		BOUNDARY = line
	end
	function O.boundary()
		return BOUNDARY
	end
	local function isInternal(s, l)
		return s == SRC and l <= BOUNDARY
	end
	O.isInternal = isInternal

	-- frame kinds
	local KG, KI, KM, KC = "G", "I", "M", "C"
	O.FRAME = { GUEST = KG, INTERNAL = KI, MASKED = KM, C = KC }

	local function record(kind, L, s, l, n, na, va, f)
		if kind == KM then
			return { kind = KM, L = L, s = "[C]", l = -1, n = MASK[f], na = 0, va = true, f = f }
		end
		return { kind = kind, L = L, s = s, l = l, n = n, na = na, va = va, f = f }
	end

	-- Visible frames, innermost first. For the running thread (co == nil) the
	-- scan starts at `from` (default 2 = the walker's caller); `L` in each
	-- record is the real level relative to this function. For another thread
	-- the scan starts at level 0 of that thread.
	local function frames(co, want, from)
		local out, n = {}, 0
		local pend, pn = {}, 0
		local L = from or (co and 0 or 2)
		while true do
			local s, l, nm, na, va, f
			if co then
				s, l, nm, na, va, f = info(co, L, "slnaf")
			else
				s, l, nm, na, va, f = info(L, "slnaf")
			end
			local kind
			if s == nil then
				kind = nil
			elseif f ~= nil and MASK[f] ~= nil then
				kind = KM
			elseif s == "[C]" then
				kind = KC
			elseif s == SRC and l <= BOUNDARY then
				kind = KI
			else
				kind = KG
			end
			if kind == KC or kind == KM then
				pn += 1
				pend[pn] = record(kind, L, s, l, nm, na, va, f)
			else
				if pn > 0 then
					-- the outermost pending frame was called by this frame
					local vis = kind ~= KI
					for i = pn, 1, -1 do
						local r = pend[i]
						r.vis = vis
						if r.kind == KM then
							vis = false -- whatever a hook calls is internal detail
						end
					end
					for i = 1, pn do
						local r = pend[i]
						pend[i] = nil
						if r.vis then
							n += 1
							out[n] = r
							if want and n >= want then
								return out, n
							end
						end
					end
					pn = 0
				end
				if kind == nil then
					break
				end
				if kind == KG then
					n += 1
					out[n] = record(KG, L, s, l, nm, na, va, f)
					if want and n >= want then
						return out, n
					end
				end
			end
			L += 1
		end
		return out, n
	end
	O.frames = frames

	-- ── errors ──────────────────────────────────────────────────────
	-- raise(msg): raise like a native C builtin would (luaL_error): the
	-- message gets the position of whoever called the guest-visible hook,
	-- when that caller is a Lua function.
	local function raise(msg)
		local fr = frames(nil, 1, 2)
		local r = fr[1]
		if r == nil or r.kind == KC then
			error(msg, 0)
		end
		local L = r.L - 1 -- relative to raise()
		if r.kind == KM then
			local s = info(L + 1, "s")
			if s ~= nil and s ~= "[C]" then
				error(msg, L + 1)
			end
			error(msg, 0)
		end
		error(msg, L)
	end
	O.raise = raise

	-- Remove "<our source>:<internal line>: " prefixes from a message.
	local function strip(msg)
		local had = false
		while ssub(msg, 1, SRC_LEN) == SRC_COLON do
			local line, rest = smatch(msg, "^(%d+): (.*)$", SRC_LEN + 1)
			if line == nil or tonumber(line) > BOUNDARY then
				break
			end
			msg, had = rest, true
		end
		return msg, had
	end
	O.strip = strip

	-- rethrow(err): re-raise an error caught inside OLSSA as if the native
	-- operation had failed in the guest's own frame. Errors that already
	-- carry a guest position, or none at all, are passed through untouched.
	local function rethrow(e)
		if type(e) == "string" then
			local msg, had = strip(e)
			if had then
				return raise(msg)
			end
		end
		error(e, 0)
	end
	O.rethrow = rethrow

	local function callThrough(f, ...)
		return f(...)
	end
	O.callThrough = callThrough

	local function finish(ok, ...)
		if ok then
			return ...
		end
		return rethrow((...))
	end
	-- protect(f, ...): call a native function on the guest's behalf so that
	-- any error it raises looks exactly like the guest called it directly.
	function O.protect(f, ...)
		return finish(pcall(callThrough, f, ...))
	end
	O.finish = finish

	-- Remove internal frames from a stack-trace string (LogService,
	-- ScriptContext.Error, Output) and strip internal positions.
	function O.cleanTrace(text)
		if type(text) ~= "string" or not sfind(text, SRC, 1, true) then
			return text
		end
		local out, n = {}, 0
		for line in gmatch(text .. "\n", "([^\n]*)\n") do
			local ln = smatch(line, "^%s*" .. SRC_PAT .. ":(%d+)")
			if not (ln and tonumber(ln) <= BOUNDARY) then
				n += 1
				out[n] = (strip(line))
			end
		end
		local res = tconcat(out, "\n")
		if ssub(text, -1) ~= "\n" and ssub(res, -1) == "\n" then
			res = ssub(res, 1, -2)
		end
		return res
	end

	-- Format visible Lua frames like debug.traceback does.
	function O.formatFrames(fr, first, n)
		local lines, c = {}, 0
		for i = first, n do
			local r = fr[i]
			if r.kind == KG then
				c += 1
				if r.n ~= nil and r.n ~= "" then
					lines[c] = r.s .. ":" .. tostring(r.l) .. " function " .. r.n
				else
					lines[c] = r.s .. ":" .. tostring(r.l)
				end
			end
		end
		return lines, c
	end
end
end)()
M["core/threads"] = (function()
-- core/threads
-- Thread ancestry ids for log lines: the script thread is $1, a thread it
-- spawns is $1.1, that thread's second child $1.1.2, and so on. Threads
-- the engine starts on its own (connections of unknown origin) get a new
-- root ($2, $3...).
return function(O)
	local B = O.B
	local setmetatable, tostring = B.setmetatable, B.tostring
	local running = B.coroutine.running

	local IDS = setmetatable({}, { __mode = "k" })
	local KIDS = setmetatable({}, { __mode = "k" })
	local PARENT = setmetatable({}, { __mode = "k" })
	local roots = 0

	local function id(co)
		co = co or running()
		local s = IDS[co]
		if s then
			return s
		end
		local p = PARENT[co]
		if p ~= nil and p ~= co then
			local k = (KIDS[p] or 0) + 1
			KIDS[p] = k
			s = id(p) .. "." .. tostring(k)
		else
			roots += 1
			s = "$" .. tostring(roots)
		end
		IDS[co] = s
		return s
	end

	O.threadId = id
	function O.adopt(child, parent)
		if child ~= nil and child ~= parent and IDS[child] == nil then
			PARENT[child] = parent
		end
	end

	id(running()) -- the host script thread is $1
end
end)()
M["core/logger"] = (function()
-- core/logger
-- Structured, de-duplicated, rate-limited audit log.
--
--   [OLSSA] l<level> <ms>ms :: <message> :: %<session id>% [<thread>] (xN)
--                   <guest stack for level >= 3>
--
-- Level 1 critical, 2 spoofs/interceptions, 3 member access, 4 dumps,
-- 5 trace. Lines carry the session id so log stealth can recognise (and
-- hide) them from LogService / ScriptContext observers.
return function(O)
	local B = O.B
	local cfg = O.cfg.logs
	local audit = O.cfg.audit
	local type, typeof, tostring, select, pcall, next = B.type, B.typeof, B.tostring, B.select, B.pcall, B.next
	local setmetatable, getmetatable = B.setmetatable, B.getmetatable
	local sformat, srep, smatch, ssub = B.string.format, B.string.rep, B.string.match, B.string.sub
	local tconcat, tclear = B.table.concat, B.table.clear
	local osclock = B.os.clock
	local info = B.debug.info
	local random = B.math.random
	local warn = B.warn

	local ID = sformat("%%%04x%04x%04x%04x%%", random(0, 0xFFFF), random(0, 0xFFFF), random(0, 0xFFFF), random(0, 0xFFFF))
	O.ID = ID
	local T0 = osclock()

	local SKIP_SVC, SKIP_KEY = {}, {}
	for _, s in B.ipairs(audit.skip_services or {}) do
		SKIP_SVC[s] = true
	end
	for _, k in B.ipairs(audit.skip_keys or {}) do
		SKIP_KEY[k] = true
	end
	function O.skipService(className)
		return SKIP_SVC[className] == true
	end
	function O.skipKey(k)
		return SKIP_KEY[k] == true
	end

	-- ── value rendering ─────────────────────────────────────────────
	local describe
	local realGame = B.game
	local function fullName(inst)
		if inst == realGame then
			return "game" -- GetFullName would give the place name
		end
		local ok, s = pcall(inst.GetFullName, inst)
		return ok and s or tostring(inst)
	end
	O.fullName = fullName

	local function dump(v, depth, seen)
		depth = depth or 0
		if type(v) ~= "table" then
			return describe(v)
		end
		seen = seen or {}
		if seen[v] then
			return "<cycle>"
		end
		if v == O.fenv then
			return "<guest env>"
		end
		seen[v] = true
		local real = O.MEM and O.MEM[v]
		local t = real or v
		local pad = srep("  ", depth + 1)
		local parts, n = { (real and "MEMBRANE {" or "{") }, 1
		local count = 0
		for k, val in next, t do
			count += 1
			if count > 64 then
				n += 1
				parts[n] = pad .. "..."
				break
			end
			n += 1
			parts[n] = pad .. "[" .. describe(k) .. "] = " .. dump(val, depth + 1, seen)
		end
		n += 1
		parts[n] = srep("  ", depth) .. "}"
		return tconcat(parts, "\n")
	end

	describe = function(v)
		local t = type(v)
		if t == "string" then
			if #v > 200 then
				return sformat("%q", ssub(v, 1, 200)) .. sformat("..(%d bytes)", #v)
			end
			return sformat("%q", v)
		elseif t == "userdata" then
			local raw = O.P2R and O.P2R[v]
			if raw ~= nil then
				local kind = O.KIND[v]
				if kind == "Instance" then
					return "Instance(" .. fullName(raw) .. ")"
				end
				return kind .. "(" .. tostring(raw) .. ")"
			end
			local ty = typeof(v)
			if ty == "Instance" then
				return "RAW Instance(" .. fullName(v) .. ")"
			elseif ty == "userdata" and getmetatable(v) ~= nil then
				return "userdata(newproxy)" -- its __tostring is guest code
			end
			return ty .. "(" .. tostring(v) .. ")"
		elseif t == "function" then
			local name = O.MASK[v]
			if name ~= nil then
				return "function " .. (name ~= "" and name or "<anon>") .. " [C]"
			end
			local s, l, n = info(v, "sln")
			local addr = smatch(tostring(v), "0x%x+") or "?"
			return sformat("function %s [%s:%s] @%s", (n and n ~= "") and n or "<anon>", tostring(s), tostring(l), addr)
		elseif t == "table" then
			if cfg.verbose >= 4 then
				return dump(v)
			end
			local real = O.MEM and O.MEM[v] or v
			local n = 0
			for _ in next, real do
				n += 1
			end
			return sformat("table{%d}", n)
		end
		return tostring(v)
	end
	O.describe = describe
	O.dump = dump

	-- Text for any value without invoking its metamethods: guest tables and
	-- proxies with __tostring must never run inside the hypervisor (a call
	-- counter would reveal the audit).
	function O.str(v)
		local t = type(v)
		if t == "string" then
			return v
		elseif t == "number" or t == "boolean" or t == "nil" then
			return tostring(v)
		end
		return describe(v)
	end

	-- ── stack summary (guest frames only) ───────────────────────────
	local hostName = B.script and fullName(B.script) or nil
	local function guestStack()
		local fr, n = O.frames(nil, 24, 2)
		local parts, c = {}, 0
		for i = 1, n do
			local r = fr[i]
			if r.kind == "G" then
				local s = r.s
				if s == O.SRC or s == hostName then
					s = "(script)"
				end
				c += 1
				parts[c] = (r.n and r.n ~= "") and sformat("%s.%s:%d", s, r.n, r.l) or sformat("%s:%d", s, r.l)
			end
		end
		if c == 0 then
			return nil
		end
		return "| " .. tconcat(parts, " <- ") .. " |"
	end

	-- ── emission ────────────────────────────────────────────────────
	local function passesFilters(lvl, msg)
		for _, p in B.ipairs(cfg.blacklist) do
			if smatch(msg, p) then
				return false
			end
		end
		if lvl >= 3 and #cfg.whitelist > 0 then
			for _, p in B.ipairs(cfg.whitelist) do
				if smatch(msg, p) then
					return true
				end
			end
			return false
		end
		return true
	end

	local function emit(entry)
		local text = entry.header .. " :: " .. entry.msg .. " :: " .. ID .. entry.thread
		if entry.count and entry.count > 1 then
			text ..= " (x" .. tostring(entry.count) .. ")"
		end
		if entry.trace then
			text ..= "\n" .. srep(" ", 16) .. entry.trace
		end
		if cfg.output then
			warn(text)
		end
		if cfg.sink then
			pcall(cfg.sink, entry, text)
		end
		O.logCount = (O.logCount or 0) + 1
	end

	local last, lastCount = nil, 0
	local frameSeen, frameEntries, frameOrder, frameTotal = {}, {}, {}, 0

	local function flushLast()
		if last and lastCount > 0 then
			last.count = lastCount + 1
			emit(last)
		end
		last, lastCount = nil, 0
	end

	local function flushFrame()
		flushLast()
		for i = 1, #frameOrder do
			local key = frameOrder[i]
			local cnt = frameSeen[key]
			if cnt and cnt > 1 then
				local e = frameEntries[key]
				e.count = cnt
				e.trace = nil
				emit(e)
			end
		end
		tclear(frameSeen)
		tclear(frameEntries)
		tclear(frameOrder)
		frameTotal = 0
		local hooks = O.onFrame
		if hooks then
			for i = 1, #hooks do
				hooks[i]()
			end
		end
	end

	local hb = nil
	local function ensureFlusher()
		if hb == nil then
			hb = false
			pcall(function()
				hb = B.game:GetService("RunService").Heartbeat:Connect(flushFrame)
			end)
		end
	end

	local function render(...)
		local n = select("#", ...)
		local a, b = ...
		if n == 1 and type(a) == "string" then
			return a
		elseif n == 2 and type(a) == "string" and type(b) == "string" then
			return a .. " " .. b
		end
		local parts = {}
		for i = 1, n do
			local v = select(i, ...)
			parts[i] = type(v) == "string" and v or describe(v)
		end
		return tconcat(parts, " ")
	end

	local function log(lvl, ...)
		if lvl > cfg.verbose then
			return
		end
		if not O.ready and not cfg.prelogs then
			return
		end
		if lvl >= 3 then
			if frameTotal >= cfg.frame_cap then
				return
			end
			if O.starved and O.starved() then
				return -- shed noise while the guest is over its CPU budget
			end
		end
		if select("#", ...) == 0 then
			return
		end
		local msg = render(...)
		if not passesFilters(lvl, msg) then
			return
		end
		if last and last.msg == msg then
			lastCount += 1
			return
		end
		if lvl >= 3 then
			local seen = frameSeen[msg]
			if seen then
				frameSeen[msg] = seen + 1
				return
			end
			frameTotal += 1
		end
		flushLast()
		local entry = {
			level = lvl,
			ms = (osclock() - T0) * 1000,
			msg = msg,
			thread = audit.threads and (" [" .. O.threadId() .. "]") or "",
			trace = lvl >= 3 and guestStack() or nil,
		}
		entry.header = sformat("[OLSSA] l%d %.2fms", lvl, entry.ms)
		if lvl >= 3 then
			frameSeen[msg] = 1
			frameEntries[msg] = entry
			frameOrder[#frameOrder + 1] = msg
		end
		emit(entry)
		last = entry
		ensureFlusher()
	end
	O.log = log
	O.flushLogs = flushFrame

	function O.debugLog(...)
		if cfg.debug then
			B.print("[OLSSA·DEBUG] " .. render(...) .. " :: " .. ID)
		end
	end

	-- Cheap guard callers use before building expensive log arguments.
	function O.logs(lvl)
		return lvl <= cfg.verbose and (O.ready or cfg.prelogs)
	end
end
end)()
M["core/clock"] = (function()
-- core/clock
-- One master guest clock. Every time source the guest can read is
-- "real value at boot + guest-elapsed", where guest-elapsed advances
-- `dilation` seconds per real second and stands still while the guest is
-- force-yielded by the throttle (when throttle.stealth is on).
return function(O)
	local B = O.B
	local osclock = B.os.clock
	local tcfg = O.cfg.time
	local dil = (tcfg.hook and B.type(tcfg.dilation) == "number" and tcfg.dilation > 0) and tcfg.dilation or 1
	O.dilation = dil

	local t0 = osclock()
	local frozenTotal = 0
	local freezeDepth = 0
	local freezeStart = 0

	local function elapsed()
		local now = freezeDepth > 0 and freezeStart or osclock()
		return (now - t0 - frozenTotal) * dil
	end
	O.elapsed = elapsed

	function O.freeze()
		if freezeDepth == 0 then
			freezeStart = osclock()
		end
		freezeDepth += 1
	end
	function O.thaw()
		if freezeDepth > 0 then
			freezeDepth -= 1
			if freezeDepth == 0 then
				frozenTotal += osclock() - freezeStart
			end
		end
	end

	-- Build a guest view of a real clock function: base + guest-elapsed.
	function O.clockFrom(realFn)
		local base = realFn() - elapsed()
		return function()
			return base + elapsed()
		end
	end

	-- Real seconds to wait so that `guestSeconds` pass on the guest clock.
	function O.toReal(guestSeconds)
		return guestSeconds / dil
	end
end
end)()
M["core/scheduler"] = (function()
-- core/scheduler
-- CPU throttle for guest code.
--
-- A token bucket holds `budget_ms` of CPU per frame (up to burst_mul
-- frames' worth). Hook points call O.tick(); once the bucket is empty and
-- the current thread can yield, the guest is force-yielded for a frame:
--   * on a thread the engine resumes   -> real task.wait()
--   * inside a coroutine OLSSA resumes -> coroutine.yield(SENTINEL); our
--     coroutine.resume/wrap hooks see the sentinel, wait, and resume it
--     again, so the guest's own resume() never observes the pause.
-- While a thread is force-yielded the guest clock is frozen (stealth) and,
-- with `lock`, every other guest thread waits at its next entry point
-- (O.gate) so code that is atomic natively stays atomic.
return function(O)
	local B = O.B
	local cfg = O.cfg.throttle
	local osclock = B.os.clock
	local setmetatable, select, type = B.setmetatable, B.select, B.type
	local unpack, pack = B.unpack, B.table.pack
	local running, isyieldable, yield = B.coroutine.running, B.coroutine.isyieldable, B.coroutine.yield
	local realResume = B.coroutine.resume
	local taskWait = B.task.wait
	local mmin = B.math.min

	local enabled = cfg.enabled == true
	local budget = (cfg.budget_ms or 8) / 1000
	local cap = budget * (cfg.burst_mul or 4)
	local stealth = cfg.stealth ~= false
	local useLock = cfg.lock ~= false

	local SENTINEL = B.newproxy(false)
	O.SENTINEL = SENTINEL

	local tokens = cap
	local mark = osclock()
	local calls = 0
	local lockOwner = nil
	local OURS = setmetatable({}, { __mode = "k" }) -- thread -> resumed by our hook
	O.forcedYields = 0

	function O.starved()
		return enabled and tokens < 0
	end

	function O.resetMark()
		mark = osclock()
	end

	if enabled then
		B.pcall(function()
			B.game:GetService("RunService").Heartbeat:Connect(function()
				tokens = mmin(cap, tokens + budget)
			end)
		end)
	end

	local function forceYield()
		local co = running()
		O.forcedYields += 1
		if useLock and lockOwner == nil then
			lockOwner = co
		end
		if stealth then
			O.freeze()
		end
		if O.logs(2) then
			O.log(2, "THROTTLE YIELD", "tokens=" .. B.string.format("%.2fms", tokens * 1000))
		end
		if OURS[co] then
			yield(SENTINEL)
		else
			taskWait()
		end
		if stealth then
			O.thaw()
		end
		if lockOwner == co then
			lockOwner = nil
		end
		mark = osclock()
		if tokens < 0 then
			tokens = 0
		end
	end

	-- Hook-point check; cheap until every 32nd call.
	local function tick()
		calls += 1
		if calls < 32 then
			return
		end
		calls = 0
		local now = osclock()
		local dt = now - mark
		mark = now
		if dt > 0.25 then
			dt = 0 -- a gap this long was a suspension, not computation
		end
		tokens -= dt
		if tokens < 0 and isyieldable() then
			forceYield()
		end
	end
	O.tick = enabled and tick or function() end

	-- Entry point for guest code resumed by OLSSA wrappers (callbacks,
	-- task.wait returning...). Waits while another thread holds the lock.
	function O.gate()
		if lockOwner ~= nil then
			local co = running()
			while lockOwner ~= nil and lockOwner ~= co and isyieldable() do
				taskWait()
			end
		end
		mark = osclock()
	end

	-- coroutine.resume replacement core: resumes `co`, absorbing throttle
	-- pauses so the caller only sees the guest's own yields/returns.
	function O.resume(co, ...)
		local prev = OURS[co]
		OURS[co] = true
		local r = pack(realResume(co, ...))
		while r[1] == true and r.n == 2 and r[2] == SENTINEL do
			local me = running()
			if OURS[me] then
				yield(SENTINEL)
			else
				taskWait()
			end
			r = pack(realResume(co))
		end
		OURS[co] = prev
		return unpack(r, 1, r.n)
	end
end
end)()
M["core/membrane"] = (function()
-- core/membrane
-- The boundary between guest values and host (real) values.
--
-- Guest side                         Host side
--   Instance proxy (userdata)   <->   real Instance
--   signal / RaycastParams /    <->   real RBXScriptSignal / datatypes that
--   OverlapParams / RaycastResult      carry Instances
--   guest Lua function          <->   inverse wrapper (translates args)
--   method wrapper ([C]-masked) <->   real Instance method
--   alias wrapper               <->   host Lua function (required modules)
--   membrane table              <->   host table shared with a module
--
-- toGuest  translates values coming out of native APIs. Tables are copied
--          (only when they contain something to translate), never mutated.
-- toShared translates values that stay shared with host code (require
--          results): tables become live membranes instead of copies.
-- toHost   translates guest values going into native APIs.
--
-- All proxies of every kind share one set of metamethods; behaviour that
-- the guest can observe (errors, tostring, typeof, getmetatable) is
-- produced by performing the same operation on the real value.
return function(O)
	local B = O.B
	local str = O.str -- never runs guest metamethods
	local type, typeof, tostring, select, pcall, next = B.type, B.typeof, B.tostring, B.select, B.pcall, B.next
	local setmetatable, getmetatable = B.setmetatable, B.getmetatable
	local newproxy, unpack, error = B.newproxy, B.unpack, B.error
	local info = B.debug.info
	local running = B.coroutine.running
	local isfrozen, freeze = B.table.isfrozen, B.table.freeze
	local MASK, ALIAS = O.MASK, O.ALIAS
	local SRC = O.SRC
	local rethrow, raise, callThrough, protect = O.rethrow, O.raise, O.callThrough, O.protect
	local log, logs = O.log, O.logs
	local cfgLogs, audit = O.cfg.logs, O.cfg.audit

	local function weak(mode)
		return setmetatable({}, { __mode = mode })
	end

	local P2R = weak("k") -- proxy -> real
	local R2P = weak("v") -- real -> proxy
	local KIND = weak("k") -- proxy -> typeof(real)
	local OV = weak("k") -- real instance -> { [member] = override spec }
	local METHOD = weak("k") -- real Instance method -> wrapper
	local UNWRAP = weak("k") -- method/alias wrapper -> wrapped function
	local INV_REV = weak("k") -- inverse wrapper -> guest function
	local ALIASW = weak("k") -- host Lua function -> alias wrapper
	local MEM = weak("k") -- membrane -> real table
	local MEM_OF = weak("k") -- real table -> membrane
	local GUEST_T = weak("k") -- guest tables seen crossing into host
	O.P2R, O.R2P, O.KIND, O.OV, O.MEM, O.UNWRAP, O.INV_REV = P2R, R2P, KIND, OV, MEM, UNWRAP, INV_REV
	-- Signals are fresh userdata on every read but compare equal natively,
	-- so registrations are matched with == against short lists.
	local STEP_SIGNALS, FILTERS = {}, {}
	function O.registerStep(sig) -- RunService step signals (dt is dilated)
		STEP_SIGNALS[#STEP_SIGNALS + 1] = sig
	end
	function O.registerFilter(sig, fn) -- fn(...) -> keep, ...args
		FILTERS[#FILTERS + 1] = { sig, fn }
	end
	local function isStep(rawSig)
		for i = 1, #STEP_SIGNALS do
			if STEP_SIGNALS[i] == rawSig then
				return true
			end
		end
		return false
	end
	local function filterFor(rawSig)
		for i = 1, #FILTERS do
			local f = FILTERS[i]
			if f[1] == rawSig then
				return f[2]
			end
		end
		return nil
	end

	local WRAPPED = {
		Instance = true,
		RBXScriptSignal = true,
		RaycastResult = true,
		RaycastParams = true,
		OverlapParams = true,
	}
	O.WRAPPED = WRAPPED

	local function INDEX(o, k)
		return o[k]
	end
	local function NEWINDEX(o, k, v)
		o[k] = v
	end
	local function LEN(o)
		return #o
	end
	local function ITER(o)
		for _ in o do
		end
	end
	local function CALL(o, ...)
		return o(...)
	end

	local function isInternalFn(f)
		local s, l = info(f, "sl")
		return s == SRC and l <= O.boundary(), s
	end

	-- ── forward declarations ────────────────────────────────────────
	local toGuest, toHost, toShared, udToGuest, tableToGuest, tableToHost, fnToGuest, fnToHost
	local PROTO = {}

	-- vararg mappers (no allocation for <= 3 values)
	local function mapper(map)
		return function(...)
			local n = select("#", ...)
			if n == 0 then
				return
			elseif n == 1 then
				return (map((...)))
			elseif n == 2 then
				local a, b = ...
				return map(a), (map(b))
			elseif n == 3 then
				local a, b, c = ...
				return map(a), map(b), (map(c))
			end
			local t = { ... }
			for i = 1, n do
				t[i] = map(t[i])
			end
			return unpack(t, 1, n)
		end
	end
	local mapGuest = mapper(function(v)
		return toGuest(v)
	end)
	local mapHost = mapper(function(v)
		return toHost(v)
	end)
	local mapShared = mapper(function(v)
		return toShared(v)
	end)
	O.mapGuest, O.mapHost, O.mapShared = mapGuest, mapHost, mapShared

	local function finishGuest(ok, ...)
		if ok then
			return mapGuest(...)
		end
		return rethrow((...))
	end
	O.finishGuest = finishGuest

	-- ── proxies ─────────────────────────────────────────────────────
	local function newProxy(raw, kind)
		local p = newproxy(true)
		local mt = getmetatable(p)
		for k, v in next, PROTO do
			mt[k] = v
		end
		mt.__metatable = "The metatable is locked"
		P2R[p] = raw
		KIND[p] = kind
		R2P[raw] = p
		return p
	end

	udToGuest = function(v)
		local p = R2P[v]
		if p ~= nil then
			return p
		end
		if P2R[v] ~= nil then
			return v
		end
		local ty = typeof(v)
		if WRAPPED[ty] then
			return newProxy(v, ty)
		end
		return v
	end
	O.wrap = udToGuest

	-- ── functions ───────────────────────────────────────────────────
	local function aliasFn(f)
		local w = ALIASW[f]
		if w then
			return w
		end
		w = function(...)
			return mapShared(f(mapHost(...)))
		end
		ALIAS[w] = f
		UNWRAP[w] = f
		ALIASW[f] = w
		return w
	end

	local function inverse(gf)
		local parent = running()
		local h = function(...)
			O.adopt(running(), parent)
			O.gate()
			return mapHost(gf(mapGuest(...)))
		end
		INV_REV[h] = gf
		return h
	end
	O.inverse = inverse

	fnToGuest = function(f)
		local g = INV_REV[f]
		if g ~= nil then
			return g
		end
		if MASK[f] ~= nil or UNWRAP[f] ~= nil then
			return f
		end
		local internal, s = isInternalFn(f)
		if internal or s == "[C]" then
			return f
		end
		if O.fenv and B.getfenv(f) == O.fenv then
			return f -- a guest function that went round-trip untouched
		end
		return aliasFn(f)
	end

	fnToHost = function(f)
		local r = UNWRAP[f]
		if r ~= nil then
			return r
		end
		if MASK[f] ~= nil then
			return f
		end
		local internal, s = isInternalFn(f)
		if internal or s == "[C]" then
			return f
		end
		return inverse(f)
	end

	-- ── tables ──────────────────────────────────────────────────────
	local function scalarNeedsGuest(v)
		local t = type(v)
		if t == "userdata" then
			return R2P[v] ~= nil or (P2R[v] == nil and WRAPPED[typeof(v)] == true)
		elseif t == "function" then
			return INV_REV[v] ~= nil or (MASK[v] == nil and UNWRAP[v] == nil and info(v, "s") ~= "[C]" and not GUEST_T[v])
		end
		return false
	end
	local function needsGuest(t, seen)
		seen[t] = true
		for k, v in next, t do
			if type(v) == "table" then
				if not seen[v] and MEM[v] == nil and needsGuest(v, seen) then
					return true
				end
			elseif scalarNeedsGuest(v) then
				return true
			end
			if type(k) == "table" then
				if not seen[k] and MEM[k] == nil and needsGuest(k, seen) then
					return true
				end
			elseif scalarNeedsGuest(k) then
				return true
			end
		end
		return false
	end
	local function copyGuest(t, memo)
		local c = memo[t]
		if c then
			return c
		end
		c = {}
		memo[t] = c
		for k, v in next, t do
			local nk = (type(k) == "table" and MEM[k] == nil) and copyGuest(k, memo) or toGuest(k)
			local nv = (type(v) == "table" and MEM[v] == nil) and copyGuest(v, memo) or toGuest(v)
			c[nk] = nv
		end
		if isfrozen(t) then
			freeze(c)
		end
		return c
	end
	tableToGuest = function(t)
		if MEM[t] ~= nil or GUEST_T[t] then
			return t
		end
		if not needsGuest(t, {}) then
			return t
		end
		return copyGuest(t, {})
	end

	local function scalarNeedsHost(v)
		local t = type(v)
		if t == "userdata" then
			return P2R[v] ~= nil
		elseif t == "function" then
			if UNWRAP[v] ~= nil then
				return true
			end
			if MASK[v] ~= nil then
				return false
			end
			local internal, s = isInternalFn(v)
			return not internal and s ~= "[C]"
		end
		return false
	end
	local function needsHost(t, seen)
		seen[t] = true
		for k, v in next, t do
			if type(v) == "table" then
				if MEM[v] ~= nil or (not seen[v] and needsHost(v, seen)) then
					return true
				end
			elseif scalarNeedsHost(v) then
				return true
			end
			if type(k) == "table" then
				if MEM[k] ~= nil or (not seen[k] and needsHost(k, seen)) then
					return true
				end
			elseif scalarNeedsHost(k) then
				return true
			end
		end
		return false
	end
	local function copyHost(t, memo)
		local real = MEM[t]
		if real ~= nil then
			return real
		end
		local c = memo[t]
		if c then
			return c
		end
		c = {}
		memo[t] = c
		for k, v in next, t do
			local nk = type(k) == "table" and copyHost(k, memo) or toHost(k)
			local nv = type(v) == "table" and copyHost(v, memo) or toHost(v)
			c[nk] = nv
		end
		if isfrozen(t) then
			freeze(c)
		end
		return c
	end
	tableToHost = function(t)
		local real = MEM[t]
		if real ~= nil then
			return real
		end
		if not needsHost(t, {}) then
			GUEST_T[t] = true
			return t
		end
		return copyHost(t, {})
	end

	-- ── membranes (live views of host tables) ───────────────────────
	local MEM_MT = {}
	local function membrane(real)
		local m = MEM_OF[real]
		if m then
			return m
		end
		m = setmetatable({}, MEM_MT)
		MEM[m] = real
		MEM_OF[real] = m
		return m
	end
	O.membrane = membrane

	MEM_MT.__index = function(m, k)
		local ok, v = pcall(INDEX, MEM[m], toHost(k))
		if not ok then
			return rethrow(v)
		end
		return toShared(v)
	end
	MEM_MT.__newindex = function(m, k, v)
		local ok, e = pcall(NEWINDEX, MEM[m], toHost(k), toHost(v))
		if not ok then
			return rethrow(e)
		end
	end
	MEM_MT.__len = function(m)
		local ok, n = pcall(LEN, MEM[m])
		if not ok then
			return rethrow(n)
		end
		return n
	end
	MEM_MT.__call = function(m, ...)
		local real = MEM[m]
		return mapShared(real(mapHost(...)))
	end
	MEM_MT.__iter = function(m)
		local real = MEM[m]
		local k = nil
		return function()
			local v
			k, v = next(real, k)
			if k == nil then
				return nil
			end
			return toShared(k), toShared(v)
		end
	end
	MEM_MT.__tostring = function(m)
		return tostring(MEM[m])
	end
	local function memBin(op)
		return function(a, b)
			local ok, r = pcall(op, toHost(a), toHost(b))
			if not ok then
				return rethrow(r)
			end
			return toShared(r)
		end
	end
	-- stylua: ignore start
	MEM_MT.__add = memBin(function(a, b) return a + b end)
	MEM_MT.__sub = memBin(function(a, b) return a - b end)
	MEM_MT.__mul = memBin(function(a, b) return a * b end)
	MEM_MT.__div = memBin(function(a, b) return a / b end)
	MEM_MT.__idiv = memBin(function(a, b) return a // b end)
	MEM_MT.__mod = memBin(function(a, b) return a % b end)
	MEM_MT.__pow = memBin(function(a, b) return a ^ b end)
	MEM_MT.__concat = memBin(function(a, b) return a .. b end)
	MEM_MT.__lt = memBin(function(a, b) return a < b end)
	MEM_MT.__le = memBin(function(a, b) return a <= b end)
	MEM_MT.__unm = memBin(function(a) return -a end)
	-- stylua: ignore end

	-- ── value translation entry points ──────────────────────────────
	toGuest = function(v)
		local t = type(v)
		if t == "userdata" then
			return udToGuest(v)
		elseif t == "function" then
			return fnToGuest(v)
		elseif t == "table" then
			return tableToGuest(v)
		end
		return v
	end

	toHost = function(v)
		local t = type(v)
		if t == "userdata" then
			local r = P2R[v]
			if r ~= nil then
				return r
			end
			return v
		elseif t == "function" then
			return fnToHost(v)
		elseif t == "table" then
			return tableToHost(v)
		end
		return v
	end

	toShared = function(v)
		local t = type(v)
		if t == "table" then
			if MEM[v] ~= nil or GUEST_T[v] then
				return v
			end
			return membrane(v)
		elseif t == "function" then
			local g = INV_REV[v]
			if g ~= nil then
				return g
			end
			if MASK[v] ~= nil or UNWRAP[v] ~= nil then
				return v
			end
			local internal, s = isInternalFn(v)
			if internal or s == "[C]" then
				return v
			end
			return aliasFn(v)
		end
		return toGuest(v)
	end

	O.toGuest, O.toHost, O.toShared = toGuest, toHost, toShared

	-- ── access logging ──────────────────────────────────────────────
	local seenAccess = weak("k")
	O.onFrame = O.onFrame or {}
	O.onFrame[#O.onFrame + 1] = function()
		B.table.clear(seenAccess)
	end

	local function targetName(raw)
		local ty = typeof(raw)
		if ty == "Instance" then
			return O.fullName(raw), raw.ClassName
		end
		return tostring(raw), ty
	end

	local function logAccess(tag, raw, k, v)
		local keys = seenAccess[raw]
		if keys == nil then
			keys = {}
			seenAccess[raw] = keys
		end
		local mark = tag .. str(k)
		if keys[mark] then
			return
		end
		keys[mark] = true
		local name, cls = targetName(raw)
		if O.skipService(cls) or O.skipKey(k) then
			return
		end
		if tag == "SET" then
			log(3, "SET", name .. "." .. str(k), "=", O.describe(v))
		else
			log(3, "INDEX", name .. "." .. str(k), "->", O.describe(v))
		end
	end

	local function logCall(name, self, ...)
		local raw = P2R[self]
		local target, cls
		if raw ~= nil then
			target, cls = targetName(raw)
			if O.skipService(cls) or O.skipKey(name) then
				return
			end
		else
			target = O.describe(self)
		end
		local n = select("#", ...)
		local parts = {}
		for i = 1, n do
			parts[i] = O.describe((select(i, ...)))
		end
		log(3, "CALL", target .. ":" .. name .. "(" .. B.table.concat(parts, ", ") .. ")")
	end

	-- ── methods ─────────────────────────────────────────────────────
	local dil = O.dilation
	local function scaleNumbers(...)
		local n = select("#", ...)
		local t = { ... }
		for i = 1, n do
			if type(t[i]) == "number" then
				t[i] *= dil
			end
		end
		return unpack(t, 1, n)
	end

	local SIGNAL_CONNECT = { Connect = true, Once = true, ConnectParallel = true }

	local function passFilter(inner, keep, ...)
		if keep then
			return inner(...)
		end
	end

	local function makeMethod(rawFn, name)
		local w
		if SIGNAL_CONNECT[name] then
			w = function(sig, fn, ...)
				O.tick()
				local rawSig = P2R[sig]
				local hostFn = toHost(fn)
				if rawSig ~= nil then
					if audit.connections and logs(2) then
						log(2, "CONNECT", tostring(rawSig) .. ":" .. name, O.describe(fn))
					end
					if dil ~= 1 and type(hostFn) == "function" and isStep(rawSig) then
						local inner = hostFn
						hostFn = function(...)
							return inner(scaleNumbers(...))
						end
					end
					local filter = type(hostFn) == "function" and filterFor(rawSig)
					if filter then
						local inner = hostFn
						hostFn = function(...)
							return passFilter(inner, filter(...))
						end
					end
				end
				return finishGuest(pcall(callThrough, rawFn, toHost(sig), hostFn, mapHost(...)))
			end
		elseif name == "Wait" then
			w = function(sig, ...)
				O.tick()
				local rawSig = P2R[sig]
				local filter = rawSig ~= nil and filterFor(rawSig)
				if filter then
					while true do
						local r = B.table.pack(filter(protect(rawFn, rawSig)))
						if r[1] then
							return mapGuest(unpack(r, 2, r.n))
						end
					end
				end
				if dil ~= 1 and rawSig ~= nil and isStep(rawSig) then
					return mapGuest(scaleNumbers(protect(rawFn, rawSig, mapHost(...))))
				end
				return finishGuest(pcall(callThrough, rawFn, toHost(sig), mapHost(...)))
			end
		else
			w = function(...)
				O.tick()
				if cfgLogs.verbose >= 3 and O.ready then
					logCall(name, ...)
				end
				return finishGuest(pcall(callThrough, rawFn, mapHost(...)))
			end
		end
		MASK[w] = name
		UNWRAP[w] = rawFn
		return w
	end

	local function methodFor(rawFn, kind)
		if kind ~= "Instance" then
			return makeMethod(rawFn, info(rawFn, "n") or "") -- fresh each read, like native
		end
		local w = METHOD[rawFn]
		if w == nil then
			w = makeMethod(rawFn, info(rawFn, "n") or "")
			METHOD[rawFn] = w
		end
		return w
	end
	O.wrapMethod = methodFor

	-- ── overrides ───────────────────────────────────────────────────
	-- O.override(real, member, "get", fn(real, proxy) -> guest value)
	-- O.override(real, member, "method", fn(real, ...guest args) -> guest results)
	-- O.override(real, member, "value", guest value)
	-- O.override(real, member, "set", fn(real, guest value))   (write hook)
	function O.override(raw, member, kind, impl)
		local map = OV[raw]
		if map == nil then
			map = {}
			OV[raw] = map
		end
		local spec = map[member] or {}
		map[member] = spec
		if kind == "method" then
			local okN, native = pcall(INDEX, raw, member)
			native = (okN and type(native) == "function") and native or nil
			local w = function(self, ...)
				O.tick()
				if P2R[self] ~= raw then
					if native ~= nil then
						return finishGuest(pcall(callThrough, native, toHost(self), mapHost(...)))
					end
					error("Expected ':' not '.' calling member function " .. member, 0)
				end
				return impl(raw, ...)
			end
			MASK[w] = member
			spec.read = "value"
			spec.value = w
		elseif kind == "get" then
			spec.read = "get"
			spec.get = impl
		elseif kind == "set" then
			spec.set = impl
		else
			spec.read = "value"
			spec.value = impl
		end
	end

	-- ── metamethods ─────────────────────────────────────────────────
	local nativeIndex, nativeNewindex
	do
		local game = B.game
		B.xpcall(function()
			return game.OLSSA_PROBE_MEMBER
		end, function()
			local f = info(2, "f")
			if f and info(f, "s") == "[C]" then
				nativeIndex = f
			end
		end)
		B.xpcall(function()
			game.OLSSA_PROBE_MEMBER = 1
		end, function()
			local f = info(2, "f")
			if f and info(f, "s") == "[C]" then
				nativeNewindex = f
			end
		end)
	end

	PROTO.__index = function(p, k)
		local raw = P2R[p]
		if raw == nil then
			if nativeIndex then
				return finishGuest(pcall(callThrough, nativeIndex, toHost(p), toHost(k)))
			end
			return raise("attempt to index " .. typeof(p) .. " with " .. str(k))
		end
		local ov = OV[raw]
		if ov ~= nil then
			local spec = ov[k]
			if spec ~= nil and spec.read ~= nil then
				if spec.read == "get" then
					return spec.get(raw, p)
				end
				return spec.value
			end
		end
		if type(k) == "userdata" then
			k = toHost(k)
		end
		local ok, v = pcall(INDEX, raw, k)
		if not ok then
			return rethrow(v)
		end
		local tv = type(v)
		if tv == "userdata" then
			v = udToGuest(v)
		elseif tv == "function" then
			v = methodFor(v, KIND[p])
		elseif tv == "table" then
			v = tableToGuest(v)
		end
		if cfgLogs.verbose >= 3 and O.ready and tv ~= "function" then
			logAccess("INDEX", raw, k, v)
		end
		return v
	end

	PROTO.__newindex = function(p, k, v)
		local raw = P2R[p]
		if raw == nil then
			if nativeNewindex then
				return finishGuest(pcall(callThrough, nativeNewindex, toHost(p), toHost(k), toHost(v)))
			end
			return raise("attempt to index " .. typeof(p) .. " with " .. str(k))
		end
		local ov = OV[raw]
		if ov ~= nil then
			local spec = ov[k]
			if spec ~= nil and spec.set ~= nil then
				return spec.set(raw, v)
			end
		end
		if cfgLogs.verbose >= 3 and O.ready then
			logAccess("SET", raw, k, v)
		end
		local ok, e = pcall(NEWINDEX, raw, toHost(k), toHost(v))
		if not ok then
			return rethrow(e)
		end
	end

	-- Signals, RaycastResults etc. are fresh userdata on every read but
	-- compare equal natively; Instances are cached, so this only runs for
	-- distinct objects and simply defers to the native comparison.
	PROTO.__eq = function(a, b)
		return P2R[a] == P2R[b]
	end
	PROTO.__tostring = function(p)
		return tostring(P2R[p])
	end
	PROTO.__len = function(p)
		local ok, n = pcall(LEN, P2R[p])
		if not ok then
			return rethrow(n)
		end
		return n
	end
	PROTO.__call = function(p, ...)
		return finishGuest(pcall(CALL, P2R[p], mapHost(...)))
	end
	PROTO.__iter = function(p)
		local ok, e = pcall(ITER, P2R[p])
		if not ok then
			return rethrow(e)
		end
		return next, {}
	end
	local function protoBin(op)
		return function(a, b)
			local ok, r = pcall(op, toHost(a), toHost(b))
			if not ok then
				return rethrow(r)
			end
			return toGuest(r)
		end
	end
	-- stylua: ignore start
	PROTO.__add = protoBin(function(a, b) return a + b end)
	PROTO.__sub = protoBin(function(a, b) return a - b end)
	PROTO.__mul = protoBin(function(a, b) return a * b end)
	PROTO.__div = protoBin(function(a, b) return a / b end)
	PROTO.__idiv = protoBin(function(a, b) return a // b end)
	PROTO.__mod = protoBin(function(a, b) return a % b end)
	PROTO.__pow = protoBin(function(a, b) return a ^ b end)
	PROTO.__concat = protoBin(function(a, b) return a .. b end)
	PROTO.__lt = protoBin(function(a, b) return a < b end)
	PROTO.__le = protoBin(function(a, b) return a <= b end)
	PROTO.__unm = protoBin(function(a) return -a end)
	-- stylua: ignore end

	-- The two metamethods native Instances expose to stack inspection.
	MASK[PROTO.__index] = ""
	MASK[PROTO.__newindex] = ""

	function O.isProxy(v)
		return P2R[v] ~= nil
	end
end
end)()
M["env/builtins"] = (function()
-- env/builtins
-- Global builtins that must understand proxies and membranes. Each hook
-- keeps the native fast path for ordinary values and, for anything else,
-- lets the real builtin produce the (exact) native result or error.
return function(O)
	local B = O.B
	local type, select, tostring = B.type, B.select, B.tostring
	local setmetatable = B.setmetatable
	local P2R, KIND, MEM = O.P2R, O.KIND, O.MEM
	local protect, toHost, toShared = O.protect, O.toHost, O.toShared
	local log, logs, describe = O.log, O.logs, O.describe
	local audit = O.cfg.audit
	local isfrozen = B.table.isfrozen

	-- registries filled by every env module, assembled by env/globals
	O.G = O.G or {} -- global name -> guest value
	O.LIBS = O.LIBS or {} -- library name -> { member -> guest value }
	O.HIDDEN_MT = setmetatable({}, { __mode = "k" }) -- tables whose metatable getmetatable must not reveal

	function O.hook(name, fn, nativeName)
		O.mask(fn, nativeName or name)
		O.G[name] = fn
		return fn
	end
	function O.hookLib(lib, member, fn, nativeName)
		O.mask(fn, nativeName or member)
		local t = O.LIBS[lib]
		if t == nil then
			t = {}
			O.LIBS[lib] = t
		end
		t[member] = fn
		return fn
	end

	-- ── typeof ──────────────────────────────────────────────────────
	local realTypeof = B.typeof
	O.hook("typeof", function(...)
		local v = ...
		local k = KIND[v]
		if k ~= nil then
			return k
		end
		if select("#", ...) == 0 then
			return protect(realTypeof)
		end
		return realTypeof(v)
	end)

	-- ── metatables ──────────────────────────────────────────────────
	local realGetmt, realSetmt = B.getmetatable, B.setmetatable
	local HIDDEN_MT = O.HIDDEN_MT
	O.hook("getmetatable", function(...)
		local v = ...
		local real = MEM[v]
		if real ~= nil then
			return realGetmt(real)
		end
		if select("#", ...) == 0 then
			return protect(realGetmt)
		end
		if HIDDEN_MT[v] then
			return nil
		end
		local mt = realGetmt(v)
		if audit.metatables and logs(3) then
			log(3, "GETMETATABLE", describe(v))
		end
		return mt
	end)

	O.hook("setmetatable", function(...)
		local t, mt = ...
		local real = MEM[t]
		if real ~= nil then
			protect(realSetmt, real, toHost(mt))
			return t
		end
		local raw = P2R[t]
		if raw ~= nil then
			return protect(realSetmt, raw, select(2, ...))
		end
		if HIDDEN_MT[t] then
			HIDDEN_MT[t] = nil -- the guest replaces our audit metatable, as it could natively
		end
		if audit.metatables and logs(3) then
			log(3, "SETMETATABLE", describe(t), describe(mt))
		end
		return protect(realSetmt, ...)
	end)

	-- ── raw access / iteration ──────────────────────────────────────
	-- Always installed: membranes (require results) need them to work.
	-- stealth.typecheck additionally hands the real Instance to the native
	-- builtin so type errors say "got Instance" instead of "got userdata".
	do
		local typecheck = O.cfg.stealth.typecheck
		local function arg(t)
			if typecheck then
				return P2R[t] or t
			end
			return t
		end
		local realRawget, realRawset, realRawlen = B.rawget, B.rawset, B.rawlen
		local realPairs, realIpairs, realNext, realUnpack = B.pairs, B.ipairs, B.next, B.unpack

		O.hook("rawget", function(...)
			local t, k = ...
			if type(t) == "table" and select("#", ...) >= 2 then
				local real = MEM[t]
				if real ~= nil then
					return toShared(realRawget(real, toHost(k)))
				end
				return realRawget(t, k)
			end
			return protect(realRawget, arg(t), select(2, ...))
		end)

		O.hook("rawset", function(...)
			local t, k, v = ...
			if type(t) == "table" and select("#", ...) >= 3 then
				local real = MEM[t]
				if real ~= nil then
					protect(realRawset, real, toHost(k), toHost(v))
					return t
				end
				if k ~= nil and k == k and not isfrozen(t) then
					return realRawset(t, k, v)
				end
			end
			return protect(realRawset, arg(t), select(2, ...))
		end)

		O.hook("rawlen", function(...)
			local t = ...
			local tt = type(t)
			if tt == "table" then
				local real = MEM[t]
				return realRawlen(real or t)
			elseif tt == "string" then
				return realRawlen(t)
			end
			return protect(realRawlen, arg(t), select(2, ...))
		end)

		-- pairs/ipairs keep returning the native iterator so the VM fast
		-- path and `pairs(t) == next` identity are preserved.
		local function memNext(m, k)
			local real = MEM[m]
			local nk, nv = realNext(real, toHost(k))
			if nk == nil then
				return nil
			end
			return toShared(nk), toShared(nv)
		end
		O.mask(memNext, "next")

		O.hook("pairs", function(...)
			local t = ...
			if type(t) == "table" then
				if MEM[t] ~= nil then
					return memNext, t, nil
				end
				return realPairs(t)
			end
			return protect(realPairs, arg(t), select(2, ...))
		end)

		local function memIpairsAux(m, i)
			i += 1
			local v = MEM[m][i]
			if v == nil then
				return nil
			end
			return i, toShared(v)
		end
		O.mask(memIpairsAux, "")

		O.hook("ipairs", function(...)
			local t = ...
			if type(t) == "table" then
				if MEM[t] ~= nil then
					return memIpairsAux, t, 0
				end
				return realIpairs(t)
			end
			return protect(realIpairs, arg(t), select(2, ...))
		end)

		-- global unpack and table.unpack are distinct natively; both see
		-- through membranes (a module's arrays) and report native errors.
		local function makeUnpack(real)
			return function(...)
				local t = ...
				if type(t) == "table" then
					local m = MEM[t]
					if m ~= nil then
						return O.mapShared(protect(real, m, select(2, ...)))
					end
					if select("#", ...) == 1 and realRawlen(t) < 4096 then
						return real(t)
					end
					return protect(real, ...)
				end
				return protect(real, arg(t), select(2, ...))
			end
		end
		O.hook("unpack", makeUnpack(realUnpack))
		O.hookLib("table", "unpack", makeUnpack(B.table.unpack), "unpack")
	end

	-- ── tonumber (opt-in Lua 5.2-style extensions) ──────────────────
	if O.cfg.compat and O.cfg.compat.tonumber then
		local realTonumber = B.tonumber
		local smatch, slower, sgsub = B.string.match, B.string.lower, B.string.gsub
		local ldexp = B.math.ldexp
		local function extended(s)
			s = slower(sgsub(s, "^%s*(.-)%s*$", "%1"))
			local sign, body = smatch(s, "^([%+%-]?)(.*)$")
			local mul = sign == "-" and -1 or 1
			if body == "inf" or body == "infinity" then
				return mul * B.math.huge
			elseif body == "nan" then
				return 0 / 0
			end
			local int, frac, exp = smatch(body, "^0x(%x*)%.?(%x*)p([%+%-]?%d+)$")
			if int and (int ~= "" or frac ~= "") then
				local m = realTonumber(int ~= "" and int or "0", 16) or 0
				if frac ~= "" then
					m += (realTonumber(frac, 16) or 0) / 16 ^ #frac
				end
				return mul * ldexp(m, realTonumber(exp))
			end
			return nil
		end
		O.hook("tonumber", function(...)
			local v, base = ...
			local n = protect(realTonumber, ...)
			if n == nil and base == nil and type(v) == "string" then
				return extended(v)
			end
			return n
		end)
	end

	-- ── loadstring: chunks inherit the caller's (forked) environment ─
	local realLoadstring = B.loadstring
	if realLoadstring then
		local realGetfenv, realSetfenv = B.getfenv, B.setfenv
		O.hook("loadstring", function(...)
			O.tick()
			local f, err = protect(realLoadstring, ...)
			if type(f) == "function" then
				local fr = O.frames(nil, 2, 2)
				local caller = fr[2]
				local env = (caller and caller.kind == "G" and caller.f and realGetfenv(caller.f)) or O.fenv
				realSetfenv(f, env)
				if logs(1) then
					local src = ...
					log(1, "LOADSTRING", O.describe(src))
				end
			end
			return f, err
		end)
	end
end
end)()
M["env/reflection"] = (function()
-- env/reflection
-- getfenv / setfenv / debug.info / debug.traceback, answered from the
-- guest-visible stack (see core/stack). Argument errors are produced by
-- the real builtins so messages match native exactly.
return function(O)
	local B = O.B
	local str = O.str -- never runs guest metamethods
	local type, select, tostring, tonumber = B.type, B.select, B.tostring, B.tonumber
	local setmetatable, unpack = B.setmetatable, B.unpack
	local info = B.debug.info
	local realGetfenv, realSetfenv = B.getfenv, B.setfenv
	local realInfo, realTraceback = B.debug.info, B.debug.traceback
	local running = B.coroutine.running
	local floor = B.math.floor
	local ssub, sbyte = B.string.sub, B.string.byte
	local tconcat = B.table.concat
	local MASK, ALIAS = O.MASK, O.ALIAS
	local protect, frames = O.protect, O.frames
	local log, logs = O.log, O.logs
	local audit = O.cfg.audit
	local strict = O.cfg.stack.mode == "strict"

	local THREAD_ENV = setmetatable({}, { __mode = "k" }) -- setfenv(0, t) per thread
	local function threadEnv()
		return THREAD_ENV[running()] or O.fenv
	end
	O.threadEnv = threadEnv

	local function isOpaque(f)
		-- functions whose environment the guest must see as "C function"
		if MASK[f] ~= nil then
			return true
		end
		local s, l = info(f, "sl")
		return s == "[C]" or O.isInternal(s, l)
	end

	local function levelOf(v)
		if type(v) == "number" then
			return v
		elseif type(v) == "string" then
			return tonumber(v)
		end
		return nil
	end

	-- ── getfenv ─────────────────────────────────────────────────────
	O.hook("getfenv", function(...)
		O.tick()
		local target = ...
		if select("#", ...) == 0 or target == nil then
			target = 1
		end
		local result
		if type(target) == "function" then
			local a = ALIAS[target]
			if a ~= nil then
				result = realGetfenv(a)
			elseif isOpaque(target) then
				result = threadEnv()
			else
				result = realGetfenv(target)
			end
		else
			local level = levelOf(target)
			if level == nil or level < 0 then
				return protect(realGetfenv, ...)
			end
			level = floor(level)
			if level == 0 then
				result = threadEnv()
			else
				local fr = frames(nil, level + 1, 2)
				local r = fr[level + 1]
				if r == nil then
					return protect(realGetfenv, 1e9) -- "invalid level"
				end
				if strict then
					result = O.fenv
				elseif r.kind == "G" and r.f ~= nil then
					result = realGetfenv(r.f)
				else
					result = threadEnv()
				end
			end
		end
		if audit.env and logs(2) then
			log(2, "GETFENV", str(target), result == O.fenv and "-> guest env" or ("-> " .. O.describe(result)))
		end
		return result
	end)

	-- ── setfenv ─────────────────────────────────────────────────────
	local CANNOT = B.print -- any C function: setfenv on it raises the native refusal
	O.hook("setfenv", function(...)
		O.tick()
		local target, env = ...
		if type(env) ~= "table" then
			return protect(realSetfenv, CANNOT, select(2, ...)) -- "table expected"
		end
		if audit.env and logs(2) then
			log(2, "SETFENV", str(target), O.describe(env))
		end
		if type(target) == "function" then
			local a = ALIAS[target]
			if a ~= nil then
				realSetfenv(a, env)
				return target
			end
			if isOpaque(target) then
				return protect(realSetfenv, CANNOT, env)
			end
			return protect(realSetfenv, target, env)
		end
		local level = levelOf(target)
		if level == nil or level < 0 then
			return protect(realSetfenv, ...)
		end
		level = floor(level)
		if level == 0 then
			THREAD_ENV[running()] = env
			return
		end
		local fr = frames(nil, level + 1, 2)
		local r = fr[level + 1]
		if r == nil then
			return protect(realSetfenv, 1e9, env) -- "invalid level"
		end
		if r.kind ~= "G" or r.f == nil then
			return protect(realSetfenv, CANNOT, env)
		end
		realSetfenv(r.f, env)
		return r.f
	end)

	-- ── debug.info ──────────────────────────────────────────────────
	local VALID = { [115] = true, [108] = true, [110] = true, [97] = true, [102] = true } -- s l n a f
	local function optionsOk(opts)
		local seen = {}
		for i = 1, #opts do
			local c = sbyte(opts, i)
			if not VALID[c] or seen[c] then
				return false
			end
			seen[c] = true
		end
		return true
	end

	local function emit(r, opts, selfFn)
		local out, n = {}, 0
		for i = 1, #opts do
			local c = ssub(opts, i, i)
			if c == "s" then
				n += 1
				out[n] = r.s
			elseif c == "l" then
				n += 1
				out[n] = r.l
			elseif c == "n" then
				n += 1
				out[n] = r.n
			elseif c == "a" then
				n += 1
				out[n] = r.na
				n += 1
				out[n] = r.va
			elseif c == "f" then
				n += 1
				out[n] = selfFn or r.f
			end
		end
		return unpack(out, 1, n)
	end

	local function fromStack(co, level, opts)
		local r
		if co == nil then
			local fr = frames(nil, level + 1, 3)
			r = fr[level + 1]
		else
			local fr = frames(co, level + 1)
			r = fr[level + 1]
		end
		if r == nil then
			return
		end
		return emit(r, opts)
	end

	O.hookLib("debug", "info", function(...)
		O.tick()
		local a, b, c = ...
		local ta = type(a)
		if ta == "function" then
			if type(b) ~= "string" then
				return protect(realInfo, ...)
			end
			if not optionsOk(b) then
				protect(realInfo, CANNOT, b)
			end
			local name = MASK[a]
			if name ~= nil then
				return emit({ s = "[C]", l = -1, n = name, na = 0, va = true }, b, a)
			end
			local orig = ALIAS[a]
			if orig ~= nil then
				local s, l, n, na, va = realInfo(orig, "slna")
				return emit({ s = s, l = l, n = n, na = na, va = va }, b, a)
			end
			return protect(realInfo, a, b)
		elseif ta == "number" then
			if type(b) ~= "string" or a < 0 then
				return protect(realInfo, ...)
			end
			if not optionsOk(b) then
				protect(realInfo, CANNOT, b)
			end
			return fromStack(nil, floor(a), b)
		elseif ta == "thread" then
			if type(b) ~= "number" or type(c) ~= "string" or b < 0 then
				return protect(realInfo, ...)
			end
			if not optionsOk(c) then
				protect(realInfo, a, 0, c)
			end
			if a == running() then
				return fromStack(nil, floor(b), c)
			end
			return fromStack(a, floor(b), c)
		end
		return protect(realInfo, ...)
	end, "info")

	-- ── debug.traceback ─────────────────────────────────────────────
	O.hookLib("debug", "traceback", function(...)
		O.tick()
		local co, msg, level
		local first = ...
		if type(first) == "thread" then
			co = first
			msg, level = select(2, ...)
		else
			msg, level = ...
		end
		local tm = type(msg)
		if (msg ~= nil and tm ~= "string" and tm ~= "number") or (level ~= nil and type(level) ~= "number") or (level ~= nil and level < 0) then
			return protect(realTraceback, ...)
		end
		local fr, n, start
		if co == nil or co == running() then
			fr, n = frames(nil, nil, 2)
			start = floor(level or 1) + 1
		else
			fr, n = frames(co, nil)
			start = floor(level or 0) + 1
		end
		local lines, c = O.formatFrames(fr, start, n)
		local head = msg ~= nil and (tostring(msg) .. "\n") or ""
		if c == 0 then
			return head
		end
		return head .. tconcat(lines, "\n") .. "\n"
	end, "traceback")
end
end)()
M["env/timing"] = (function()
-- env/timing
-- Time sources (dilated + throttle-aware), task scheduling and coroutine
-- hooks. Every function that starts guest code on a new thread records
-- the thread's parent (log ancestry) and passes the execution gate.
return function(O)
	local B = O.B
	local type, select, error, tostring = B.type, B.select, B.error, B.tostring
	local running = B.coroutine.running
	local floor = B.math.floor
	local protect, raise = O.protect, O.raise
	local elapsed = O.elapsed
	local log, logs = O.log, O.logs
	local tcfg = O.cfg.time

	-- ── clocks ──────────────────────────────────────────────────────
	local guestElapsedTime
	if tcfg.hook then
		local osclock = O.clockFrom(B.os.clock)
		local tick = O.clockFrom(B.tick)
		local time = O.clockFrom(B.time)
		local et = O.clockFrom(B.elapsedTime)
		guestElapsedTime = et
		local unixBase = B.DateTime.now().UnixTimestampMillis / 1000 - elapsed()

		O.hookLib("os", "clock", function()
			return osclock()
		end, "clock")
		O.hook("tick", function()
			return tick()
		end)
		O.hook("time", function()
			return time()
		end)
		O.hook("elapsedTime", function()
			return et()
		end)
		O.hook("ElapsedTime", function()
			return et()
		end)

		local realOsTime = B.os.time
		O.hookLib("os", "time", function(...)
			if select("#", ...) > 0 and (...) ~= nil then
				return protect(realOsTime, ...)
			end
			return floor(unixBase + elapsed())
		end, "time")

		local realDateTime = B.DateTime
		O.hookLib("DateTime", "now", function()
			return realDateTime.fromUnixTimestampMillis(floor((unixBase + elapsed()) * 1000))
		end, "now")

		local ws = B.workspace
		local serverBase = 0
		B.pcall(function()
			serverBase = ws:GetServerTimeNow() - elapsed()
		end)
		O.override(ws, "GetServerTimeNow", "method", function()
			return serverBase + elapsed()
		end)
		local dgtBase = 0
		B.pcall(function()
			dgtBase = ws.DistributedGameTime - elapsed()
		end)
		O.override(ws, "DistributedGameTime", "get", function()
			return dgtBase + elapsed()
		end)
		if logs(2) or O.cfg.logs.prelogs then
			log(2, "INIT TIME_HOOK dilation=" .. tostring(O.dilation))
		end
	else
		guestElapsedTime = B.elapsedTime
	end

	-- ── thread starters ─────────────────────────────────────────────
	local adopt, gate = O.adopt, O.gate

	-- Run `f` on a new engine thread as a guest entry point.
	local function entry(f)
		local parent = running()
		return function(...)
			adopt(running(), parent)
			gate()
			return f(...)
		end
	end

	local realTask = B.task
	local realSpawn, realDefer, realDelay, realWait = realTask.spawn, realTask.defer, realTask.delay, realTask.wait
	local toReal = O.toReal

	O.hookLib("task", "spawn", function(f, ...)
		O.tick()
		if type(f) == "function" then
			return realSpawn(entry(f), ...)
		end
		return protect(realSpawn, f, ...)
	end, "spawn")

	O.hookLib("task", "defer", function(f, ...)
		if type(f) == "function" then
			return realDefer(entry(f), ...)
		end
		return protect(realDefer, f, ...)
	end, "defer")

	O.hookLib("task", "delay", function(...)
		local n, f = ...
		if (n ~= nil and type(n) ~= "number") or type(f) ~= "function" then
			return protect(realDelay, ...)
		end
		return realDelay(toReal(n or 0), entry(f), select(3, ...))
	end, "delay")

	-- task.wait returns guest-clock seconds and never returns early on the
	-- guest clock (forced-yield freezes are topped up).
	local function guestWait(n, waiter)
		local target = n or 0
		local g0 = elapsed()
		waiter(toReal(target))
		gate()
		local spent = elapsed() - g0
		local guard = 0
		while spent < target - 1e-4 and guard < 8 do
			waiter(toReal(target - spent))
			spent = elapsed() - g0
			guard += 1
		end
		O.resetMark()
		return spent
	end

	O.hookLib("task", "wait", function(...)
		local n = ...
		if n ~= nil and type(n) ~= "number" then
			return protect(realWait, ...)
		end
		return guestWait(n, realWait)
	end, "wait")

	-- legacy globals: distinct functions natively (wait ~= Wait)
	local legacyWait, legacyDelay, legacySpawn = B.wait, B.delay, B.spawn
	local function makeWait(name)
		O.hook(name, function(...)
			local n = ...
			if n ~= nil and type(n) ~= "number" then
				return protect(legacyWait, ...)
			end
			local spent = guestWait(n, legacyWait)
			return spent, guestElapsedTime()
		end)
	end
	makeWait("wait")
	makeWait("Wait")

	local function makeDelay(name)
		O.hook(name, function(...)
			local n, f = ...
			if (n ~= nil and type(n) ~= "number") or type(f) ~= "function" then
				return protect(legacyDelay, ...)
			end
			return legacyDelay(toReal(n or 0), entry(f))
		end)
	end
	makeDelay("delay")
	makeDelay("Delay")

	local function makeSpawn(name)
		O.hook(name, function(...)
			local f = ...
			if type(f) ~= "function" then
				return protect(legacySpawn, ...)
			end
			return legacySpawn(entry(f))
		end)
	end
	makeSpawn("spawn")
	makeSpawn("Spawn")

	-- ── coroutines ──────────────────────────────────────────────────
	local realCreate, realResume, realWrap = B.coroutine.create, B.coroutine.resume, B.coroutine.wrap
	local resume = O.resume

	O.hookLib("coroutine", "create", function(...)
		local f = ...
		if type(f) ~= "function" then
			return protect(realCreate, ...)
		end
		local co = realCreate(f)
		adopt(co, running())
		return co
	end, "create")

	O.hookLib("coroutine", "resume", function(...)
		local co = ...
		if type(co) ~= "thread" then
			return protect(realResume, ...)
		end
		return resume(...)
	end, "resume")

	-- coroutine.wrap rebuilt on top of create/resume so throttle pauses stay
	-- invisible; errors get the caller's position prefixed, like auxwrap.
	local function wrapResult(ok, ...)
		if ok then
			return ...
		end
		local e = ...
		local te = type(e)
		if te == "string" or te == "number" then
			return raise(tostring(e))
		end
		error(e, 0)
	end
	O.hookLib("coroutine", "wrap", function(...)
		local f = ...
		if type(f) ~= "function" then
			return protect(realWrap, ...)
		end
		local co = realCreate(f)
		adopt(co, running())
		local w = function(...)
			return wrapResult(resume(co, ...))
		end
		O.mask(w, "")
		return w
	end, "wrap")
end
end)()
M["env/libraries"] = (function()
-- env/libraries
-- Constructors and global functions that hand out Instances or
-- Instance-carrying datatypes.
return function(O)
	local B = O.B
	local type, tostring = B.type, B.tostring
	local pcall = B.pcall
	local protect, finishGuest, callThrough = O.protect, O.finishGuest, O.callThrough
	local mapHost, wrap = O.mapHost, O.wrap
	local log, logs = O.log, O.logs
	local audit = O.cfg.audit

	-- ── Instance ────────────────────────────────────────────────────
	local realNew, realFromExisting = B.Instance.new, B.Instance.fromExisting
	O.hookLib("Instance", "new", function(...)
		O.tick()
		local inst = protect(realNew, mapHost(...))
		if audit.instances and logs(2) then
			log(2, "CONSTRUCT", "Instance.new(" .. O.describe((...)) .. ")")
		end
		return wrap(inst)
	end, "new")
	if realFromExisting then
		O.hookLib("Instance", "fromExisting", function(...)
			O.tick()
			local inst = protect(realFromExisting, mapHost(...))
			if audit.instances and logs(2) then
				log(2, "CONSTRUCT", "Instance.fromExisting(" .. O.describe((...)) .. ")")
			end
			return wrap(inst)
		end, "fromExisting")
	end

	-- ── query parameter datatypes (their filters hold Instances) ────
	local function wrapConstructor(lib, member)
		local real = B[lib] and B[lib][member]
		if real == nil then
			return
		end
		O.hookLib(lib, member, function(...)
			return finishGuest(pcall(callThrough, real, mapHost(...)))
		end, member)
	end
	wrapConstructor("RaycastParams", "new")
	wrapConstructor("OverlapParams", "new")

	-- ── globals that return Instances ───────────────────────────────
	for _, name in B.ipairs({ "settings", "UserSettings", "stats", "Stats", "PluginManager", "DebuggerManager" }) do
		local real = O.renv[name]
		if type(real) == "function" then
			O.hook(name, function(...)
				return finishGuest(pcall(callThrough, real, mapHost(...)))
			end, B.debug.info(real, "n") or name)
		end
	end
end
end)()
M["services/identity"] = (function()
-- services/identity
-- What the guest learns about where it runs: place/universe/creator ids,
-- RunService context, and the LocalPlayer's identity.
return function(O)
	local B = O.B
	local tostring, pcall = B.tostring, B.pcall
	local game = B.game
	local log = O.log

	local function spoofed(label, value, original)
		log(1, "SPOOF", label, "->", tostring(value), "(original: " .. tostring(original) .. ")")
		return value
	end

	local function real(inst, member)
		local ok, v = pcall(function()
			return inst[member]
		end)
		return ok and v or nil
	end

	-- ── DataModel identity ──────────────────────────────────────────
	local g = O.cfg.game
	if g.place and g.place.spoof then
		local orig = real(game, "PlaceId")
		O.override(game, "PlaceId", "get", function()
			return spoofed("game.PlaceId", g.place.id, orig)
		end)
	end
	if g.universe and g.universe.spoof then
		local orig = real(game, "GameId")
		O.override(game, "GameId", "get", function()
			return spoofed("game.GameId", g.universe.id, orig)
		end)
	end
	if g.creator and g.creator.spoof then
		local origId, origType = real(game, "CreatorId"), real(game, "CreatorType")
		local enumType = B.pcall(function()
			return Enum.CreatorType[g.creator.type]
		end) and Enum.CreatorType[g.creator.type] or Enum.CreatorType.User
		O.override(game, "CreatorId", "get", function()
			return spoofed("game.CreatorId", g.creator.id, origId)
		end)
		O.override(game, "CreatorType", "get", function()
			return spoofed("game.CreatorType", enumType, origType)
		end)
	end

	-- ── RunService ──────────────────────────────────────────────────
	local RS = game:GetService("RunService")
	for _, name in B.ipairs({ "Heartbeat", "Stepped", "RenderStepped", "PreSimulation", "PostSimulation", "PreRender", "PreAnimation" }) do
		local ok, sig = pcall(function()
			return RS[name]
		end)
		if ok and sig then
			O.registerStep(sig)
		end
	end

	local rs = O.cfg.runservice
	if rs.spoof then
		local map = {
			IsStudio = rs.isstudio,
			IsClient = rs.isclient,
			IsServer = rs.isserver,
			IsEdit = rs.isedit,
			IsRunMode = rs.isrunmode,
		}
		for method, value in B.pairs(map) do
			if value ~= nil then
				local orig = nil
				pcall(function()
					orig = RS[method](RS)
				end)
				O.override(RS, method, "method", function()
					return spoofed("RunService:" .. method .. "()", value, orig)
				end)
			end
		end
		log(2, "INIT SVC RunService")
	end

	-- ── Players.LocalPlayer (clients only) ──────────────────────────
	local pc = O.cfg.players
	if pc.spoof then
		local lp = real(game:GetService("Players"), "LocalPlayer")
		if lp then
			local l = pc.localplayer
			local fields = { Name = l.name, DisplayName = l.displayname, UserId = l.userid }
			for member, value in B.pairs(fields) do
				if value ~= nil then
					local orig = real(lp, member)
					O.override(lp, member, "get", function()
						return spoofed("LocalPlayer." .. member, value, orig)
					end)
				end
			end
			log(2, "INIT SVC Players.LocalPlayer")
		end
	end
end
end)()
M["services/http"] = (function()
-- services/http
-- HttpService with mocks, an intercept callback and a middleware chain.
-- Every request (answered or not) is logged; failures keep native shape:
-- GetAsync/PostAsync throw "HTTP <code> (<message>)", RequestAsync returns
-- a response table with Success = false.
return function(O)
	local B = O.B
	local str = O.str -- never runs guest metamethods
	local type, tostring, pcall, error = B.type, B.tostring, B.pcall, B.error
	local game = B.game
	local hc = O.cfg.httpservice
	if not hc.spoof then
		return
	end
	local HTTP = game:GetService("HttpService")
	local log, logs, dump = O.log, O.logs, O.dump
	local toHost, toGuest, protect = O.toHost, O.toGuest, O.protect
	local clone = B.table.clone

	if hc.httpenabled ~= nil then
		O.override(HTTP, "HttpEnabled", "get", function()
			return hc.httpenabled
		end)
	end

	local STATUS = { [200] = "OK", [201] = "Created", [204] = "No Content", [400] = "Bad Request", [401] = "Unauthorized", [403] = "Forbidden", [404] = "Not Found", [500] = "Internal Server Error" }

	local function normalize(res)
		if type(res) == "string" then
			res = { Body = res }
		end
		local code = res.StatusCode or 200
		local success = res.Success
		if success == nil then
			success = code >= 200 and code < 300
		end
		return {
			Success = success,
			StatusCode = code,
			StatusMessage = res.StatusMessage or STATUS[code] or "OK",
			Headers = res.Headers or {},
			Body = res.Body or "",
		}
	end

	local BLOCKED = {}

	-- terminal step: mock -> intercept -> network (native) -> blocked
	local function terminal(req, native)
		local mock = hc.mock and hc.mock[req.Url]
		if mock ~= nil then
			return normalize(mock), "MOCK"
		end
		if hc.intercept then
			local ok, r = pcall(hc.intercept, clone(req))
			if ok and r == false then
				return BLOCKED, "BLOCKED"
			elseif ok and r ~= nil then
				return normalize(r), "INTERCEPT"
			end
		end
		if hc.passthrough == false then
			return BLOCKED, "BLOCKED"
		end
		return native(req), "NET"
	end

	-- Middlewares run in order as mw(request, next) and must return a
	-- response (table or body string), next(request), or false to block.
	local function pipeline(req, native)
		local tag = "MIDDLEWARE"
		local mws = hc.middlewares or {}
		local function step(i, r)
			local mw = mws[i]
			if mw == nil then
				local res, t = terminal(r, native)
				tag = t
				return res
			end
			local res = mw(r, function(nr)
				return step(i + 1, nr or r)
			end)
			if res == false or res == nil then
				tag = "BLOCKED"
				return BLOCKED
			elseif res == BLOCKED or (type(res) == "table" and res.native ~= nil) then
				return res
			end
			return normalize(res)
		end
		local res = step(1, req)
		return res, tag
	end

	local function report(method, req, res, tag, err)
		if err ~= nil then
			log(1, "HTTP", method, str(req.Url), "-> ERROR", str(err))
		elseif res == BLOCKED then
			log(1, "HTTP", method, str(req.Url), "-> [BLOCKED]")
		else
			log(1, "HTTP", method, str(req.Url), "->", str(res.StatusCode), "[" .. tag .. "]")
		end
		if logs(4) then
			log(4, "HTTP_DETAIL", str(req.Url), "\n[request] " .. dump(req), "\n[response] " .. dump(res == BLOCKED and "blocked" or res))
		end
	end

	local function failBlocked()
		error("HttpError: ConnectFail", 0)
	end

	-- RequestAsync(options)
	O.override(HTTP, "RequestAsync", "method", function(raw, options)
		if type(options) ~= "table" then
			return protect(raw.RequestAsync, raw, toHost(options)) -- native argument error
		end
		local req = clone(toHost(options))
		req.Method = req.Method or "GET"
		req.Headers = req.Headers or {}
		local ok, res, tag = pcall(pipeline, req, function(r)
			return raw:RequestAsync(r)
		end)
		if not ok then
			report("REQUEST", req, nil, nil, res)
			return O.rethrow(res)
		end
		report(req.Method, req, res, tag)
		if res == BLOCKED then
			failBlocked()
		end
		return toGuest(res)
	end)

	local function asBody(method, req, nativeCall)
		local ok, res, tag = pcall(pipeline, req, function(r)
			-- the real Get/PostAsync keep their own caching / error shapes
			return { native = nativeCall(r) }
		end)
		if not ok then
			report(method, req, nil, nil, res)
			return O.rethrow(res)
		end
		if res == BLOCKED then
			report(method, req, res, tag)
			failBlocked()
		end
		if res.native ~= nil then
			report(method, req, { StatusCode = 200 }, tag)
			return res.native
		end
		report(method, req, res, tag)
		if not res.Success then
			error("HTTP " .. tostring(res.StatusCode) .. " (" .. tostring(res.StatusMessage) .. ")", 0)
		end
		return res.Body
	end

	O.override(HTTP, "GetAsync", "method", function(raw, url, nocache, headers)
		local req = { Url = url, Method = "GET", Headers = toHost(headers) or {} }
		return asBody("GET", req, function()
			return raw:GetAsync(url, nocache, toHost(headers))
		end)
	end)

	local CONTENT = {
		ApplicationJson = "application/json",
		ApplicationUrlEncoded = "application/x-www-form-urlencoded",
		TextPlain = "text/plain",
		TextXml = "text/xml",
		ApplicationXml = "application/xml",
	}
	O.override(HTTP, "PostAsync", "method", function(raw, url, data, contentType, compress, headers)
		local req = { Url = url, Method = "POST", Body = data, Headers = clone(toHost(headers) or {}) }
		if B.typeof(contentType) == "EnumItem" then
			req.Headers["Content-Type"] = CONTENT[contentType.Name]
		end
		return asBody("POST", req, function()
			return raw:PostAsync(url, data, contentType, compress, toHost(headers))
		end)
	end)

	log(2, "INIT SVC HttpService")
end
end)()
M["services/commerce"] = (function()
-- services/commerce
-- MarketplaceService ownership answers, TeleportService gating and
-- PolicyService overrides. Rules never mutate engine-owned tables, and the
-- real API is called at most once per guest call.
return function(O)
	local B = O.B
	local str = O.str -- never runs guest metamethods
	local type, tostring, pcall = B.type, B.tostring, B.pcall
	local game = B.game
	local log = O.log
	local toHost, toGuest, protect = O.toHost, O.toGuest, O.protect

	local function userIdOf(v)
		v = toHost(v)
		if B.typeof(v) == "Instance" then
			local ok, id = pcall(function()
				return v.UserId
			end)
			return ok and id or nil
		end
		return v
	end

	-- rules: array of { userid = number?, [idKey] = id, [field] = value }
	local function lookup(rules, idKey, id, uid, field)
		for _, r in B.ipairs(rules or {}) do
			if r[idKey] == id and (r.userid == nil or r.userid == uid) then
				return r[field], true
			end
		end
		return nil, false
	end

	-- ── MarketplaceService ──────────────────────────────────────────
	local mc = O.cfg.marketplaceservice
	if mc.spoof then
		local MKT = game:GetService("MarketplaceService")
		local function ownership(method, rules, idKey)
			O.override(MKT, method, "method", function(raw, who, id, ...)
				local uid = userIdOf(who)
				local owns, hit = lookup(rules, idKey, id, uid, "owns")
				if hit then
					log(1, "SPOOF", "MarketplaceService:" .. method .. "(" .. str(uid) .. ", " .. str(id) .. ") ->", str(owns))
					return owns
				end
				local res = protect(raw[method], raw, toHost(who), id, ...)
				log(2, "MarketplaceService:" .. method .. "(" .. str(uid) .. ", " .. str(id) .. ") ->", str(res))
				return res
			end)
		end
		ownership("UserOwnsGamePassAsync", mc.gamepasses, "gamepassid")
		ownership("PlayerOwnsAsset", mc.assets, "assetid")
		ownership("PlayerOwnsAssetAsync", mc.assets, "assetid")

		O.override(MKT, "GetUserSubscriptionStatusAsync", "method", function(raw, who, subId, ...)
			local uid = userIdOf(who)
			local status, hit = lookup(mc.subscriptions, "subscriptionid", subId, uid, "status")
			if hit then
				log(1, "SPOOF", "MarketplaceService:GetUserSubscriptionStatusAsync(" .. str(uid) .. ", " .. str(subId) .. ")")
				if type(status) ~= "table" then
					status = { IsSubscribed = status == true or status == "Active", IsRenewing = status == true or status == "Active" }
				end
				return toGuest(B.table.clone(status))
			end
			return O.mapGuest(protect(raw.GetUserSubscriptionStatusAsync, raw, toHost(who), subId, ...))
		end)
		log(2, "INIT SVC MarketplaceService")
	end

	-- ── TeleportService ─────────────────────────────────────────────
	local tc = O.cfg.teleportservice
	if tc.spoof then
		local TP = game:GetService("TeleportService")
		local methods = {
			"Teleport",
			"TeleportAsync",
			"TeleportToPlaceInstance",
			"TeleportPartyAsync",
			"TeleportToPrivateServer",
			"TeleportToSpawnByName",
			"ReserveServer",
		}
		for _, method in B.ipairs(methods) do
			local okM = pcall(function()
				return TP[method]
			end)
			if okM then
				O.override(TP, method, "method", function(raw, placeId, ...)
					log(1, "TELEPORT", method, str(placeId))
					if tc.block then
						log(1, "TELEPORT blocked", method)
						return nil
					end
					if tc.intercept then
						local ok, allow = pcall(tc.intercept, method, placeId, ...)
						if not ok or not allow then
							log(1, "TELEPORT intercepted", method)
							return nil
						end
					end
					return O.mapGuest(protect(raw[method], raw, placeId, O.mapHost(...)))
				end)
			end
		end
		log(2, "INIT SVC TeleportService")
	end

	-- ── PolicyService ───────────────────────────────────────────────
	local pc = O.cfg.policyservice
	if pc.spoof then
		local POL = game:GetService("PolicyService")
		local DEFAULT = {
			AreAdsAllowed = true,
			ArePaidRandomItemsRestricted = false,
			AllowedExternalLinkReferences = {},
			IsContentSharingAllowed = true,
			IsEligibleToPurchaseSubscription = true,
			IsPaidItemTradingAllowed = true,
			IsSubjectToChinaPolicies = false,
		}
		O.override(POL, "GetPolicyInfoForPlayerAsync", "method", function(raw, player, ...)
			local ok, info = pcall(raw.GetPolicyInfoForPlayerAsync, raw, toHost(player), ...)
			local out = {}
			for k, v in B.pairs((ok and type(info) == "table") and info or DEFAULT) do
				out[k] = v
			end
			for k, v in B.pairs(pc.overrides or {}) do
				out[k] = v
			end
			log(1, "SPOOF", "PolicyService:GetPolicyInfoForPlayerAsync ->", O.describe(out))
			return toGuest(out)
		end)
		log(2, "INIT SVC PolicyService")
	end
end
end)()
M["services/logstealth"] = (function()
-- services/logstealth
-- Keeps OLSSA invisible to guests that read the output: LogService
-- (MessageOut, GetLogHistory) and ScriptContext.Error drop OLSSA's own
-- lines (tagged with the session id) and have hypervisor frames removed
-- from messages and stack traces.
return function(O)
	local B = O.B
	if not O.cfg.logs.stealth then
		return
	end
	local type, pcall = B.type, B.pcall
	local sfind = B.string.find
	local game = B.game
	local ID = O.ID
	local cleanTrace = O.cleanTrace

	local function tagged(s)
		return type(s) == "string" and sfind(s, ID, 1, true) ~= nil
	end

	-- ── LogService ──────────────────────────────────────────────────
	local okLS, LS = pcall(game.GetService, game, "LogService")
	if okLS and LS then
		O.registerFilter(LS.MessageOut, function(message, messageType, ...)
			if tagged(message) then
				return false
			end
			return true, cleanTrace(message), messageType, ...
		end)
		O.override(LS, "GetLogHistory", "method", function(raw)
			local hist = raw:GetLogHistory()
			local out, n = {}, 0
			for _, entry in B.ipairs(hist) do
				if not tagged(entry.message) then
					n += 1
					local copy = B.table.clone(entry)
					copy.message = cleanTrace(copy.message)
					out[n] = copy
				end
			end
			return out
		end)
	end

	-- ── ScriptContext.Error ─────────────────────────────────────────
	local okSC, SC = pcall(game.GetService, game, "ScriptContext")
	if okSC and SC then
		O.registerFilter(SC.Error, function(message, trace, script, ...)
			if tagged(message) or tagged(trace) then
				return false
			end
			return true, cleanTrace(message), cleanTrace(trace), script, ...
		end)
	end
end
end)()
M["env/require"] = (function()
-- env/require
-- require() auditing and redirection.
--   require(<asset id>)  -> `<folder>.<prefix><id>` when present (a
--                           ModuleScript, or a Model/Folder holding
--                           "MainModule"); cloned so `script` inside the
--                           module points at a private copy.
--   require(<path>)      -> path.rewrite / path.intercept hooks
--   require(<module>)    -> logged, required natively
-- Results stay shared with the module: tables become live membranes and
-- functions alias wrappers, so the module's own state is never mutated.
-- With `absorb`, unknown or failing requires return a recording object.
return function(O)
	local B = O.B
	local str = O.str -- never runs guest metamethods
	local rc = O.cfg.require
	if not rc.hook then
		return
	end
	local type, typeof, tostring, pcall, error = B.type, B.typeof, B.tostring, B.pcall, B.error
	local setmetatable = B.setmetatable
	local sformat = B.string.format
	local realRequire = B.require
	local log = O.log
	local toHost, toShared, protect = O.toHost, O.toShared, O.protect
	local hooks = O.cfg.plugins.hooks or {}

	-- ── absorb objects ──────────────────────────────────────────────
	local ABSORB = setmetatable({}, { __mode = "k" })
	local absorbCache = {}
	local function absorb(path)
		local proxy = {}
		local data = {}
		local mt = {}
		mt.__index = function(_, k)
			local v = data[k]
			if v ~= nil then
				return v
			end
			local child = path .. "." .. str(k)
			log(1, "ABSORB INDEX", child)
			v = absorb(child)
			data[k] = v
			return v
		end
		mt.__newindex = function(_, k, v)
			log(1, "ABSORB SET", path .. "." .. str(k), "=", O.describe(v))
			data[k] = v
		end
		mt.__call = function(_, ...)
			log(1, "ABSORB CALL", path .. "()", ...)
			return absorb(path .. "()")
		end
		mt.__tostring = function()
			return "MockAsset"
		end
		mt.__len = function()
			return 0
		end
		mt.__iter = function()
			return B.next, data
		end
		mt.__concat = function()
			return absorb(path .. "..")
		end
		mt.__metatable = "The metatable is locked"
		for _, f in B.pairs(mt) do
			if type(f) == "function" then
				O.mask(f, "")
			end
		end
		B.setmetatable(proxy, mt)
		ABSORB[proxy] = path
		return proxy
	end
	O.absorb = absorb

	local function absorbed(key, reason)
		log(2, "ABSORB require()", str(key), reason or "")
		local p = absorbCache[key]
		if p == nil then
			p = absorb("required_asset_" .. str(key))
			absorbCache[key] = p
		end
		return p
	end

	-- ── result handling ─────────────────────────────────────────────
	local resultCache = setmetatable({}, { __mode = "k" }) -- module instance -> guest result
	local idCache = {}

	local function deliver(target, result)
		local out = toShared(result)
		if hooks.on_require then
			local ok, r = pcall(hooks.on_require, target, out)
			if ok and r ~= nil then
				out = r
			end
		end
		return out
	end

	local function folder()
		return O.toHost(rc.folder) or B.workspace
	end

	local function lookup(id)
		local name = sformat("%s%d", rc.prefix, id)
		local f = folder()
		if rc.absorb then
			return f:FindFirstChild(name)
		end
		return f:WaitForChild(name, rc.timeout or 15)
	end

	local function requireAsset(id)
		local obj = rc.spoof and lookup(id) or nil
		if obj == nil then
			if rc.absorb then
				return absorbed(id, "(no local copy)")
			end
			local ok, res = pcall(realRequire, id)
			if not ok then
				return O.rethrow(res)
			end
			log(1, "FETCH require(" .. str(id) .. ") ->", O.describe(res))
			return deliver(id, res)
		end
		log(1, "REDIRECT require(" .. str(id) .. ") ->", O.fullName(obj))
		-- private copy laid out like a published asset: Model > MainModule
		local clone = obj:Clone()
		local module = clone
		if clone:IsA("Model") or clone:IsA("Folder") then
			module = clone:FindFirstChild("MainModule")
		else
			local model = B.Instance.new("Model")
			model.Name = sformat("required_asset_%d", id)
			clone.Name = "MainModule"
			clone.Parent = model
		end
		if module == nil or not module:IsA("ModuleScript") then
			if rc.absorb then
				return absorbed(id, "(asset has no MainModule)")
			end
			error("Requested module was not found", 0)
		end
		local ok, res = pcall(realRequire, module)
		if not ok then
			if rc.absorb then
				return absorbed(id, str(res))
			end
			return O.rethrow(res)
		end
		return deliver(id, res)
	end

	O.hook("require", function(...)
		O.tick()
		local target = ...
		local tt = type(target)
		if tt == "number" then
			log(1, "require(" .. str(target) .. ")")
			local cached = idCache[target]
			if cached ~= nil then
				return cached
			end
			local out = requireAsset(target)
			idCache[target] = out
			return out
		elseif tt == "string" then
			log(1, "require(" .. sformat("%q", target) .. ")")
			local pcfg = rc.path or {}
			if pcfg.rewrite then
				local rw = pcfg.rewrite(target)
				if rw ~= nil then
					log(2, "REQUIRE rewrite", target, "->", tostring(rw))
					target = rw
				end
			end
			if pcfg.intercept then
				local r = pcfg.intercept(target)
				if r == false then
					log(1, "REQUIRE blocked", target)
					error("require is not enabled for path: " .. tostring(target), 0)
				elseif r ~= nil then
					target = toHost(r)
				end
			end
		else
			local raw = toHost(target)
			if typeof(raw) == "Instance" then
				log(1, "require(" .. O.fullName(raw) .. ")")
				local cached = resultCache[raw]
				if cached ~= nil then
					return cached
				end
				local ok, res = pcall(realRequire, raw)
				if not ok then
					if rc.absorb then
						return absorbed(O.fullName(raw), str(res))
					end
					return O.rethrow(res)
				end
				local out = deliver(raw, res)
				resultCache[raw] = out
				return out
			end
			if ABSORB[target] then
				return target
			end
			return protect(realRequire, raw, B.select(2, ...))
		end
		local ok, res = pcall(realRequire, target)
		if not ok then
			if rc.absorb then
				return absorbed(target, str(res))
			end
			return O.rethrow(res)
		end
		return deliver(target, res)
	end)
end
end)()
M["env/globals"] = (function()
-- env/globals
-- Assembles the guest environment.
--
--   fenv (raw entries mirror the script env: script, _G, shared)
--     └─ __index -> G (hooked globals, library clones, game/workspace)
--          └─ __index -> the real script environment
--
-- Lookups stay table-to-table (no Lua __index functions), so global access
-- costs the same as in any setfenv'd script. The metatable is locked like
-- a real script environment's.
return function(O)
	local B = O.B
	local type, pairs, next, rawset = B.type, B.pairs, B.next, B.rawset
	local setmetatable = B.setmetatable
	local clone, freeze, isfrozen = B.table.clone, B.table.freeze, B.table.isfrozen
	local renv = O.renv
	local G = O.G
	local wrap, toGuest = O.wrap, O.toGuest
	local log, logs, describe = O.log, O.logs, O.describe
	local audit = O.cfg.audit

	-- ── library clones ──────────────────────────────────────────────
	for lib, members in pairs(O.LIBS) do
		local orig = B[lib] or renv[lib]
		if type(orig) == "table" then
			local c = clone(orig)
			for k, v in pairs(members) do
				c[k] = v
			end
			if isfrozen(orig) then
				freeze(c)
			end
			G[lib] = c
		end
	end

	-- ── core objects ────────────────────────────────────────────────
	G.game = wrap(B.game)
	G.Game = G.game
	G.workspace = wrap(B.workspace)
	G.Workspace = G.workspace

	-- ── the environment table ───────────────────────────────────────
	local fenv = {}
	O.fenv = fenv

	local function auditedTable(label)
		local t = {}
		if audit.globals then
			setmetatable(t, {
				__newindex = function(self, k, v)
					if logs(2) then
						log(2, "SET_GLOBAL", label .. "." .. O.str(k), "=", describe(v))
					end
					rawset(self, k, v)
				end,
			})
			O.HIDDEN_MT[t] = true
		end
		return t
	end

	local isolate = O.cfg.environment.isolate_globals
	for k, v in next, renv do
		if k == "_G" or k == "shared" then
			-- isolated: a private audited table; otherwise the live table
			-- through a membrane (values still cross translated)
			fenv[k] = isolate and auditedTable(k) or O.toShared(v)
		else
			fenv[k] = toGuest(v)
		end
	end
	if isolate then
		-- hosts that expose _G/shared through __index get them the same way
		for _, k in B.ipairs({ "_G", "shared" }) do
			if B.rawget(fenv, k) == nil then
				G[k] = auditedTable(k)
			end
		end
		O.G_TABLE = B.rawget(fenv, "_G") or G._G
		O.SHARED_TABLE = B.rawget(fenv, "shared") or G.shared
	end

	local meta = { __index = G, __metatable = "The metatable is locked" }
	if audit.globals then
		meta.__newindex = function(self, k, v)
			if logs(3) then
				log(3, "SET_GLOBAL", O.str(k), "=", describe(v))
			end
			rawset(self, k, v)
		end
	end
	setmetatable(fenv, meta)
	setmetatable(G, { __index = renv })
end
end)()
M["env/plugins"] = (function()
-- env/plugins
-- User extensions.
--   plugins.services = { [ClassName] = { Member = value | function(self, ...) } }
--     functions become methods (self is the guest-facing service), other
--     values are returned as property reads.
--   plugins.hooks.on_init(api)  runs once the environment is built.
--   plugins.hooks.on_require(target, result) -> result?  (env/require)
return function(O)
	local B = O.B
	local type, pcall, tostring = B.type, B.pcall, B.tostring
	local game = B.game
	local pc = O.cfg.plugins or {}

	for className, members in B.pairs(pc.services or {}) do
		local ok, svc = pcall(game.GetService, game, className)
		if ok and svc then
			for member, v in B.pairs(members) do
				if type(v) == "function" then
					O.override(svc, member, "method", function(raw, ...)
						return v(O.wrap(raw), ...)
					end)
				else
					O.override(svc, member, "value", O.toGuest(v))
				end
			end
			O.log(2, "INIT PLUGIN SVC", tostring(className))
		else
			O.log(1, "PLUGIN SVC not found", tostring(className))
		end
	end

	local hooks = pc.hooks or {}
	if hooks.on_init then
		local api = {
			config = O.cfg,
			fenv = O.fenv,
			wrap = O.wrap, -- real Instance -> guest proxy
			unwrap = O.toHost, -- guest value -> real value
			toGuest = O.toGuest,
			toHost = O.toHost,
			override = O.override, -- (realInstance, member, "get"|"method"|"value"|"set", impl)
			hook = function(name, fn)
				B.rawset(O.G, name, O.mask(fn, name))
			end,
			mask = O.mask,
			log = O.log,
			describe = O.describe,
		}
		local ok, err = pcall(hooks.on_init, api)
		if not ok then
			O.log(1, "PLUGIN on_init failed:", O.str(err))
		end
	end
end
end)()
M["core/finalize"] = (function()
-- core/finalize
-- O.start() runs on the last line of the OLSSA block, right after the host
-- chunk's environment was swapped for the guest one. That line becomes the
-- boundary: every frame of this chunk at or above it is the hypervisor.
return function(O)
	local B = O.B
	local info = B.debug.info
	local tostring = B.tostring

	function O.start()
		O.seal(info(2, "l"))
		O.ready = true
		local host = B.script and O.fullName(B.script) or "headless"
		O.log(
			1,
			"INIT OLSSA_READY " .. O.cfg.meta.revision,
			"[" .. host .. "]",
			"dilation=" .. tostring(O.dilation),
			"stack=" .. tostring(O.cfg.stack.mode),
			"throttle=" .. tostring(O.cfg.throttle.enabled)
		)
		local comment = O.cfg.meta.comment
		if comment and comment ~= "" then
			O.log(1, "INIT METADATA", comment)
		end
	end
end
end)()
local O = { REVISION = "v5.0.0", DATE = "2026-12-16" }
M["core/snapshot"](O, userConfig, M["core/defaults"])
for _, name in ipairs({
	"core/stack",
	"core/threads",
	"core/logger",
	"core/clock",
	"core/scheduler",
	"core/membrane",
	"env/builtins",
	"env/reflection",
	"env/timing",
	"env/libraries",
	"services/identity",
	"services/http",
	"services/commerce",
	"services/logstealth",
	"env/require",
	"env/globals",
	"env/plugins",
	"core/finalize",
}) do
	M[name](O)
end
return O
end

local OLSSA = OLSSA_BOOT(OLSSA_CONFIG); setfenv(1, OLSSA.fenv); OLSSA.start()
-- ── self-test (runs as guest code, with access to OLSSA internals) ──
;(function()
--[[
	OLSSA self-test (bundled into dist/olssa.selftest.luau)

	Runs inside the OLSSA block, after the hypervisor is installed, so this
	file executes as GUEST code (its globals are the forked environment)
	while still reaching OLSSA internals through `O`.

	Most stealth checks are differential: a probe is built twice from the
	same source lines, once with the script's real environment and once with
	the guest environment, and both runs must produce identical results -
	values, error messages and error positions included.

	Nothing here touches the network: HTTP checks only use mocked URLs.
]]
return function(O)
	local B = O.B
	local bprint, bwarn = B.print, B.warn
	local btype, btypeof, btostring, bpcall = B.type, B.typeof, B.tostring, B.pcall
	local pack, concat = B.table.pack, B.table.concat
	local sformat, sfind, sgsub, smatch = B.string.format, B.string.find, B.string.gsub, B.string.match
	local realSetfenv = B.setfenv
	local osclock = B.os.clock
	local realWait = B.task.wait

	local REAL_ENV, GUEST_ENV = O.renv, O.fenv
	local results = { pass = 0, fail = 0, limit = 0, failures = {}, cats = {} }
	local CAT = "?"

	local function cat(name)
		CAT = name
		results.cats[#results.cats + 1] = name
	end
	local function check(name, ok, detail)
		if ok then
			results.pass += 1
		else
			results.fail += 1
			local line = sformat("[%s] %s%s", CAT, name, detail ~= nil and (" :: " .. btostring(detail)) or "")
			results.failures[#results.failures + 1] = line
			bwarn("[OLSSA·TEST] FAIL " .. line)
		end
		return ok
	end
	-- each category runs isolated: an unexpected error fails that category
	-- and the run continues with the next one
	local function section(name, body)
		cat(name)
		local ok, e = B.xpcall(body, B.debug.traceback)
		if not ok then
			check("category raised an error", false, e)
		end
	end
	local function limit(name, why)
		results.limit += 1
		bprint(sformat("[OLSSA·TEST] LIMIT [%s] %s :: %s", CAT, name, why))
	end

	-- ── differential harness ────────────────────────────────────────
	local function norm(v)
		local t = btype(v)
		if t == "userdata" then
			local raw = O.P2R[v]
			if raw ~= nil then
				v = raw
			end
			return "<" .. btypeof(v) .. ":" .. btostring(v) .. ">"
		elseif t == "table" then
			return "<table>"
		elseif t == "function" then
			return "<function>"
		elseif t == "thread" then
			return "<thread>"
		elseif t == "number" and v ~= v then
			return "nan"
		elseif t == "string" then
			return (sgsub(v, "0x%x+", "0x?"))
		end
		return btostring(v)
	end
	local function render(r)
		local parts = {}
		for i = 1, r.n do
			parts[i] = norm(r[i])
		end
		return concat(parts, " | ")
	end

	-- diff(name, factory): factory() must return the probe function. It is
	-- built under each environment, so both probes share source and lines.
	local function diff(name, factory)
		realSetfenv(factory, REAL_ENV)
		local native = factory()
		realSetfenv(factory, GUEST_ENV)
		local guest = factory()
		-- both probes are called from this one line so traceback positions match
		local ra, rb = pack(bpcall(native)), pack(bpcall(guest))
		local a, b = render(ra), render(rb)
		return check(name, a == b, a == b and nil or ("native: " .. a .. "  ||  guest: " .. b))
	end

	bprint("[OLSSA·TEST] starting self-test " .. O.cfg.meta.revision)
	local T0 = osclock()

	section("typeof", function()
	diff("typeof(game)", function()
		return function()
			return typeof(game), type(game), typeof(workspace), typeof(game:GetService("RunService").Heartbeat)
		end
	end)
	diff("typeof() errors", function()
		return function()
			return typeof()
		end
	end)
	diff("typeof of datatypes", function()
		return function()
			return typeof(Vector3.zero), typeof(RaycastParams.new()), typeof(OverlapParams.new()), typeof(Enum.KeyCode.A)
		end
	end)
	check("proxy is not raw", O.P2R[game] ~= nil)

	end)

	section("identity", function()
	diff("equality and caching", function()
		return function()
			return game == game, workspace == game:GetService("Workspace"), workspace.Parent == game, game.Workspace == workspace
		end
	end)
	diff("tostring / Name / ClassName", function()
		return function()
			return tostring(game), tostring(workspace), game.ClassName, workspace.Name, tostring(game:GetService("RunService"))
		end
	end)
	diff("shared methods", function()
		return function()
			return game.GetService == game.GetService, game.FindFirstChild == workspace.FindFirstChild, game.IsA == game:GetService("RunService").IsA
		end
	end)
	diff("signal identity", function()
		return function()
			local hb = game:GetService("RunService").Heartbeat
			return hb == game:GetService("RunService").Heartbeat, hb.Connect == hb.Connect, tostring(hb)
		end
	end)

	end)

	section("metatables_env", function()
	diff("getmetatable locked", function()
		return function()
			return getmetatable(game), getmetatable(getfenv()), getmetatable("")
		end
	end)
	diff("setmetatable(game) error", function()
		return function()
			return setmetatable(game, {})
		end
	end)
	diff("setmetatable(env) error", function()
		return function()
			return setmetatable(getfenv(), {})
		end
	end)
	diff("setmetatable arity error", function()
		return function()
			return setmetatable({})
		end
	end)
	diff("env raw layout", function()
		return function()
			local env = getfenv()
			local n = 0
			for _ in pairs(env) do
				n += 1
			end
			return rawget(env, "game"), rawget(env, "_G") ~= nil, n, getfenv(0) == env, getfenv(1) == env
		end
	end)
	if O.cfg.environment.isolate_globals then
		check("_G is isolated", _G ~= REAL_ENV._G)
		check("shared is isolated", shared ~= REAL_ENV.shared)
	else
		_G.OLSSA_SELFTEST_SHARED = workspace
		check("_G writes reach the real _G when isolation is off", REAL_ENV._G.OLSSA_SELFTEST_SHARED == B.workspace)
		check("and read back translated", _G.OLSSA_SELFTEST_SHARED == workspace)
		_G.OLSSA_SELFTEST_SHARED = nil
	end
	check("env frozen state", table.isfrozen(getfenv()) == false)

	end)

	section("game_identity", function()
	local gcfg = O.cfg.game
	check("PlaceId spoofed", game.PlaceId == gcfg.place.id, game.PlaceId)
	check("GameId spoofed", game.GameId == gcfg.universe.id, game.GameId)
	check("CreatorId spoofed", game.CreatorId == gcfg.creator.id, game.CreatorId)
	check("CreatorType spoofed", game.CreatorType == Enum.CreatorType[gcfg.creator.type])
	check("spoof survives traversal", workspace.Parent.PlaceId == gcfg.place.id)
	check("spoof via GetService chain", game:GetService("Workspace").Parent.Parent == nil)
	do
		local anyChild = workspace:FindFirstChildWhichIsA("BasePart") or workspace:FindFirstChildOfClass("Camera")
		if anyChild then
			check("deep traversal stays proxied", anyChild.Parent.Parent.PlaceId == gcfg.place.id)
		else
			limit("deep traversal", "workspace has no BasePart/Camera")
		end
	end
	diff("PlaceId read-only error", function()
		return function()
			game.PlaceId = 5
		end
	end)

	end)

	section("runservice", function()
	local RS = game:GetService("RunService")
	if O.cfg.runservice.isstudio ~= nil then
		check("IsStudio spoofed", RS:IsStudio() == O.cfg.runservice.isstudio)
	end
	diff("dot-call on overridden method", function()
		return function()
			return game:GetService("RunService").IsStudio()
		end
	end)
	diff("dot-call with wrong self", function()
		return function()
			return game:GetService("RunService").IsStudio(workspace)
		end
	end)
	check("overridden method masked as [C]", debug.info(RS.IsStudio, "s") == "[C]" and debug.info(RS.IsStudio, "n") == "IsStudio")

	end)

	section("instance_errors", function()
	-- stylua: ignore start
	diff("missing member", function() return function() return game.OLSSA_NOPE end end)
	diff("missing member write", function() return function() game.OLSSA_NOPE = 1 end end)
	diff("dot-call native method", function() return function() return game.GetService(workspace, "RunService") end end)
	diff("bad service", function() return function() return game:GetService("OLSSA_NOPE") end end)
	diff("missing argument", function() return function() return game:FindFirstChild() end end)
	diff("bad class", function() return function() return Instance.new("OLSSA_NOPE") end end)
	diff("length", function() return function() return #game end end)
	diff("arithmetic", function() return function() return game + 1 end end)
	diff("arithmetic reversed", function() return function() return 1 - workspace end end)
	diff("unary minus", function() return function() return -game end end)
	diff("concat", function() return function() return "x" .. game end end)
	diff("call", function() return function() return game() end end)
	diff("compare", function() return function() return game < workspace end end)
	diff("iterate", function() return function() for _ in game do end end end)
	-- with stealth.typecheck off these knowingly say "got userdata"
	local tdiff = diff
	if not O.cfg.stealth.typecheck then
		tdiff = function(name)
			limit(name, "stealth.typecheck is disabled")
		end
	end
	tdiff("rawget on Instance", function() return function() return rawget(game, "Name") end end)
	tdiff("rawset on Instance", function() return function() return rawset(game, "Name", 1) end end)
	tdiff("rawlen on Instance", function() return function() return rawlen(game) end end)
	tdiff("pairs on Instance", function() return function() return pairs(game) end end)
	tdiff("ipairs on Instance", function() return function() return ipairs(game) end end)
	tdiff("unpack on Instance", function() return function() return unpack(game) end end)
	tdiff("table.unpack on Instance", function() return function() return table.unpack(game) end end)
	diff("unpack identities", function() return function() return unpack == table.unpack, ypcall == pcall, debug.info(table.unpack, "n") end end)
	diff("pcall'd from C", function() return function() return pcall(game.GetService, workspace, "X") end end)
	-- stylua: ignore end

	end)

	section("builtin_errors", function()
	-- stylua: ignore start
	diff("getmetatable()", function() return function() return getmetatable() end end)
	diff("getfenv(-1)", function() return function() return getfenv(-1) end end)
	diff("getfenv('x')", function() return function() return getfenv("x") end end)
	diff("getfenv(9999)", function() return function() return getfenv(9999) end end)
	diff("getfenv(thread)", function() return function() return getfenv(coroutine.running()) end end)
	diff("setfenv(1, 5)", function() return function() return setfenv(1, 5) end end)
	diff("setfenv(print, {})", function() return function() return setfenv(print, {}) end end)
	diff("setfenv(getfenv, {})", function() return function() return setfenv(getfenv, {}) end end)
	diff("setfenv(9999, {})", function() return function() return setfenv(9999, {}) end end)
	diff("rawequal(1)", function() return function() return rawequal(1) end end)
	diff("rawget({})", function() return function() return rawget({}) end end)
	diff("rawset frozen", function() return function() return rawset(table.freeze({}), 1, 1) end end)
	diff("pairs(123)", function() return function() return pairs(123) end end)
	diff("coroutine.create(123)", function() return function() return coroutine.create(123) end end)
	diff("coroutine.resume(1)", function() return function() return coroutine.resume(1) end end)
	diff("coroutine.wrap(1)", function() return function() return coroutine.wrap(1) end end)
	diff("debug.info(1,'z')", function() return function() return debug.info(1, "z") end end)
	diff("debug.info(1,'ss')", function() return function() return debug.info(1, "ss") end end)
	diff("debug.info(-1,'s')", function() return function() return debug.info(-1, "s") end end)
	diff("debug.info(print, 5)", function() return function() return debug.info(print, 5) end end)
	diff("debug.traceback({})", function() return function() return debug.traceback({}) end end)
	diff("debug.traceback('',-1)", function() return function() return debug.traceback("", -1) end end)
	diff("task.wait('x')", function() return function() return task.wait("x") end end)
	diff("task.delay('x')", function() return function() return task.delay("x", print) end end)
	diff("task.spawn(5)", function() return function() return task.spawn(5) end end)
	diff("os.time(table)", function() return function() return os.time({ year = 2020, month = 1, day = 1, hour = 0 }) end end)
	diff("pcall(getfenv, -1)", function() return function() return pcall(getfenv, -1) end end)
	-- stylua: ignore end

	end)

	section("function_identity", function()
	diff("hooks look like C functions", function()
		return function()
			local out = {}
			for _, f in { getfenv, setfenv, typeof, getmetatable, setmetatable, pairs, require, debug.info, debug.traceback, task.wait, task.spawn, coroutine.wrap, coroutine.resume, os.clock, tick, Instance.new } do
				local s, l, n, na, va = debug.info(f, "slna")
				out[#out + 1] = table.concat({ tostring(s), tostring(l), tostring(n), tostring(na), tostring(va) }, ",")
			end
			return table.concat(out, ";")
		end
	end)
	diff("method info", function()
		return function()
			return debug.info(game.GetService, "sna")
		end
	end)
	diff("wrapped coroutine info", function()
		return function()
			return debug.info(coroutine.wrap(function() end), "sna")
		end
	end)
	diff("legacy aliases are distinct", function()
		return function()
			return wait == Wait, spawn == Spawn, delay == Delay, elapsedTime == ElapsedTime, debug.info(Wait, "n")
		end
	end)
	diff("getfenv of C/hook functions", function()
		return function()
			local env = getfenv()
			return getfenv(print) == env, getfenv(getfenv) == env, getfenv(game.GetService) == env
		end
	end)
	diff("library freeze state", function()
		return function()
			return table.isfrozen(debug), table.isfrozen(task), table.isfrozen(os), table.isfrozen(coroutine), table.isfrozen(Instance)
		end
	end)

	end)

	section("stack_stealth", function()
	diff("debug.info levels", function()
		return function()
			local function inner()
				return debug.info(1, "sl"), debug.info(2, "sl"), debug.info(0, "sln"), select("#", debug.info(1, "slnaf"))
			end
			return inner()
		end
	end)
	diff("debug.info beyond stack", function()
		return function()
			return select("#", debug.info(200, "sln"))
		end
	end)
	diff("traceback", function()
		return function()
			local function named()
				return debug.traceback("msg"), debug.traceback(nil), debug.traceback("x", 2), debug.traceback(5)
			end
			return named()
		end
	end)
	diff("getfenv levels", function()
		return function()
			local env = getfenv()
			local function a()
				return getfenv(1) == env, getfenv(2) == env, getfenv(3) == env
			end
			return a()
		end
	end)
	diff("setfenv level returns function", function()
		return function()
			local function f()
				local fn = setfenv(1, getfenv(1))
				return type(fn), fn == f
			end
			return f()
		end
	end)
	diff("stack inside task.spawn", function()
		return function()
			local r
			task.spawn(function()
				r = debug.traceback("t") .. "|" .. tostring(debug.info(2, "s"))
			end)
			return r
		end
	end)
	diff("stack inside coroutine.wrap", function()
		return function()
			return coroutine.wrap(function()
				return debug.traceback("w"), debug.info(1, "l"), select("#", debug.info(3, "s"))
			end)()
		end
	end)
	diff("stack inside sort comparator", function()
		return function()
			local tb
			table.sort({ 3, 1, 2 }, function(a, b)
				tb = tb or debug.traceback("c")
				return a < b
			end)
			return tb
		end
	end)
	-- frame *functions* (not just sources) must line up inside callbacks
	-- that C functions run: a hidden wrapper shifts every level by one
	diff("frame identity inside C callbacks", function()
		return function()
			local out = {}
			local function outer()
				string.gsub("x", "x", function()
					out[1] = debug.info(2, "f") == string.gsub
					out[2] = debug.info(3, "f") == outer
				end)
				pcall(function()
					out[3] = debug.info(2, "f") == pcall
					out[4] = debug.info(3, "f") == outer
				end)
				table.sort({ 2, 1, 3 }, function(a, b)
					out[5] = debug.info(2, "f") == table.sort
					return a < b
				end)
				local function probe()
					return debug.info(1, "f")
				end
				out[6] = probe() == probe
				coroutine.wrap(function()
					out[7] = debug.info(1, "f") ~= nil and debug.info(2, "f") == nil
				end)()
			end
			outer()
			for i = 1, 7 do
				out[i] = tostring(out[i])
			end
			return table.concat(out, ",")
		end
	end)
	diff("stack inside xpcall handler", function()
		return function()
			return xpcall(function()
				error("boom")
			end, function(e)
				return e .. "|" .. debug.traceback("h")
			end)
		end
	end)
	diff("stolen Instance __index", function()
		return function()
			return xpcall(function()
				return game.OLSSA_PROBE
			end, function()
				local f = debug.info(2, "f")
				local s, n = debug.info(2, "sn")
				local ok, v = pcall(f, game, "ClassName")
				local ok2, e2 = pcall(f, 5, "x")
				return s, n, ok, tostring(v), ok2, type(f)
			end)
		end
	end)
	diff("suspended coroutine introspection", function()
		return function()
			local co = coroutine.create(function()
				coroutine.yield()
			end)
			coroutine.resume(co)
			return debug.traceback(co), debug.traceback(co, "m", 1), debug.info(co, 0, "sln"), debug.info(co, 1, "l")
		end
	end)
	do
		local co = coroutine.create(function()
			task.wait(0.05)
		end)
		coroutine.resume(co)
		local s, l, n = debug.info(co, 0, "sln")
		check("thread parked in task.wait shows [C] wait", s == "[C]" and n == "wait", tostring(s) .. " " .. tostring(n))
		local clean = true
		for src, line in B.string.gmatch(debug.traceback(co), "([^\n]+):(%d+)") do
			if O.isInternal(src, B.tonumber(line)) then
				clean = false
			end
		end
		check("traceback of parked thread has no hypervisor lines", clean, debug.traceback(co))
		realWait(0.08)
	end

	end)

	section("coroutines", function()
	-- stylua: ignore start
	diff("wrap error prefix (Lua caller)", function() return function() return pcall(function() coroutine.wrap(function() error("boom") end)() end) end end)
	diff("wrap error prefix (C caller)", function() return function() return pcall(coroutine.wrap(function() error("boom") end)) end end)
	diff("wrap table error", function() return function() local t = {} local ok, e = pcall(coroutine.wrap(function() error(t) end)) return ok, e == t end end)
	diff("wrap dead", function() return function() local w = coroutine.wrap(function() end) w() return pcall(function() return w() end) end end)
	diff("resume dead", function() return function() local co = coroutine.create(function() end) coroutine.resume(co) return coroutine.resume(co) end end)
	diff("resume values", function() return function() local co = coroutine.create(function(a) local b = coroutine.yield(a + 1) return b * 2 end) local r1 = { coroutine.resume(co, 1) } local r2 = { coroutine.resume(co, 5) } return r1[1], r1[2], r2[1], r2[2], coroutine.status(co) end end)
	diff("status / running", function() return function() local co co = coroutine.create(function() return coroutine.status(co), coroutine.isyieldable(), coroutine.running() == co end) return coroutine.resume(co) end end)
	-- stylua: ignore end

	end)

	section("translation", function()
	do
		local kids = workspace:GetChildren()
		check("GetChildren is a plain table", type(kids) == "table" and getmetatable(kids) == nil and not table.isfrozen(kids))
		local allProxies = true
		for _, k in kids do
			if O.P2R[k] == nil then
				allProxies = false
			end
		end
		check("GetChildren elements are proxies", allProxies)
		local c = table.clone(kids)
		check("table.clone keeps proxies", #c == #kids and (c[1] == nil or O.P2R[c[1]] ~= nil))
		table.sort(c, function(a, b)
			return a.Name < b.Name
		end)
		check("table.sort works on results", true)
	end
	do
		local folder = Instance.new("Folder")
		folder.Name = "OLSSA_SelfTest_Folder"
		local part = Instance.new("Part")
		part.Parent = folder
		check("Instance.new returns proxy", O.P2R[folder] ~= nil and typeof(folder) == "Instance")
		check("parenting with proxies", part.Parent == folder)
		local cl = folder:Clone()
		check("Clone returns proxy", O.P2R[cl] ~= nil and cl:FindFirstChildOfClass("Part") ~= nil)
		cl:Destroy()

		local rp = RaycastParams.new()
		local okSet = pcall(function()
			rp.FilterDescendantsInstances = { folder, part }
		end)
		check("RaycastParams accepts proxies", okSet)
		local list = rp.FilterDescendantsInstances
		check("RaycastParams filter reads back as proxies", type(list) == "table" and list[1] == folder)
		local op = OverlapParams.new()
		check("OverlapParams accepts proxies", pcall(function()
			op.FilterDescendantsInstances = { folder }
		end))

		local be = Instance.new("BindableEvent")
		local got
		be.Event:Connect(function(a, t)
			got = { a, t }
		end)
		be:Fire(part, { part })
		realWait()
		check("signal args arrive as proxies", got and got[1] == part and got[2][1] == part)
		be:Destroy()

		local bf = Instance.new("BindableFunction")
		bf.OnInvoke = function(x)
			return typeof(x), x == folder, O.P2R[x] ~= nil
		end
		local a, b2, c2 = bf:Invoke(folder)
		check("callback round trip", a == "Instance" and b2 == true and c2 == true)
		bf:Destroy()
		folder:Destroy()
	end

	end)

	section("http", function()
	do
		local Http = game:GetService("HttpService")
		local hc = O.cfg.httpservice
		check("HttpEnabled spoofed", Http.HttpEnabled == hc.httpenabled)
		local saved = { mock = hc.mock, mw = hc.middlewares, ic = hc.intercept, pt = hc.passthrough }
		hc.passthrough = false -- never touch the network from the self-test
		hc.mock = { ["https://olssa.invalid/a"] = "hello", ["https://olssa.invalid/404"] = { StatusCode = 404 } }
		check("GetAsync mock", Http:GetAsync("https://olssa.invalid/a") == "hello")
		local ok404, e404 = pcall(Http.GetAsync, Http, "https://olssa.invalid/404")
		check("GetAsync non-2xx throws like native", not ok404 and e404 == "HTTP 404 (Not Found)", e404)
		local res = Http:RequestAsync({ Url = "https://olssa.invalid/404", Method = "GET" })
		check("RequestAsync failure shape", res.Success == false and res.StatusCode == 404 and res.StatusMessage == "Not Found")
		hc.middlewares = {
			function(req, nxt)
				if req.Url == "https://olssa.invalid/mw" then
					return { StatusCode = 200, Body = "from-mw:" .. req.Method }
				end
				return nxt(req)
			end,
		}
		check("middleware answers", Http:PostAsync("https://olssa.invalid/mw", "{}") == "from-mw:POST")
		hc.middlewares = {}
		hc.intercept = function(req)
			if req.Url == "https://olssa.invalid/block" then
				return false
			end
			return { Body = "ic" }
		end
		check("intercept answers", Http:GetAsync("https://olssa.invalid/x") == "ic")
		local okB, eB = pcall(Http.GetAsync, Http, "https://olssa.invalid/block")
		check("intercept block errors", not okB and eB == "HttpError: ConnectFail", eB)
		hc.intercept = nil
		local okP, eP = pcall(Http.GetAsync, Http, "https://olssa.invalid/unanswered")
		check("passthrough=false blocks unanswered requests", not okP, eP)
		check("JSON helpers untouched", Http:JSONDecode(Http:JSONEncode({ a = 1 })).a == 1)
		hc.mock, hc.middlewares, hc.intercept, hc.passthrough = saved.mock, saved.mw, saved.ic, saved.pt
	end

	end)

	section("require", function()
	do
		local okSrc = pcall(function()
			local m = Instance.new("ModuleScript")
			m.Source = "return 1"
			m:Destroy()
		end)
		if not okSrc then
			limit("require", "cannot set ModuleScript.Source in this context")
		else
			local holder = Instance.new("Folder")
			holder.Name = "OLSSA_SelfTest_Require"
			local m = Instance.new("ModuleScript")
			m.Source = [[
				local M = { value = 1, ws = workspace, list = {}, arr = { 1, 2, 3 } }
				function M.kind(x) return typeof(x), x == workspace end
				function M.count() return #M.list end
				return M
			]]
			m.Parent = holder
			local M = require(m)
			check("module value", M.value == 1)
			check("module Instances are proxied", M.ws == workspace and O.P2R[M.ws] ~= nil)
			local k, same = M.kind(workspace)
			check("module functions receive real Instances", k == "Instance" and same == true)
			M.list[1] = workspace
			check("writes reach the module through the membrane", M.count() == 1)
			check("membrane reads translate back", M.list[1] == workspace)
			local n = 0
			for _ in pairs(M) do
				n += 1
			end
			check("pairs over membrane", n >= 4)
			check("getmetatable(membrane) is the module's", getmetatable(M) == nil)
			check("require cache identity", require(m) == M)
			check("unpack sees through membranes", select("#", unpack(M.arr)) == 3 and select(3, table.unpack(M.arr)) == 3)
			check("rawlen / # on membranes", rawlen(M.arr) == 3 and #M.arr == 3)

			local rc = O.cfg.require
			local saved = { folder = rc.folder, absorb = rc.absorb }
			local asset = Instance.new("ModuleScript")
			asset.Name = rc.prefix .. "777"
			asset.Source = "return { asset = true, me = script.Name }"
			asset.Parent = holder
			rc.folder = holder
			local A = require(777)
			check("asset id redirected to local copy", A.asset == true and A.me == "MainModule")
			rc.absorb = true
			local X = require(424242)
			local chain = X.Foo.Bar(1)
			check("absorb records unknown requires", tostring(X) == "MockAsset" and chain ~= nil)
			rc.folder, rc.absorb = saved.folder, saved.absorb
			holder:Destroy()
		end
	end

	end)

	section("time", function()
	do
		local c0, t0, r0 = os.clock(), tick(), osclock()
		local waited = task.wait(0.1)
		local c1, t1, r1 = os.clock(), tick(), osclock()
		local dil = O.dilation
		check("task.wait returns guest seconds", waited >= 0.1 - 1e-3, waited)
		check("os.clock advances with dilation", math.abs((c1 - c0) - (r1 - r0) * dil) < 0.05, c1 - c0)
		check("tick coherent with os.clock", math.abs((t1 - t0) - (c1 - c0)) < 0.02)
		check("os.time is an integer", os.time() % 1 == 0)
		check("DateTime.now matches os.time", math.abs(DateTime.now().UnixTimestamp - os.time()) <= 1)
		local w1, w2 = wait(0.05)
		check("legacy wait returns two numbers", type(w1) == "number" and type(w2) == "number")
	end

	end)

	section("throttle", function()
	if O.cfg.throttle.enabled then
		local before = O.forcedYields
		local heartbeats = 0
		local conn = game:GetService("RunService").Heartbeat:Connect(function()
			heartbeats += 1
		end)
		local g0, r0 = os.clock(), osclock()
		local hbDuring
		while osclock() - r0 < 0.6 do
			for _ = 1, 50 do
				local _ = workspace:IsA("Workspace") -- method calls are throttle points
			end
			hbDuring = heartbeats
		end
		local gDelta, rDelta = os.clock() - g0, osclock() - r0
		conn:Disconnect()
		check("heavy loop was force-yielded", O.forcedYields > before, O.forcedYields - before)
		if O.cfg.throttle.stealth then
			check("guest clock excludes forced yields", gDelta < rDelta * O.dilation, sformat("guest %.3f real %.3f", gDelta, rDelta))
		end
		if O.cfg.throttle.lock then
			check("no guest callback ran inside the loop", hbDuring == 0, hbDuring)
		end
		-- throttle pauses inside a guest coroutine stay invisible to resume()
		local co = coroutine.create(function()
			local r = osclock()
			while osclock() - r < 0.3 do
				local _ = workspace:IsA("Workspace")
			end
			return "done"
		end)
		local ok, v = coroutine.resume(co)
		check("resume() sees only the guest's own return", ok == true and v == "done" and coroutine.status(co) == "dead", tostring(v))
	else
		limit("throttle", "disabled in config")
	end

	end)

	section("logging", function()
	do
		local cfgLogs = O.cfg.logs
		local seen = {}
		local savedSink, savedOut = cfgLogs.sink, cfgLogs.output
		cfgLogs.sink = function(entry, text)
			seen[#seen + 1] = text
		end
		cfgLogs.output = false
		O.log(1, "SELFTEST marker")
		cfgLogs.sink, cfgLogs.output = savedSink, savedOut
		check("sink receives tagged lines", seen[1] ~= nil and sfind(seen[1], O.ID, 1, true) ~= nil, seen[1])
		check("thread id in line", seen[1] ~= nil and sfind(seen[1], "[$1", 1, true) ~= nil, seen[1])

		if cfgLogs.stealth then
			local LS = game:GetService("LogService")
			local got = {}
			local c = LS.MessageOut:Connect(function(msg)
				got[#got + 1] = msg
			end)
			O.log(1, "SELFTEST stealth probe")
			print("OLSSA_SELFTEST_VISIBLE")
			realWait(0.1)
			c:Disconnect()
			local leaked, visible = false, false
			for _, m in got do
				if sfind(m, O.ID, 1, true) then
					leaked = true
				end
				if sfind(m, "OLSSA_SELFTEST_VISIBLE", 1, true) then
					visible = true
				end
			end
			check("MessageOut hides OLSSA lines", not leaked)
			check("MessageOut still delivers guest output", visible)
			local hist = LS:GetLogHistory()
			local histLeak = false
			for _, e in hist do
				if sfind(e.message, O.ID, 1, true) then
					histLeak = true
				end
			end
			check("GetLogHistory hides OLSSA lines", not histLeak)
		end
	end

	end)

	section("loadstring", function()
	if REAL_ENV.loadstring and pcall(REAL_ENV.loadstring, "return 1") then
		local f = loadstring("return getfenv(), game")
		local env, g = f()
		check("loadstring chunks get the guest env", env == getfenv() and g == game)
		diff("loadstring syntax error", function()
			return function()
				return loadstring("x =", "=chunk")
			end
		end)
	else
		limit("loadstring", "loadstring is not available here")
	end

	end)

	section("known_limits", function()
	-- Library functions outside the hooked set see proxies as plain
	-- userdata; their type errors say "userdata" instead of "Instance".
	for _, probe in { { "math.abs", math.abs }, { "string.len", string.len }, { "table.insert", table.insert }, { "buffer.len", buffer.len }, { "bit32.band", bit32.band }, { "utf8.len", utf8.len } } do
		local _, e = pcall(probe[2], game)
		if sfind(btostring(e), "got userdata", 1, true) then
			limit(probe[1] .. "(Instance) error text", "says 'userdata' (pure library functions are left unhooked for speed)")
		end
	end

	end)

	section("hardening", function()
	-- OLSSA must never run guest metamethods while auditing: a call counter
	-- in __tostring/__concat/__len/__eq/__index would expose it. Natively
	-- these operations run exactly as many metamethods as under OLSSA.
	diff("no guest metamethods run during audit", function()
		return function()
			local calls = 0
			local mt = {}
			for _, e in { "__tostring", "__concat", "__len", "__eq", "__lt", "__le", "__call", "__iter", "__index", "__newindex" } do
				mt[e] = function()
					calls += 1
					return "x"
				end
			end
			local t = setmetatable({}, mt)
			local u = newproxy(true)
			for k, v in mt do
				getmetatable(u)[k] = v
			end
			for _, key in { t, u } do
				pcall(function() return game[key] end)
				pcall(function() game[key] = 1 end)
				pcall(function() workspace.Name = key end)
				pcall(require, key)
				pcall(getfenv, key)
				pcall(setfenv, key, {})
				pcall(debug.info, key, "s")
				pcall(typeof, key)
				pcall(game.FindFirstChild, game, key)
				pcall(task.spawn, key)
				pcall(coroutine.wrap, key)
				pcall(Instance.new, key)
			end
			return calls
		end
	end)
	diff("string metatable poisoning is not observed", function()
		return function()
			local smt = getmetatable("")
			local lib = smt and smt.__index
			local hits = 0
			if type(lib) == "table" and not table.isfrozen(lib) then
				local saved = {}
				for k, f in lib do
					saved[k] = f
					lib[k] = function(...)
						hits += 1
						return f(...)
					end
				end
				pcall(function()
					local _ = game.OLSSA_NOPE
				end)
				local _ = workspace:FindFirstChild("x")
				for k, f in saved do
					lib[k] = f
				end
			end
			return hits, type(lib) == "table" and table.isfrozen(lib)
		end
	end)
	diff("recursive pcall depth", function()
		return function()
			local function recurse(n)
				local ok, r = pcall(recurse, n + 1)
				if not ok then
					return n
				end
				return r
			end
			return recurse(1)
		end
	end)
	diff("library functions are C functions", function()
		return function()
			local out = {}
			for _, f in { os.time, os.date, task.spawn, task.defer, task.cancel, table.sort, table.unpack, string.format, coroutine.yield, coroutine.status, select, pcall, xpcall, error, rawequal, next, newproxy, loadstring } do
				out[#out + 1] = tostring(debug.info(f, "s")) .. ":" .. tostring(debug.info(f, "n")) .. ":" .. tostring(debug.info(f, "a"))
			end
			return table.concat(out, ",")
		end
	end)
	do
		local cfgLogs = O.cfg.logs
		local saved = { cfgLogs.sink, cfgLogs.output }
		local calls = 0
		cfgLogs.sink = function()
			calls += 1
		end
		cfgLogs.output = false
		local part = Instance.new("Part")
		for _ = 1, 500 do
			local _ = part.Name
			local _ = part.ClassName
		end
		part:Destroy()
		realWait() -- let the frame flush
		cfgLogs.sink, cfgLogs.output = saved[1], saved[2]
		check("log flood is capped per frame", calls <= cfgLogs.frame_cap + 2, calls)
	end
	do
		local part = Instance.new("Part")
		part.Name = "OLSSA_RW_Test"
		check("property write/read round trip", part.Name == "OLSSA_RW_Test")
		local folder = Instance.new("Folder")
		part.Parent = folder
		check("Parent read returns the same proxy", rawequal(part.Parent, folder))
		local p2 = Instance.new("Part", folder)
		check("Instance.new(class, parent)", p2.Parent == folder)
		check("table.unpack(GetChildren())", select("#", table.unpack(folder:GetChildren())) == 2)
		check("service parent chain", game:GetService("Players").Parent == game and game:GetService("Players").Parent.Parent == nil)
		folder:Destroy()
	end
	end)

	section("performance", function()
	do
		local function bench(label, n, fn)
			local t = osclock()
			fn(n)
			local dt = osclock() - t
			bprint(sformat("[OLSSA·TEST] bench %-28s %8.0f ops/s", label, n / dt))
		end
		bench("typeof(proxy)", 100000, function(n)
			for _ = 1, n do
				local _ = typeof(game)
			end
		end)
		bench("proxy property read", 100000, function(n)
			for _ = 1, n do
				local _ = workspace.Name
			end
		end)
		bench("proxy method call", 50000, function(n)
			for _ = 1, n do
				local _ = workspace:IsA("Workspace")
			end
		end)
		local t = table.create(1000, 1)
		bench("pairs over 1000 (x100)", 100, function(n)
			for _ = 1, n do
				for _ in pairs(t) do
				end
			end
		end)
	end

	end)

	-- ════════════════════════════════════════════════════════════════
	local total = results.pass + results.fail
	local summary = sformat(
		"[OLSSA·TEST] %s: %d/%d passed, %d failed, %d limits, %d categories, %.2fs",
		results.fail == 0 and "PASS" or "FAIL",
		results.pass,
		total,
		results.fail,
		results.limit,
		#results.cats,
		osclock() - T0
	)
	if results.fail == 0 then
		bprint(summary)
	else
		bwarn(summary)
		for _, f in results.failures do
			bwarn("  - " .. f)
		end
	end
	O.selftestResults = results
	if results.fail > 0 and O.cfg.selftest and O.cfg.selftest.halt_on_fail then
		error("[OLSSA·TEST] halting: self-test failed", 0)
	end
end
end)()(OLSSA)
end
--================----===OLSSAEND===----================--
