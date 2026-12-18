--!nocheck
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
