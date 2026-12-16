--!nocheck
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
