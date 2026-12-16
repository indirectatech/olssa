--!nocheck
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
