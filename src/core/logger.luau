--!nocheck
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
