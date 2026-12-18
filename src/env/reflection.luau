--!nocheck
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
