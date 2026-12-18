--!nocheck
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
