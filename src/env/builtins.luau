--!nocheck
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
