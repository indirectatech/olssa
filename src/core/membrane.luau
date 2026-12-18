--!nocheck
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
