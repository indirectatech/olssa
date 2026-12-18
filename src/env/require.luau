--!nocheck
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
