--!nocheck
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
