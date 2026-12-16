--!nocheck
-- env/globals
-- Assembles the guest environment.
--
--   fenv (raw entries mirror the script env: script, _G, shared)
--     └─ __index -> G (hooked globals, library clones, game/workspace)
--          └─ __index -> the real script environment
--
-- Lookups stay table-to-table (no Lua __index functions), so global access
-- costs the same as in any setfenv'd script. The metatable is locked like
-- a real script environment's.
return function(O)
	local B = O.B
	local type, pairs, next, rawset = B.type, B.pairs, B.next, B.rawset
	local setmetatable = B.setmetatable
	local clone, freeze, isfrozen = B.table.clone, B.table.freeze, B.table.isfrozen
	local renv = O.renv
	local G = O.G
	local wrap, toGuest = O.wrap, O.toGuest
	local log, logs, describe = O.log, O.logs, O.describe
	local audit = O.cfg.audit

	-- ── library clones ──────────────────────────────────────────────
	for lib, members in pairs(O.LIBS) do
		local orig = B[lib] or renv[lib]
		if type(orig) == "table" then
			local c = clone(orig)
			for k, v in pairs(members) do
				c[k] = v
			end
			if isfrozen(orig) then
				freeze(c)
			end
			G[lib] = c
		end
	end

	-- ── core objects ────────────────────────────────────────────────
	G.game = wrap(B.game)
	G.Game = G.game
	G.workspace = wrap(B.workspace)
	G.Workspace = G.workspace

	-- ── the environment table ───────────────────────────────────────
	local fenv = {}
	O.fenv = fenv

	local function auditedTable(label)
		local t = {}
		if audit.globals then
			setmetatable(t, {
				__newindex = function(self, k, v)
					if logs(2) then
						log(2, "SET_GLOBAL", label .. "." .. O.str(k), "=", describe(v))
					end
					rawset(self, k, v)
				end,
			})
			O.HIDDEN_MT[t] = true
		end
		return t
	end

	local isolate = O.cfg.environment.isolate_globals
	for k, v in next, renv do
		if k == "_G" or k == "shared" then
			-- isolated: a private audited table; otherwise the live table
			-- through a membrane (values still cross translated)
			fenv[k] = isolate and auditedTable(k) or O.toShared(v)
		else
			fenv[k] = toGuest(v)
		end
	end
	if isolate then
		-- hosts that expose _G/shared through __index get them the same way
		for _, k in B.ipairs({ "_G", "shared" }) do
			if B.rawget(fenv, k) == nil then
				G[k] = auditedTable(k)
			end
		end
		O.G_TABLE = B.rawget(fenv, "_G") or G._G
		O.SHARED_TABLE = B.rawget(fenv, "shared") or G.shared
	end

	local meta = { __index = G, __metatable = "The metatable is locked" }
	if audit.globals then
		meta.__newindex = function(self, k, v)
			if logs(3) then
				log(3, "SET_GLOBAL", O.str(k), "=", describe(v))
			end
			rawset(self, k, v)
		end
	end
	setmetatable(fenv, meta)
	setmetatable(G, { __index = renv })
end
