--!nocheck
-- services/identity
-- What the guest learns about where it runs: place/universe/creator ids,
-- RunService context, and the LocalPlayer's identity.
return function(O)
	local B = O.B
	local tostring, pcall = B.tostring, B.pcall
	local game = B.game
	local log = O.log

	local function spoofed(label, value, original)
		log(1, "SPOOF", label, "->", tostring(value), "(original: " .. tostring(original) .. ")")
		return value
	end

	local function real(inst, member)
		local ok, v = pcall(function()
			return inst[member]
		end)
		return ok and v or nil
	end

	-- ── DataModel identity ──────────────────────────────────────────
	local g = O.cfg.game
	if g.place and g.place.spoof then
		local orig = real(game, "PlaceId")
		O.override(game, "PlaceId", "get", function()
			return spoofed("game.PlaceId", g.place.id, orig)
		end)
	end
	if g.universe and g.universe.spoof then
		local orig = real(game, "GameId")
		O.override(game, "GameId", "get", function()
			return spoofed("game.GameId", g.universe.id, orig)
		end)
	end
	if g.creator and g.creator.spoof then
		local origId, origType = real(game, "CreatorId"), real(game, "CreatorType")
		local enumType = B.pcall(function()
			return Enum.CreatorType[g.creator.type]
		end) and Enum.CreatorType[g.creator.type] or Enum.CreatorType.User
		O.override(game, "CreatorId", "get", function()
			return spoofed("game.CreatorId", g.creator.id, origId)
		end)
		O.override(game, "CreatorType", "get", function()
			return spoofed("game.CreatorType", enumType, origType)
		end)
	end

	-- ── RunService ──────────────────────────────────────────────────
	local RS = game:GetService("RunService")
	for _, name in B.ipairs({ "Heartbeat", "Stepped", "RenderStepped", "PreSimulation", "PostSimulation", "PreRender", "PreAnimation" }) do
		local ok, sig = pcall(function()
			return RS[name]
		end)
		if ok and sig then
			O.registerStep(sig)
		end
	end

	local rs = O.cfg.runservice
	if rs.spoof then
		local map = {
			IsStudio = rs.isstudio,
			IsClient = rs.isclient,
			IsServer = rs.isserver,
			IsEdit = rs.isedit,
			IsRunMode = rs.isrunmode,
		}
		for method, value in B.pairs(map) do
			if value ~= nil then
				local orig = nil
				pcall(function()
					orig = RS[method](RS)
				end)
				O.override(RS, method, "method", function()
					return spoofed("RunService:" .. method .. "()", value, orig)
				end)
			end
		end
		log(2, "INIT SVC RunService")
	end

	-- ── Players.LocalPlayer (clients only) ──────────────────────────
	local pc = O.cfg.players
	if pc.spoof then
		local lp = real(game:GetService("Players"), "LocalPlayer")
		if lp then
			local l = pc.localplayer
			local fields = { Name = l.name, DisplayName = l.displayname, UserId = l.userid }
			for member, value in B.pairs(fields) do
				if value ~= nil then
					local orig = real(lp, member)
					O.override(lp, member, "get", function()
						return spoofed("LocalPlayer." .. member, value, orig)
					end)
				end
			end
			log(2, "INIT SVC Players.LocalPlayer")
		end
	end
end
