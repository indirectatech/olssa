--!nocheck
-- services/commerce
-- MarketplaceService ownership answers, TeleportService gating and
-- PolicyService overrides. Rules never mutate engine-owned tables, and the
-- real API is called at most once per guest call.
return function(O)
	local B = O.B
	local str = O.str -- never runs guest metamethods
	local type, tostring, pcall = B.type, B.tostring, B.pcall
	local game = B.game
	local log = O.log
	local toHost, toGuest, protect = O.toHost, O.toGuest, O.protect

	local function userIdOf(v)
		v = toHost(v)
		if B.typeof(v) == "Instance" then
			local ok, id = pcall(function()
				return v.UserId
			end)
			return ok and id or nil
		end
		return v
	end

	-- rules: array of { userid = number?, [idKey] = id, [field] = value }
	local function lookup(rules, idKey, id, uid, field)
		for _, r in B.ipairs(rules or {}) do
			if r[idKey] == id and (r.userid == nil or r.userid == uid) then
				return r[field], true
			end
		end
		return nil, false
	end

	-- ── MarketplaceService ──────────────────────────────────────────
	local mc = O.cfg.marketplaceservice
	if mc.spoof then
		local MKT = game:GetService("MarketplaceService")
		local function ownership(method, rules, idKey)
			O.override(MKT, method, "method", function(raw, who, id, ...)
				local uid = userIdOf(who)
				local owns, hit = lookup(rules, idKey, id, uid, "owns")
				if hit then
					log(1, "SPOOF", "MarketplaceService:" .. method .. "(" .. str(uid) .. ", " .. str(id) .. ") ->", str(owns))
					return owns
				end
				local res = protect(raw[method], raw, toHost(who), id, ...)
				log(2, "MarketplaceService:" .. method .. "(" .. str(uid) .. ", " .. str(id) .. ") ->", str(res))
				return res
			end)
		end
		ownership("UserOwnsGamePassAsync", mc.gamepasses, "gamepassid")
		ownership("PlayerOwnsAsset", mc.assets, "assetid")
		ownership("PlayerOwnsAssetAsync", mc.assets, "assetid")

		O.override(MKT, "GetUserSubscriptionStatusAsync", "method", function(raw, who, subId, ...)
			local uid = userIdOf(who)
			local status, hit = lookup(mc.subscriptions, "subscriptionid", subId, uid, "status")
			if hit then
				log(1, "SPOOF", "MarketplaceService:GetUserSubscriptionStatusAsync(" .. str(uid) .. ", " .. str(subId) .. ")")
				if type(status) ~= "table" then
					status = { IsSubscribed = status == true or status == "Active", IsRenewing = status == true or status == "Active" }
				end
				return toGuest(B.table.clone(status))
			end
			return O.mapGuest(protect(raw.GetUserSubscriptionStatusAsync, raw, toHost(who), subId, ...))
		end)
		log(2, "INIT SVC MarketplaceService")
	end

	-- ── TeleportService ─────────────────────────────────────────────
	local tc = O.cfg.teleportservice
	if tc.spoof then
		local TP = game:GetService("TeleportService")
		local methods = {
			"Teleport",
			"TeleportAsync",
			"TeleportToPlaceInstance",
			"TeleportPartyAsync",
			"TeleportToPrivateServer",
			"TeleportToSpawnByName",
			"ReserveServer",
		}
		for _, method in B.ipairs(methods) do
			local okM = pcall(function()
				return TP[method]
			end)
			if okM then
				O.override(TP, method, "method", function(raw, placeId, ...)
					log(1, "TELEPORT", method, str(placeId))
					if tc.block then
						log(1, "TELEPORT blocked", method)
						return nil
					end
					if tc.intercept then
						local ok, allow = pcall(tc.intercept, method, placeId, ...)
						if not ok or not allow then
							log(1, "TELEPORT intercepted", method)
							return nil
						end
					end
					return O.mapGuest(protect(raw[method], raw, placeId, O.mapHost(...)))
				end)
			end
		end
		log(2, "INIT SVC TeleportService")
	end

	-- ── PolicyService ───────────────────────────────────────────────
	local pc = O.cfg.policyservice
	if pc.spoof then
		local POL = game:GetService("PolicyService")
		local DEFAULT = {
			AreAdsAllowed = true,
			ArePaidRandomItemsRestricted = false,
			AllowedExternalLinkReferences = {},
			IsContentSharingAllowed = true,
			IsEligibleToPurchaseSubscription = true,
			IsPaidItemTradingAllowed = true,
			IsSubjectToChinaPolicies = false,
		}
		O.override(POL, "GetPolicyInfoForPlayerAsync", "method", function(raw, player, ...)
			local ok, info = pcall(raw.GetPolicyInfoForPlayerAsync, raw, toHost(player), ...)
			local out = {}
			for k, v in B.pairs((ok and type(info) == "table") and info or DEFAULT) do
				out[k] = v
			end
			for k, v in B.pairs(pc.overrides or {}) do
				out[k] = v
			end
			log(1, "SPOOF", "PolicyService:GetPolicyInfoForPlayerAsync ->", O.describe(out))
			return toGuest(out)
		end)
		log(2, "INIT SVC PolicyService")
	end
end
