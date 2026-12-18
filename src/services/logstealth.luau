--!nocheck
-- services/logstealth
-- Keeps OLSSA invisible to guests that read the output: LogService
-- (MessageOut, GetLogHistory) and ScriptContext.Error drop OLSSA's own
-- lines (tagged with the session id) and have hypervisor frames removed
-- from messages and stack traces.
return function(O)
	local B = O.B
	if not O.cfg.logs.stealth then
		return
	end
	local type, pcall = B.type, B.pcall
	local sfind = B.string.find
	local game = B.game
	local ID = O.ID
	local cleanTrace = O.cleanTrace

	local function tagged(s)
		return type(s) == "string" and sfind(s, ID, 1, true) ~= nil
	end

	-- ── LogService ──────────────────────────────────────────────────
	local okLS, LS = pcall(game.GetService, game, "LogService")
	if okLS and LS then
		O.registerFilter(LS.MessageOut, function(message, messageType, ...)
			if tagged(message) then
				return false
			end
			return true, cleanTrace(message), messageType, ...
		end)
		O.override(LS, "GetLogHistory", "method", function(raw)
			local hist = raw:GetLogHistory()
			local out, n = {}, 0
			for _, entry in B.ipairs(hist) do
				if not tagged(entry.message) then
					n += 1
					local copy = B.table.clone(entry)
					copy.message = cleanTrace(copy.message)
					out[n] = copy
				end
			end
			return out
		end)
	end

	-- ── ScriptContext.Error ─────────────────────────────────────────
	local okSC, SC = pcall(game.GetService, game, "ScriptContext")
	if okSC and SC then
		O.registerFilter(SC.Error, function(message, trace, script, ...)
			if tagged(message) or tagged(trace) then
				return false
			end
			return true, cleanTrace(message), cleanTrace(trace), script, ...
		end)
	end
end
