--!nocheck
-- env/plugins
-- User extensions.
--   plugins.services = { [ClassName] = { Member = value | function(self, ...) } }
--     functions become methods (self is the guest-facing service), other
--     values are returned as property reads.
--   plugins.hooks.on_init(api)  runs once the environment is built.
--   plugins.hooks.on_require(target, result) -> result?  (env/require)
return function(O)
	local B = O.B
	local type, pcall, tostring = B.type, B.pcall, B.tostring
	local game = B.game
	local pc = O.cfg.plugins or {}

	for className, members in B.pairs(pc.services or {}) do
		local ok, svc = pcall(game.GetService, game, className)
		if ok and svc then
			for member, v in B.pairs(members) do
				if type(v) == "function" then
					O.override(svc, member, "method", function(raw, ...)
						return v(O.wrap(raw), ...)
					end)
				else
					O.override(svc, member, "value", O.toGuest(v))
				end
			end
			O.log(2, "INIT PLUGIN SVC", tostring(className))
		else
			O.log(1, "PLUGIN SVC not found", tostring(className))
		end
	end

	local hooks = pc.hooks or {}
	if hooks.on_init then
		local api = {
			config = O.cfg,
			fenv = O.fenv,
			wrap = O.wrap, -- real Instance -> guest proxy
			unwrap = O.toHost, -- guest value -> real value
			toGuest = O.toGuest,
			toHost = O.toHost,
			override = O.override, -- (realInstance, member, "get"|"method"|"value"|"set", impl)
			hook = function(name, fn)
				B.rawset(O.G, name, O.mask(fn, name))
			end,
			mask = O.mask,
			log = O.log,
			describe = O.describe,
		}
		local ok, err = pcall(hooks.on_init, api)
		if not ok then
			O.log(1, "PLUGIN on_init failed:", O.str(err))
		end
	end
end
