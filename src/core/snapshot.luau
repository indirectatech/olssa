--!nocheck
-- core/snapshot
-- Captures every builtin OLSSA uses before any guest code can run, and
-- resolves the configuration (user table deep-merged over the defaults).
-- Rule for every other module: never read a global at runtime, only `O.B`.
return function(O, userConfig, defaultsFactory)
	local B = {}
	O.B = B

	B.assert, B.error = assert, error
	B.getfenv, B.setfenv = getfenv, setfenv
	B.getmetatable, B.setmetatable = getmetatable, setmetatable
	B.ipairs, B.pairs, B.next = ipairs, pairs, next
	B.pcall, B.xpcall = pcall, xpcall
	B.print, B.warn = print, warn
	B.rawequal, B.rawget, B.rawset, B.rawlen = rawequal, rawget, rawset, rawlen
	B.select, B.unpack = select, unpack or table.unpack
	B.tonumber, B.tostring = tonumber, tostring
	B.type, B.typeof = type, typeof
	B.newproxy, B.loadstring, B.require = newproxy, loadstring, require
	B.gcinfo = gcinfo

	B.tick, B.time, B.elapsedTime = tick, time, elapsedTime
	B.wait, B.delay, B.spawn = wait, delay, spawn

	B.game, B.workspace, B.script = game, workspace, script
	B.Instance, B.DateTime = Instance, DateTime
	B.RaycastParams, B.OverlapParams = RaycastParams, OverlapParams

	B.string, B.table, B.math, B.os = string, table, math, os
	B.task, B.coroutine, B.debug = task, coroutine, debug
	B.buffer, B.bit32, B.utf8 = buffer, bit32, utf8

	-- The real environment of the host chunk (the script's own env).
	O.renv = getfenv(0)

	-- ── configuration ───────────────────────────────────────────────
	local function merge(dst, src)
		for k, v in pairs(src) do
			if type(v) == "table" and type(dst[k]) == "table" and getmetatable(v) == nil and #v == 0 and next(v) ~= nil then
				merge(dst[k], v)
			else
				dst[k] = v
			end
		end
		return dst
	end
	local cfg = defaultsFactory()
	if type(userConfig) == "table" then
		merge(cfg, userConfig)
	end
	cfg.meta = cfg.meta or {}
	cfg.meta.revision = O.REVISION
	cfg.meta.date = O.DATE
	O.cfg = cfg
end
