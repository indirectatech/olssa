--!nocheck
-- core/clock
-- One master guest clock. Every time source the guest can read is
-- "real value at boot + guest-elapsed", where guest-elapsed advances
-- `dilation` seconds per real second and stands still while the guest is
-- force-yielded by the throttle (when throttle.stealth is on).
return function(O)
	local B = O.B
	local osclock = B.os.clock
	local tcfg = O.cfg.time
	local dil = (tcfg.hook and B.type(tcfg.dilation) == "number" and tcfg.dilation > 0) and tcfg.dilation or 1
	O.dilation = dil

	local t0 = osclock()
	local frozenTotal = 0
	local freezeDepth = 0
	local freezeStart = 0

	local function elapsed()
		local now = freezeDepth > 0 and freezeStart or osclock()
		return (now - t0 - frozenTotal) * dil
	end
	O.elapsed = elapsed

	function O.freeze()
		if freezeDepth == 0 then
			freezeStart = osclock()
		end
		freezeDepth += 1
	end
	function O.thaw()
		if freezeDepth > 0 then
			freezeDepth -= 1
			if freezeDepth == 0 then
				frozenTotal += osclock() - freezeStart
			end
		end
	end

	-- Build a guest view of a real clock function: base + guest-elapsed.
	function O.clockFrom(realFn)
		local base = realFn() - elapsed()
		return function()
			return base + elapsed()
		end
	end

	-- Real seconds to wait so that `guestSeconds` pass on the guest clock.
	function O.toReal(guestSeconds)
		return guestSeconds / dil
	end
end
