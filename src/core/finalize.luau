--!nocheck
-- core/finalize
-- O.start() runs on the last line of the OLSSA block, right after the host
-- chunk's environment was swapped for the guest one. That line becomes the
-- boundary: every frame of this chunk at or above it is the hypervisor.
return function(O)
	local B = O.B
	local info = B.debug.info
	local tostring = B.tostring

	function O.start()
		O.seal(info(2, "l"))
		O.ready = true
		local host = B.script and O.fullName(B.script) or "headless"
		O.log(
			1,
			"INIT OLSSA_READY " .. O.cfg.meta.revision,
			"[" .. host .. "]",
			"dilation=" .. tostring(O.dilation),
			"stack=" .. tostring(O.cfg.stack.mode),
			"throttle=" .. tostring(O.cfg.throttle.enabled)
		)
		local comment = O.cfg.meta.comment
		if comment and comment ~= "" then
			O.log(1, "INIT METADATA", comment)
		end
	end
end
