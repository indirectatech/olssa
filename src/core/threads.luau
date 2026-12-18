--!nocheck
-- core/threads
-- Thread ancestry ids for log lines: the script thread is $1, a thread it
-- spawns is $1.1, that thread's second child $1.1.2, and so on. Threads
-- the engine starts on its own (connections of unknown origin) get a new
-- root ($2, $3...).
return function(O)
	local B = O.B
	local setmetatable, tostring = B.setmetatable, B.tostring
	local running = B.coroutine.running

	local IDS = setmetatable({}, { __mode = "k" })
	local KIDS = setmetatable({}, { __mode = "k" })
	local PARENT = setmetatable({}, { __mode = "k" })
	local roots = 0

	local function id(co)
		co = co or running()
		local s = IDS[co]
		if s then
			return s
		end
		local p = PARENT[co]
		if p ~= nil and p ~= co then
			local k = (KIDS[p] or 0) + 1
			KIDS[p] = k
			s = id(p) .. "." .. tostring(k)
		else
			roots += 1
			s = "$" .. tostring(roots)
		end
		IDS[co] = s
		return s
	end

	O.threadId = id
	function O.adopt(child, parent)
		if child ~= nil and child ~= parent and IDS[child] == nil then
			PARENT[child] = parent
		end
	end

	id(running()) -- the host script thread is $1
end
