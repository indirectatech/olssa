--!nocheck
-- services/http
-- HttpService with mocks, an intercept callback and a middleware chain.
-- Every request (answered or not) is logged; failures keep native shape:
-- GetAsync/PostAsync throw "HTTP <code> (<message>)", RequestAsync returns
-- a response table with Success = false.
return function(O)
	local B = O.B
	local str = O.str -- never runs guest metamethods
	local type, tostring, pcall, error = B.type, B.tostring, B.pcall, B.error
	local game = B.game
	local hc = O.cfg.httpservice
	if not hc.spoof then
		return
	end
	local HTTP = game:GetService("HttpService")
	local log, logs, dump = O.log, O.logs, O.dump
	local toHost, toGuest, protect = O.toHost, O.toGuest, O.protect
	local clone = B.table.clone

	if hc.httpenabled ~= nil then
		O.override(HTTP, "HttpEnabled", "get", function()
			return hc.httpenabled
		end)
	end

	local STATUS = { [200] = "OK", [201] = "Created", [204] = "No Content", [400] = "Bad Request", [401] = "Unauthorized", [403] = "Forbidden", [404] = "Not Found", [500] = "Internal Server Error" }

	local function normalize(res)
		if type(res) == "string" then
			res = { Body = res }
		end
		local code = res.StatusCode or 200
		local success = res.Success
		if success == nil then
			success = code >= 200 and code < 300
		end
		return {
			Success = success,
			StatusCode = code,
			StatusMessage = res.StatusMessage or STATUS[code] or "OK",
			Headers = res.Headers or {},
			Body = res.Body or "",
		}
	end

	local BLOCKED = {}

	-- terminal step: mock -> intercept -> network (native) -> blocked
	local function terminal(req, native)
		local mock = hc.mock and hc.mock[req.Url]
		if mock ~= nil then
			return normalize(mock), "MOCK"
		end
		if hc.intercept then
			local ok, r = pcall(hc.intercept, clone(req))
			if ok and r == false then
				return BLOCKED, "BLOCKED"
			elseif ok and r ~= nil then
				return normalize(r), "INTERCEPT"
			end
		end
		if hc.passthrough == false then
			return BLOCKED, "BLOCKED"
		end
		return native(req), "NET"
	end

	-- Middlewares run in order as mw(request, next) and must return a
	-- response (table or body string), next(request), or false to block.
	local function pipeline(req, native)
		local tag = "MIDDLEWARE"
		local mws = hc.middlewares or {}
		local function step(i, r)
			local mw = mws[i]
			if mw == nil then
				local res, t = terminal(r, native)
				tag = t
				return res
			end
			local res = mw(r, function(nr)
				return step(i + 1, nr or r)
			end)
			if res == false or res == nil then
				tag = "BLOCKED"
				return BLOCKED
			elseif res == BLOCKED or (type(res) == "table" and res.native ~= nil) then
				return res
			end
			return normalize(res)
		end
		local res = step(1, req)
		return res, tag
	end

	local function report(method, req, res, tag, err)
		if err ~= nil then
			log(1, "HTTP", method, str(req.Url), "-> ERROR", str(err))
		elseif res == BLOCKED then
			log(1, "HTTP", method, str(req.Url), "-> [BLOCKED]")
		else
			log(1, "HTTP", method, str(req.Url), "->", str(res.StatusCode), "[" .. tag .. "]")
		end
		if logs(4) then
			log(4, "HTTP_DETAIL", str(req.Url), "\n[request] " .. dump(req), "\n[response] " .. dump(res == BLOCKED and "blocked" or res))
		end
	end

	local function failBlocked()
		error("HttpError: ConnectFail", 0)
	end

	-- RequestAsync(options)
	O.override(HTTP, "RequestAsync", "method", function(raw, options)
		if type(options) ~= "table" then
			return protect(raw.RequestAsync, raw, toHost(options)) -- native argument error
		end
		local req = clone(toHost(options))
		req.Method = req.Method or "GET"
		req.Headers = req.Headers or {}
		local ok, res, tag = pcall(pipeline, req, function(r)
			return raw:RequestAsync(r)
		end)
		if not ok then
			report("REQUEST", req, nil, nil, res)
			return O.rethrow(res)
		end
		report(req.Method, req, res, tag)
		if res == BLOCKED then
			failBlocked()
		end
		return toGuest(res)
	end)

	local function asBody(method, req, nativeCall)
		local ok, res, tag = pcall(pipeline, req, function(r)
			-- the real Get/PostAsync keep their own caching / error shapes
			return { native = nativeCall(r) }
		end)
		if not ok then
			report(method, req, nil, nil, res)
			return O.rethrow(res)
		end
		if res == BLOCKED then
			report(method, req, res, tag)
			failBlocked()
		end
		if res.native ~= nil then
			report(method, req, { StatusCode = 200 }, tag)
			return res.native
		end
		report(method, req, res, tag)
		if not res.Success then
			error("HTTP " .. tostring(res.StatusCode) .. " (" .. tostring(res.StatusMessage) .. ")", 0)
		end
		return res.Body
	end

	O.override(HTTP, "GetAsync", "method", function(raw, url, nocache, headers)
		local req = { Url = url, Method = "GET", Headers = toHost(headers) or {} }
		return asBody("GET", req, function()
			return raw:GetAsync(url, nocache, toHost(headers))
		end)
	end)

	local CONTENT = {
		ApplicationJson = "application/json",
		ApplicationUrlEncoded = "application/x-www-form-urlencoded",
		TextPlain = "text/plain",
		TextXml = "text/xml",
		ApplicationXml = "application/xml",
	}
	O.override(HTTP, "PostAsync", "method", function(raw, url, data, contentType, compress, headers)
		local req = { Url = url, Method = "POST", Body = data, Headers = clone(toHost(headers) or {}) }
		if B.typeof(contentType) == "EnumItem" then
			req.Headers["Content-Type"] = CONTENT[contentType.Name]
		end
		return asBody("POST", req, function()
			return raw:PostAsync(url, data, contentType, compress, toHost(headers))
		end)
	end)

	log(2, "INIT SVC HttpService")
end
