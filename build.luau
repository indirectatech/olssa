--[[
	OLSSA build script (Lune)

	    lune run build             -> dist/olssa.luau, dist/olssa.selftest.luau
	    lune run build -- --check  -> also fail if a bundle does not compile

	The sources under src/ are ordinary Luau files that each return
	`function(O) ... end`. The bundle inlines them, in ORDER, inside one
	`do ... end` block that is pasted at the top of the script to audit.
]]

local fs = require("@lune/fs")
local luau = require("@lune/luau")
local process = require("@lune/process")

local REVISION = "v5.0.0"
local DATE = "2026-12-16"

-- Load order matters: each module may use what the previous ones put on O.
local ORDER = {
	"core/stack",
	"core/threads",
	"core/logger",
	"core/clock",
	"core/scheduler",
	"core/membrane",
	"env/builtins",
	"env/reflection",
	"env/timing",
	"env/libraries",
	"services/identity",
	"services/http",
	"services/commerce",
	"services/logstealth",
	"env/require",
	"env/globals",
	"env/plugins",
	"core/finalize",
}

local BANNER = [==[
--[[

    `/shdmmmmmmmmmd-`ymmmddyo:`       //                sm- /h/                        --
  `yNMMMMMMMMMMMMm-.dMMMMMMMMMN+     `MN  `-:::.`   .-:-hM- -o-  .-::.  .::-.   `.:::` MN--. `-::-.
  yMMMMMMMMMMMMMd.:NMMMMMMMMMMMM+    `MN  yMs+oNh  oNy++mM- +Mo -Mm++:`hmo+yN+ .dmo++- MNoo/ `o+odN:
  yMMMMMMMMMMMMy`+NMMMMMMMMMMMMM+    `MN  yM:  dM. MN   yM- +Mo -Mh   /Mmss    sM+     MN    +h ohMo
  `yNMMMMMMMMMo`sMMMMMMMMMMMMMNo     `MN  yM:  dM. oNy//dM- +Mo -Mh   `dNs++o. -mm+//- dM+/+ mN+/sMo
    `/shddddd/ odddddddddddho:`       ::  .:`  -:   `:///-` .:. `:-     .://:`  `-///. `-//: `-///:.
   ___  _     ____ ____    _
  / _ \| |   / ___/ ___|  / \     (v)
 | | | | |   \___ \___ \ / _ \   //-\\
 | |_| | |___ ___) |__) / ___ \  (\_/)
  \___/|_____|____/____/_/   \_\ _v v_  %s

  Obfuscated Luau Script Security Auditor
  by ( / ) Indirecta

  (i) Licensed under the GNU General Public License v3.0
      <https://www.gnu.org/licenses/gpl-3.0.html>

  Built from https://github.com/indirectatech/olssa (src/) on %s.
  Edit OLSSA_CONFIG below; see README.md for every option.
]]
]==]

local function read(path: string): string
	local text = fs.readFile(path)
	text = string.gsub(text, "\r\n", "\n")
	if string.sub(text, -1) ~= "\n" then
		text ..= "\n"
	end
	return text
end

local function body(path: string): string
	-- drop a leading --!directive line; it is only meaningful at file top
	local text = read(path)
	return (string.gsub(text, "^%-%-!%w+\n", ""))
end

local function bundle(withSelftest: boolean): string
	local out = {}
	local function emit(s: string)
		table.insert(out, s)
	end

	emit("--!nocheck\n")
	emit(string.format(BANNER, REVISION, DATE))
	emit("\n-- ⚠️  Paste at the VERY TOP of the target script, before any other code. ⚠️\n")
	emit("--================----==OLSSABEGIN==----================--\n")
	emit("do\n")
	emit("local OLSSA_CONFIG = (function()\n")
	emit(body("src/config.luau"))
	emit("end)()\n\n")

	emit("local function OLSSA_BOOT(userConfig)\n")
	emit("local M = {}\n")
	emit('M["core/defaults"] = function()\n')
	emit(body("src/config.luau"))
	emit("end\n")
	emit('M["core/snapshot"] = (function()\n')
	emit(body("src/core/snapshot.luau"))
	emit("end)()\n")
	for _, name in ORDER do
		emit(string.format("M[%q] = (function()\n", name))
		emit(body("src/" .. name .. ".luau"))
		emit("end)()\n")
	end
	emit(string.format('local O = { REVISION = %q, DATE = %q }\n', REVISION, DATE))
	emit('M["core/snapshot"](O, userConfig, M["core/defaults"])\n')
	emit("for _, name in ipairs({\n")
	for _, name in ORDER do
		emit(string.format("\t%q,\n", name))
	end
	emit("}) do\n\tM[name](O)\nend\n")
	emit("return O\n")
	emit("end\n\n")

	-- Everything up to and including this line is the hypervisor.
	emit("local OLSSA = OLSSA_BOOT(OLSSA_CONFIG); setfenv(1, OLSSA.fenv); OLSSA.start()\n")
	if withSelftest then
		emit("-- ── self-test (runs as guest code, with access to OLSSA internals) ──\n")
		emit(";(function()\n")
		emit(body("tests/selftest.luau"))
		emit("end)()(OLSSA)\n")
	end
	emit("end\n")
	emit("--================----===OLSSAEND===----================--\n")
	return table.concat(out)
end

local check = table.find(process.args, "--check") ~= nil

if not fs.isDir("dist") then
	fs.writeDir("dist")
end

local targets = {
	{ path = "dist/olssa.luau", selftest = false },
	{ path = "dist/olssa.selftest.luau", selftest = true },
}

local failed = false
for _, t in targets do
	local source = bundle(t.selftest)
	local ok, err = pcall(luau.compile, source)
	if not ok then
		failed = true
		print(string.format("[build] %s does not compile:\n%s", t.path, tostring(err)))
	end
	fs.writeFile(t.path, source)
	local _, lines = string.gsub(source, "\n", "")
	print(string.format("[build] wrote %s (%d lines, %.1f KB)%s", t.path, lines, #source / 1024, ok and "" or " [COMPILE ERROR]"))
end

if failed and check then
	process.exit(1)
end
