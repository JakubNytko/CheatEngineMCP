-- ============================================================================
-- CHEATENGINE MCP BRIDGE v12.0.0
-- ============================================================================

-- CRITICAL: Stop any previously loaded bridge instance BEFORE allocating a new
-- local serverState or redefining StopMCPBridge. Without this, reloading the
-- script via dofile() leaves the prior PipeWorker thread, named pipe, hardware
-- breakpoints, DBVM watches, scans, and kernel MDLs orphaned.
do
    local stop = _G.__CE_MCP_BRIDGE_STOP or StopMCPBridge
    if type(stop) == "function" then
        local ok, ready = pcall(stop)
        if not ok or ready == false then
            error("Previous bridge cleanup incomplete. Retry after drain or restart CE.")
        end
    end
end

local PIPE_NAME = "CE_MCP_Bridge_v99"
local VERSION = "12.0.0"

-- Global State
local ops = {}
local serverState = {
    jobs = {},
    failedScans = {},
    running = false,
    generation = 0,
    timer = nil,
    pipe = nil,
    connected = false,
    scan_memscan = nil,
    scan_foundlist = nil,
    scan_is_unknown_first = false,   -- last scan_all was an "unknown initial value" first scan
    breakpoints = {},
    breakpoint_hits = {},
    breakpoint_dropped = {},
    hw_bp_slots = {},      -- Hardware breakpoint slots (max 4)
    active_watches = {},   -- DBVM watch IDs for hypervisor-level tracing
    mapped_memory_mdl = {}, -- Kernel MDL handles from map_memory (cleaned on stop/reload)
    lua_threads = {},      -- Lua threads spawned via cmd_create_thread (cleaned on stop/reload)
}

-- Security policy (can be overridden before loading via global CE_MCP_SECURITY table or env vars)
-- Profiles (CE_MCP_PROFILE):
--   readonly : inspection/scanning/disassembly/debugging only (no writes, injection, Lua, FS write, or shell)
--   analyze  : [DEFAULT] readonly + target memory writes, table/struct editing, non-Lua AutoAssembler;
--              host-escaping operations (shell, create_process, Lua exec, code injection, FS write) are opt-in
--   full     : enables all capabilities (use only with fully trusted clients/prompts)
local function _envBool(name, defaultVal)
    local v = os and os.getenv and os.getenv(name)
    if v == nil or v == "" then return defaultVal end
    v = tostring(v):match("^%s*(.-)%s*$"):lower()
    if v == "1" or v == "true" or v == "yes" then return true end
    if v == "0" or v == "false" or v == "no" then return false end
    return defaultVal
end

local function _secFlag(overrideVal, envName, defaultVal)
    if overrideVal ~= nil then
        return overrideVal == true
    end
    return _envBool(envName, defaultVal)
end

local _secOverride = type(CE_MCP_SECURITY) == "table" and CE_MCP_SECURITY or {}
local _rawProfile = _secOverride.profile
if _rawProfile == nil and os and os.getenv then
    _rawProfile = os.getenv("CE_MCP_PROFILE")
end
local _profile = tostring(_rawProfile or "analyze"):lower()
if _profile ~= "readonly" and _profile ~= "analyze" and _profile ~= "full" then
    _profile = "analyze"
end

local _profileDefaults = {
    readonly = { allow_memory_write = false, allow_shell = false, allow_lua_exec = false, allow_injection = false, allow_fs_write = false, allow_table_modify = false, allow_gui_input = false, allow_kernel = false },
    analyze  = { allow_memory_write = true,  allow_shell = false, allow_lua_exec = false, allow_injection = false, allow_fs_write = false, allow_table_modify = true,  allow_gui_input = false, allow_kernel = false },
    full     = { allow_memory_write = true,  allow_shell = true,  allow_lua_exec = true,  allow_injection = true,  allow_fs_write = true,  allow_table_modify = true,  allow_gui_input = true,  allow_kernel = true  },
}
local _pd = _profileDefaults[_profile]

local BRIDGE_SECURITY = {
    profile            = _profile,
    allow_memory_write = _secFlag(_secOverride.allow_memory_write, "CE_MCP_ALLOW_MEMORY_WRITE", _pd.allow_memory_write),
    allow_shell        = _secFlag(_secOverride.allow_shell,        "CE_MCP_ALLOW_SHELL",        _pd.allow_shell),
    allow_lua_exec     = _secFlag(_secOverride.allow_lua_exec,     "CE_MCP_ALLOW_LUA_EXEC",     _pd.allow_lua_exec),
    allow_injection    = _secFlag(_secOverride.allow_injection,    "CE_MCP_ALLOW_INJECTION",    _pd.allow_injection),
    allow_fs_write     = _secFlag(_secOverride.allow_fs_write,     "CE_MCP_ALLOW_FS_WRITE",     _pd.allow_fs_write),
    allow_table_modify = _secFlag(_secOverride.allow_table_modify, "CE_MCP_ALLOW_TABLE_MODIFY", _pd.allow_table_modify),
    allow_gui_input    = _secFlag(_secOverride.allow_gui_input,    "CE_MCP_ALLOW_GUI_INPUT",    _pd.allow_gui_input),
    allow_kernel       = _secFlag(_secOverride.allow_kernel,       "CE_MCP_ALLOW_KERNEL",       _pd.allow_kernel),
}

local function _checkSecurity(flagName, envName, featureName)
    if not BRIDGE_SECURITY[flagName] then
        return {
            success = false,
            error = featureName .. " disabled in CE Lua bridge (profile=" .. BRIDGE_SECURITY.profile
                .. "). Set " .. envName .. "=1 (or CE_MCP_PROFILE=full) in Cheat Engine's environment, "
                .. "or set CE_MCP_SECURITY = { " .. flagName .. " = true } before loading ce_mcp_bridge.lua.",
            error_code = "PERMISSION_DENIED"
        }
    end
    return nil
end

local function _checkEmbeddedLuaSecurity(script)
    local lowerScript = tostring(script or ""):lower()
    if not BRIDGE_SECURITY.allow_lua_exec and (lowerScript:find("{%s*%$lua") or lowerScript:find("luacall%s*%(")) then
        return _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "AutoAssembler {$lua}/LuaCall execution")
    end
    if not BRIDGE_SECURITY.allow_injection and (
        lowerScript:find("{%s*%$ccode")
        or lowerScript:find("{%s*%$c%f[^%w_]")
        or lowerScript:find("loadlibrary%s*%(")
        or lowerScript:find("createthread%s*%(")
        or lowerScript:find("createthreadandwait%s*%(")
        or lowerScript:find("loadbinary%s*%(")
    ) then
        return _checkSecurity("allow_injection", "CE_MCP_ALLOW_INJECTION", "AutoAssembler {$c}/{$ccode}/LoadLibrary/CreateThread/LoadBinary execution")
    end
    return nil
end

local toHex

local function makeRestrictedLuaEnv()
    -- Strict allowlist sandbox when allow_lua_exec=true and allow_shell=false.
    -- No _G __index fallback, local-only writes (no _G __newindex), no io,
    -- no AutoAssembler/compiler/injection/VCL stream/UI escapes.
    -- Shallow-copy stdlib tables so sandboxed code cannot mutate CE's globals.
    local function shallowCopy(src)
        if type(src) ~= "table" then return nil end
        local dst = {}
        for k, v in pairs(src) do dst[k] = v end
        return dst
    end
    local safeOs = {}
    if type(os) == "table" then
        safeOs.clock    = os.clock
        safeOs.date     = os.date
        safeOs.difftime = os.difftime
        safeOs.time     = os.time
    end
    local env = {
        -- Safe Lua standard library (shallow-copied to prevent global stdlib mutation)
        assert   = assert,
        error    = error,
        ipairs   = ipairs,
        next     = next,
        pairs    = pairs,
        pcall    = pcall,
        select   = select,
        tonumber = tonumber,
        tostring = tostring,
        type     = type,
        xpcall   = xpcall,
        math     = shallowCopy(math),
        string   = shallowCopy(string),
        table    = shallowCopy(table),
        utf8     = shallowCopy(utf8),
        bit32    = shallowCopy(bit32),
        os       = safeOs,
        -- Safe read-only CE helpers
        readBytes          = readBytes,
        readInteger        = readInteger,
        readQword          = readQword,
        readFloat          = readFloat,
        readDouble         = readDouble,
        readString         = readString,
        readPointer        = readPointer,
        getAddress         = getAddress,
        getAddressSafe     = getAddressSafe,
        getNameFromAddress = getNameFromAddress,
        targetIs64Bit      = targetIs64Bit,
        getOpenedProcessID = getOpenedProcessID,
        toHex              = toHex,
    }
    env._G = env
    return env
end

-- ============================================================================
-- UTILITY FUNCTIONS
-- ============================================================================

toHex = function(num)
    if type(num) ~= "number" then return "nil" end
    if num ~= num or num == math.huge or num == -math.huge then return "nil" end
    if math.type and math.type(num) ~= "integer" then
        if math.floor(num) == num and num >= -9007199254740992 and num <= 9007199254740992 then
            num = math.floor(num)
        else
            return "nil"
        end
    end
    if num >= 0 and num <= 0xFFFFFFFF then
        return string.format("0x%08X", num)
    else
        return string.format("0x%X", num)
    end
end

local function toHexLow32(num)
    if type(num) ~= "number" then return nil end
    return toHex(num & 0xFFFFFFFF)
end

local function _checkWriteResult(ok, res, addr, requireTrue)
    if not ok then
        return { success = false, error = "Write failed: " .. tostring(res), address = toHex(addr), error_code = "INTERNAL_ERROR" }
    end
    if res == false then
        return { success = false, error = "Write failed (memory may be read-only or unmapped)", address = toHex(addr), error_code = "CE_API_ERROR" }
    end
    if requireTrue and res ~= true then
        return { success = false, error = "Write failed (memory may be read-only or unmapped)", address = toHex(addr), error_code = "CE_API_ERROR" }
    end
    return nil
end

-- Parse a hex string ("0x1234" or "1A2B"), decimal string ("16"), or number into a Lua number.
-- Necessary because Lua 5.3's tonumber("0x1234", 16) returns nil when a 0x prefix is present.
local function parseHexOrInt(val)
    if type(val) == "number" then return val end
    if type(val) ~= "string" then return nil end
    local hex = val:match("^%s*0[xX](%x+)%s*$")
    if hex then return tonumber(hex, 16) end
    local bareHex = val:match("^%s*(%x+)%s*$")
    if bareHex and bareHex:find("[a-fA-F]") then return tonumber(bareHex, 16) end
    return tonumber(val)
end

local function log(msg)
    print("[MCP v" .. VERSION .. "] " .. msg)
end

-- Universal 32/64-bit architecture helper
-- Returns pointer size, whether target is 64-bit, and current stack/instruction pointers
local function getArchInfo()
    local is64 = targetIs64Bit()
    local ptrSize = is64 and 8 or 4
    local stackPtr = is64 and (RSP or ESP) or ESP
    local instPtr = is64 and (RIP or EIP) or EIP
    return {
        is64bit = is64,
        ptrSize = ptrSize,
        stackPtr = stackPtr,
        instPtr = instPtr
    }
end

-- Universal register capture - works for both 32-bit and 64-bit targets
local function captureRegisters()
    local is64 = targetIs64Bit()
    if is64 then
        return {
            RAX = RAX and toHex(RAX) or nil,
            RBX = RBX and toHex(RBX) or nil,
            RCX = RCX and toHex(RCX) or nil,
            RDX = RDX and toHex(RDX) or nil,
            RSI = RSI and toHex(RSI) or nil,
            RDI = RDI and toHex(RDI) or nil,
            RBP = RBP and toHex(RBP) or nil,
            RSP = RSP and toHex(RSP) or nil,
            RIP = RIP and toHex(RIP) or nil,
            R8 = R8 and toHex(R8) or nil,
            R9 = R9 and toHex(R9) or nil,
            R10 = R10 and toHex(R10) or nil,
            R11 = R11 and toHex(R11) or nil,
            R12 = R12 and toHex(R12) or nil,
            R13 = R13 and toHex(R13) or nil,
            R14 = R14 and toHex(R14) or nil,
            R15 = R15 and toHex(R15) or nil,
            EFLAGS = EFLAGS and toHex(EFLAGS) or nil,
            arch = "x64"
        }
    else
        return {
            EAX = EAX and toHex(EAX) or nil,
            EBX = EBX and toHex(EBX) or nil,
            ECX = ECX and toHex(ECX) or nil,
            EDX = EDX and toHex(EDX) or nil,
            ESI = ESI and toHex(ESI) or nil,
            EDI = EDI and toHex(EDI) or nil,
            EBP = EBP and toHex(EBP) or nil,
            ESP = ESP and toHex(ESP) or nil,
            EIP = EIP and toHex(EIP) or nil,
            EFLAGS = EFLAGS and toHex(EFLAGS) or nil,
            arch = "x86"
        }
    end
end

-- Universal stack capture - reads stack with correct pointer size (1-based JSON array)
local function captureStack(depth)
    local arch = getArchInfo()
    local stack = {}
    local stackPtr = arch.stackPtr
    if not stackPtr then return stack end
    
    for i = 0, depth - 1 do
        local val
        if arch.is64bit then
            val = readQword(stackPtr + i * arch.ptrSize)
        else
            val = readInteger(stackPtr + i * arch.ptrSize)
        end
        if val then stack[#stack + 1] = toHex(val) end
    end
    return stack
end

-- Pagination helper: parse offset/limit params and slice a table.
-- Returns: limit, offset, page_table, total
-- Usage: local limit, offset, page, total = paginate(params, allItems, 100)
local function paginate(params, items, defaultLimit)
    local limit = math.max(1, math.min(params.limit or params.max or defaultLimit or 100, 10000))
    local offset = math.max(0, params.offset or 0)
    local total = #items
    local page = {}
    for i = offset + 1, math.min(offset + limit, total) do
        page[#page + 1] = items[i]
    end
    return limit, offset, page, total
end

-- Map a human-readable scan_option to a CE scan constant.
-- Returns nil for unrecognized options so callers can report INVALID_PARAMS instead of silently falling back to an exact scan.
-- Global (not local) so handlers defined earlier in the chunk can call it and so it doesn't consume one of Lua's 200 local slots.
function resolveScanOption(opt)
    local o = tostring(opt or "exact"):lower()
    if o == "exact"             then return soExactValue
    elseif o == "unknown"       then return soUnknownValue
    elseif o == "between"       then return soValueBetween
    elseif o == "bigger"        then return soBiggerThan
    elseif o == "smaller"       then return soSmallerThan
    elseif o == "increased"     then return soIncreasedValue
    elseif o == "increased_by"  then return soIncreasedValueBy
    elseif o == "decreased"     then return soDecreasedValue
    elseif o == "decreased_by"  then return soDecreasedValueBy
    elseif o == "changed"       then return soChanged
    elseif o == "unchanged"     then return soUnchanged
    else return nil
    end
end

SCAN_OPTION_NAMES = "exact, unknown, between, bigger, smaller, increased, increased_by, decreased, decreased_by, changed, unchanged"

-- NOTE: "unknown initial value" (soUnknownValue) first scans store candidates
-- per-region (fs_advanced / REGION file header). TFoundList.getCount() returns 0
-- in that mode and the addresses are NOT individually enumerable (GetAddressOnly
-- returns nothing), so the authoritative count is the total scanned addresses:
-- every scanned address is a potential match. UNKNOWN_SCAN_NOTE is attached by the
-- result readers so clients don't mistake the empty result list for a failed scan.
UNKNOWN_SCAN_NOTE = "Unknown initial value scan: candidates are stored per-region and are not individually enumerable. Run a next_scan to narrow them down."
function resolveScanResultCount(ms, fallbackCount)
    local p = ms.getProgress()
    if p and p.TotalAddressesToScan then
        return p.TotalAddressesToScan
    end
    return fallbackCount
end

-- CE's firstScan/nextScan take two inputs; soValueBetween (and the *_by options) need BOTH of them.
-- Passing the bounds as a single "0,1" string with input2 = nil makes CE scan for garbage and return 0 hits.
-- Returns: input1, input2, errorMessage
--   "between" accepts either an explicit value2, or a single value holding both bounds separated by "," or ".." (e.g. "0,1" / "0..1").
--   "-" is deliberately not a separator because it collides with negative numbers.
function resolveScanInputs(scanOpt, value, value2)
    -- Options that compare against the previous scan take no input at all.
    if scanOpt == soUnknownValue or scanOpt == soChanged or scanOpt == soUnchanged
       or scanOpt == soIncreasedValue or scanOpt == soDecreasedValue then
        return nil, nil, nil
    end

    if scanOpt == soValueBetween then
        local lo, hi
        if value2 ~= nil and tostring(value2) ~= "" then
            lo, hi = value, value2
        else
            local s = tostring(value or "")
            lo, hi = s:match("^%s*(.-)%s*,%s*(.-)%s*$")
            if not lo then lo, hi = s:match("^%s*(.-)%s*%.%.%s*(.-)%s*$") end
        end
        if lo == nil or hi == nil or tostring(lo) == "" or tostring(hi) == "" then
            return nil, nil, "'between' needs two bounds: pass value2, or value as \"min,max\" (e.g. \"0,1\")"
        end
        return tostring(lo), tostring(hi), nil
    end

    if value == nil or tostring(value) == "" then
        return nil, nil, "This scan option requires a value"
    end
    return tostring(value), nil, nil
end

-- ============================================================================
-- SHARED HELPERS (Unit 5 refactor, used by multiple cmd_* handlers)
-- ============================================================================
-- >>> BEGIN UNIT-05 Shared helpers <<<

local function parseAddress(input)
    -- Accepts string hex ("0x140001000"), symbol ("game.exe+1000"), or integer.
    -- Returns (address, error); address nil if invalid.
    if type(input) == "number" then return input, nil end
    if type(input) ~= "string" then return nil, "address must be string or number" end
    local addr = getAddressSafe(input)
    if not addr or addr == 0 then return nil, "Invalid address: " .. tostring(input) end
    return addr, nil
end

-- Treat nil, 0, negative values, and CE 7.7's 0xFFFFFFFF unattached sentinel as no attached process.
function getValidOpenedProcessID()
    if type(getOpenedProcessID) ~= "function" then return 0 end
    local ok, pid = pcall(getOpenedProcessID)
    if not ok or type(pid) ~= "number" or pid <= 0 or pid == 0xFFFFFFFF then
        return 0
    end
    return pid
end

local function requireProcess()
    -- Returns (true, nil) if a process is attached; (false, errorTable) otherwise.
    if getValidOpenedProcessID() == 0 then
        return false, { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end
    return true, nil
end

local function sanitizeFilename(f, requireAbsolute)
    if type(f) ~= "string" or f == "" then return nil, "Invalid filename" end
    -- Reject traversal path segments (".." as a standalone component) while allowing
    -- benign filenames like "dump..v2.bin"
    if f == ".." or f:match("^%.%.[/\\]") or f:match("[/\\]%.%.[/\\]") or f:match("[/\\]%.%.$") then
        return nil, "Path traversal not allowed"
    end
    if requireAbsolute then
        -- Accept Windows drive-letter paths (C:\... or C:/...)
        if not f:match("^[A-Za-z]:[/\\]") then
            return nil, "Filename must be an absolute path (e.g. C:\\path\\file)"
        end
    end
    return f, nil
end

local function aobScanPEModules(maxCount)
    -- Shared MZ-header AOB fallback scan used by cmd_get_process_info and cmd_enum_modules.
    -- Handles both PE32 (0x10B -> export dir at +0x78) and PE32+ (0x20B -> export dir at +0x88).
    maxCount = maxCount or 50
    local found = {}
    local mzScan = AOBScan("4D 5A 90 00 03 00 00 00")
    if not mzScan then return found end

    local count = mzScan.Count or 0
    for i = 0, math.min(count - 1, maxCount - 1) do
        local addr = tonumber(mzScan.getString(i), 16)
        if addr then
            local peOffset = readInteger(addr + 0x3C)
            local moduleSize = 0
            local realName = nil
            local is64 = false

            if peOffset and peOffset > 0 and peOffset < 0x1000 then
                local peSig = readInteger(addr + peOffset)
                if peSig == 0x00004550 then  -- "PE\0\0"
                    local magic = readSmallInteger(addr + peOffset + 0x18)
                    is64 = (magic == 0x020B)
                    local sizeOfImage = readInteger(addr + peOffset + 0x50)
                    if sizeOfImage then moduleSize = sizeOfImage end

                    -- PE32 Optional Header Export Directory RVA is at +0x78; PE32+ is at +0x88
                    local exportDirOffset = is64 and 0x88 or 0x78
                    local exportRVA = readInteger(addr + peOffset + exportDirOffset)
                    if exportRVA and exportRVA > 0 and exportRVA < 0x10000000 then
                        local nameRVA = readInteger(addr + exportRVA + 0x0C)
                        if nameRVA and nameRVA > 0 and nameRVA < 0x10000000 then
                            local name = readString(addr + nameRVA, 64)
                            if name and #name > 0 and #name < 60 then
                                realName = name
                            end
                        end
                    end
                end
            end

            local modName
            if realName then
                modName = realName
            elseif i == 0 and process and process ~= "" then
                modName = process
            else
                modName = "Module_" .. string.format("%X", addr)
            end

            table.insert(found, {
                name = modName,
                address = toHex(addr),
                size = moduleSize,
                is_64bit = is64,
                path = "",
                source = realName and "export_directory" or "aob_fallback",
                real_name = realName
            })
        end
    end

    pcall(function() mzScan.destroy() end)
    return found
end

local function readMemoryWindow(startAddr, length)
    -- Bulk-read a byte window with page-aligned fallback if the leading pages are unmapped.
    local buf = readBytes(startAddr, length, true)
    if buf then return buf, startAddr end
    local pageSize = 0x1000
    local aligned = startAddr - (startAddr % pageSize) + pageSize
    while aligned < startAddr + length do
        local rem = (startAddr + length) - aligned
        buf = readBytes(aligned, rem, true)
        if buf then return buf, aligned end
        aligned = aligned + pageSize
    end
    return nil, startAddr
end

local function findFunctionPrologue(addr, maxSearch)
    -- Searches backward from addr for a function prologue (x86: "55 8B EC" / x64: "55 48 89 E5" / "48 83 EC xx").
    -- Bulk-reads the search window once instead of issuing per-byte syscalls.
    maxSearch = maxSearch or 4096
    local is64 = targetIs64Bit()
    local windowStart = math.max(0, addr - maxSearch)
    local windowLen = (addr - windowStart) + 4
    local buf, actualStart = readMemoryWindow(windowStart, windowLen)
    if not buf or #buf < 3 then return nil, nil end

    local maxOffset = addr - actualStart
    for offset = 0, maxOffset do
        local idx = (addr - actualStart - offset) + 1
        local b1 = buf[idx]
        local b2 = buf[idx + 1]
        local b3 = buf[idx + 2]
        local b4 = buf[idx + 3]

        -- 32-bit prologue: push ebp; mov ebp, esp (55 8B EC)
        if b1 == 0x55 and b2 == 0x8B and b3 == 0xEC then
            return addr - offset, "x86_standard"
        end

        -- 64-bit prologue: push rbp; mov rbp, rsp (55 48 89 E5)
        if is64 and b1 == 0x55 and b2 == 0x48 and b3 == 0x89 and b4 == 0xE5 then
            return addr - offset, "x64_standard"
        end

        -- 64-bit alternative: sub rsp, imm8 (48 83 EC xx) - common in leaf functions
        if is64 and b1 == 0x48 and b2 == 0x83 and b3 == 0xEC then
            return addr - offset, "x64_leaf"
        end
    end
    return nil, nil
end

-- >>> END UNIT-05 <<<

-- ============================================================================
-- CLEANUP & SAFETY ROUTINES (CRITICAL FOR ROBUSTNESS)
-- ============================================================================
-- Prevents "zombie" breakpoints and DBVM watches when script is reloaded

local function cleanupZombieState()
    log("Cleaning up zombie resources...")
    local cleaned = { breakpoints = 0, dbvm_watches = 0, scans = 0 }
    
    for job in pairs(serverState.jobs) do
        ops.finish(job, ops.failure("BRIDGE_UNAVAILABLE", "Bridge stopped"))
    end
    local bpCount, watchCount = ops.count(serverState.breakpoints), ops.count(serverState.active_watches)
    ops.releaseAll()
    cleaned.breakpoints = bpCount - ops.count(serverState.breakpoints)
    cleaned.dbvm_watches = watchCount - ops.count(serverState.active_watches)
    if serverState.scan_memscan then cleaned.scans = 1 end
    ops.discardDefault()
    serverState.latest,serverState.scanProbe,serverState.probeOwner = nil,nil,nil

    -- 4. Cleanup persistent scans (Unit 15)
    if serverState.persistent_scans then
        for name, entry in pairs(serverState.persistent_scans) do
            if entry then
                if entry.fl then pcall(function() entry.fl.destroy() end) end
                pcall(function() entry.ms.destroy() end)
                cleaned.scans = cleaned.scans + 1
            end
        end
    end

    -- 5. Release any mapped memory MDL handles (Unit-21)
    if serverState.mapped_memory_mdl then
        for key, entry in pairs(serverState.mapped_memory_mdl) do
            local unmapAddr = type(entry) == "table" and entry.address or getAddressSafe(key) or 0
            local mdl = type(entry) == "table" and entry.mdl or entry
            pcall(function() unmapMemory(unmapAddr, mdl) end)
        end
        serverState.mapped_memory_mdl = {}
    end

    -- 6. Destroy/unregister any tracked CE structures (Unit-19)
    if serverState.structures then
        for _, structure in pairs(serverState.structures) do
            if structure then
                pcall(function() structure.removeFromGlobalStructureList() end)
                pcall(function() structure.destroy() end)
            end
        end
    end

    -- 7. Terminate any still-running Lua threads spawned via cmd_create_thread (Unit-22)
    if serverState.lua_threads then
        for _, entry in ipairs(serverState.lua_threads) do
            if type(entry) == "table" then
                if not entry.done and entry.thread then
                    pcall(function() entry.thread.terminate() end)
                end
                entry.done = true
                entry.thread = nil
            elseif entry then
                pcall(function() entry.terminate() end)
            end
        end
        serverState.lua_threads = {}
    end

    serverState.persistent_scans = {}
    serverState.structures = {}
    serverState.structure_next_id = 1
    
    if cleaned.breakpoints > 0 or cleaned.dbvm_watches > 0 or cleaned.scans > 0 then
        log(string.format("Cleaned: %d breakpoints, %d DBVM watches, %d scans",
            cleaned.breakpoints, cleaned.dbvm_watches, cleaned.scans))
    end

    -- Extension point (reserved for additive units 7-23):
    -- If you add new long-lived resources to serverState (persistent scans,
    -- custom symbols, injected code caves, etc.), register their cleanup here
    -- so script reload doesn't leak them.

    return cleaned
end

-- ============================================================================
-- JSON LIBRARY (Pure Lua - Complete Implementation)
-- ============================================================================
local json = {}
local encode

local escape_char_map = { [ "\\" ] = "\\", [ "\"" ] = "\"", [ "\b" ] = "b", [ "\f" ] = "f", [ "\n" ] = "n", [ "\r" ] = "r", [ "\t" ] = "t" }
local escape_char_map_inv = { [ "/" ] = "/" }
for k, v in pairs(escape_char_map) do escape_char_map_inv[v] = k end
local function escape_char(c) return "\\" .. (escape_char_map[c] or string.format("u%04x", c:byte())) end
local function encode_nil(val) return "null" end
local EMPTY_OBJECT_MT = { __jsontype = "object" }
local function asJsonObject(tbl)
  return setmetatable(tbl or {}, EMPTY_OBJECT_MT)
end

local function is_json_array(val)
  local mt = getmetatable(val)
  if mt and mt.__jsontype == "object" then return false end
  local count = 0
  local maxKey = 0
  for k in pairs(val) do
    if type(k) ~= "number" or k < 1 or k ~= math.floor(k) then
      return false
    end
    if k > maxKey then maxKey = k end
    count = count + 1
  end
  if count == 0 then return true end
  return count == maxKey
end
local function encode_table(val, stack)
  local res, stack = {}, stack or {}
  if stack[val] then error("circular reference") end
  stack[val] = true
  if is_json_array(val) then
    for i = 1, #val do res[i] = encode(val[i], stack) end
    stack[val] = nil
    return "[" .. table.concat(res, ",") .. "]"
  else
    local n = 0
    for k, v in pairs(val) do
      if type(k) ~= "string" then k = tostring(k) end
      n = n + 1
      res[n] = encode(k, stack) .. ":" .. encode(v, stack)
    end
    stack[val] = nil
    return "{" .. table.concat(res, ",") .. "}"
  end
end
local function sanitize_utf8(s)
  local nextHi = s:find("[\128-\255]")
  if not nextHi then return s end
  local out = {}
  local i, n = 1, #s
  while i <= n do
    local b = s:byte(i)
    if b < 0x80 then
      local hi = s:find("[\128-\255]", i)
      if not hi then
        out[#out + 1] = s:sub(i, n)
        break
      end
      out[#out + 1] = s:sub(i, hi - 1)
      i = hi
    elseif b >= 0xC2 and b <= 0xDF and i + 1 <= n then
      local b2 = s:byte(i + 1)
      if b2 >= 0x80 and b2 <= 0xBF then
        out[#out + 1] = s:sub(i, i + 1)
        i = i + 2
      else
        out[#out + 1] = "\\uFFFD"
        i = i + 1
      end
    elseif b >= 0xE0 and b <= 0xEF and i + 2 <= n then
      local b2, b3 = s:byte(i + 1), s:byte(i + 2)
      local ok = (b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF)
        and not (b == 0xE0 and b2 < 0xA0)
        and not (b == 0xED and b2 >= 0xA0)
      if ok then
        out[#out + 1] = s:sub(i, i + 2)
        i = i + 3
      else
        out[#out + 1] = "\\uFFFD"
        i = i + 1
      end
    elseif b >= 0xF0 and b <= 0xF4 and i + 3 <= n then
      local b2, b3, b4 = s:byte(i + 1), s:byte(i + 2), s:byte(i + 3)
      local ok = (b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF and b4 >= 0x80 and b4 <= 0xBF)
        and not (b == 0xF0 and b2 < 0x90)
        and not (b == 0xF4 and b2 >= 0x90)
      if ok then
        out[#out + 1] = s:sub(i, i + 3)
        i = i + 4
      else
        out[#out + 1] = "\\uFFFD"
        i = i + 1
      end
    else
      out[#out + 1] = "\\uFFFD"
      i = i + 1
    end
  end
  return table.concat(out)
end
local function encode_string(val) return '"' .. sanitize_utf8(val:gsub('[%z\1-\31\\"]', escape_char)) .. '"' end
local function encode_number(val)
  if val ~= val or val <= -math.huge or val >= math.huge then return "null" end
  if math.type and math.type(val) == "integer" then return tostring(val) end
  return string.format("%.17g", val)
end
local type_func_map = { ["nil"] = encode_nil, ["table"] = encode_table, ["string"] = encode_string, ["number"] = encode_number, ["boolean"] = tostring, ["function"] = function() return "null" end, ["userdata"] = function() return "null" end }
encode = function(val, stack) local t = type(val) local f = type_func_map[t] if f then return f(val, stack) end error("unexpected type '" .. t .. "'") end
json.encode = encode

local function codepoint_to_utf8(cp)
  if utf8 and utf8.char then
    local ok, ch = pcall(utf8.char, cp)
    if ok then return ch end
  end
  if cp <= 0x7F then
    return string.char(cp)
  elseif cp <= 0x7FF then
    return string.char(0xC0 + math.floor(cp / 0x40), 0x80 + (cp % 0x40))
  elseif cp <= 0xFFFF then
    return string.char(
      0xE0 + math.floor(cp / 0x1000),
      0x80 + (math.floor(cp / 0x40) % 0x40),
      0x80 + (cp % 0x40)
    )
  elseif cp <= 0x10FFFF then
    return string.char(
      0xF0 + math.floor(cp / 0x40000),
      0x80 + (math.floor(cp / 0x1000) % 0x40),
      0x80 + (math.floor(cp / 0x40) % 0x40),
      0x80 + (cp % 0x40)
    )
  end
  return "?"
end

local function decode_scanwhite(str, pos) return str:find("%S", pos) or #str + 1 end
local decode
local function decode_string(str, pos)
  local startpos = pos + 1
  local endpos = pos
  while true do
    endpos = str:find('["\\]', endpos + 1)
    if not endpos then return nil, "expected closing quote" end
    if str:sub(endpos, endpos) == '"' then break end
    endpos = endpos + 1
  end
  local raw = str:sub(startpos, endpos - 1)
  local parts = {}
  local i, n = 1, #raw
  while i <= n do
    local bs = raw:find("\\", i, true)
    if not bs then
      parts[#parts + 1] = raw:sub(i)
      break
    end
    if bs > i then
      parts[#parts + 1] = raw:sub(i, bs - 1)
    end
    local esc = raw:sub(bs + 1, bs + 1)
    if esc == "u" then
      local hex = raw:sub(bs + 2, bs + 5)
      if #hex == 4 and hex:match("^%x%x%x%x$") then
        local cp = tonumber(hex, 16)
        i = bs + 6
        -- Handle UTF-16 surrogate pairs (\uD800-\uDBFF followed by \uDC00-\uDFFF)
        if cp >= 0xD800 and cp <= 0xDBFF and raw:sub(i, i + 1) == "\\u" then
          local hex2 = raw:sub(i + 2, i + 5)
          if #hex2 == 4 and hex2:match("^%x%x%x%x$") then
            local cp2 = tonumber(hex2, 16)
            if cp2 >= 0xDC00 and cp2 <= 0xDFFF then
              cp = 0x10000 + ((cp - 0xD800) * 0x400) + (cp2 - 0xDC00)
              i = i + 6
            end
          end
        end
        parts[#parts + 1] = codepoint_to_utf8(cp)
      else
        return nil, "invalid unicode escape"
      end
    else
      local mapped = escape_char_map_inv[esc]
      if not mapped then return nil, "invalid escape sequence: \\" .. esc end
      parts[#parts + 1] = mapped
      i = bs + 2
    end
  end
  return table.concat(parts), endpos + 1
end
local function decode_number(str, pos)
  local numstr = str:match("^-?%d+%.?%d*[eE]?[+-]?%d*", pos)
  local val = tonumber(numstr)
  if not val then return nil, "invalid number" end
  return val, pos + #numstr
end
local function decode_literal(str, pos)
  local word = str:match("^%a+", pos)
  if word == "true" then return true, pos + 4 end
  if word == "false" then return false, pos + 5 end
  if word == "null" then return nil, pos + 4 end
  return nil, "invalid literal"
end
local function decode_array(str, pos, depth)
  depth = (depth or 0) + 1
  if depth > 64 then return nil, "maximum JSON nesting depth exceeded" end
  pos = pos + 1
  local arr, n = {}, 0
  pos = decode_scanwhite(str, pos)
  if str:sub(pos, pos) == "]" then return arr, pos + 1 end
  while true do
    local val
    val, pos = decode(str, pos, depth)
    if type(pos) ~= "number" then return nil, pos end
    n = n + 1
    arr[n] = val
    if val == nil then setmetatable(arr, {hasNull=true}) end
    pos = decode_scanwhite(str, pos)
    local c = str:sub(pos, pos)
    if c == "]" then
      if getmetatable(arr) then getmetatable(arr).length=n end
      return arr, pos + 1
    end
    if c ~= "," then return nil, "expected ']' or ','" end
    pos = decode_scanwhite(str, pos + 1)
  end
end
local function decode_object(str, pos, depth)
  depth = (depth or 0) + 1
  if depth > 64 then return nil, "maximum JSON nesting depth exceeded" end
  pos = pos + 1
  local obj = {}
  pos = decode_scanwhite(str, pos)
  if str:sub(pos, pos) == "}" then return obj, pos + 1 end
  while true do
    if str:sub(pos, pos) ~= '"' then return nil, "expected string key" end
    local key
    key, pos = decode_string(str, pos)
    if not key or type(pos) ~= "number" then return nil, pos or "expected string key" end
    pos = decode_scanwhite(str, pos)
    if str:sub(pos, pos) ~= ":" then return nil, "expected ':'" end
    pos = decode_scanwhite(str, pos + 1)
    local val
    val, pos = decode(str, pos, depth)
    if type(pos) ~= "number" then return nil, pos end
    -- Retain key presence so a null extra field cannot bypass strict entry validation.
    if val==nil then setmetatable(obj,{hasNull=true,__jsontype="object"}) end
    obj[key] = val
    pos = decode_scanwhite(str, pos)
    local c = str:sub(pos, pos)
    if c == "}" then return obj, pos + 1 end
    if c ~= "," then return nil, "expected '}' or ','" end
    pos = decode_scanwhite(str, pos + 1)
  end
end
local char_func_map = { ['"'] = decode_string, ["{"] = decode_object, ["["] = decode_array }
setmetatable(char_func_map, { __index = function(t, c) if c:match("%d") or c == "-" then return decode_number end return decode_literal end })
decode = function(str, pos, depth)
  pos = pos or 1
  pos = decode_scanwhite(str, pos)
  local c = str:sub(pos, pos)
  return char_func_map[c](str, pos, depth)
end
json.decode = function(str)
  if type(str) ~= "string" then return nil, "expected JSON string" end
  local val, nextPos = decode(str, 1, 0)
  if type(nextPos) ~= "number" then return nil, nextPos end
  local trailing = decode_scanwhite(str, nextPos)
  if trailing <= #str then return nil, "trailing characters after JSON value" end
  return val
end

-- ============================================================================
-- COMMAND HANDLERS - PROCESS & MODULES
-- ============================================================================

-- >>> BEGIN UNIT-25 Main-thread operation lifecycle <<<
function ops.failure(code, message)
    return {success=false, error_code=code, error=message}
end

function ops.invalid(message)
    return ops.failure("INVALID_PARAMS", message)
end

function ops.int(n, lo, hi)
    return type(n) == "number" and math.tointeger(n) ~= nil and n >= lo and n <= hi
end

function ops.default(value, fallback)
    if value==nil then return fallback end
    return value
end

function ops.text(s)
    return type(s) == "string" and s:find("%S") and not s:find("%z")
end

function ops.address(value)
    if type(value) ~= "number" and not ops.text(value) then return nil end
    if type(value)=="string" then
        if value:match("^%s*%-") then return nil end
        local hex=value:match("^%s*0[xX](%x+)%s*$") or value:match("^%s*(%x+)%s*$")
        if hex then
            hex=hex:gsub("^0+","")
            if #hex>16 or (#hex==16 and hex:sub(1,1)>"7") then return nil end
        end
    end
    local ok, a = pcall(parseAddress, value)
    if ok and ops.int(a, 1, math.maxinteger) then return math.tointeger(a) end
end

function ops.normalize(r)
    if type(r) ~= "table" or type(r.success) ~= "boolean" then
        return ops.failure("INTERNAL_ERROR", "Malformed handler response")
    end
    if not r.success then
        if not ops.text(r.error) then
            r.error = type(r.errors) == "table" and tostring(r.errors[1] or "CE error") or "Operation failed"
        end
        if type(r.error_code) ~= "string" or not r.error_code:match("^[A-Z][A-Z_0-9]*$") then
            r.error_code = "INTERNAL_ERROR"
        end
        if r.error_code == "INTERNAL_ERROR" then
            return ops.failure("INTERNAL_ERROR", "Internal bridge error")
        end
        if r.error:find("%c") or r.error:find("%.lua:%d+:") or r.error:find('%[string .-%]:%d+:') then
            r.error,r.errors="Bridge operation failed",nil
        end
        if r.error_code == "NO_PROCESS" then
            r.hint = "Select the authorized PID from get_process_list(), then call open_process(process_id_or_name=str(pid))"
        elseif r.error_code == "DBK_NOT_LOADED" or r.error_code == "DBVM_NOT_LOADED" then
            r.hint = "For compatible data watches use set_data_breakpoint with a free hardware slot"
        end
    end
    return r
end

function ops.elapsed(start)
    return (getTickCount() - start) & 0xFFFFFFFF
end

function ops.target()
    return {pid=getValidOpenedProcessID(), handle=getOpenedProcessHandle(), generation=serverState.generation}
end

function ops.matches(t)
    local pid = getValidOpenedProcessID()
    return t and t.pid ~= 0 and pid ~= 0 and t.pid == pid and t.handle == getOpenedProcessHandle()
end

function ops.id()
    _G.__CE_MCP_JOB_SEQUENCE = (_G.__CE_MCP_JOB_SEQUENCE or 0) + 1
    return string.format("%d-%d-%d", os.time(), getTickCount and getTickCount() or 0, _G.__CE_MCP_JOB_SEQUENCE)
end

function ops.discardDefault()
    local old={fl=serverState.scan_foundlist,ms=serverState.scan_memscan}
    serverState.scan_foundlist,serverState.scan_memscan=nil,nil
    serverState.scan_is_unknown_first = false
    serverState.scanCount, serverState.scanOwner, serverState.scanId = nil, nil, nil
    serverState.scanExpiry = nil
    serverState.scanRange, serverState.scanBase = nil, nil
    return ops.disposeScan(old)
end

function ops.refreshTarget()
    if serverState.scanOwner and (not ops.matches(serverState.scanOwner) or
        (serverState.scanExpiry and os.time()>=serverState.scanExpiry)) then ops.discardDefault() end
    if serverState.probeOwner and not ops.matches(serverState.probeOwner) then
        serverState.scanProbe,serverState.probeOwner=nil,nil
    end
    local latest=serverState.latest
    if latest and (not ops.matches(latest.owner) or
        (latest.expires and os.time()>=latest.expires)) then serverState.latest=nil end
end

function ops.budget(p, duration)
    local n = p._budget_ms
    if n == nil then n = 20000 end
    if not ops.int(n, 1, math.maxinteger) then return nil end
    n = math.min(n, 20000)
    if duration and duration + 50 > n then return nil end
    return n
end

function ops.job(p, duration, async)
    if not serverState.timerReady then
        return nil, ops.failure("CE_API_UNAVAILABLE", "Main-thread timer unavailable")
    end
    local budget = async and 120000 or ops.budget(p, duration)
    if not budget then return nil, ops.failure("TIMEOUT", "Insufficient operation budget") end
    return {owner=ops.target(), token=ops.id(), started=getTickCount(), budget=budget, async=async}
end

function ops.pending(job)
    serverState.jobs[job] = true
    if job.async then
        serverState.latest = job
        return {success=true, scan_id=job.token, status="running"}
    end
    return {pending=job}
end

function ops.finish(job, result)
    if job.result then return end
    if job.cleanup then
        local ok, err = pcall(job.cleanup, job)
        if not ok or err then
            result = ops.failure("CE_API_ERROR", "Resource cleanup failed")
        end
    end
    if job.async then
        result.scan_id, result.status = job.token, result.success and "completed" or "failed"
    end
    job.result = ops.normalize(result)
    if not job.draining then serverState.jobs[job] = nil end
end

function ops.tick()
    ops.refreshTarget()
    ops.expire()
    for j in pairs(serverState.jobs) do
        if j.draining then
            ops.drain(j)
        elseif j.owner.generation ~= serverState.generation or not ops.matches(j.owner) then
            ops.finish(j, ops.failure("NO_PROCESS", "Target changed during operation"))
        elseif ops.elapsed(j.started) >= j.budget then
            ops.finish(j, ops.failure("TIMEOUT", "Operation deadline reached"))
        else
            local ok, r = pcall(j.step, j, ops.elapsed(j.started))
            if not ok then
                r = ops.failure(j.ms and "SCAN_ERROR" or "CE_API_ERROR", "Deferred operation failed")
            end
            if r and not ops.matches(j.owner) then r=ops.failure("NO_PROCESS","Target changed before reply") end
            if r then ops.finish(j, r) end
        end
    end
end

function ops.startTimer()
    if not (createTimer and getTickCount and inMainThread and getOpenedProcessHandle) then return end
    local ok, err = pcall(function()
        local t = createTimer(nil, false)
        serverState.timer = t
        t.Interval = 50
        t.OnTimer = function()
            if serverState.ticking or t ~= serverState.timer then return end
            if not inMainThread() then serverState.timerReady = false return end
            serverState.timerReady, serverState.ticking = true, true
            local ran, why = pcall(ops.tick)
            serverState.ticking = false
            if not ran then log("Timer error: " .. tostring(why)) end
            if not serverState.running and not ops.busy() then ops.stopTimer() end
        end
        t.Enabled = true
    end)
    if not ok then log("Timer unavailable: " .. tostring(err)) end
end

function ops.stopTimer()
    local t = serverState.timer
    serverState.timer, serverState.timerReady = nil, false
    if t then t.Enabled = false; t.destroy() end
end

function ops.busy()
    return next(serverState.failedScans) or next(serverState.jobs) or next(serverState.breakpoints) or next(serverState.active_watches)
end

function ops.count(map)
    local n=0
    for _ in pairs(map) do n=n+1 end
    return n
end
-- <<< END UNIT-25 >>>

function cmd_get_process_info(params)
    -- Only force symbol reinitialization if explicitly requested (avoids expensive reloads on every call)
    if params and params.refresh_symbols == true then
        pcall(reinitializeSymbolhandler)
    end
    
    local pid = getValidOpenedProcessID()
    if pid and pid > 0 then
        -- Get modules using the same logic as enum_modules (with AOB fallback)
        local modules = enumModules(pid)
        if not modules or #modules == 0 then
            modules = enumModules()
        end
        
        -- Build module list
        local moduleList = {}
        local mainModuleName = nil
        local usedAobFallback = false
        
        if modules and #modules > 0 then
            for i = 1, math.min(#modules, 50) do
                local m = modules[i]
                if m then
                    table.insert(moduleList, {
                        name = m.Name or "???",
                        address = toHex(m.Address or 0),
                        size = m.Size or 0
                    })
                    if i == 1 then mainModuleName = m.Name end
                end
            end
        end
        
        -- If still no modules, run single AOB fallback scan for PE headers with export-directory name reading
        if #moduleList == 0 then
            usedAobFallback = true
            local aobModules = aobScanPEModules(50)
            for idx, m in ipairs(aobModules) do
                table.insert(moduleList, {
                    name    = m.name,
                    address = m.address,
                    size    = m.size,
                    source  = m.source
                })
                if idx == 1 and (m.real_name or (process and process ~= "")) then
                    mainModuleName = m.real_name or m.name
                end
            end
        end

        -- If neither enumModules nor the AOB fallback produced any modules, report failure honestly
        if #moduleList == 0 then
            return {
                success = false,
                error = "Process attached but cannot enumerate modules (likely anti-cheat interference). Try enum_modules directly, or attach to a different process.",
                error_code = "CE_API_UNAVAILABLE",
                process_id = pid
            }
        end

        -- Use the best available module-derived process name
        local name = mainModuleName or (moduleList[1] and moduleList[1].name) or "UnknownProcess"
        local is64 = targetIs64Bit() == true

        return {
            success = true,
            process_id = pid,
            process_name = name,
            is_64bit = is64,
            arch = is64 and "x64" or "x86",
            pointer_size = is64 and 8 or 4,
            module_count = #moduleList,
            modules = moduleList,
            used_aob_fallback = usedAobFallback
        }
    end
    return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
end

function cmd_enum_modules(params)
    local pid = getValidOpenedProcessID()
    local modules = enumModules(pid)  -- Try with PID first
    
    -- If that fails, try without PID
    if not modules or #modules == 0 then
        modules = enumModules()
    end
    
    local result = {}
    if modules and #modules > 0 then
        for i, m in ipairs(modules) do
            if m then
                table.insert(result, {
                    name = m.Name or "???",
                    address = toHex(m.Address or 0),
                    size = m.Size or 0,
                    is_64bit = m.Is64Bit or false,
                    path = m.PathToFile or ""
                })
            end
        end
    end
    
    -- Fallback: If no modules found, run single MZ header AOB scan with export-directory name reading
    if #result == 0 then
        local aobModules = aobScanPEModules(50)
        for _, m in ipairs(aobModules) do
            table.insert(result, {
                name     = m.name,
                address  = m.address,
                size     = m.size,
                is_64bit = m.is_64bit,
                path     = m.path,
                source   = m.source
            })
        end
    end

    -- If both enumModules and the AOB fallback failed to produce any modules, report failure honestly
    if #result == 0 and (pid or 0) > 0 then
        return {
            success = false,
            error = "Process attached but cannot enumerate modules (likely anti-cheat interference). Try enum_modules directly, or attach to a different process.",
            error_code = "CE_API_UNAVAILABLE",
            process_id = pid
        }
    end
    
    local fallback_used = #result > 0 and result[1] and result[1].source ~= nil
    local limit, offset, page, total = paginate(params, result, 100)
    return { success = true, total = total, offset = offset, limit = limit, returned = #page, modules = page, fallback_used = fallback_used }
end

function cmd_get_symbol_address(params)
    local symbol = params.symbol or params.name
    if not symbol then return { success = false, error_code = "INVALID_PARAMS", error = "No symbol name" } end
    
    local addr = getAddressSafe(symbol)
    if addr then
        return { success = true, symbol = symbol, address = toHex(addr), value = addr }
    end
    return { success = false, error_code = "NOT_FOUND", error = "Symbol not found: " .. symbol }
end

-- ============================================================================
-- COMMAND HANDLERS - MEMORY READ
-- ============================================================================

function cmd_read_memory(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    local size = math.max(1, math.min(params.size or 256, 1048576))  -- 1 MB max
    
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    local bytes = readBytes(addr, size, true)
    if not bytes then return { success = false, error_code = "INVALID_ADDRESS", error = "Failed to read at " .. toHex(addr) } end
    
    local hex = {}
    for i, b in ipairs(bytes) do hex[i] = string.format("%02X", b) end
    
    -- Omit redundant integer array on large reads (>4 KB) unless explicitly requested
    local includeBytes = params.include_bytes
    if includeBytes == nil then
        includeBytes = (#bytes <= 4096)
    end

    local resp = {
        success = true,
        address = toHex(addr),
        size = #bytes,
        data = table.concat(hex, " ")
    }
    if includeBytes then
        resp.bytes = bytes
    end
    return resp
end

-- >>> BEGIN UNIT-25 Typed observations <<<
function ops.readNumber(a,t)
    if t=="byte" then
        local bytes=readBytes(a,1,true)
        return bytes and bytes[1]
    elseif t=="word" then return readSmallInteger(a)
    elseif t=="dword" then return readInteger(a)
    elseif t=="qword" then return readQword(a)
    elseif t=="float" then return readFloat(a)
    elseif t=="double" then return readDouble(a) end
end

function ops.entries(p,limit)
    local ok,err=requireProcess()
    if not ok then return nil,err end
    local es=p.entries
    if type(es)~="table" or (getmetatable(es) or {}).hasNull or not is_json_array(es)
        or #es<1 or #es>limit then return nil,ops.invalid("Invalid entry list") end
    local types={byte=true,word=true,dword=true,qword=true,float=true,double=true}
    local rows={}
    for i,e in ipairs(es) do
        if type(e)~="table" or (getmetatable(e) or {}).hasNull or ops.count(e)~=2 or not types[e.type] or not ops.text(e.address) then
            return nil,ops.invalid("Invalid numeric entry at index "..(i-1))
        end
        local a=ops.address(e.address)
        rows[i]={addr=a,type=e.type,index=i-1,address=a and toHex(a)}
    end
    return rows
end

function ops.read(row)
    if not row.addr then return nil,ops.failure("INVALID_ADDRESS","Cannot resolve address") end
    local ok,n=pcall(ops.readNumber,row.addr,row.type)
    if not ok then return nil,ops.failure("CE_API_ERROR","Read failed") end
    if n==nil then return nil,ops.failure("INVALID_ADDRESS","Unreadable address") end
    if type(n)~="number" or n~=n or math.abs(n)==math.huge or
        (row.type=="qword" and math.type(n)~="integer") then
        return nil,ops.failure("CE_API_ERROR","Invalid numeric result")
    end
    return n,{success=true,value=row.type=="qword" and tostring(n) or n}
end

function cmd_batch_read(params)
    local rows,err=ops.entries(params,100)
    if not rows then return err end
    local owner=ops.target()
    for i,row in ipairs(rows) do
        if not ops.matches(owner) then return ops.failure("NO_PROCESS","Target changed") end
        local _,r=ops.read(row)
        r.type,r.address,r.index=row.type,row.address,row.index
        rows[i]=r
    end
    return {success=true,returned=#rows,results=rows}
end

function ops.sampleStep(j,elapsed)
    local slot=math.floor(math.min(elapsed,j.duration)/j.interval)
    if slot>=j.nextSlot then
        for _,row in ipairs(j.rows) do
            local n,obs=ops.read(row)
            obs.elapsed_ms=elapsed
            row.values[#row.values+1]=obs
            row.missed=row.missed+slot-j.nextSlot
            if n then
                if row.prev and slot==j.nextSlot and row.prev~=n then row.changes=row.changes+1 end
                row.min=math.min(row.min or n,n)
                row.max=math.max(row.max or n,n)
            end
            row.prev=n
        end
        j.nextSlot=slot+1
    end
    if elapsed<j.duration then return end
    for _,row in ipairs(j.rows) do
        row.success=row.min~=nil
        if not row.success then
            row.error,row.error_code=row.values[1].error,row.values[1].error_code
        elseif row.type=="qword" then
            row.min,row.max=tostring(row.min),tostring(row.max)
        end
        row.prev,row.addr=nil,nil
    end
    return {success=true,returned=#j.rows,results=j.rows}
end

function cmd_sample_addresses(params)
    local duration,interval=ops.default(params.duration_ms,1000),ops.default(params.interval_ms,100)
    if not ops.int(duration,50,10000) or not ops.int(interval,50,duration) or duration//interval>100 then
        return ops.invalid("Invalid sampling schedule")
    end
    local rows,err=ops.entries(params,20)
    if not rows then return err end
    local j,why=ops.job(params,duration)
    if not j then return why end
    for _,row in ipairs(rows) do row.values,row.missed,row.changes={},0,0 end
    j.rows,j.duration,j.interval,j.nextSlot,j.step=rows,duration,interval,0,ops.sampleStep
    ops.sampleStep(j,0)
    return ops.pending(j)
end

function cmd_export_table_xml(params)
    if next(params) then return ops.invalid("No filename or parameters accepted") end
    if not createMemoryStream or not saveTable then return ops.failure("CE_API_UNAVAILABLE","Stream export unavailable") end
    local stream
    local ok,r=pcall(function()
        stream=assert(createMemoryStream())
        local saved,msg=saveTable(stream,true)
        if saved==false then return ops.failure("CE_API_ERROR",msg or "Table serialization failed") end
        local n=stream.Size
        if not n or n==0 then return ops.failure("CE_API_UNAVAILABLE","No stream output") end
        if n>1048576 then return ops.failure("OUT_OF_RESOURCES","Table exceeds 1 MiB") end
        stream.Position=0
        local parts={}
        for i=1,n,1024 do
            local len=math.min(1024,n-i+1)
            local bytes=stream.read(len)
            assert(bytes and #bytes==len,"Short stream read")
            parts[#parts+1]=string.char(table.unpack(bytes))
        end
        local xml=table.concat(parts)
        assert(utf8.len(xml) and not xml:find("%z"),"Invalid UTF-8 XML")
        return {success=true,xml=xml,size_bytes=n}
    end)
    if stream then
        local released=pcall(function() stream.destroy() end)
        if not released then return ops.failure("CE_API_ERROR","Stream cleanup failed") end
    end
    if not ok then return ops.failure("CE_API_ERROR","Table stream export failed") end
    return r
end
-- <<< END UNIT-25 >>>

function cmd_read_integer(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    local itype = params.type or "dword"
    
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" } end
    
    local isFloat = itype == "float" or itype == "double"
    if not isFloat and itype ~= "byte" and itype ~= "word" and itype ~= "dword" and itype ~= "qword" then
        return ops.invalid("Unknown type: " .. tostring(itype))
    end
    local val=ops.readNumber(addr,itype)
    if val == nil then return { success = false, error = "Failed to read at " .. toHex(addr), error_code = "INVALID_ADDRESS" } end
    
    local resp = { success = true, address = toHex(addr), value = val, type = itype }
    if not isFloat then
        resp.hex = toHex(val)
    end
    return resp
end

function cmd_read_string(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    local maxlen = params.max_length or 256
    local wide = params.wide or false
    -- encoding: "ascii" | "utf8" | "utf16le" | "raw" (default "utf8")
    -- Backward compat: wide=true maps to utf16le unless encoding is explicitly set
    local encoding = params.encoding or (wide and "utf16le" or "utf8")

    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local parts = {}
    local rawLen = 0

    if encoding == "utf16le" then
        local str = readString(addr, maxlen, true)
        rawLen = str and #str or 0
        if str then
            for i = 1, #str do
                local byte = str:byte(i)
                if byte >= 32 and byte < 127 then
                    parts[#parts + 1] = str:sub(i, i)
                elseif byte == 9 or byte == 10 or byte == 13 then
                    parts[#parts + 1] = str:sub(i, i)
                else
                    parts[#parts + 1] = string.format("\\x%02X", byte)
                end
            end
        end
    elseif encoding == "raw" then
        local bytes = readBytes(addr, maxlen, true)
        rawLen = bytes and #bytes or 0
        if bytes then
            for i, b in ipairs(bytes) do parts[i] = string.format("%02X", b) end
        end
        return { success = true, address = toHex(addr), value = table.concat(parts, " "), encoding = encoding, wide = false, length = rawLen, raw_length = rawLen }
    elseif encoding == "ascii" then
        local str = readString(addr, maxlen, false)
        rawLen = str and #str or 0
        if str then
            for i = 1, #str do
                local byte = str:byte(i)
                if byte >= 32 and byte < 127 then
                    parts[#parts + 1] = str:sub(i, i)
                elseif byte == 9 or byte == 10 or byte == 13 then
                    parts[#parts + 1] = " "
                else
                    parts[#parts + 1] = string.format("\\x%02X", byte)
                end
            end
        end
    else
        -- utf8 (default): preserve valid UTF-8 multi-byte sequences; strip C0 controls
        local str = readString(addr, maxlen, false)
        rawLen = str and #str or 0
        if str then
            local i = 1
            while i <= #str do
                local byte = str:byte(i)
                if byte >= 0x80 then
                    local seqLen
                    if byte >= 0xF0 then seqLen = 4
                    elseif byte >= 0xE0 then seqLen = 3
                    elseif byte >= 0xC0 then seqLen = 2
                    else seqLen = 1 end  -- 0x80-0xBF: orphan continuation byte
                    if seqLen > 1 and i + seqLen - 1 <= #str then
                        local valid = true
                        for j = i + 1, i + seqLen - 1 do
                            local cb = str:byte(j)
                            if cb < 0x80 or cb > 0xBF then valid = false; break end
                        end
                        if valid then
                            parts[#parts + 1] = str:sub(i, i + seqLen - 1)
                            i = i + seqLen
                        else
                            parts[#parts + 1] = string.format("\\x%02X", byte)
                            i = i + 1
                        end
                    else
                        parts[#parts + 1] = string.format("\\x%02X", byte)
                        i = i + 1
                    end
                elseif byte == 9 or byte == 10 or byte == 13 then
                    parts[#parts + 1] = str:sub(i, i)
                    i = i + 1
                elseif byte >= 0x20 and byte < 0x80 then
                    parts[#parts + 1] = str:sub(i, i)
                    i = i + 1
                else
                    i = i + 1  -- strip C0 control bytes
                end
            end
        end
    end

    local sanitized = table.concat(parts)
    return { success = true, address = toHex(addr), value = sanitized, encoding = encoding, wide = (encoding == "utf16le"), length = #sanitized, raw_length = rawLen }
end

function cmd_read_pointer(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local base = params.base or params.address
    local offsets = params.offsets or {}
    
    if type(base) == "string" then base = getAddressSafe(base) end
    if not base then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid base address" } end
    
    local currentAddr = base
    local path = { toHex(base) }
    
    for i, offset in ipairs(offsets) do
        -- Use readPointer for 32/64-bit compatibility (readInteger on 32-bit, readQword on 64-bit)
        local ptr = readPointer(currentAddr)
        if not ptr then
            return { success = false, error_code = "INVALID_ADDRESS", error = "Failed to read pointer at " .. toHex(currentAddr), path = path }
        end
        currentAddr = ptr + offset
        table.insert(path, toHex(currentAddr))
    end
    
    -- Read final value using readPointer for 32/64-bit compatibility
    local finalValue = readPointer(currentAddr)
    return { 
        success = true, 
        base = toHex(base), 
        final_address = toHex(currentAddr), 
        value = finalValue, 
        path = path 
    }
end

-- ============================================================================
-- COMMAND HANDLERS - PATTERN SCANNING
-- ============================================================================

function cmd_aob_scan(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local pattern = params.pattern
    local protection = params.protection or "+X"
    local limit = params.limit or 100
    
    if not pattern then return { success = false, error_code = "INVALID_PARAMS", error = "No pattern provided" } end
    
    local results = AOBScan(pattern, protection)
    if not results then return { success = true, count = 0, addresses = {} } end
    
    local addresses = {}
    for i = 0, math.min(results.Count - 1, limit - 1) do
        local addrStr = results.getString(i)
        local addr = tonumber(addrStr, 16)
        table.insert(addresses, { 
            address = "0x" .. addrStr, 
            value = addr 
        })
    end
    results.destroy()
    
    return { success = true, count = #addresses, pattern = pattern, addresses = addresses }
end

-- >>> BEGIN UNIT-25 Scan ownership <<<
function ops.modules()
    local ok, list = pcall(enumModules, getOpenedProcessID())
    if not ok or type(list) ~= "table" or #list == 0 then
        return nil, ops.failure("CE_API_UNAVAILABLE", "Cannot enumerate target modules")
    end
    local modules = {}
    for _, m in ipairs(list) do
        local size = m.Size
        if not size and getModuleSize then
            local found, n = pcall(getModuleSize, m.Name)
            if found then size = n end
        end
        if not ops.text(m.Name) or not ops.int(m.Address, 1, math.maxinteger)
            or not ops.int(size, 1, math.maxinteger - m.Address) then
            return nil, ops.failure("CE_API_UNAVAILABLE", "Invalid module bounds")
        end
        modules[#modules+1] = {name=m.Name, base=m.Address, last=m.Address+size-1}
    end
    return modules
end

function ops.bounds(p)
    local ceiling = targetIs64Bit() and math.maxinteger or 0xFFFFFFFF
    if p.module ~= nil then
        if p.start_address ~= nil or p.stop_address ~= nil or not ops.text(p.module) then
            return nil, ops.invalid("Choose a module or address range")
        end
        local list, err = ops.modules()
        if not list then return nil, err end
        local match
        for _, m in ipairs(list) do
            if m.name:lower() == p.module:lower() then
                if match then return nil, ops.invalid("Ambiguous module name") end
                match = m
            end
        end
        if not match then return nil, ops.failure("NOT_FOUND", "Module not found") end
        if match.last > ceiling then return nil, ops.invalid("Module exceeds address space") end
        return match.base, match.last
    end
    local function endpoint(v, fallback)
        if v == nil then return fallback end
        if v == 0 or (type(v) == "string" and (v:match("^0+$") or v:match("^0[xX]0+$"))) then return 0 end
        return ops.address(v)
    end
    local lo, hi = endpoint(p.start_address, 0), endpoint(p.stop_address, ceiling)
    if not lo or not hi then return nil, ops.failure("INVALID_ADDRESS", "Invalid scope endpoint") end
    if lo > hi or hi > ceiling then return nil, ops.invalid("Scope out of range") end
    return lo, hi
end

function ops.foundAddress(fl, i)
    local s = fl.getAddress(i)
    if type(s) ~= "string" then return nil end
    return tonumber((s:gsub("^0[xX]", "")), 16)
end

function ops.disposeScan(j)
    -- A destructor that throws can already have freed the native object.
    -- Quarantine its owner and block reload instead of risking double free.
    if serverState.failedScans[j] then return false end
    for _,key in ipairs({"previous","fl","ms"}) do
        if j[key] then
            local ok,released=pcall(function() return j[key].destroy() end)
            if not ok or released==false then
                serverState.failedScans[j]=true
                log("Native scan cleanup failed. Restart CE before acquiring another scan.")
                return false
            end
            j[key]=nil
        end
    end
    if serverState.scanJob == j then serverState.scanJob=nil end
    return true
end

-- A bounded probe determines the stop convention and whether waits actually
-- return a boolean. Older bindings can silently ignore timeout arguments.
function ops.probeScan()
    if serverState.scanProbe then return serverState.scanProbe end
    local probe, temp = {}, {}
    local ok = pcall(function()
        local modules = assert(ops.modules())
        local base = modules[1].base
        local bytes = assert(readBytes(base, 64, true))
        assert(#bytes == 64)
        local ms = assert(createMemScan())
        temp.ms = ms
        local signal = false
        local callback = pcall(function() ms.OnScanDone=function() signal=true end end)
        local started=ms.firstScan(soExactValue, vtByte, rtRounded, tostring(bytes[33]), nil, base+1, base+32,
                     "*X*W*C", fsmNotAligned, "1", false, false, false, false)
        assert(started~=false)
        temp.startedNative=true
        local timed = getCEVersion and getCEVersion() >= 7.7
        local done = timed and ms.waitTillDone(1)
        if not done then assert(ms.waitTillDone()~=false) end
        temp.done=true
        probe.timed = timed and type(done) == "boolean"
        probe.callback = callback and signal
        probe.terminate = probe.timed and type(ms.terminateScan) == "function"
        temp.fl = assert(createFoundList(ms))
        temp.fl.initialize()
        local expected = {}
        for i=2,32 do if bytes[i] == bytes[33] then expected[base+i-1]=true end end
        local inclusive = false
        for i=0,temp.fl.getCount()-1 do
            local a = ops.foundAddress(temp.fl,i)
            if a == base+32 then inclusive=true
            else assert(expected[a]); expected[a]=nil end
        end
        assert(not next(expected))
        probe.adjust = inclusive and 0 or 1
    end)
    if temp.startedNative and not temp.done then
        serverState.failedScans[temp]=true
        log("Scan probe completion unknown. Restart CE.")
    else
        ops.disposeScan(temp)
    end
    if not ok then probe={} end
    serverState.probeOwner=ops.target()
    serverState.scanProbe=probe
    return probe
end

function ops.isDone(j)
    if j.timed then return j.ms.waitTillDone(1) == true end
    if not j.signaled then return false end
    j.ms.waitTillDone()
    j.ms.OnScanDone=nil
    return true
end

function ops.drain(j)
    if not ops.isDone(j) then return end
    ops.disposeScan(j)
    serverState.jobs[j]=nil
end

function ops.cleanupScan(j)
    if j.startedNative and not j.done then
        j.draining=true
        serverState.jobs[j]=true
        if j.terminate then pcall(function() j.ms.terminateScan(false) end) end
    else
        if not ops.disposeScan(j) then return "Scan destruction failed. Restart CE." end
    end
end

-- CE can round the lower endpoint down. Keep a window into the sorted
-- FoundList, including after refinement, without copying millions of hits.
function ops.scanWindow(fl, count, scope)
    if not scope or count==0 then return 0,count end
    local function lower(bound, after)
        local left,right=0,count
        while left<right do
            local mid=left+(right-left)//2
            local a=assert(ops.foundAddress(fl,mid),"Invalid scan address")
            if a<bound or (after and a==bound) then left=mid+1 else right=mid end
        end
        return left
    end
    local first=lower(scope.lo,false)
    local last=lower(scope.last,true)
    assert(first<=last,"Unordered scan addresses")
    return first,last-first
end

function ops.scanStep(j)
    if not j.legacy and not ops.isDone(j) then return end
    j.done=true
    local supported, err = pcall(function() return j.ms.ErrorString end)
    if supported and ops.text(err) then return ops.failure("SCAN_ERROR",err) end
    if j.previous then
        local previous={fl=j.previous}
        j.previous=nil
        if not ops.disposeScan(previous) then
            serverState.failedScans[j]=true
            return ops.failure("CE_API_ERROR","Cannot retire scan results")
        end
    end
    j.fl=assert(createFoundList(j.ms))
    assert(j.fl.initialize() ~= false, "Cannot initialize scan results")
    local count = j.fl.getCount()
    local base=0
    if j.unknown then
        count=resolveScanResultCount(j.ms,count)
        if j.scope and count>0 and count-1>j.scope.hi-j.scope.lo then
            return ops.failure("CE_API_UNAVAILABLE","CE widened the unknown scan. Use page-aligned bounds.")
        end
    elseif j.scope then
        base,count=ops.scanWindow(j.fl,count,j.scope)
    end
    if not ops.matches(j.owner) then return ops.failure("NO_PROCESS","Target changed") end
    if not j.legacy and ops.elapsed(j.started)>=j.budget then return ops.failure("TIMEOUT","Scan deadline reached") end
    if j.complete then
        local result = j.complete(j,count)
        if not ops.matches(j.owner) then return ops.failure("NO_PROCESS","Target changed") end
        if ops.elapsed(j.started)>=j.budget then return ops.failure("TIMEOUT","Scan deadline reached") end
        return result
    end
    if not ops.discardDefault() then return ops.failure("CE_API_ERROR","Cannot release prior scan") end
    serverState.scanOwner,serverState.scanCount,serverState.scanId=j.owner,count,j.token
    serverState.scanExpiry=j.expires
    serverState.scanRange,serverState.scanBase=j.scope,base
    serverState.scan_is_unknown_first=j.unknown
    serverState.scan_memscan,serverState.scan_foundlist=j.ms,j.fl
    j.ms,j.fl=nil,nil
    return {success=true,count=count,scan_id=j.token}
end

function ops.launch(p, spec)
    if serverState.scanJob then return ops.failure("BRIDGE_BUSY","Scan in progress") end
    if not createMemScan or not createFoundList then return ops.failure("CE_API_UNAVAILABLE","MemScan unavailable") end
    local probe=not next(serverState.failedScans) and ops.probeScan()
    if not probe or next(serverState.failedScans) then
        return ops.failure("CE_API_UNAVAILABLE","Scan cleanup unconfirmed. Restart CE.")
    end
    if spec.scoped then
        if not probe.adjust or spec.hi > math.maxinteger-probe.adjust then
            return ops.failure("CE_API_UNAVAILABLE","Cannot guarantee requested scan bounds")
        end
        spec.hi=spec.hi+probe.adjust
    end
    local legacy=not serverState.timerReady or not (probe.timed or probe.callback)
    local j,err
    if legacy then
        if spec.async or spec.complete then return ops.failure("CE_API_UNAVAILABLE","No nonblocking scan completion") end
        log("Legacy blocking scan: CE GUI will wait for completion")
        j={legacy=true,owner=ops.target(),token=ops.id()}
    else
        j,err=ops.job(p,nil,spec.async)
        if not j then return err end
    end
    if not spec.complete and ops.text(p._scan_token) then
        j.token,j.expires=p._scan_token,os.time()+3600
    end
    j.scope=spec.refine and serverState.scanRange or spec.scope
    j.timed,j.terminate=probe.timed,probe.terminate
    j.step,j.cleanup,j.complete,j.unknown=ops.scanStep,ops.cleanupScan,spec.complete,spec.option==soUnknownValue
    serverState.scanJob=j
    if not spec.complete then serverState.latest=nil end
    local ok,result=pcall(function()
        if spec.refine then
            -- Release the result files but retain CE's attached FoundList object
            -- until the native refinement finishes. Destroying it here stalls CE 7.7.
            j.ms,j.previous=serverState.scan_memscan,serverState.scan_foundlist
            serverState.scan_memscan,serverState.scan_foundlist=nil,nil
            ops.discardDefault()
            j.previous.deinitialize()
        else
            j.ms=assert(createMemScan())
        end
        local ms=j.ms
        if not legacy and not j.timed then ms.OnScanDone=function() j.signaled=true end end
        local started
        if spec.refine then
            started=ms.nextScan(spec.option,rtRounded,spec.a,spec.b,false,false,false,false,false)
        else
            started=ms.firstScan(spec.option,spec.kind,rtRounded,spec.a,spec.b,spec.lo,spec.hi,
                spec.protection,spec.align=="1" and fsmNotAligned or fsmAligned,spec.align,
                spec.hex==true,false,false,false)
        end
        assert(started~=false,"CE rejected scan")
        j.startedNative=true
        if legacy then
            ms.waitTillDone()
            return ops.scanStep(j)
        end
        return ops.pending(j)
    end)
    if not ok or legacy then
        ops.finish(j,ok and result or ops.failure("SCAN_ERROR","Scan execution failed"))
        return j.result
    end
    return result
end

function ops.scan(p, async, refine)
    local ok,err=requireProcess()
    if not ok then return err end
    if serverState.scanJob then return ops.failure("BRIDGE_BUSY","Scan in progress") end
    if refine and p.scan_id~=nil and p.scan_id~=serverState.scanId then
        return ops.failure("NOT_FOUND","Unknown or expired scan_id")
    end
    if refine and not serverState.scan_memscan then return ops.failure("NOT_FOUND","Run scan_all first") end
    if (p.scan_option~=nil and not ops.text(p.scan_option)) or
       (refine and p.scan_type~=nil and not ops.text(p.scan_type)) or
       (p.protection~=nil and type(p.protection)~="string") then
        return ops.invalid("Invalid scan options")
    end
    local opt=resolveScanOption(p.scan_option or (refine and p.scan_type) or "exact")
    if not opt or (refine and opt==soUnknownValue) or (not refine and opt~=soExactValue and
        opt~=soUnknownValue and opt~=soValueBetween and opt~=soBiggerThan and opt~=soSmallerThan) then
        return ops.invalid("Invalid scan option for this stage")
    end
    local a,b,why=resolveScanInputs(opt,p.value,p.value2)
    if why then return ops.invalid(why) end
    if refine then return ops.launch(p,{refine=true,option=opt,a=a,b=b}) end
    local types={byte=vtByte,word=vtWord,dword=vtDword,qword=vtQword,float=vtSingle,double=vtDouble,string=vtString}
    local widths={byte=1,word=2,dword=4,qword=8,float=4,double=8,string=1}
    local t=ops.default(p.type,"dword")
    if not types[t] then return ops.invalid("Unsupported scan type") end
    local align=p.alignment
    if align==nil then align=tostring(widths[t]) end
    if not ({["1"]=true,["2"]=true,["4"]=true,["8"]=true})[align] or (t=="string" and align~="1") then
        return ops.invalid("Invalid alignment")
    end
    local lo,hi=ops.bounds(p)
    if not lo then return hi end
    local scoped=p.module~=nil or p.start_address~=nil or p.stop_address~=nil
    local width=t=="string" and a and #a or widths[t]
    if scoped and hi-lo < width-1 then return ops.invalid("Range too small for value") end
    local scope=scoped and {lo=lo,hi=hi,last=hi-(width-1)} or nil
    return ops.launch(p,{scope=scope,option=opt,kind=types[t],a=a,b=b,lo=lo,hi=hi,align=align,
        protection=p.protection or "+W-C",async=async,scoped=scoped})
end

function cmd_scan_all(params)
    return ops.scan(params,false,false)
end

function cmd_start_scan(params)
    return ops.scan(params,true,false)
end

function cmd_poll_scan(params)
    if not ops.text(params.scan_id) then return ops.invalid("Expected scan_id") end
    local j=serverState.latest
    if not j or params.scan_id~=j.token then return ops.failure("NOT_FOUND","Unknown scan_id. Start a new scan.") end
    return j.result or {success=true,scan_id=j.token,status="running"}
end
-- <<< END UNIT-25 >>>

function cmd_get_scan_results(params)
    local ok, err = requireProcess()
    if not ok then return err end
    if serverState.scanJob then return ops.failure("BRIDGE_BUSY", "Scan in progress") end
    if params.scan_id~=nil and params.scan_id~=serverState.scanId then
        return ops.failure("NOT_FOUND","Unknown or expired scan_id")
    end
    -- limit: preferred param; max: backward-compat alias
    local limit = ops.default(params.limit,ops.default(params.max,100))
    local offset = ops.default(params.offset,0)
    if not ops.int(limit,1,10000) or not ops.int(offset,0,9007199254740991) then
        return ops.invalid("Invalid scan page")
    end

    if not serverState.scan_foundlist then
        return ops.failure("NOT_FOUND", "No scan results. Run scan_all first.")
    end

    local fl = serverState.scan_foundlist
    local total = serverState.scanCount
    local results = {}

    -- NOTE: unknown-initial-value scans are not individually enumerable via the
    -- foundlist (see resolveScanResultCount()); report the scanned-address total
    -- and signal it so an empty result list isn't mistaken for a scan failure.
    if serverState.scan_is_unknown_first then
        return {
            success = true,
            scan_id = serverState.scanId,
            total = total,
            offset = offset,
            limit = limit,
            returned = 0,
            results = results,
            enumerable = false,
            unknown_initial_value = true,
            note = UNKNOWN_SCAN_NOTE
        }
    end

    local endIdx = math.min(offset + limit, total) - 1

    for index = offset, endIdx do
        local i = serverState.scanBase + index
        -- IMPORTANT: Ensure address has 0x prefix for consistency with all other commands
        local addrStr = fl.getAddress(i)
        local scope=serverState.scanRange
        if scope then
            local a=ops.foundAddress(fl,i)
            if not a or a<scope.lo or a>scope.last then
                return ops.failure("SCAN_ERROR","Out-of-range scan result")
            end
        end
        if addrStr and not addrStr:match("^0x") and not addrStr:match("^0X") then
            addrStr = "0x" .. addrStr
        end
        table.insert(results, {
            address = addrStr,
            value = fl.getValue(i)
        })
    end

    return { success = true, scan_id = serverState.scanId, total = total, offset = offset, limit = limit, returned = #results, results = results }
end

-- ============================================================================
-- COMMAND HANDLERS - NEXT SCAN & WRITE MEMORY (Added by MCP Enhancement)
-- ============================================================================

function cmd_next_scan(params)
    return ops.scan(params,false,true)
end

function cmd_write_integer(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory writing")
    if blocked then return blocked end
    local addr = params.address
    local value = params.value
    local vtype = params.type or "dword"

    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" } end
    if type(value) ~= "number" or value ~= value or value == math.huge or value == -math.huge then
        return { success = false, error = "Value must be a finite number", error_code = "INVALID_PARAMS" }
    end

    if vtype == "byte" then
        if value < -128 or value > 0xFF then
            return { success = false, error = "Value out of range for byte (-128..255)", error_code = "INVALID_PARAMS" }
        end
    elseif vtype == "word" or vtype == "2bytes" then
        if value < -32768 or value > 0xFFFF then
            return { success = false, error = "Value out of range for word (-32768..65535)", error_code = "INVALID_PARAMS" }
        end
    elseif vtype == "dword" or vtype == "4bytes" then
        if value < -2147483648 or value > 0xFFFFFFFF then
            return { success = false, error = "Value out of range for dword (-2147483648..4294967295)", error_code = "INVALID_PARAMS" }
        end
    end

    local ok, res
    if vtype == "byte" then
        ok, res = pcall(writeByte, addr, value)
    elseif vtype == "word" or vtype == "2bytes" then
        ok, res = pcall(writeSmallInteger, addr, value)
    elseif vtype == "dword" or vtype == "4bytes" then
        ok, res = pcall(writeInteger, addr, value)
    elseif vtype == "qword" or vtype == "8bytes" then
        ok, res = pcall(writeQword, addr, value)
    elseif vtype == "float" then
        ok, res = pcall(writeFloat, addr, value)
    elseif vtype == "double" then
        ok, res = pcall(writeDouble, addr, value)
    else
        return { success = false, error = "Unknown type: " .. tostring(vtype), error_code = "INVALID_PARAMS" }
    end

    local writeErr = _checkWriteResult(ok, res, addr, true)
    if writeErr then return writeErr end

    return { success = true, address = toHex(addr), value = value, type = vtype }
end

function cmd_write_memory(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory writing")
    if blocked then return blocked end
    local addr = params.address
    local bytes = params.bytes
    
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" } end
    if not bytes or #bytes == 0 then return { success = false, error = "No bytes provided", error_code = "INVALID_PARAMS" } end
    
    local ok, res = pcall(writeBytes, addr, bytes)
    local writeErr = _checkWriteResult(ok, res, addr)
    if writeErr then return writeErr end
    
    return { success = true, address = toHex(addr), bytes_written = #bytes }
end

function cmd_write_string(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory writing")
    if blocked then return blocked end
    local addr = params.address
    local str = params.value or params.string
    local wide = params.wide or false
    
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" } end
    if not str then return { success = false, error = "No string provided", error_code = "INVALID_PARAMS" } end
    
    local ok, res = pcall(writeString, addr, str, wide)
    local writeErr = _checkWriteResult(ok, res, addr, true)
    if writeErr then return writeErr end
    
    return { success = true, address = toHex(addr), length = #str, wide = wide }
end


-- ============================================================================
-- COMMAND HANDLERS - DISASSEMBLY & ANALYSIS
-- ============================================================================

function cmd_disassemble(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    local count = math.max(1, math.min(params.count or 20, 1000))

    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local allInstructions = {}
    local currentAddr = addr

    for i = 1, count do
        local ok, disasm = pcall(disassemble, currentAddr)
        if not ok or not disasm then break end

        local instSize = getInstructionSize(currentAddr) or 1
        local instBytes = readBytes(currentAddr, instSize, true) or {}
        local bytesHex = {}
        for _, b in ipairs(instBytes) do table.insert(bytesHex, string.format("%02X", b)) end

        table.insert(allInstructions, {
            address = toHex(currentAddr),
            offset = currentAddr - addr,
            size = instSize,
            bytes = table.concat(bytesHex, " "),
            instruction = disasm
        })

        currentAddr = currentAddr + instSize
    end

    local limit, offset, page, total = paginate(params, allInstructions, 100)
    return { success = true, start_address = toHex(addr), total = total, offset = offset, limit = limit, returned = #page, instructions = page }
end

function cmd_get_instruction_info(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    local ok, disasm = pcall(disassemble, addr)
    if not ok or not disasm then
        return { success = false, error_code = "CE_API_ERROR", error = "Failed to disassemble at " .. toHex(addr) }
    end
    local size = getInstructionSize(addr)
    local bytes = readBytes(addr, size or 1, true) or {}
    local bytesHex = {}
    for _, b in ipairs(bytes) do table.insert(bytesHex, string.format("%02X", b)) end
    
    local prevAddr = getPreviousOpcode(addr)
    
    return {
        success = true,
        address = toHex(addr),
        instruction = disasm,
        size = size,
        bytes = table.concat(bytesHex, " "),
        previous_instruction = prevAddr and toHex(prevAddr) or nil
    }
end

function cmd_find_function_boundaries(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    local maxSearch = params.max_search or 4096

    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local is64 = targetIs64Bit()

    local funcStart, prologueType = findFunctionPrologue(addr, maxSearch)

    -- Search forwards along instruction boundaries for return instruction (0xC3 / 0xC2)
    local funcEnd = nil
    if funcStart then
        local fwdBuf = readBytes(funcStart, maxSearch + 16, true)
        if fwdBuf then
            local cur = funcStart
            local limitAddr = funcStart + maxSearch
            while cur <= limitAddr do
                local idx = (cur - funcStart) + 1
                local b = fwdBuf[idx]
                if not b then break end
                if b == 0xC3 or b == 0xC2 then
                    funcEnd = cur
                    break
                end
                local instSize = getInstructionSize(cur)
                if not instSize or instSize <= 0 then
                    cur = cur + 1
                else
                    cur = cur + instSize
                end
            end
        end
    end

    local found = funcStart ~= nil

    return {
        success = true,
        found = found,
        query_address = toHex(addr),
        function_start = funcStart and toHex(funcStart) or nil,
        function_end = funcEnd and toHex(funcEnd) or nil,
        function_size = (funcStart and funcEnd) and (funcEnd - funcStart + 1) or nil,
        prologue_type = prologueType,
        arch = is64 and "x64" or "x86",
        note = not found and "No standard function prologue found within search range" or nil
    }
end

function cmd_analyze_function(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    local is64 = targetIs64Bit()

    local funcStart, prologueType = findFunctionPrologue(addr, 4096)

    if not funcStart then 
        return { 
            success = false, error_code = "NOT_FOUND",
            error = "Could not find function start",
            arch = is64 and "x64" or "x86",
            query_address = toHex(addr)
        } 
    end
    
    -- Analyze calls within function
    local calls = {}
    local funcEnd = nil
    local currentAddr = funcStart
    
    while currentAddr < funcStart + 0x2000 do
        local instSize = getInstructionSize(currentAddr)
        if not instSize or instSize == 0 then break end
        
        local b1 = readBytes(currentAddr, 1, false)
        if b1 == 0xC3 or b1 == 0xC2 then
            funcEnd = currentAddr
            break
        end
        
        -- Detect CALL instructions
        -- E8 xx xx xx xx = relative CALL (most common)
        if b1 == 0xE8 then
            local relOffset = readInteger(currentAddr + 1)
            if relOffset then
                if relOffset > 0x7FFFFFFF then relOffset = relOffset - 0x100000000 end
                table.insert(calls, {
                    call_site = toHex(currentAddr),
                    target = toHex(currentAddr + 5 + relOffset),
                    type = "relative"
                })
            end
        end
        
        -- FF /2 = indirect CALL (ModR/M bits 5..3 == 010 -> (b2 & 0x38) == 0x10)
        if b1 == 0xFF then
            local b2 = readBytes(currentAddr + 1, 1, false)
            if b2 and ((b2 & 0x38) == 0x10) then
                local disasm = disassemble(currentAddr)
                table.insert(calls, {
                    call_site = toHex(currentAddr),
                    instruction = disasm,
                    type = "indirect"
                })
            end
        end
        
        currentAddr = currentAddr + instSize
    end
    
    return {
        success = true,
        function_start = toHex(funcStart),
        function_end = funcEnd and toHex(funcEnd) or nil,
        prologue_type = prologueType,
        arch = is64 and "x64" or "x86",
        call_count = #calls,
        calls = calls
    }
end

-- ============================================================================
-- COMMAND HANDLERS - REFERENCE FINDING
-- ============================================================================

function cmd_find_references(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local targetAddr = params.address

    if type(targetAddr) == "string" then targetAddr = getAddressSafe(targetAddr) end
    if not targetAddr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local is64 = targetIs64Bit()
    local pattern

    -- Convert address to AOB pattern (little-endian)
    if is64 and targetAddr > 0xFFFFFFFF then
        -- 64-bit address: 8 bytes little-endian
        local bytes = {}
        local tempAddr = targetAddr
        for i = 1, 8 do
            bytes[i] = tempAddr % 256
            tempAddr = math.floor(tempAddr / 256)
        end
        pattern = string.format("%02X %02X %02X %02X %02X %02X %02X %02X",
            bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8])
    else
        -- 32-bit address: 4 bytes little-endian
        local b1 = targetAddr % 256
        local b2 = math.floor(targetAddr / 256) % 256
        local b3 = math.floor(targetAddr / 65536) % 256
        local b4 = math.floor(targetAddr / 16777216) % 256
        pattern = string.format("%02X %02X %02X %02X", b1, b2, b3, b4)
    end

    local scanResults = AOBScan(pattern, "+X")
    if not scanResults then
        local limit, offset, page, total = paginate(params, {}, 50)
        return { success = true, target = toHex(targetAddr), total = total, offset = offset, limit = limit, returned = 0, references = {}, arch = is64 and "x64" or "x86" }
    end

    local allRefs = {}
    for i = 0, scanResults.Count - 1 do
        local refAddr = tonumber(scanResults.getString(i), 16)
        local disasm = disassemble(refAddr) or "???"
        allRefs[#allRefs + 1] = { address = toHex(refAddr), instruction = disasm }
    end
    scanResults.destroy()

    local limit, offset, page, total = paginate(params, allRefs, 50)
    return { success = true, target = toHex(targetAddr), total = total, offset = offset, limit = limit, returned = #page, references = page, arch = is64 and "x64" or "x86" }
end

function cmd_find_call_references(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local funcAddr = params.address or params.function_address

    if type(funcAddr) == "string" then funcAddr = getAddressSafe(funcAddr) end
    if not funcAddr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid function address" } end

    -- Collect ALL matching callers to get accurate total for pagination
    local allCallers = {}
    local scanResults = AOBScan("E8 ?? ?? ?? ??", "+X")

    if scanResults then
        for i = 0, scanResults.Count - 1 do
            local callAddr = tonumber(scanResults.getString(i), 16)
            local relOffset = readInteger(callAddr + 1)

            if relOffset then
                if relOffset > 0x7FFFFFFF then relOffset = relOffset - 0x100000000 end
                local target = callAddr + 5 + relOffset

                if target == funcAddr then
                    allCallers[#allCallers + 1] = {
                        caller_address = toHex(callAddr),
                        instruction = disassemble(callAddr) or "???"
                    }
                end
            end
        end
        scanResults.destroy()
    end

    local limit, offset, page, total = paginate(params, allCallers, 100)
    return { success = true, function_address = toHex(funcAddr), total = total, offset = offset, limit = limit, returned = #page, callers = page }
end

-- ============================================================================
-- COMMAND HANDLERS - BREAKPOINTS
-- ============================================================================

local function newHitRingBuffer()
    return { items = {}, head = 1, tail = 0, count = 0 }
end

local function ringBufferToArray(buf)
    local out = {}
    if not buf then return out end
    if type(buf.items) == "table" and type(buf.head) == "number" and type(buf.tail) == "number" then
        local n = 0
        for i = buf.head, buf.tail do
            local v = buf.items[i]
            if v ~= nil then
                n = n + 1
                out[n] = v
            end
        end
        return out
    end
    for i = 1, #buf do out[i] = buf[i] end
    return out
end

local function arrayToHitRingBuffer(arr)
    local items = {}
    local n = #arr
    for i = 1, n do items[i] = arr[i] end
    return { items = items, head = 1, tail = n, count = n }
end

local function appendBreakpointHit(bpId, hitData, maxHits)
    local buf = serverState.breakpoint_hits[bpId]
    if not buf or type(buf.items) ~= "table" then
        buf = newHitRingBuffer()
        serverState.breakpoint_hits[bpId] = buf
    end
    if buf.count >= maxHits then
        buf.items[buf.head] = nil
        buf.head = buf.head + 1
        buf.count = buf.count - 1
        serverState.breakpoint_dropped[bpId] = (serverState.breakpoint_dropped[bpId] or 0) + 1
    end
    buf.tail = buf.tail + 1
    buf.items[buf.tail] = hitData
    buf.count = buf.count + 1
end

local function readValueBySize(addr, size, is64)
    if size == 1 then
        local b = readBytes(addr, 1, true)
        return b and b[1] or nil
    elseif size == 2 then
        return readSmallInteger(addr)
    elseif size == 4 then
        return readInteger(addr)
    elseif size == 8 then
        return readQword(addr)
    end
    return is64 and readQword(addr) or readInteger(addr)
end

-- >>> BEGIN UNIT-25 Leases shared by manual and one-shot debugging <<<
function ops.lease(p,addr,size)
    local ttl=ops.default(p.timeout_ms,60000)
    if not ops.int(ttl,1000,600000) then return nil,ops.invalid("timeout_ms must be 1000..600000") end
    if not serverState.timerReady then return nil,ops.failure("CE_API_UNAVAILABLE","Expiry timer unavailable") end
    if not addr or addr>math.maxinteger-(size-1) then return nil,ops.failure("INVALID_ADDRESS","Invalid debug range") end
    for _,map in ipairs({serverState.breakpoints,serverState.active_watches}) do
        for _,other in pairs(map) do
            if addr<=other.address+(other.size-1) and other.address<=addr+(size-1) then
                return nil,ops.failure("BRIDGE_BUSY","Range already watched")
            end
        end
    end
    return {owner=ops.target(),token=ops.id(),started=getTickCount(),timeout_ms=ttl,address=addr,size=size}
end

function ops.nativeList()
    local ok,list=pcall(debug_getBreakpointList)
    if ok and type(list)=="table" then return list end
end

function ops.release(r)
    if r.released then return true end
    local ok,why=pcall(function()
        if r.watch then
            assert(dbvm_watch_disable(r.id)~=false,"DBVM disable failed")
            serverState.active_watches[r.key]=nil
        else
            assert(ops.matches(r.owner),"Breakpoint target changed")
            if r.nativeId and type(debug_removeBreakpointByID)=="function" then
                assert(debug_removeBreakpointByID(r.nativeId)~=false,"Breakpoint removal failed")
            else
                local list=assert(ops.nativeList(),"Cannot verify ownership")
                local matches=0
                for _,a in pairs(list) do
                    if a==r.address then matches=matches+1 end
                end
                assert(matches<=1,"Ambiguous address ownership")
                if matches==1 then
                    assert(debug_removeBreakpoint(r.address)~=false,"Breakpoint removal failed")
                    for _,a in pairs(assert(ops.nativeList())) do assert(a~=r.address,"Breakpoint still present") end
                end
            end
            local id=r.id
            if r.slot then serverState.hw_bp_slots[r.slot]=nil end
            serverState.breakpoints[id]=nil
            serverState.breakpoint_hits[id]=nil
            serverState.breakpoint_dropped[id]=nil
        end
    end)
    if not ok then
        r.failures=(r.failures or 0)+1
        r.failure=tostring(why)
        log("Resource release failed: "..r.failure)
        return false,r.failure
    end
    r.released=true
    return true
end

function ops.releaseAll()
    for _,map in ipairs({serverState.breakpoints,serverState.active_watches}) do
        for _,r in pairs(map) do ops.release(r) end
    end
end

function ops.expire()
    for _,map in ipairs({serverState.breakpoints,serverState.active_watches}) do
        for _,r in pairs(map) do
            if not r.private and (r.failures or 0)<2 and
                (r.failure or r.callbackError or not ops.matches(r.owner) or ops.elapsed(r.started)>=r.timeout_ms) then
                ops.release(r)
            end
        end
    end
end

function ops.breakpoint(p,kind)
    local ok,err=requireProcess()
    if not ok then return err end
    local a=ops.address(p.address)
    local tid=kind=="thread_bp" and p.thread_id or nil
    if kind=="thread_bp" and not ops.int(tid,1,0xFFFFFFFF) then return ops.invalid("Invalid thread_id") end
    local size=kind=="execute" and 1 or p.size or (tid and 1 or 4)
    if size~=1 and size~=2 and size~=4 and size~=8 then return ops.invalid("Invalid breakpoint size") end
    local access=kind=="execute" and "execute" or (tid and (p.trigger or "execute") or (p.access_type or "w"))
    local trigger=({execute=bptExecute,write=bptWrite,read=bptAccess,access=bptAccess,w=bptWrite,r=bptAccess,rw=bptAccess})[access]
    if not trigger or (kind=="data" and access~="w" and access~="r" and access~="rw") then
        return ops.invalid("Invalid breakpoint access")
    end
    if a and trigger~=bptExecute and (a%size~=0 or (size==8 and not targetIs64Bit())) then
        return ops.invalid("Unsupported or unaligned breakpoint size")
    end
    local r,why=ops.lease(p,a,size)
    if not r then return why end
    local list=ops.nativeList()
    -- Before the first manual breakpoint, CE can have no debugger object
    -- and return nil instead of an empty breakpoint list.
    if not list and type(debug_getBreakpointList)=="function" and not next(serverState.breakpoints) then
        local queried,active=pcall(debug_isDebugging)
        if queried and active==false then list={} end
    end
    if not list then return ops.failure("CE_API_UNAVAILABLE","Cannot verify existing breakpoints") end
    for _,other in pairs(list) do
        -- CE lists addresses without lengths. Exclude possible overlaps with up to 8 bytes.
        if type(other)~="number" or (other>=a-7 and other<=a+(size-1)) then
            return ops.failure("BRIDGE_BUSY","Possible native breakpoint overlap")
        end
    end
    local id=tid and ("thread_"..tid.."_"..toHex(a)) or p.id or tostring(a)
    if not ops.text(id) then return ops.invalid("Invalid breakpoint id") end
    local base,suffix=id,2
    while serverState.breakpoints[id] do id=base.."_"..suffix; suffix=suffix+1 end
    for slot=1,4 do
        if not serverState.hw_bp_slots[slot] then r.slot=slot; break end
    end
    if not r.slot then return ops.failure("OUT_OF_RESOURCES","No free hardware slot") end
    r.id,r.type,r.thread_id=id,kind,tid
    r.max_hits=math.max(1,math.min(tonumber(p.max_hits) or 1000,100000))
    local function onHit()
        local captured,reason=pcall(function()
            if serverState.breakpoints[id]~=r or not ops.matches(r.owner) then return end
            local hit={id=id,address=toHex(a),timestamp=os.time()}
            if kind=="data" then
                local arch=getArchInfo()
                hit.type,hit.breakpoint_type="data_"..access,"hardware_data"
                hit.arch=arch.is64bit and "x64" or "x86"
                hit.value=readValueBySize(a,size,arch.is64bit)
                hit.instruction_address=arch.instPtr and toHex(arch.instPtr)
                hit.instruction=arch.instPtr and disassemble(arch.instPtr) or "???"
            elseif tid then
                hit.handle,hit.thread_id=id,tid
            else
                hit.breakpoint_type="hardware_execute"
                if p.capture_stack then hit.stack=captureStack(p.stack_depth or 16) end
            end
            if kind~="execute" or p.capture_registers~=false then hit.registers=captureRegisters() end
            appendBreakpointHit(id,hit,r.max_hits)
        end)
        if not captured then r.callbackError=tostring(reason) end
        debug_continueFromBreakpoint(co_run)
        return 1
    end
    local installed,accepted,nativeId
    if tid then
        installed,accepted,nativeId=pcall(debug_setBreakpointForThread,tid,a,size,trigger,bpmDebugRegister,onHit)
    else
        installed,accepted,nativeId=pcall(debug_setBreakpoint,a,size,trigger,bpmDebugRegister,onHit)
    end
    local verified=false
    for _,v in pairs(ops.nativeList() or {}) do if v==a then verified=true end end
    -- CE 7.7 returns a debugger-scoped ID record. Pass the original
    -- record back intact. Older bindings may only support addresses.
    if type(nativeId)=="number" or (type(nativeId)=="table" and nativeId.PID==r.owner.pid
        and type(nativeId.ID)=="number" and type(nativeId.DTID)=="number") then
        r.nativeId=nativeId
    end
    if not installed or accepted==false or (not verified and accepted~=true) then
        if verified then
            serverState.breakpoints[id]=r
            ops.release(r)
        end
        return ops.failure("CE_API_ERROR","Native breakpoint installation failed")
    end
    serverState.hw_bp_slots[r.slot]=r
    serverState.breakpoints[id]=r
    serverState.breakpoint_hits[id]=newHitRingBuffer()
    serverState.breakpoint_dropped[id]=0
    local reply={success=true,id=id,address=toHex(a),slot=r.slot,max_hits=r.max_hits,
        timeout_ms=r.timeout_ms,method="hardware_debug_register",size=size}
    if tid then
        reply.bp_handle,reply.trigger,reply.thread_id=id,access,tid
    elseif kind=="data" then
        reply.access_type=access
        reply.effective_access_type=access=="w" and "w" or "rw"
        if access=="r" then reply.note="Hardware reads also include writes" end
    end
    return reply
end

function cmd_set_breakpoint(params)
    return ops.breakpoint(params,"execute")
end

function cmd_set_data_breakpoint(params)
    return ops.breakpoint(params,"data")
end

function cmd_remove_breakpoint(params)
    local r=serverState.breakpoints[params.id]
    if not r then return ops.failure("NOT_FOUND","No owned breakpoint") end
    local ok,err=ops.release(r)
    if not ok then return ops.failure("CE_API_ERROR",err) end
    return {success=true,id=params.id}
end
-- <<< END UNIT-25 >>>

function cmd_get_breakpoint_hits(params)
    local bpId = params.id
    -- Default clear to false (matching Python MCP signature) so pagination never discards unread hits
    local clear = params.clear == true
    local dropped = 0

    if bpId then
        if not serverState.breakpoints[bpId] then return ops.failure("NOT_FOUND","No owned breakpoint") end
        local allHits = ringBufferToArray(serverState.breakpoint_hits[bpId])
        dropped = serverState.breakpoint_dropped[bpId] or 0
        local limit, offset, page, total = paginate(params, allHits, 100)
        if clear and #page > 0 then
            if offset == 0 and #page == total then
                serverState.breakpoint_hits[bpId] = newHitRingBuffer()
                serverState.breakpoint_dropped[bpId] = 0
            else
                -- Remove only the returned slice so unreturned pages are preserved
                local remaining = {}
                local startDrop = offset + 1
                local endDrop = offset + #page
                for i = 1, #allHits do
                    if i < startDrop or i > endDrop then
                        remaining[#remaining + 1] = allHits[i]
                    end
                end
                serverState.breakpoint_hits[bpId] = arrayToHitRingBuffer(remaining)
            end
        end
        return { success = true, total = total, offset = offset, limit = limit, returned = #page, dropped_hits = dropped, hits = page }
    else
        local combined = {}
        local refs = {}
        for id, hitsForBp in pairs(serverState.breakpoint_hits) do
            dropped = dropped + (serverState.breakpoint_dropped[id] or 0)
            local arr = ringBufferToArray(hitsForBp)
            for idx, hit in ipairs(arr) do
                combined[#combined + 1] = hit
                refs[#refs + 1] = { id = id, idx = idx }
            end
        end
        local limit, offset, page, total = paginate(params, combined, 100)
        if clear and #page > 0 then
            if offset == 0 and #page == total then
                serverState.breakpoint_hits = {}
                serverState.breakpoint_dropped = {}
            else
                local toRemove = {}
                for i = offset + 1, offset + #page do
                    local ref = refs[i]
                    if ref then
                        toRemove[ref.id] = toRemove[ref.id] or {}
                        toRemove[ref.id][ref.idx] = true
                    end
                end
                for id, idxSet in pairs(toRemove) do
                    local old = ringBufferToArray(serverState.breakpoint_hits[id])
                    local remaining = {}
                    for idx, hit in ipairs(old) do
                        if not idxSet[idx] then
                            remaining[#remaining + 1] = hit
                        end
                    end
                    serverState.breakpoint_hits[id] = arrayToHitRingBuffer(remaining)
                end
            end
        end
        return { success = true, total = total, offset = offset, limit = limit, returned = #page, dropped_hits = dropped, hits = page }
    end
end

function cmd_list_breakpoints(params)
    local list = {}
    for id, bp in pairs(serverState.breakpoints) do
        table.insert(list, {
            id = id,
            address = toHex(bp.address),
            type = bp.type or "execution",
            slot = bp.slot,
            release_error = bp.failure
        })
    end
    return { success = true, count = #list, breakpoints = list }
end

function cmd_clear_all_breakpoints(params)
    local count,err=0,nil
    for _,bp in pairs(serverState.breakpoints) do
        local ok,why=ops.release(bp)
        if ok then count=count+1 else err=why end
    end
    if err then return ops.failure("CE_API_ERROR",err) end
    return {success=true,removed=count}
end

-- ============================================================================
-- COMMAND HANDLERS - LUA EVALUATION
-- ============================================================================

local function _compileLuaChunk(code, chunkName)
    local env = BRIDGE_SECURITY.allow_shell and _G or makeRestrictedLuaEnv()
    return load(code, chunkName, "t", env)
end

function cmd_evaluate_lua(params)
    local blocked = _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Lua execution")
    if blocked then return blocked end
    local code = params.code
    if not code then return { success = false, error_code = "INVALID_PARAMS", error = "No code provided" } end
    
    local fn, err = _compileLuaChunk(code, "mcp_evaluate_lua")
    if not fn then return { success = false, error_code = "INVALID_PARAMS", error = "Compile error: " .. tostring(err) } end
    
    local ok, result = pcall(fn)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = "Runtime error: " .. tostring(result) } end
    
    return { success = true, result = tostring(result) }
end

-- >>> BEGIN UNIT-22 Threading Sync <<<
-- ============================================================================
-- COMMAND HANDLERS - THREADING & SYNCHRONIZATION
-- These operate on CE's Lua scripting host, NOT the target process.
-- No process guard is needed or appropriate here.
-- ============================================================================

local _unit22_thread_counter = 0

function cmd_create_thread(params)
    local blocked = _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Lua thread execution")
    if blocked then return blocked end
    -- SECURITY WARNING: This tool executes arbitrary Lua code inside CE's process.
    -- It carries the same risk as evaluate_lua. Only use with trusted code.
    local code = params.code
    local arg  = params.arg or ""
    if not code then return { success = false, error_code = "INVALID_PARAMS", error = "No code provided" } end

    local fn, ferr = _compileLuaChunk(code, "mcp_create_thread")
    if not fn then return { success = false, error_code = "INVALID_PARAMS", error = "Compile error: " .. tostring(ferr) } end

    local entry = { thread = nil, done = false }
    local ok, threadObj = pcall(function()
        return createThread(function(thread, a)
            local ran, res = pcall(fn, thread, a)
            entry.done = true
            entry.thread = nil
            if not ran then error(res) end
            return res
        end, arg)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "createThread failed: " .. tostring(threadObj) }
    end
    if threadObj then
        serverState.lua_threads = serverState.lua_threads or {}
        local active = {}
        for _, existing in ipairs(serverState.lua_threads) do
            if type(existing) == "table" and not existing.done and existing.thread then
                active[#active + 1] = existing
            end
        end
        if not entry.done then
            entry.thread = threadObj
            active[#active + 1] = entry
        end
        serverState.lua_threads = active
    end
    _unit22_thread_counter = _unit22_thread_counter + 1
    return { success = true, thread_id = _unit22_thread_counter }
end

function cmd_get_global_variable(params)
    local name = params.name
    if not name then return { success = false, error_code = "INVALID_PARAMS", error = "No variable name provided" } end

    local ok, value = pcall(getGlobalVariable, name)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "getGlobalVariable failed: " .. tostring(value) }
    end
    return { success = true, value = tostring(value) }
end

function cmd_set_global_variable(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Setting CE global variables")
    if blocked then return blocked end
    local name  = params.name
    local value = params.value
    if not name  then return { success = false, error_code = "INVALID_PARAMS", error = "No variable name provided"  } end
    if value == nil then return { success = false, error_code = "INVALID_PARAMS", error = "No value provided" } end

    local ok, err = pcall(setGlobalVariable, name, value)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "setGlobalVariable failed: " .. tostring(err) }
    end
    return { success = true }
end

function cmd_queue_to_main_thread(params)
    local blocked = _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Queued Lua execution")
    if blocked then return blocked end
    -- SECURITY WARNING: This tool executes arbitrary Lua code inside CE's process
    -- on the main thread. It carries the same risk as evaluate_lua.
    local code = params.code
    if not code then return { success = false, error_code = "INVALID_PARAMS", error = "No code provided" } end

    local fn, ferr = _compileLuaChunk(code, "mcp_queue_to_main_thread")
    if not fn then return { success = false, error_code = "INVALID_PARAMS", error = "Compile error: " .. tostring(ferr) } end

    local ok, err = pcall(function()
        queue(function()
            fn()
        end)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "queue failed: " .. tostring(err) }
    end
    return { success = true }
end

function cmd_check_synchronize(params)
    local ok, err = pcall(checkSynchronize)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "checkSynchronize failed: " .. tostring(err) }
    end
    return { success = true }
end

function cmd_in_main_thread(params)
    local ok, result = pcall(inMainThread)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "inMainThread failed: " .. tostring(result) }
    end
    return { success = true, is_main_thread = result == true }
end

-- >>> END UNIT-22 <<<

-- ============================================================================
-- COMMAND HANDLERS - MEMORY REGIONS
-- ============================================================================

function cmd_get_memory_regions(params)
    local regions = {}
    local maxRegions = params.max or 100
    local pageSize = 0x1000  -- 4KB pages
    
    -- Sample memory at common base addresses to find valid regions
    local sampleAddresses = {
        0x00010000, 0x00400000, 0x10000000, 0x20000000, 0x30000000,
        0x40000000, 0x50000000, 0x60000000, 0x70000000
    }
    
    -- Also add addresses from modules we found via AOB scan
    local mzScan = AOBScan("4D 5A 90 00 03 00")
    if mzScan and mzScan.Count > 0 then
        for i = 0, math.min(mzScan.Count - 1, 20) do
            local addr = tonumber(mzScan.getString(i), 16)
            if addr then table.insert(sampleAddresses, addr) end
        end
        mzScan.destroy()
    end
    
    -- Check each sample address for memory protection
    for _, baseAddr in ipairs(sampleAddresses) do
        if #regions >= maxRegions then break end
        
        local ok, prot = pcall(getMemoryProtection, baseAddr)
        if ok and prot then
            -- Found a valid memory page
            local protStr = ""
            if prot.r then protStr = protStr .. "R" end
            if prot.w then protStr = protStr .. "W" end
            if prot.x then protStr = protStr .. "X" end
            
            -- Try to find region size by scanning forward
            local regionSize = pageSize
            for offset = pageSize, 0x1000000, pageSize do
                local ok2, prot2 = pcall(getMemoryProtection, baseAddr + offset)
                if not ok2 or not prot2 or 
                   prot2.r ~= prot.r or prot2.w ~= prot.w or prot2.x ~= prot.x then
                    break
                end
                regionSize = offset + pageSize
            end
            
            table.insert(regions, {
                base = toHex(baseAddr),
                size = regionSize,
                protection = protStr,
                readable = prot.r or false,
                writable = prot.w or false,
                executable = prot.x or false
            })
        end
    end
    
    return { success = true, count = #regions, regions = regions }
end

-- ============================================================================
-- COMMAND HANDLERS - UTILITY
-- ============================================================================

function cmd_ping(params)
    ops.refreshTarget()
    local pid = getValidOpenedProcessID()
    local attached = pid > 0
    local ok, dbvm = pcall(dbvm_initialized)
    local driverOk, driver = pcall(dbk_initialized)
    local archOk, arch = pcall(function() if attached then return targetIs64Bit() end end)
    local reply = {
        active_breakpoints = ops.count(serverState.breakpoints),
        active_dbvm_watches = ops.count(serverState.active_watches),
        process_name = attached and ops.text(process) and process or nil,
        scan_id = serverState.latest and serverState.latest.token,
        last_scan_count = serverState.scanCount,
        success = true,
        version = VERSION,
        timestamp = os.time(),
        process_id = pid,
        message = "CE MCP Bridge v" .. VERSION .. " alive",
        security_policy = {
            profile = BRIDGE_SECURITY.profile,
            allow_memory_write = BRIDGE_SECURITY.allow_memory_write,
            allow_shell = BRIDGE_SECURITY.allow_shell,
            allow_lua_exec = BRIDGE_SECURITY.allow_lua_exec,
            allow_injection = BRIDGE_SECURITY.allow_injection,
            allow_fs_write = BRIDGE_SECURITY.allow_fs_write,
            allow_table_modify = BRIDGE_SECURITY.allow_table_modify,
            allow_gui_input = BRIDGE_SECURITY.allow_gui_input,
            allow_kernel = BRIDGE_SECURITY.allow_kernel,
        }
    }
    -- Expose only the safety checkbox needed by the disposable live suite.
    local checked, query = pcall(function()
        return getSettingsForm().findComponentByName("cbKernelQueryMemoryRegion").Checked
    end)
    if checked and type(query) == "boolean" then reply.query_memory_region_routines = query end
    if driverOk and type(driver) == "boolean" then reply.dbk_loaded = driver end
    if ok and type(dbvm) == "boolean" then reply.dbvm_loaded = dbvm end
    if archOk and type(arch) == "boolean" then reply.is_64bit = arch end
    return reply
end

function cmd_search_string(params)
    local ok, err = requireProcess()
    if not ok then return err end
    local searchStr = params.string or params.pattern
    local wide = params.wide or false
    local limit = params.limit or 100
    
    if type(searchStr) ~= "string" or searchStr == "" then return ops.invalid("No search string") end
    
    -- Convert string to AOB pattern (O(n) table.concat)
    local parts = {}
    for i = 1, #searchStr do
        parts[#parts + 1] = string.format("%02X", searchStr:byte(i))
        if wide then parts[#parts + 1] = "00" end
    end
    local pattern = table.concat(parts, " ")
    
    local results = AOBScan(pattern)
    if not results then return { success = true, count = 0, addresses = {} } end
    
    local addresses = {}
    for i = 0, math.min(results.Count - 1, limit - 1) do
        local addr = tonumber(results.getString(i), 16)
        local preview = readString(addr, 50, wide) or ""
        table.insert(addresses, {
            address = "0x" .. results.getString(i),
            preview = preview
        })
    end
    results.destroy()
    
    return { success = true, count = #addresses, addresses = addresses }
end

-- ============================================================================
-- COMMAND HANDLERS - HIGH-LEVEL ANALYSIS TOOLS
-- ============================================================================

-- Dissect Structure: Uses CE's Structure.autoGuess to map memory into typed fields
function cmd_dissect_structure(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local address = params.address
    local size = params.size or 256
    
    if type(address) == "string" then address = getAddressSafe(address) end
    if not address then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    -- Create a temporary structure and use autoGuess
    local ok, struct = pcall(createStructure, "MCP_TempStruct")
    if not ok or not struct then
        return { success = false, error_code = "CE_API_ERROR", error = "Failed to create structure" }
    end
    
    -- Use the Structure class autoGuess method
    pcall(function() struct:autoGuess(address, 0, size) end)
    
    local elements = {}
    local count = struct.Count or 0
    
    for i = 0, count - 1 do
        local elem = struct.Element[i]
        if elem then
            local val = nil
            -- Try to get current value
            pcall(function() val = elem:getValue(address) end)
            
            table.insert(elements, {
                offset = elem.Offset,
                hex_offset = string.format("+0x%X", elem.Offset),
                name = elem.Name or "",
                vartype = elem.Vartype,
                bytesize = elem.Bytesize,
                current_value = val
            })
        end
    end
    
    -- Cleanup - remove from global list and destroy native TStructure to avoid leaks
    pcall(function() struct:removeFromGlobalStructureList() end)
    pcall(function() struct.destroy() end)
    
    return {
        success = true,
        base_address = toHex(address),
        size_analyzed = size,
        element_count = #elements,
        elements = elements
    }
end

-- Get Thread List: Returns all threads in the attached process
function cmd_get_thread_list(params)
    local list = createStringlist()
    getThreadlist(list)

    local allThreads = {}
    for i = 0, list.Count - 1 do
        local idHex = list[i]
        allThreads[#allThreads + 1] = { id_hex = idHex, id_int = tonumber(idHex, 16) }
    end
    list.destroy()

    local limit, offset, page, total = paginate(params, allThreads, 100)
    return { success = true, total = total, offset = offset, limit = limit, returned = #page, threads = page }
end

-- AutoAssemble: Execute an AutoAssembler script
function cmd_auto_assemble(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "AutoAssembler execution")
    if blocked then return blocked end
    local script = params.script or params.code
    if not script then return { success = false, error = "No script provided", error_code = "INVALID_PARAMS" } end

    -- Block embedded {$lua} / {$luacode} / LuaCall sections unless allow_lua_exec is enabled
    local luaBlocked = _checkEmbeddedLuaSecurity(script)
    if luaBlocked then return luaBlocked end
    
    local success, disableInfo = autoAssemble(script)
    
    if success then
        local result = {
            success = true,
            executed = true
        }
        -- If disable info is returned, include symbol addresses
        if disableInfo and disableInfo.symbols then
            result.symbols = asJsonObject({})
            for name, addr in pairs(disableInfo.symbols) do
                result.symbols[name] = toHex(addr)
            end
        end
        return result
    else
        return {
            success = false,
            error = "AutoAssemble failed: " .. tostring(disableInfo),
            error_code = "INTERNAL_ERROR"
        }
    end
end

-- Enum Memory Regions Full: Uses CE's native enumMemoryRegions for accurate data
function cmd_enum_memory_regions_full(params)
    local ok, regions = pcall(enumMemoryRegions)
    if not ok or not regions then
        return { success = false, error = "enumMemoryRegions failed", error_code = "CE_API_UNAVAILABLE" }
    end

    local allRegions = {}
    for i, r in ipairs(regions) do
        local prot = r.Protect or 0
        local state = r.State or 0
        local baseProt = prot & 0xFF
        local protStr
        if     baseProt == 0x01 then protStr = "NOACCESS"
        elseif baseProt == 0x02 then protStr = "R"
        elseif baseProt == 0x04 then protStr = "RW"
        elseif baseProt == 0x08 then protStr = "WC"
        elseif baseProt == 0x10 then protStr = "X"
        elseif baseProt == 0x20 then protStr = "RX"
        elseif baseProt == 0x40 then protStr = "RWX"
        elseif baseProt == 0x80 then protStr = "XWC"
        else                         protStr = string.format("0x%X", baseProt)
        end
        if (prot & 0x100) ~= 0 then protStr = protStr .. "+GUARD" end
        if (prot & 0x200) ~= 0 then protStr = protStr .. "+NOCACHE" end
        if (prot & 0x400) ~= 0 then protStr = protStr .. "+WRITECOMBINE" end

        allRegions[#allRegions + 1] = {
            base             = toHex(r.BaseAddress or 0),
            allocation_base  = toHex(r.AllocationBase or 0),
            size             = r.RegionSize or 0,
            state            = state,
            protect          = prot,
            protect_string   = protStr,
            type             = r.Type or 0,
            is_committed     = state == 0x1000,
            is_reserved      = state == 0x2000,
            is_free          = state == 0x10000
        }
    end

    local limit, offset, page, total = paginate(params, allRegions, 100)
    return { success = true, total = total, offset = offset, limit = limit, returned = #page, regions = page }
end

-- Read Pointer Chain: Follow a chain of pointers to resolve dynamic addresses
function cmd_read_pointer_chain(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local offsets = params.offsets or {}
    local r = resolveChain(params.base, offsets)
    if not r.ok then
        return { success = false, error_code = "INVALID_ADDRESS", error = r.error, partial_chain = r.chain, failed_at_address = r.failed_at }
    end
    return {
        success = true,
        base = r.base,
        offsets = offsets,
        final_address = r.final_address_hex,
        final_value = r.final_value,
        chain = r.chain
    }
end

-- Get RTTI Class Name: Uses C++ RTTI to identify object types
function cmd_get_rtti_classname(params)
    local address = params.address
    
    if type(address) == "string" then address = getAddressSafe(address) end
    if not address then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    local className = getRTTIClassName(address)
    
    if className then
        return {
            success = true,
            address = toHex(address),
            class_name = className,
            found = true
        }
    else
        return {
            success = true,
            address = toHex(address),
            class_name = nil,
            found = false,
            note = "No RTTI information found at this address"
        }
    end
end

-- Get Address Info: Converts raw address to symbolic name (module+offset)
function cmd_get_address_info(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local address = params.address
    local includeModules = params.include_modules ~= false  -- default true
    local includeSymbols = params.include_symbols ~= false  -- default true
    local includeSections = params.include_sections or false  -- default false
    
    if type(address) == "string" then address = getAddressSafe(address) end
    if not address then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    local symbolicName = getNameFromAddress(address, includeModules, includeSymbols, includeSections)
    
    -- inModule() may fail or return nil in anti-cheat environments, so we check symbolicName too
    local isInModule = false
    local okInMod, inModResult = pcall(inModule, address)
    if okInMod and inModResult then
        isInModule = true
    elseif symbolicName and symbolicName:match("%+") then
        -- symbolicName contains "+" like "game.exe+1000" which means it's in a module
        isInModule = true
    end
    
    -- Ensure symbolic_name has 0x prefix if it's just a hex address
    if symbolicName and symbolicName:match("^%x+$") then
        symbolicName = "0x" .. symbolicName
    end
    
    return {
        success = true,
        address = toHex(address),
        symbolic_name = symbolicName or toHex(address),
        is_in_module = isInModule,
        options_used = {
            include_modules = includeModules,
            include_symbols = includeSymbols,
            include_sections = includeSections
        }
    }
end

-- Checksum Memory: Calculate MD5 hash of a memory region
function cmd_checksum_memory(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local address = params.address
    local size = params.size or 256
    
    if type(address) == "string" then address = getAddressSafe(address) end
    if not address then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    local ok, hash = pcall(md5memory, address, size)
    
    if ok and hash then
        return {
            success = true,
            address = toHex(address),
            size = size,
            md5_hash = hash
        }
    else
        return {
            success = false, error_code = "CE_API_ERROR",
            address = toHex(address),
            size = size,
            error = "Failed to calculate MD5: " .. tostring(hash)
        }
    end
end

-- Generate Signature: Creates a unique AOB pattern for an address (for re-acquisition)
function cmd_generate_signature(params)
    local attached, problem = requireProcess()
    if not attached then return problem end
    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    -- getUniqueAOB(address) returns: AOBString, Offset
    -- It scans for a unique byte pattern that identifies this location
    local ok, signature, offset = pcall(getUniqueAOB, addr)
    
    if not ok then
        return {
            success = false, error_code = "CE_API_ERROR",
            address = toHex(addr),
            error = "getUniqueAOB failed: " .. tostring(signature)
        }
    end
    
    if not signature or signature == "" then
        return {
            success = false, error_code = "NOT_FOUND",
            address = toHex(addr),
            error = "Could not generate unique signature - pattern not unique enough"
        }
    end
    
    -- Calculate signature length (count bytes, wildcards count as 1)
    local byteCount = 0
    for _ in signature:gmatch("%S+") do
        byteCount = byteCount + 1
    end
    
    return {
        success = true,
        address = toHex(addr),
        signature = signature,
        offset_from_start = offset or 0,
        byte_count = byteCount,
        usage_hint = string.format("aob_scan('%s') then add offset %d to reach target", signature, offset or 0)
    }
end

-- ============================================================================
-- DBVM HYPERVISOR TOOLS (Safe Dynamic Tracing - Ring -1)
-- ============================================================================
-- These tools use DBVM (Debuggable Virtual Machine) for hypervisor-level tracing.
-- They are 100% invisible to anti-cheat: no game memory modification, no debug registers.
-- DBVM works at the hypervisor level, beneath the OS, making it undetectable.
-- ============================================================================

-- Get Physical Address: Converts virtual address to physical RAM address
-- Required for DBVM operations which work on physical memory
function cmd_get_physical_address(params)
    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    
    -- Check if DBK (kernel driver) is available
    local ok, phys = pcall(dbk_getPhysicalAddress, addr)
    
    if not ok then
        return {
            success = false, error_code = "DBK_NOT_LOADED",
            virtual_address = toHex(addr),
            error = "DBK driver not loaded. Run dbk_initialize() first or load it via CE settings."
        }
    end
    
    if not phys or phys == 0 then
        return {
            success = false, error_code = "INVALID_ADDRESS",
            virtual_address = toHex(addr),
            error = "Could not resolve physical address. Page may not be present in RAM."
        }
    end
    
    return {
        success = true,
        virtual_address = toHex(addr),
        physical_address = toHex(phys),
        physical_int = phys
    }
end

-- Format one DBVM watch log entry into a consistent schema compatible with analyze_pointer_access.
local function formatDbvmLogEntry(i, entry)
    local ip=entry.RIP or entry.EIP
    local instAddr = ip and toHex(ip) or nil
    local instStr = "???"
    if ip then
        local okDis, dis = pcall(disassemble, ip)
        if okDis and dis then instStr = dis end
    end
    local regs = {
        RAX = entry.RAX and toHex(entry.RAX) or nil,
        RBX = entry.RBX and toHex(entry.RBX) or nil,
        RCX = entry.RCX and toHex(entry.RCX) or nil,
        RDX = entry.RDX and toHex(entry.RDX) or nil,
        RSI = entry.RSI and toHex(entry.RSI) or nil,
        RDI = entry.RDI and toHex(entry.RDI) or nil,
        RBP = entry.RBP and toHex(entry.RBP) or nil,
        RSP = entry.RSP and toHex(entry.RSP) or nil,
        RIP = entry.RIP and toHex(entry.RIP) or nil,
        R8  = entry.R8  and toHex(entry.R8)  or nil,
        R9  = entry.R9  and toHex(entry.R9)  or nil,
        R10 = entry.R10 and toHex(entry.R10) or nil,
        R11 = entry.R11 and toHex(entry.R11) or nil,
        R12 = entry.R12 and toHex(entry.R12) or nil,
        R13 = entry.R13 and toHex(entry.R13) or nil,
        R14 = entry.R14 and toHex(entry.R14) or nil,
        R15 = entry.R15 and toHex(entry.R15) or nil,
        EFLAGS = entry.FLAGS and toHex(entry.FLAGS) or (entry.EFLAGS and toHex(entry.EFLAGS) or nil),
    }
    if not targetIs64Bit() then
        regs={}
        for _,name in ipairs({"AX","BX","CX","DX","SI","DI","BP","SP","IP"}) do
            regs["E"..name]=toHexLow32(entry["E"..name] or entry["R"..name])
        end
        instAddr=regs.EIP
    end
    return {
        hit_number = i,
        instruction_address = instAddr,
        instruction = instStr,
        registers = regs,
    }
end

-- Start DBVM Watch: Hypervisor-level memory access monitoring
-- This is the "Find what writes/reads" equivalent but at Ring -1 (invisible to games)
function ops.ready(fn)
    local ok,value=pcall(fn)
    return ok and value==true
end

function ops.watch(p)
    local ok,err=requireProcess()
    if not ok then return err end
    local a=ops.address(p.address)
    local size,capacity,mode=p.size or 4,p.max_entries or 1000,p.mode or "w"
    if not ops.int(size,1,4096) or not ops.int(capacity,1,100000) or
        (mode~="w" and mode~="r" and mode~="rw" and mode~="x") then return ops.invalid("Invalid watch parameters") end
    if not a then return ops.failure("INVALID_ADDRESS","Invalid address") end
    local r,why=ops.lease(p,p.whole_page and (a & ~4095) or a,p.whole_page and 4096 or size)
    if not r then return why end
    if not ops.ready(dbk_initialized) then return ops.failure("DBK_NOT_LOADED","DBK unavailable") end
    if not ops.ready(dbvm_initialized) then return ops.failure("DBVM_NOT_LOADED","DBVM unavailable") end
    local fn=({w=dbvm_watch_writes,r=dbvm_watch_reads,rw=dbvm_watch_reads,x=dbvm_watch_executes})[mode]
    if not fn or not dbvm_watch_disable or not dbvm_watch_retrievelog or not dbk_getPhysicalAddress then
        return ops.failure("CE_API_UNAVAILABLE","DBVM watch API unavailable")
    end
    local translated,phys=pcall(dbk_getPhysicalAddress,a)
    if not translated or not phys or phys==0 then return ops.failure("INVALID_ADDRESS","Physical address unavailable") end
    local options=1+(p.whole_page and 2 or 0)+(p.log_stack and 8 or 0)
    local started,id=pcall(fn,phys,size,options,capacity)
    if not started or not ops.int(id,0,math.maxinteger) then return ops.failure("CE_API_ERROR","Watch setup failed") end
    r.id,r.watch,r.key,r.physical,r.mode=id,true,toHex(a),phys,mode
    serverState.active_watches[r.key]=r
    return {success=true,status="monitoring",virtual_address=r.key,physical_address=toHex(phys),
        watch_id=id,mode=mode,size=size,timeout_ms=r.timeout_ms,note="Poll and stop before expiry"}
end

function cmd_start_dbvm_watch(params)
    return ops.watch(params)
end

function ops.logs(r,limit)
    local ok,entries=pcall(dbvm_watch_retrievelog,r.id)
    if not ok or type(entries)~="table" then return nil,ops.failure("CE_API_ERROR","Watch retrieval failed") end
    local hits={}
    for i=1,math.min(#entries,limit) do
        local valid,hit=pcall(formatDbvmLogEntry,i,entries[i])
        if not valid then return nil,ops.failure("CE_API_ERROR","Malformed watch record") end
        hits[i]=hit
    end
    return hits
end

function ops.watchResults(params,stop)
    local a=ops.address(params.address)
    if not a then return ops.failure("INVALID_ADDRESS","Invalid address") end
    local r=serverState.active_watches[toHex(a)]
    if not r then return ops.failure("NOT_FOUND","No owned watch") end
    local n=stop and 100000 or (params.max_results or 1000)
    if not ops.int(n,1,100000) then return ops.invalid("Invalid result limit") end
    local hits,err=ops.logs(r,n)
    local elapsed=ops.elapsed(r.started)//1000
    local result={success=true,virtual_address=r.key,physical_address=toHex(r.physical),
        mode=r.mode,hits=hits,hit_count=hits and #hits}
    if stop then
        local ok,reason=ops.release(r)
        if not ok then return ops.failure("CE_API_ERROR",reason) end
        result.duration_seconds=elapsed
    else
        result.status,result.uptime_seconds,result.cleared="active",elapsed,false
        result.release_error=r.failure
        if hits and params.clear~=false and type(dbvm_watch_clearlog)=="function" then
            local ok,cleared=pcall(dbvm_watch_clearlog,r.id)
            result.cleared=ok and cleared==true
        end
    end
    return err or result
end

function cmd_poll_dbvm_watch(params)
    return ops.watchResults(params,false)
end

function cmd_stop_dbvm_watch(params)
    return ops.watchResults(params,true)
end

-- >>> BEGIN UNIT-25 Bounded access observations <<<
function ops.traceStep(j,elapsed)
    local r=j.resource
    if r.callbackError then return ops.failure("CE_API_ERROR","Breakpoint callback failed") end
    local hits,err
    if r.watch then
        hits,err=ops.logs(r,100)
        if not hits then return err end
    else
        hits=ringBufferToArray(serverState.breakpoint_hits[r.id])
    end
    for _,h in ipairs(hits) do
        local ip=h.instruction_address
        if not ip or ip=="nil" or not h.instruction or h.instruction=="???" or not next(h.registers or {}) then
            return ops.failure("CE_API_ERROR","Missing instruction or registers")
        end
        if not j.seen[ip] then
            j.seen[ip]=true
            j.hits[#j.hits+1]={instruction_address=ip,instruction=h.instruction,registers=h.registers,ip_kind="reported_ip"}
            if #j.hits>=j.limit then break end
        end
    end
    if elapsed>=j.duration or #j.hits>=j.limit then
        return {success=true,backend=r.watch and "dbvm" or "hardware",effective_mode=j.mode,
            stop_reason=#j.hits>=j.limit and "max_hits" or "duration",elapsed_ms=elapsed,
            hit_count=#j.hits,hits=j.hits}
    end
end

function ops.releaseTrace(j)
    local r=j.resource
    r.private=nil
    local ok,why=ops.release(r)
    if not ok then return why end
end

function cmd_trace_access_once(params)
    local ok,err=requireProcess()
    if not ok then return err end
    local a=ops.address(params.address)
    if not a then return ops.failure("INVALID_ADDRESS","Invalid trace address") end
    local d,n,mode=ops.default(params.duration_ms,3000),ops.default(params.max_hits,10),ops.default(params.mode,"w")
    if a%4~=0 or not ops.int(d,50,10000) or not ops.int(n,1,100) or
        (mode~="w" and mode~="rw" and mode~="r") then return ops.invalid("Invalid trace parameters") end
    local j,why=ops.job(params,d)
    if not j then return why end
    j.mode=mode=="w" and "w" or "rw"
    local watchFn=({w=dbvm_watch_writes,rw=dbvm_watch_reads})[j.mode]
    local result
    if watchFn and dbk_getPhysicalAddress and dbvm_watch_retrievelog and dbvm_watch_disable
        and ops.ready(dbk_initialized) and ops.ready(dbvm_initialized) then
        result=ops.watch({address=a,mode=j.mode,max_entries=100})
        j.resource=serverState.active_watches[toHex(a)]
    else
        if not debug_setBreakpoint or not debug_getBreakpointList or not ops.ready(debug_isDebugging) then
            return ops.failure("CE_API_UNAVAILABLE","No active supported debugger")
        end
        result=ops.breakpoint({address=a,id=j.token,access_type=j.mode,max_hits=100},"data")
        j.resource=serverState.breakpoints[result.id]
    end
    if not result.success then return result end
    j.resource.private=true
    j.hits,j.seen,j.duration,j.limit={}, {},d,n
    j.step,j.cleanup=ops.traceStep,ops.releaseTrace
    return ops.pending(j)
end
-- <<< END UNIT-25 >>>

-- >>> BEGIN UNIT-23 Debug Multimedia <<<

local progressStateMap = {
    none          = tbpsNone,
    normal        = tbpsNormal,
    paused        = tbpsPaused,
    error         = tbpsError,
    indeterminate = tbpsIndeterminate,
}

function cmd_output_debug_string(params)
    local message = params.message
    if type(message) ~= "string" then
        return { success = false, error = "message must be a string", error_code = "INVALID_PARAMS" }
    end
    local ok, err = pcall(outputDebugString, message)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_speak_text(params)
    local text = params.text
    if type(text) ~= "string" then
        return { success = false, error = "text must be a string", error_code = "INVALID_PARAMS" }
    end
    local ok, err
    if params.english_only then
        ok, err = pcall(speakEnglish, text)
    else
        ok, err = pcall(speak, text)
    end
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_play_sound(params)
    if type(params.filename) ~= "string" or params.filename:find("%.%.") then
        return { success = false, error = "Invalid filename", error_code = "INVALID_PARAMS" }
    end
    local ok, err = pcall(playSound, params.filename)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_beep(params)
    local ok, err = pcall(beep)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_set_progress_state(params)
    local tbState = progressStateMap[params.state]
    if not tbState then
        return { success = false, error = "state must be one of: none, normal, paused, error, indeterminate", error_code = "INVALID_PARAMS" }
    end
    local ok, err = pcall(setProgressState, tbState)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_set_progress_value(params)
    local current = params.current
    local max = params.max
    if type(current) ~= "number" or type(max) ~= "number" then
        return { success = false, error = "current and max must be numbers", error_code = "INVALID_PARAMS" }
    end
    local ok, err = pcall(setProgressValue, current, max)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

-- >>> END UNIT-23 <<<

-- >>> BEGIN UNIT-21 Kernel DBVM <<<
-- ============================================================================
-- COMMAND HANDLERS - KERNEL MODE / DBVM EXTENSIONS (Unit 21)
-- Requires DBK kernel driver and/or DBVM hypervisor to be loaded.
-- ============================================================================

-- MDL handles for active mapMemory() calls are stored in serverState.mapped_memory_mdl,
-- keyed by mapped-address hex string, and released by cleanupZombieState() on stop/restart.
serverState.mapped_memory_mdl = serverState.mapped_memory_mdl or {}

local function dbkNotLoadedError()
    return {
        success = false,
        error = "Kernel driver (DBK) or hypervisor (DBVM) not loaded",
        error_code = "DBK_NOT_LOADED"
    }
end

function cmd_dbk_get_cr0(params)
    local ok, result = pcall(dbk_getCR0)
    if not ok then return dbkNotLoadedError() end
    return { success = true, cr0 = toHex(result) }
end

function cmd_dbk_get_cr3(params)
    local ok, result = pcall(dbk_getCR3)
    if not ok then return dbkNotLoadedError() end
    return { success = true, cr3 = toHex(result) }
end

function cmd_dbk_get_cr4(params)
    local ok, result = pcall(dbk_getCR4)
    if not ok then return dbkNotLoadedError() end
    return { success = true, cr4 = toHex(result) }
end

function cmd_read_process_memory_cr3(params)
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local cr3_str  = params.cr3
    local addr_str = params.address
    local size     = tonumber(params.size)

    if not cr3_str or not addr_str or not size or size <= 0 then
        return { success = false, error = "Parameters cr3, address and size are required", error_code = "INVALID_PARAMS" }
    end
    size = math.min(size, 1048576) -- Cap at 1 MB matching read_memory

    local cr3  = type(cr3_str)  == "string" and getAddressSafe(cr3_str)  or cr3_str
    local addr = type(addr_str) == "string" and getAddressSafe(addr_str) or addr_str
    if not cr3 or not addr then
        return { success = false, error = "Invalid cr3 or address value", error_code = "INVALID_ADDRESS" }
    end

    local ok, byteTable = pcall(readProcessMemoryCR3, cr3, addr, size)
    if not ok then return dbkNotLoadedError() end
    if not byteTable then
        return { success = false, error = "Read failed: page may be paged out or invalid", error_code = "INVALID_ADDRESS" }
    end

    return { success = true, bytes = byteTable, size = #byteTable }
end

function cmd_write_process_memory_cr3(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "CR3 memory writing")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local cr3_str  = params.cr3
    local addr_str = params.address
    local bytes    = params.bytes

    if not cr3_str or not addr_str or not bytes or type(bytes) ~= "table" then
        return { success = false, error_code = "INVALID_PARAMS", error = "Parameters cr3, address and bytes (list) are required" }
    end

    local cr3  = type(cr3_str)  == "string" and getAddressSafe(cr3_str)  or cr3_str
    local addr = type(addr_str) == "string" and getAddressSafe(addr_str) or addr_str
    if not cr3 or not addr then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid cr3 or address value" }
    end

    local ok = pcall(writeProcessMemoryCR3, cr3, addr, bytes)
    if not ok then return dbkNotLoadedError() end

    return { success = true, bytes_written = #bytes }
end

function cmd_map_memory(params)
    local blocked = _checkSecurity("allow_kernel", "CE_MCP_ALLOW_KERNEL", "Kernel memory mapping")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return { success = false, error_code = "NO_PROCESS", error = "No process attached" }
    end

    local addr_str = params.address
    local size     = tonumber(params.size)

    if not addr_str or not size or size <= 0 then
        return { success = false, error_code = "INVALID_PARAMS", error = "Parameters address and size are required" }
    end

    local addr = type(addr_str) == "string" and getAddressSafe(addr_str) or addr_str
    if not addr then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address value" }
    end

    local ok, mappedAddr, mdl = pcall(mapMemory, addr, size)
    if not ok then return dbkNotLoadedError() end
    if not mappedAddr then
        return { success = false, error_code = "CE_API_ERROR", error = "mapMemory failed: address may be invalid or DBK not loaded" }
    end

    local key = toHex(mappedAddr)
    serverState.mapped_memory_mdl[key] = { address = mappedAddr, mdl = mdl }  -- retain address + MDL so unmap_memory/cleanupZombieState can release it

    return { success = true, mapped_address = key }
end

function cmd_unmap_memory(params)
    local blocked = _checkSecurity("allow_kernel", "CE_MCP_ALLOW_KERNEL", "Kernel memory unmapping")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return { success = false, error_code = "NO_PROCESS", error = "No process attached" }
    end

    local addr_str = params.mapped_address
    if not addr_str then
        return { success = false, error_code = "INVALID_PARAMS", error = "Parameter mapped_address is required" }
    end

    local addr = type(addr_str) == "string" and getAddressSafe(addr_str) or addr_str
    if not addr then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid mapped_address value" }
    end

    local key = toHex(addr)
    local entry = serverState.mapped_memory_mdl[key]
    local mdl = type(entry) == "table" and entry.mdl or entry
    local ok  = pcall(unmapMemory, addr, mdl)
    if not ok then return dbkNotLoadedError() end

    serverState.mapped_memory_mdl[key] = nil

    return { success = true }
end

function cmd_dbk_writes_ignore_write_protection(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "DBK write-protection bypass")
    if blocked then return blocked end
    local enable = params.enable
    if type(enable) ~= "boolean" then
        return { success = false, error_code = "INVALID_PARAMS", error = "Parameter enable (boolean) is required" }
    end

    local ok = pcall(dbk_writesIgnoreWriteProtection, enable)
    if not ok then return dbkNotLoadedError() end

    return { success = true }
end

function cmd_get_physical_address_cr3(params)
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return { success = false, error_code = "NO_PROCESS", error = "No process attached" }
    end

    local cr3_str = params.cr3
    local va_str  = params.virtual_address

    if not cr3_str or not va_str then
        return { success = false, error_code = "INVALID_PARAMS", error = "Parameters cr3 and virtual_address are required" }
    end

    local cr3 = type(cr3_str) == "string" and getAddressSafe(cr3_str) or cr3_str
    local va  = type(va_str)  == "string" and getAddressSafe(va_str)  or va_str
    if not cr3 or not va then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid cr3 or virtual_address value" }
    end

    local ok, phys = pcall(getPhysicalAddressCR3, cr3, va)
    if not ok then return dbkNotLoadedError() end
    if not phys then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Address not paged: virtual address may not be mapped in this CR3" }
    end

    return { success = true, physical_address = toHex(phys) }
end

-- >>> END UNIT-21 <<<
-- >>> BEGIN UNIT-20a File IO Clipboard <<<
-- ============================================================================
-- UNIT-20a: Safe File I/O and Clipboard Tools
-- ============================================================================
-- sanitizeFilename() is shared from UNIT-05.

function cmd_file_exists(params)
    local filename = params.filename
    local f, err = sanitizeFilename(filename)
    if not f then return { success = false, error_code = "INVALID_PARAMS", error = err } end
    local ok, result = pcall(fileExists, f)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(result) } end
    return { success = true, exists = result == true }
end

function cmd_delete_file(params)
    local blocked = _checkSecurity("allow_fs_write", "CE_MCP_ALLOW_FS_WRITE", "File deletion")
    if blocked then return blocked end
    local filename = params.filename
    local f, err = sanitizeFilename(filename)
    if not f then return { success = false, error_code = "INVALID_PARAMS", error = err } end
    local ok, result = pcall(deleteFile, f)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(result) } end
    return { success = true }
end

local function listPathEntries(path, ceFn, resultKey)
    local f, err = sanitizeFilename(path)
    if not f then return { success = false, error_code = "INVALID_PARAMS", error = err } end
    local ok, result = pcall(ceFn, f)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(result) } end
    local entries = {}
    if type(result) == "table" then
        for _, v in ipairs(result) do table.insert(entries, v) end
    end
    return { success = true, count = #entries, [resultKey] = entries }
end

function cmd_get_file_list(params)
    return listPathEntries(params.path, getFileList, "files")
end

function cmd_get_directory_list(params)
    return listPathEntries(params.path, getDirectoryList, "directories")
end

function cmd_get_temp_folder(params)
    local ok, result = pcall(getTempFolder)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(result) } end
    return { success = true, path = tostring(result) }
end

function cmd_get_file_version(params)
    local f, err = sanitizeFilename(params.filename)
    if not f then return { success = false, error_code = "INVALID_PARAMS", error = err } end
    -- getFileVersion returns two values; wrap in a closure so pcall captures both
    local ok, errOrRaw, verTable = pcall(function() return getFileVersion(f) end)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(errOrRaw) } end
    if type(verTable) ~= "table" then
        return { success = false, error_code = "CE_API_ERROR", error = "getFileVersion did not return a version table" }
    end
    local major   = verTable.major   or 0
    local minor   = verTable.minor   or 0
    local release = verTable.release or 0
    local build   = verTable.build   or 0
    return {
        success = true,
        major = major,
        minor = minor,
        release = release,
        build = build,
        version_string = string.format("%d.%d.%d.%d", major, minor, release, build)
    }
end

function cmd_read_clipboard(params)
    local ok, result = pcall(readFromClipboard)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(result) } end
    return { success = true, text = tostring(result or "") }
end

function cmd_write_clipboard(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Writing clipboard")
    if blocked then return blocked end
    local text = params.text
    if type(text) ~= "string" then return { success = false, error_code = "INVALID_PARAMS", error = "text must be a string" } end
    local ok, err = pcall(writeToClipboard, text)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

-- >>> END UNIT-20a <<<

-- ============================================================================
-- UNIT-20b: Shell Execution Handlers
-- NOTE: Security gate (CE_MCP_ALLOW_SHELL) is enforced on BOTH Python and Lua sides.
-- ============================================================================

-- run_command: Wraps CE's runCommand(exepath, parameters, pathtoexecutein)
-- Returns output string and exit code. SECURITY: arbitrary code execution.
function cmd_run_command(params)
    local blocked = _checkSecurity("allow_shell", "CE_MCP_ALLOW_SHELL", "Shell execution")
    if blocked then return blocked end
    local command = params.command
    local args = params.args or ""

    if not command or command == "" then
        return { success = false, error_code = "INVALID_PARAMS", error = "No command provided" }
    end

    local ok, output, exitCode = pcall(runCommand, command, args)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "runCommand failed: " .. tostring(output) }
    end

    return {
        success = true,
        output = tostring(output or ""),
        exit_code = tonumber(exitCode) or 0
    }
end

-- shell_execute: Wraps CE's shellExecute(command, parameters, folder, showcommand)
-- SECURITY: arbitrary code execution via Windows ShellExecute.
function cmd_shell_execute(params)
    local blocked = _checkSecurity("allow_shell", "CE_MCP_ALLOW_SHELL", "Shell execution")
    if blocked then return blocked end
    local command = params.command
    local args = params.args or ""
    local verb = string.lower(params.verb or "open")
    local workingDir = params.working_dir or ""
    local showCommand = params.showcommand

    if not command or command == "" then
        return { success = false, error_code = "INVALID_PARAMS", error = "No command provided" }
    end

    -- CE's shellExecute wrapper does not expose an explicit "verb" argument.
    -- Keep compatibility explicit to avoid silent behavior differences.
    if verb ~= "open" then
        return { success = false, error = "Unsupported verb for shell_execute: " .. tostring(verb), error_code = "INVALID_PARAMS" }
    end

    if showCommand ~= nil and type(showCommand) ~= "number" then
        return { success = false, error = "showcommand must be a number when provided", error_code = "INVALID_PARAMS" }
    end

    local ok, err = pcall(shellExecute, command, args, workingDir ~= "" and workingDir or nil, showCommand)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "shellExecute failed: " .. tostring(err) }
    end

    return { success = true }
end

-- >>> END UNIT-20b <<<

-- ============================================================================
-- COMMAND DISPATCHER
-- ============================================================================

-- >>> BEGIN UNIT-19 Structure Management <<<

serverState.structures = serverState.structures or {}
serverState.structure_next_id = serverState.structure_next_id or 1

local vartypeMap = {
    byte      = vtByte,
    word      = vtWord,
    dword     = vtDword,
    qword     = vtQword,
    float     = vtSingle,
    single    = vtSingle,
    double    = vtDouble,
    string    = vtString,
    aob       = vtByteArray,
    bytearray = vtByteArray,
    pointer   = vtPointer,
}

-- Constant reverse map; hoisted so it is not reallocated on every call.
local vtypeNames = {
    [vtByte]      = "byte",
    [vtWord]      = "word",
    [vtDword]     = "dword",
    [vtQword]     = "qword",
    [vtSingle]    = "float",
    [vtDouble]    = "double",
    [vtString]    = "string",
    [vtByteArray] = "aob",
    [vtPointer]   = "pointer",
}

local function vtypeToString(vt)
    return vtypeNames[vt] or tostring(vt)
end

-- Hoisted so it is not re-created on every export call.
local function xmlEscape(s)
    s = tostring(s)
    s = s:gsub("&", "&amp;")
    s = s:gsub("<", "&lt;")
    s = s:gsub(">", "&gt;")
    s = s:gsub('"', "&quot;")
    s = s:gsub("'", "&apos;")
    return s
end

-- Returns structure object on success, or nil + error-result table on failure.
local function resolveStructure(params)
    local sid = params.structure_id
    if not sid then
        return nil, { success = false, error = "structure_id is required", error_code = "INVALID_PARAMS" }
    end
    local structure = serverState.structures[sid]
    if not structure then
        return nil, { success = false, error = "Unknown structure_id: " .. tostring(sid), error_code = "NOT_FOUND" }
    end
    return structure, nil
end

-- Reads element properties via pcall-guarded property access.
local function readElementProps(el)
    local name, offset, vt, size
    pcall(function() name   = el.Name    end)
    pcall(function() offset = el.Offset  end)
    pcall(function() vt     = el.Vartype end)
    pcall(function() size   = el.Bytesize end)
    return name or "", offset or 0, vt, size or 0
end

function cmd_create_structure(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating CE structures")
    if blocked then return blocked end
    local name = params.name
    if not name or name == "" then
        return { success = false, error = "name is required", error_code = "INVALID_PARAMS" }
    end

    local ok, structure = pcall(createStructure, name)
    if not ok or not structure then
        return { success = false, error = "createStructure failed: " .. tostring(structure), error_code = "CE_API_UNAVAILABLE" }
    end

    local ok2, err2 = pcall(function() structure.addToGlobalStructureList() end)
    if not ok2 then
        return { success = false, error = "addToGlobalStructureList failed: " .. tostring(err2), error_code = "CE_API_UNAVAILABLE" }
    end

    local id = serverState.structure_next_id
    serverState.structure_next_id = serverState.structure_next_id + 1
    serverState.structures[id] = structure

    return { success = true, structure_id = id }
end

function cmd_get_structure_by_name(params)
    local name = params.name
    if not name or name == "" then
        return { success = false, error = "name is required", error_code = "INVALID_PARAMS" }
    end

    local ok, count = pcall(getStructureCount)
    if not ok then
        return { success = false, error = "getStructureCount failed: " .. tostring(count), error_code = "CE_API_UNAVAILABLE" }
    end

    for i = 0, count - 1 do
        local ok2, s = pcall(getStructure, i)
        if ok2 and s then
            local ok3, sname = pcall(function() return s.Name end)
            if ok3 and sname == name then
                local sid = nil
                for id, stored in pairs(serverState.structures) do
                    local ok4, sn = pcall(function() return stored.Name end)
                    if ok4 and sn == name then sid = id; break end
                end
                if not sid then
                    sid = serverState.structure_next_id
                    serverState.structure_next_id = serverState.structure_next_id + 1
                    serverState.structures[sid] = s
                end
                local ok5, sz  = pcall(function() return s.Size end)
                local ok6, cnt = pcall(function() return s.Count end)
                return {
                    success       = true,
                    structure_id  = sid,
                    name          = name,
                    element_count = ok6 and cnt or 0,
                    size          = ok5 and sz  or 0,
                }
            end
        end
    end

    return { success = false, error = "Structure not found: " .. name, error_code = "NOT_FOUND" }
end

function cmd_add_element_to_structure(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Modifying CE structures")
    if blocked then return blocked end
    local ename  = params.name
    local offset = params.offset
    local etype  = params.type

    local structure, err = resolveStructure(params)
    if not structure then return err end

    if not ename or offset == nil or not etype then
        return { success = false, error = "name, offset, type are required", error_code = "INVALID_PARAMS" }
    end

    local vt = vartypeMap[string.lower(tostring(etype))]
    if not vt then
        return { success = false, error = "Unknown type: " .. tostring(etype), error_code = "INVALID_PARAMS" }
    end

    local ok, element = pcall(function() return structure.addElement() end)
    if not ok or not element then
        return { success = false, error = "addElement failed: " .. tostring(element), error_code = "CE_API_UNAVAILABLE" }
    end

    local ok2, err2 = pcall(function()
        element.Name    = ename
        element.Offset  = offset
        element.Vartype = vt
    end)
    if not ok2 then
        return { success = false, error = "Setting element properties failed: " .. tostring(err2), error_code = "CE_API_UNAVAILABLE" }
    end

    local ok3, cnt = pcall(function() return structure.Count end)
    local idx = (ok3 and cnt) and (cnt - 1) or nil

    return { success = true, element_index = idx }
end

function cmd_get_structure_elements(params)
    local structure, err = resolveStructure(params)
    if not structure then return err end

    local ok, cnt = pcall(function() return structure.Count end)
    if not ok then
        return { success = false, error = "Failed to read structure count: " .. tostring(cnt), error_code = "CE_API_UNAVAILABLE" }
    end

    local elements = {}
    for i = 0, cnt - 1 do
        local ok2, el = pcall(function() return structure.getElement(i) end)
        if ok2 and el then
            local elName, elOffset, elVt, elSize = readElementProps(el)
            elements[#elements + 1] = {
                name   = elName,
                offset = elOffset,
                type   = vtypeToString(elVt),
                size   = elSize,
            }
        end
    end

    return { success = true, structure_id = params.structure_id, elements = elements }
end

function cmd_export_structure_to_xml(params)
    local structure, err = resolveStructure(params)
    if not structure then return err end

    local ok, sname = pcall(function() return structure.Name end)
    if not ok then sname = "Unknown" end
    local ok2, sz  = pcall(function() return structure.Size end)
    if not ok2 then sz = 0 end
    local ok3, cnt = pcall(function() return structure.Count end)
    if not ok3 then cnt = 0 end

    local lines = {}
    lines[#lines + 1] = '<?xml version="1.0" encoding="utf-8"?>'
    lines[#lines + 1] = string.format('<Structure Name="%s" Size="%d">', xmlEscape(sname), sz)

    for i = 0, cnt - 1 do
        local ok4, el = pcall(function() return structure.getElement(i) end)
        if ok4 and el then
            local elName, elOffset, elVt, elSize = readElementProps(el)
            lines[#lines + 1] = string.format(
                '  <Element Name="%s" Offset="%d" Type="%s" Size="%d"/>',
                xmlEscape(elName), elOffset, xmlEscape(vtypeToString(elVt)), elSize
            )
        end
    end

    lines[#lines + 1] = '</Structure>'

    return { success = true, xml = table.concat(lines, "\n") }
end

function cmd_delete_structure(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Deleting CE structures")
    if blocked then return blocked end
    local structure, err = resolveStructure(params)
    if not structure then return err end

    pcall(function() structure.removeFromGlobalStructureList() end)
    pcall(function() structure.destroy() end)

    serverState.structures[params.structure_id] = nil
    return { success = true }
end
-- >>> BEGIN UNIT-18 Cheat Table Records <<<

local UNIT18_TYPE_MAP = {
    byte      = "vtByte",
    word      = "vtWord",
    dword     = "vtDword",
    qword     = "vtQword",
    float     = "vtSingle",
    single    = "vtSingle",
    double    = "vtDouble",
    string    = "vtString",
    bytearray = "vtByteArray",
    aob       = "vtByteArray",
}

-- Returns (al, nil) on success or (nil, error-response-table) on failure.
local function unit18_get_al()
    local ok, al = pcall(getAddressList)
    if not ok or not al then
        return nil, { success = false, error = "Cannot get AddressList", error_code = "CE_API_UNAVAILABLE" }
    end
    return al, nil
end

-- Returns (rec, nil) on success or (nil, error-response-table) when not found.
local function unit18_get_rec_by_id(al, id)
    local ok, rec = pcall(function() return al:getMemoryRecordByID(id) end)
    if not ok or not rec then
        return nil, { success = false, error = "Memory record not found", error_code = "NOT_FOUND" }
    end
    return rec, nil
end

-- Validates a table-file path: non-empty string, no directory traversal.
local function unit18_check_filename(filename)
    local ok, err = sanitizeFilename(filename)
    if not ok then
        return { success = false, error = err, error_code = "INVALID_PARAMS" }
    end
end

local function unit18_rec_to_table(rec)
    if not rec then return nil end

    local function prop(name)
        local ok, v = pcall(function() return rec[name] end)
        return ok and v or nil
    end

    local offsetCount = prop("OffsetCount") or 0
    local offsets = {}
    for i = 0, offsetCount - 1 do
        local ok, off = pcall(function() return rec.Offset[i] end)
        table.insert(offsets, ok and off or nil)
    end

    return {
        id          = prop("ID"),
        description = prop("Description") or "",
        address     = prop("Address")     or "",
        type        = prop("VarType")     or "",
        value       = prop("Value")       or "",
        offsets     = offsets,
        enabled     = prop("Active")      or false,
        is_group_header = prop("IsGroupHeader") or false,
    }
end

local function unit18_attach_parent(al, rec, parentId)
    if parentId == nil then return nil end
    local parent, perr = unit18_get_rec_by_id(al, parentId)
    if not parent then
        pcall(function() rec:delete() end)
        return perr
    end
    local ok, err = pcall(function() rec:appendToEntry(parent) end)
    if not ok then
        pcall(function() rec:delete() end)
        return { success = false, error = "Failed to attach to parent record: " .. tostring(err), error_code = "INTERNAL_ERROR" }
    end
    return nil
end

function cmd_load_table(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Loading cheat tables")
    if blocked then return blocked end
    local filename = params.filename
    local err = unit18_check_filename(filename)
    if err then return err end

    -- When Lua execution or injection is restricted, inspect table contents before loading.
    if not BRIDGE_SECURITY.allow_lua_exec or not BRIDGE_SECURITY.allow_injection then
        if tostring(filename):lower():match("%.cetrainer$") and not BRIDGE_SECURITY.allow_lua_exec then
            return _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Loading .cetrainer tables")
        end
        local fh = io and io.open and io.open(filename, "rb")
        if fh then
            local maxInspectBytes = 16 * 1024 * 1024
            local content = fh:read(maxInspectBytes + 1)
            fh:close()
            if content then
                if #content > maxInspectBytes then
                    return {
                        success = false,
                        error = "Table exceeds 16 MiB safety inspection limit while Lua/injection capabilities are disabled.",
                        error_code = "PERMISSION_DENIED",
                    }
                end
                local lower = content:lower():gsub("<luascript[^>]*/%s*>", "")
                if not BRIDGE_SECURITY.allow_lua_exec then
                    for body in lower:gmatch("<luascript[%s>][^>]*>(.-)</luascript>") do
                        if body:find("%S") then
                            return _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Loading cheat tables with embedded <LuaScript>")
                        end
                    end
                    for body in lower:gmatch("<luascript>(.-)</luascript>") do
                        if body:find("%S") then
                            return _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Loading cheat tables with embedded <LuaScript>")
                        end
                    end
                    local stripped = lower:gsub("<luascript>.-</luascript>", ""):gsub("<luascript%s[^>]*>.-</luascript>", "")
                    if stripped:find("<luascript[%s>]") or stripped:find("<luascript$") then
                        return _checkSecurity("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Loading cheat tables with unclosed <LuaScript>")
                    end
                end
                for scriptBody in content:gmatch("<[Aa][Ss][Ss][Ee][Mm][Bb][Ll][Ee][Rr][Ss][Cc][Rr][Ii][Pp][Tt][^>]*>(.-)</[Aa][Ss][Ss][Ee][Mm][Bb][Ll][Ee][Rr][Ss][Cc][Rr][Ii][Pp][Tt]>") do
                    local scriptBlocked = _checkEmbeddedLuaSecurity(scriptBody)
                    if scriptBlocked then return scriptBlocked end
                end
            end
        end
    end

    local ok, cerr = pcall(loadTable, filename, params.merge or false)
    if not ok then
        return { success = false, error = tostring(cerr), error_code = "INTERNAL_ERROR" }
    end
    return { success = true }
end

function cmd_save_table(params)
    local blocked = _checkSecurity("allow_fs_write", "CE_MCP_ALLOW_FS_WRITE", "Saving cheat tables")
    if blocked then return blocked end
    local filename = params.filename
    local err = unit18_check_filename(filename)
    if err then return err end

    local ok, cerr = pcall(saveTable, filename, params.protect or false)
    if not ok then
        return { success = false, error = tostring(cerr), error_code = "INTERNAL_ERROR" }
    end
    return { success = true }
end

function cmd_get_address_list(params)
    local offset = math.max(0, tonumber(params.offset) or 0)
    local limit  = math.max(1, math.min(tonumber(params.limit) or 100, 10000))

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local okC, count = pcall(function() return al.Count end)
    if not okC then count = 0 end

    local records = {}
    local returned = 0
    for i = offset, math.min(offset + limit - 1, count - 1) do
        local okR, rec = pcall(function() return al[i] end)
        if okR and rec then
            table.insert(records, unit18_rec_to_table(rec))
            returned = returned + 1
        end
    end

    return {
        success  = true,
        total    = count,
        offset   = offset,
        limit    = limit,
        returned = returned,
        records  = records,
    }
end

function cmd_get_memory_record(params)
    local id   = params.id
    local desc = params.description

    if id == nil and desc == nil then
        return { success = false, error = "id or description required", error_code = "INVALID_PARAMS" }
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local rec
    if id ~= nil then
        local ok
        ok, rec = pcall(function() return al:getMemoryRecordByID(id) end)
        if not ok then rec = nil end
    else
        local ok
        ok, rec = pcall(function() return al:getMemoryRecordByDescription(desc) end)
        if not ok then rec = nil end
    end

    if not rec then
        return { success = false, error = "Memory record not found", error_code = "NOT_FOUND" }
    end

    return { success = true, record = unit18_rec_to_table(rec) }
end

function cmd_create_memory_record(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating memory records")
    if blocked then return blocked end
    local description = params.description
    local address     = params.address
    local typeStr     = string.lower(params.type or "dword")

    if type(description) ~= "string" or description == "" then
        return { success = false, error = "description required", error_code = "INVALID_PARAMS" }
    end
    if type(address) ~= "string" or address == "" then
        return { success = false, error = "address required", error_code = "INVALID_PARAMS" }
    end

    local vtName = UNIT18_TYPE_MAP[typeStr]
    if not vtName then
        return { success = false, error = "Unknown type: " .. typeStr, error_code = "INVALID_PARAMS" }
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local okC, rec = pcall(function() return al:createMemoryRecord() end)
    if not okC or not rec then
        return { success = false, error = tostring(rec), error_code = "INTERNAL_ERROR" }
    end

    -- Helper: set a property, rolling back the record on failure.
    local function set_prop(name, val)
        local ok = pcall(function() rec[name] = val end)
        if not ok then
            pcall(function() rec:delete() end)
            return { success = false, error = "Failed to set " .. name, error_code = "INTERNAL_ERROR" }
        end
    end

    local perr = set_prop("Description", description)
    if perr then return perr end

    perr = set_prop("Address", address)
    if perr then return perr end

    -- VarType accepts the string constant name; fall back to the global numeric value.
    if not pcall(function() rec.VarType = vtName end) then
        pcall(function() rec.VarType = _G[vtName] end)
    end

    local okId, recId = pcall(function() return rec.ID end)
    if not okId then recId = nil end

    return { success = true, id = recId, record = unit18_rec_to_table(rec) }
end

function cmd_delete_memory_record(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Deleting memory records")
    if blocked then return blocked end
    local id = params.id
    if id == nil then
        return { success = false, error = "id required", error_code = "INVALID_PARAMS" }
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local rec, rerr = unit18_get_rec_by_id(al, id)
    if not rec then return rerr end

    local ok, cerr = pcall(function() rec:delete() end)
    if not ok then
        return { success = false, error = tostring(cerr), error_code = "INTERNAL_ERROR" }
    end

    return { success = true }
end

function cmd_get_memory_record_value(params)
    local id = params.id
    if id == nil then
        return { success = false, error = "id required", error_code = "INVALID_PARAMS" }
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local rec, rerr = unit18_get_rec_by_id(al, id)
    if not rec then return rerr end

    local ok, value = pcall(function() return rec.Value end)
    if not ok then
        return { success = false, error = tostring(value), error_code = "INTERNAL_ERROR" }
    end

    return { success = true, value = tostring(value or "") }
end

function cmd_set_memory_record_value(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Setting memory record values")
    if blocked then return blocked end
    local id    = params.id
    local value = params.value
    if id == nil then
        return { success = false, error = "id required", error_code = "INVALID_PARAMS" }
    end
    if value == nil then
        return { success = false, error = "value required", error_code = "INVALID_PARAMS" }
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local rec, rerr = unit18_get_rec_by_id(al, id)
    if not rec then return rerr end

    local ok, cerr = pcall(function() rec.Value = tostring(value) end)
    if not ok then
        return { success = false, error = tostring(cerr), error_code = "INTERNAL_ERROR" }
    end

    return { success = true }
end

function cmd_create_pointer_record(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating pointer records")
    if blocked then return blocked end
    local description = params.description
    local base        = params.base
    local offsets     = params.offsets
    local typeStr     = string.lower(params.type or "dword")
    local parentId    = params.parent_id

    if type(description) ~= "string" or description == "" then
        return { success = false, error = "description required", error_code = "INVALID_PARAMS" }
    end
    if type(base) ~= "string" or base == "" then
        return { success = false, error = "base address or symbol required", error_code = "INVALID_PARAMS" }
    end
    if type(offsets) ~= "table" or #offsets == 0 then
        return { success = false, error = "offsets must be a non-empty array of integers", error_code = "INVALID_PARAMS" }
    end

    local vtName = UNIT18_TYPE_MAP[typeStr]
    if not vtName then
        return { success = false, error = "Unknown type: " .. typeStr, error_code = "INVALID_PARAMS" }
    end

    local parsedOffsets = {}
    for i = 1, #offsets do
        local v = parseHexOrInt(offsets[i])
        if type(v) ~= "number" then
            return { success = false, error = "Invalid offset at index " .. tostring(i), error_code = "INVALID_PARAMS" }
        end
        parsedOffsets[i] = math.floor(v)
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local okC, rec = pcall(function() return al:createMemoryRecord() end)
    if not okC or not rec then
        return { success = false, error = tostring(rec), error_code = "INTERNAL_ERROR" }
    end

    local okSet, setErr = pcall(function()
        rec.Description = description
        rec.Address = base
        if not pcall(function() rec.VarType = vtName end) then
            rec.VarType = _G[vtName]
        end
        -- CE MemoryRecord stores Offset[0] as the LAST (final) offset in the chain,
        -- while MCP pointer chains pass offsets top-down [first, ..., last].
        local n = #parsedOffsets
        rec.OffsetCount = n
        for i = 0, n - 1 do
            rec.Offset[i] = parsedOffsets[n - i]
        end
    end)
    if not okSet then
        pcall(function() rec:delete() end)
        return { success = false, error = "Failed to configure pointer record: " .. tostring(setErr), error_code = "INTERNAL_ERROR" }
    end

    local perr = unit18_attach_parent(al, rec, parentId)
    if perr then return perr end

    local okId, recId = pcall(function() return rec.ID end)
    return { success = true, id = okId and recId or nil, record = unit18_rec_to_table(rec) }
end

function cmd_create_script_record(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating script records")
    if blocked then return blocked end
    local description = params.description
    local script      = params.script
    local parentId    = params.parent_id

    if type(description) ~= "string" or description == "" then
        return { success = false, error = "description required", error_code = "INVALID_PARAMS" }
    end
    if type(script) ~= "string" or script == "" then
        return { success = false, error = "script required", error_code = "INVALID_PARAMS" }
    end

    local luaBlocked = _checkEmbeddedLuaSecurity(script)
    if luaBlocked then return luaBlocked end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local okC, rec = pcall(function() return al:createMemoryRecord() end)
    if not okC or not rec then
        return { success = false, error = tostring(rec), error_code = "INTERNAL_ERROR" }
    end

    local okSet, setErr = pcall(function()
        rec.Description = description
        if not pcall(function() rec.Type = vtAutoAssembler end) then
            rec.VarType = "vtAutoAssembler"
        end
        rec.Script = script
    end)
    if not okSet then
        pcall(function() rec:delete() end)
        return { success = false, error = "Failed to configure script record: " .. tostring(setErr), error_code = "INTERNAL_ERROR" }
    end

    local perr = unit18_attach_parent(al, rec, parentId)
    if perr then return perr end

    local okId, recId = pcall(function() return rec.ID end)
    return { success = true, id = okId and recId or nil, record = unit18_rec_to_table(rec) }
end

function cmd_create_group_header(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating group headers")
    if blocked then return blocked end
    local description = params.description
    local parentId    = params.parent_id

    if type(description) ~= "string" or description == "" then
        return { success = false, error = "description required", error_code = "INVALID_PARAMS" }
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local okC, rec = pcall(function() return al:createMemoryRecord() end)
    if not okC or not rec then
        return { success = false, error = tostring(rec), error_code = "INTERNAL_ERROR" }
    end

    local okSet, setErr = pcall(function()
        rec.Description = description
        rec.IsGroupHeader = true
    end)
    if not okSet then
        pcall(function() rec:delete() end)
        return { success = false, error = "Failed to configure group header: " .. tostring(setErr), error_code = "INTERNAL_ERROR" }
    end

    local perr = unit18_attach_parent(al, rec, parentId)
    if perr then return perr end

    local okId, recId = pcall(function() return rec.ID end)
    return { success = true, id = okId and recId or nil, record = unit18_rec_to_table(rec) }
end

function cmd_set_memory_record_active(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Toggling memory record active state")
    if blocked then return blocked end

    local id     = params.id
    local active = params.active
    if id == nil then
        return { success = false, error = "id required", error_code = "INVALID_PARAMS" }
    end
    if type(active) ~= "boolean" then
        return { success = false, error = "active (boolean) required", error_code = "INVALID_PARAMS" }
    end

    local al, aerr = unit18_get_al()
    if not al then return aerr end

    local rec, rerr = unit18_get_rec_by_id(al, id)
    if not rec then return rerr end

    -- Enforce embedded {$lua}/{$c}/LoadLibrary/CreateThread gate on BOTH activation and deactivation
    local okSc, sc = pcall(function() return rec.Script end)
    if okSc and type(sc) == "string" and sc ~= "" then
        local luaBlocked = _checkEmbeddedLuaSecurity(sc)
        if luaBlocked then return luaBlocked end
    end

    local ok, cerr = pcall(function() rec.Active = active end)
    if not ok then
        return { success = false, error = tostring(cerr), error_code = "INTERNAL_ERROR" }
    end

    local okAct, currentActive = pcall(function() return rec.Active end)
    return {
        success = true,
        id = id,
        requested = active,
        active = okAct and currentActive or false,
        record = unit18_rec_to_table(rec),
    }
end

-- >>> END UNIT-19 <<<

-- >>> END UNIT-18 <<<

-- >>> BEGIN UNIT-17 Input Automation <<<
-- ============================================================================
-- COMMAND HANDLERS - INPUT AUTOMATION (mouse, keyboard, screen)
-- These APIs operate system-wide and require NO attached process.
-- ============================================================================

-- Shared helpers (local to this section)
local function parse_xy(params)
    if params.x == nil then return nil, nil, "Missing parameter: x" end
    if params.y == nil then return nil, nil, "Missing parameter: y" end
    local x, y = tonumber(params.x), tonumber(params.y)
    if x == nil or y == nil then return nil, nil, "Parameters x and y must be numbers" end
    return x, y, nil
end

local function parse_vk(params)
    if params.vk == nil then return nil, "Missing parameter: vk (Windows virtual-key code, e.g. 0x41 for 'A')" end
    local vk = tonumber(params.vk)
    if vk == nil then return nil, "Parameter vk must be a number" end
    return vk, nil
end

-- Execute a no-return CE key API (keyDown / keyUp / doKeyPress) and return {success}.
local function run_key_action(fn, vk, fn_name)
    local ok, err = pcall(fn, vk)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = fn_name .. " failed: " .. tostring(err) } end
    return { success = true }
end

function cmd_get_pixel(params)
    local x, y, err = parse_xy(params)
    if err then return { success = false, error_code = "INVALID_PARAMS", error = err } end

    local ok, rgb = pcall(getPixel, x, y)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = "getPixel failed: " .. tostring(rgb) } end
    -- Windows COLORREF format: 0x00BBGGRR
    local r = rgb % 256
    local g = math.floor(rgb / 256) % 256
    local b = math.floor(rgb / 65536) % 256
    return { success = true, r = r, g = g, b = b, rgb = rgb }
end

function cmd_get_mouse_pos(params)
    local ok, x, y = pcall(getMousePos)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = "getMousePos failed: " .. tostring(x) } end
    return { success = true, x = x, y = y }
end

function cmd_set_mouse_pos(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Mouse input automation")
    if blocked then return blocked end
    local x, y, err = parse_xy(params)
    if err then return { success = false, error_code = "INVALID_PARAMS", error = err } end

    local ok, e = pcall(setMousePos, x, y)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = "setMousePos failed: " .. tostring(e) } end
    return { success = true }
end

function cmd_is_key_pressed(params)
    local vk, err = parse_vk(params)
    if err then return { success = false, error_code = "INVALID_PARAMS", error = err } end

    local ok, pressed = pcall(isKeyPressed, vk)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = "isKeyPressed failed: " .. tostring(pressed) } end
    return { success = true, pressed = pressed == true }
end

function cmd_key_down(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Keyboard input automation")
    if blocked then return blocked end
    local vk, err = parse_vk(params)
    if err then return { success = false, error_code = "INVALID_PARAMS", error = err } end
    return run_key_action(keyDown, vk, "keyDown")
end

function cmd_key_up(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Keyboard input automation")
    if blocked then return blocked end
    local vk, err = parse_vk(params)
    if err then return { success = false, error_code = "INVALID_PARAMS", error = err } end
    return run_key_action(keyUp, vk, "keyUp")
end

function cmd_do_key_press(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Keyboard input automation")
    if blocked then return blocked end
    local vk, err = parse_vk(params)
    if err then return { success = false, error_code = "INVALID_PARAMS", error = err } end
    return run_key_action(doKeyPress, vk, "doKeyPress")
end

function cmd_get_screen_info(params)
    local ok_w, width  = pcall(getScreenWidth)
    local ok_h, height = pcall(getScreenHeight)
    local ok_d, dpi    = pcall(getScreenDPI)

    if not ok_w then return { success = false, error_code = "CE_API_ERROR", error = "getScreenWidth failed: " .. tostring(width) } end
    if not ok_h then return { success = false, error_code = "CE_API_ERROR", error = "getScreenHeight failed: " .. tostring(height) } end
    if not ok_d then return { success = false, error_code = "CE_API_ERROR", error = "getScreenDPI failed: " .. tostring(dpi) } end

    return { success = true, width = width, height = height, dpi = dpi }
end

-- >>> END UNIT-17 <<<

-- >>> BEGIN UNIT-16 Window GUI <<<
-- ============================================================================
-- WINDOW / GUI COMMAND HANDLERS
-- No process guard required: these APIs are system-wide window operations.
-- ============================================================================

-- Shared helper: parse a hex window-handle string (with or without 0x prefix) or number.
local function parseHandle(hexStr)
    return parseHexOrInt(hexStr)
end

function cmd_find_window(params)
    local title      = params.title
    local class_name = params.class_name

    if not title and not class_name then
        return { success = false, error_code = "INVALID_PARAMS", error = "At least one of title or class_name must be provided" }
    end

    local ok, handle = pcall(function()
        return findWindow(class_name, title)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(handle) }
    end

    if not handle or handle == 0 then
        return { success = false, error_code = "NOT_FOUND" }
    end

    return { success = true, handle = toHex(handle) }
end

function cmd_get_window_caption(params)
    local handle = parseHandle(params.handle)
    if not handle then
        return { success = false, error_code = "INVALID_PARAMS", error = "Invalid handle" }
    end

    local ok, caption = pcall(function()
        return getWindowCaption(handle)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(caption) }
    end

    return { success = true, caption = caption or "" }
end

function cmd_get_window_class_name(params)
    local handle = parseHandle(params.handle)
    if not handle then
        return { success = false, error_code = "INVALID_PARAMS", error = "Invalid handle" }
    end

    local ok, cls = pcall(function()
        return getWindowClassName(handle)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(cls) }
    end

    return { success = true, class_name = cls or "" }
end

function cmd_get_window_process_id(params)
    local handle = parseHandle(params.handle)
    if not handle then
        return { success = false, error_code = "INVALID_PARAMS", error = "Invalid handle" }
    end

    local ok, pid = pcall(function()
        return getWindowProcessID(handle)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(pid) }
    end

    return { success = true, process_id = pid }
end

function cmd_send_window_message(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Sending window messages")
    if blocked then return blocked end
    local handle = parseHandle(params.handle)
    if not handle then
        return { success = false, error_code = "INVALID_PARAMS", error = "Invalid handle" }
    end

    local msg    = params.msg    or 0
    local wparam = params.wparam or 0
    local lparam = params.lparam or 0

    local ok, result = pcall(function()
        return sendMessage(handle, msg, wparam, lparam)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(result) }
    end

    return { success = true, result = result or 0 }
end

-- Modal dialog: blocks the CE main thread until the user clicks OK.
function cmd_show_message(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Showing modal dialogs")
    if blocked then return blocked end
    local message = params.message
    if not message then
        return { success = false, error_code = "INVALID_PARAMS", error = "message is required" }
    end

    local ok, err = pcall(function()
        showMessage(message)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(err) }
    end

    return { success = true }
end

-- Modal dialog: blocks until the user submits or cancels.
function cmd_input_query(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Showing modal input dialogs")
    if blocked then return blocked end
    local caption = params.caption or ""
    local prompt  = params.prompt  or ""
    local default = params.default or ""

    local ok, value = pcall(function()
        return inputQuery(caption, prompt, default)
    end)

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(value) }
    end

    -- inputQuery returns nil on cancel (CE contract)
    if value == nil then
        return { success = true, value = "", cancelled = true }
    end

    return { success = true, value = value, cancelled = false }
end

-- Modal dialog: blocks until the user selects an item or cancels.
function cmd_show_selection_list(params)
    local blocked = _checkSecurity("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Showing modal selection dialogs")
    if blocked then return blocked end
    local caption = params.caption or ""
    local prompt  = params.prompt  or ""
    local options = params.options

    if type(options) ~= "table" then
        return { success = false, error_code = "INVALID_PARAMS", error = "options must be a list of strings" }
    end

    local sl = createStringlist()
    for _, v in ipairs(options) do
        sl.add(tostring(v))
    end

    local ok, idx, selected = pcall(function()
        return showSelectionList(caption, prompt, sl)
    end)

    sl.destroy()

    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(idx) }
    end

    if idx == nil or idx < 0 then
        return { success = true, selected_index = -1, selected_value = "", cancelled = true }
    end

    return {
        success        = true,
        selected_index = idx,
        selected_value = selected or "",
        cancelled      = false
    }
end

-- >>> END UNIT-16 <<<

-- >>> BEGIN UNIT-15 Advanced Scanning <<<
-- ============================================================================
-- UNIT 15: Advanced Scanning (module-scoped, unique, persistent)
-- ============================================================================

-- Persistent scan state (Unit 15)
serverState.persistent_scans = serverState.persistent_scans or {}

-- requireProcess() is shared from UNIT-05 (returns ok, err).

-- Helper: map human-readable var-type string to CE constant
local function resolveVarType(vtype)
    local t = (vtype or "dword"):lower()
    if t == "byte"   then return vtByte
    elseif t == "word"   then return vtWord
    elseif t == "dword"  then return vtDword
    elseif t == "qword"  then return vtQword
    elseif t == "float"  then return vtSingle
    elseif t == "double" then return vtDouble
    elseif t == "string" then return vtString
    else return vtDword
    end
end

-- resolveScanOption / resolveScanInputs live in the HELPER FUNCTIONS section at the top of this file (global, so every cmd_* handler shares one mapping).

function cmd_aob_scan_unique(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local pattern    = params.pattern
    local protection = params.protection or "+X"

    if not pattern then
        return { success = false, error = "No pattern provided", error_code = "INVALID_PARAMS" }
    end

    -- AOBScan lets us count matches; AOBScanUnique returns first-found (non-deterministic on multiple hits)
    local results
    local scanOk, scanMsg = pcall(function()
        results = AOBScan(pattern, protection)
    end)
    if not scanOk then
        return { success = false, error = "AOBScan failed: " .. tostring(scanMsg), error_code = "SCAN_ERROR" }
    end

    local count = results and results.Count or 0
    if count ~= 1 then
        if results then pcall(function() results.destroy() end) end
        return {
            success    = false,
            error      = "Pattern matched " .. tostring(count) .. " times (expected 1)",
            error_code = "INVALID_PARAMS",
            count      = count
        }
    end

    local addrStr = results.getString(0)
    local addr    = tonumber(addrStr, 16)
    pcall(function() results.destroy() end)

    return {
        success = true,
        address = "0x" .. (addrStr or "0"),
        value   = addr
    }
end

function cmd_aob_scan_module(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local pattern     = params.pattern
    local module_name = params.module_name
    local protection  = params.protection or "+X"

    if not pattern     then return { success = false, error = "No pattern provided",     error_code = "INVALID_PARAMS" } end
    if not module_name then return { success = false, error = "No module_name provided", error_code = "INVALID_PARAMS" } end

    local modBase, modSize
    local modBaseOk = pcall(function() modBase = getAddress(module_name) end)
    if not modBaseOk or not modBase or modBase == 0 then
        return { success = false, error = "Module not found: " .. tostring(module_name), error_code = "INVALID_PARAMS" }
    end

    local modSizeOk = pcall(function() modSize = getModuleSize(module_name) end)
    if not modSizeOk or not modSize or modSize == 0 then
        return { success = false, error = "Cannot get module size for: " .. tostring(module_name), error_code = "INVALID_PARAMS" }
    end

    local modEnd = modBase + modSize
    local limit = math.max(1, math.min(tonumber(params.limit) or 1000, 10000))

    -- Prefer bounded MemScan restricted to [modBase, modEnd] instead of scanning the entire process
    local addresses = {}
    local msOk, msErr = pcall(function()
        local ms = createMemScan()
        ms.firstScan(soExactValue, vtByteArray, rtRounded, pattern, nil,
                     modBase, modEnd, protection, fsmNotAligned, "1",
                     true, false, false, false)
        ms.waitTillDone()
        local fl = createFoundList(ms)
        fl.initialize()
        local total = fl.getCount()
        for i = 0, math.min(total - 1, limit - 1) do
            local addrStr = fl.getAddress(i)
            if addrStr then
                if not addrStr:match("^0[xX]") then addrStr = "0x" .. addrStr end
                addresses[#addresses + 1] = addrStr
            end
        end
        pcall(function() fl.destroy() end)
        pcall(function() ms.destroy() end)
    end)

    if not msOk then
        -- Fallback to AOBScan + range filter if createMemScan fails
        local results
        local scanOk, scanMsg = pcall(function() results = AOBScan(pattern, protection) end)
        if not scanOk then
            return { success = false, error = "AOBScan failed: " .. tostring(scanMsg) .. " (MemScan: " .. tostring(msErr) .. ")", error_code = "SCAN_ERROR" }
        end
        if results and results.Count > 0 then
            for i = 0, results.Count - 1 do
                if #addresses >= limit then break end
                local addrStr = results.getString(i)
                local addr    = tonumber(addrStr, 16)
                if addr and addr >= modBase and addr < modEnd then
                    table.insert(addresses, "0x" .. addrStr)
                end
            end
        end
        if results then pcall(function() results.destroy() end) end
    end

    return {
        success     = true,
        count       = #addresses,
        module_name = module_name,
        pattern     = pattern,
        addresses   = addresses
    }
end

function cmd_aob_scan_module_unique(params)
    -- requireProcess() is also called inside cmd_aob_scan_module; early-exit here gives a cleaner error path
    local ok, err = requireProcess()
    if not ok then return err end

    local r = cmd_aob_scan_module(params)
    if not r.success then return r end

    local count = r.count or 0
    if count ~= 1 then
        return {
            success    = false,
            error      = "Pattern matched " .. tostring(count) .. " times in module (expected 1)",
            error_code = "INVALID_PARAMS",
            count      = count
        }
    end

    return {
        success = true,
        address = r.addresses[1],
        module_name = params.module_name
    }
end

function cmd_pointer_rescan(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local value               = params.value
    local previous_results_file = params.previous_results_file

    if not value then
        return { success = false, error = "No value provided", error_code = "INVALID_PARAMS" }
    end

    if type(pointerRescan) ~= "function" then
        return {
            success = false,
            error = "pointerRescan is not exposed by this Cheat Engine Lua runtime. Use validate_pointer_chains instead.",
            error_code = "CE_API_UNAVAILABLE"
        }
    end

    local rescanOk, rescanMsg = pcall(function()
        if previous_results_file then
            pointerRescan(value, previous_results_file)
        else
            pointerRescan(value)
        end
    end)

    if not rescanOk then
        return {
            success    = false,
            error      = "pointerRescan failed: " .. tostring(rescanMsg),
            error_code = "SCAN_ERROR",
            note       = "A prior pointer scan must exist in CE before calling pointer_rescan"
        }
    end

    return { success = true, result_count = -1, note = "Pointer rescan complete. Check CE Pointer Scanner window for results." }
end

function cmd_create_persistent_scan(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local name = params.name
    if not name or name == "" then
        return { success = false, error = "No name provided", error_code = "INVALID_PARAMS" }
    end

    local existing = serverState.persistent_scans[name]
    if existing then
        if existing.fl then pcall(function() existing.fl.destroy() end) end
        pcall(function() existing.ms.destroy() end)
        serverState.persistent_scans[name] = nil
    end

    local ms
    local msOk, msMsg = pcall(function() ms = createMemScan() end)
    if not msOk or not ms then
        return { success = false, error = "createMemScan failed: " .. tostring(msMsg), error_code = "SCAN_ERROR" }
    end

    serverState.persistent_scans[name] = {
        ms            = ms,
        fl            = nil,
        has_scan      = false,
        unknown_first = false
    }

    return { success = true, scan_name = name }
end

function cmd_persistent_scan_first_scan(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local name        = params.name
    local value       = params.value
    local vtype       = params.type or "dword"
    local scan_option = params.scan_option or "exact"

    if not name then return { success = false, error = "No name provided", error_code = "INVALID_PARAMS" } end

    local entry = serverState.persistent_scans[name]
    if not entry then
        return { success = false, error = "Scan '" .. name .. "' not found. Call create_persistent_scan first.", error_code = "INVALID_PARAMS" }
    end

    local ms      = entry.ms
    local varType = resolveVarType(vtype)
    local scanOpt = resolveScanOption(scan_option)
    if not scanOpt then
        return { success = false, error = "Unknown scan_option '" .. tostring(scan_option) .. "'. Valid: " .. SCAN_OPTION_NAMES, error_code = "INVALID_PARAMS" }
    end
    if scanOpt ~= soExactValue and scanOpt ~= soUnknownValue and scanOpt ~= soValueBetween
       and scanOpt ~= soBiggerThan and scanOpt ~= soSmallerThan then
        return { success = false, error = "scan_option '" .. tostring(scan_option) .. "' is only valid for next_scan. First scan supports: exact, unknown, between, bigger, smaller", error_code = "INVALID_PARAMS" }
    end

    local input1, input2, inputErr = resolveScanInputs(scanOpt, value, params.value2)
    if inputErr then
        return { success = false, error = inputErr, error_code = "INVALID_PARAMS" }
    end

    local fsOk, fsMsg = pcall(function()
        ms.firstScan(scanOpt, varType, rtRounded, input1, input2,
                     0, 0x7FFFFFFFFFFFFFFF, "+W-C", fsmNotAligned, "1",
                     false, false, false, false)
        ms.waitTillDone()
    end)
    if not fsOk then
        return { success = false, error = "firstScan failed: " .. tostring(fsMsg), error_code = "SCAN_ERROR" }
    end

    if entry.fl then pcall(function() entry.fl.destroy() end) end
    local fl
    local flOk, flMsg = pcall(function()
        fl = createFoundList(ms)
        fl.initialize()
    end)
    if not flOk then
        return { success = false, error = "createFoundList failed: " .. tostring(flMsg), error_code = "SCAN_ERROR" }
    end

    entry.fl            = fl
    entry.has_scan      = true
    entry.unknown_first = (scanOpt == soUnknownValue)

    local count = fl.getCount()
    -- unknown-initial-value scans report 0 via the foundlist; see resolveScanResultCount()
    if scanOpt == soUnknownValue then
        count = resolveScanResultCount(ms, count)
    end

    return { success = true, scan_name = name, count = count }
end

function cmd_persistent_scan_next_scan(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local name        = params.name
    local value       = params.value
    local scan_option = params.scan_option or "exact"

    if not name then return { success = false, error = "No name provided", error_code = "INVALID_PARAMS" } end

    local entry = serverState.persistent_scans[name]
    if not entry then
        return { success = false, error = "Scan '" .. name .. "' not found.", error_code = "INVALID_PARAMS" }
    end
    if not entry.has_scan then
        return { success = false, error = "No first scan done for '" .. name .. "'. Call persistent_scan_first_scan first.", error_code = "INVALID_PARAMS" }
    end

    local ms      = entry.ms
    local scanOpt = resolveScanOption(scan_option)
    if not scanOpt then
        return { success = false, error = "Unknown scan_option '" .. tostring(scan_option) .. "'. Valid: " .. SCAN_OPTION_NAMES, error_code = "INVALID_PARAMS" }
    end
    if scanOpt == soUnknownValue then
        return { success = false, error = "scan_option 'unknown' is only valid for first_scan", error_code = "INVALID_PARAMS" }
    end

    local input1, input2, inputErr = resolveScanInputs(scanOpt, value, params.value2)
    if inputErr then
        return { success = false, error = inputErr, error_code = "INVALID_PARAMS" }
    end

    local nsOk, nsMsg = pcall(function()
        ms.nextScan(scanOpt, rtRounded, input1, input2, false, false, false, false, false)
        ms.waitTillDone()
    end)
    if not nsOk then
        return { success = false, error = "nextScan failed: " .. tostring(nsMsg), error_code = "SCAN_ERROR" }
    end

    if entry.fl then pcall(function() entry.fl.destroy() end) end
    local fl
    local flOk, flMsg = pcall(function()
        fl = createFoundList(ms)
        fl.initialize()
    end)
    if not flOk then
        return { success = false, error = "createFoundList failed: " .. tostring(flMsg), error_code = "SCAN_ERROR" }
    end

    entry.fl = fl
    entry.unknown_first = false

    return { success = true, scan_name = name, count = fl.getCount() }
end

function cmd_persistent_scan_get_results(params)
    local name   = params.name
    local offset = math.max(0, tonumber(params.offset) or 0)
    local limit  = math.max(1, math.min(tonumber(params.limit) or 100, 10000))

    if not name then return { success = false, error = "No name provided", error_code = "INVALID_PARAMS" } end

    local entry = serverState.persistent_scans[name]
    if not entry then
        return { success = false, error = "Scan '" .. name .. "' not found.", error_code = "INVALID_PARAMS" }
    end
    if not entry.fl then
        return { success = false, error = "No results for '" .. name .. "'. Run first_scan first.", error_code = "INVALID_PARAMS" }
    end

    local fl      = entry.fl
    local total   = fl.getCount()
    local results = {}

    -- NOTE: unknown-initial-value scans are not individually enumerable via the
    -- foundlist (see resolveScanResultCount()); report the scanned-address total
    -- and signal it so an empty result list isn't mistaken for a scan failure.
    if entry.unknown_first then
        total = resolveScanResultCount(entry.ms, total)
        return {
            success              = true,
            scan_name            = name,
            total                = total,
            offset               = offset,
            limit                = limit,
            returned             = 0,
            results              = results,
            enumerable           = false,
            unknown_initial_value = true,
            note = UNKNOWN_SCAN_NOTE
        }
    end

    local stop = math.min(offset + limit - 1, total - 1)
    for i = offset, stop do
        local addrStr = fl.getAddress(i)
        if addrStr and not addrStr:match("^0[xX]") then
            addrStr = "0x" .. addrStr
        end
        table.insert(results, {
            address = addrStr,
            value   = fl.getValue(i)
        })
    end

    return {
        success   = true,
        scan_name = name,
        total     = total,
        offset    = offset,
        limit     = limit,
        returned  = #results,
        results   = results
    }
end

function cmd_persistent_scan_destroy(params)
    local name = params.name
    if not name then return { success = false, error = "No name provided", error_code = "INVALID_PARAMS" } end

    local entry = serverState.persistent_scans[name]
    if not entry then
        return { success = false, error = "Scan '" .. name .. "' not found.", error_code = "INVALID_PARAMS" }
    end

    if entry.fl then pcall(function() entry.fl.destroy() end) end
    pcall(function() entry.ms.destroy() end)
    serverState.persistent_scans[name] = nil

    return { success = true, scan_name = name, destroyed = true }
end

-- >>> END UNIT-15 <<<

-- >>> BEGIN UNIT-14 Memory Operations <<<
-- ============================================================================
-- COMMAND HANDLERS - MEMORY OPERATIONS (Unit 14)
-- ============================================================================
-- sanitizeFilename() is shared from UNIT-05.

function cmd_copy_memory(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory copying")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then return { success = false, error = "No process attached", error_code = "NO_PROCESS" } end

    local src = params.source
    local size = params.size
    local dest = params.dest  -- may be nil
    local method = params.method or 0

    if not src then return { success = false, error_code = "INVALID_PARAMS", error = "Missing source address" } end
    if not size or size <= 0 then return { success = false, error_code = "INVALID_PARAMS", error = "Missing or invalid size" } end

    if type(src) == "string" then src = getAddressSafe(src) end
    if not src then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid source address" } end

    local destAddr = nil
    if dest ~= nil then
        if type(dest) == "string" then destAddr = getAddressSafe(dest)
        else destAddr = dest end
        if not destAddr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid dest address" } end
    end

    local ok, result = pcall(copyMemory, src, size, destAddr, method)
    if not ok or not result then
        return { success = false, error_code = "CE_API_ERROR", error = "copyMemory failed: " .. tostring(result) }
    end

    return { success = true, dest_address = toHex(result), size = size }
end

function cmd_compare_memory(params)
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then return { success = false, error_code = "NO_PROCESS", error = "No process attached" } end

    local addr1 = params.addr1
    local addr2 = params.addr2
    local size = params.size
    local method = params.method or 0

    if not addr1 then return { success = false, error_code = "INVALID_PARAMS", error = "Missing addr1" } end
    if not addr2 then return { success = false, error_code = "INVALID_PARAMS", error = "Missing addr2" } end
    if not size or size <= 0 then return { success = false, error_code = "INVALID_PARAMS", error = "Missing or invalid size" } end

    if type(addr1) == "string" then addr1 = getAddressSafe(addr1) end
    if type(addr2) == "string" then addr2 = getAddressSafe(addr2) end
    if not addr1 then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid addr1" } end
    if not addr2 then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid addr2" } end

    local ok, r1, r2 = pcall(compareMemory, addr1, addr2, size, method)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "compareMemory failed: " .. tostring(r1) }
    end

    if r1 == true then
        return { success = true, equal = true, first_diff = -1 }
    else
        return { success = true, equal = false, first_diff = r2 or -1 }
    end
end

function cmd_write_region_to_file(params)
    local blocked = _checkSecurity("allow_fs_write", "CE_MCP_ALLOW_FS_WRITE", "Writing memory regions to disk")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then return { success = false, error = "No process attached", error_code = "NO_PROCESS" } end

    local addr = params.address
    local size = params.size
    local filename = params.filename

    local sanitized, err = sanitizeFilename(filename, true)
    if not sanitized then return { success = false, error = err, error_code = "INVALID_PARAMS" } end

    if not addr then return { success = false, error = "Missing address", error_code = "INVALID_PARAMS" } end
    if not size or size <= 0 then return { success = false, error = "Missing or invalid size", error_code = "INVALID_PARAMS" } end

    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" } end

    local ok, bytes_written = pcall(writeRegionToFile, sanitized, addr, size)
    if not ok then
        return { success = false, error = "writeRegionToFile failed: " .. tostring(bytes_written), error_code = "INTERNAL_ERROR" }
    end

    return { success = true, bytes_written = bytes_written or 0, filename = sanitized }
end

function cmd_read_region_from_file(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Writing file contents into process memory")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then return { success = false, error = "No process attached", error_code = "NO_PROCESS" } end

    local filename = params.filename
    local destination = params.destination

    local sanitized, err = sanitizeFilename(filename, true)
    if not sanitized then return { success = false, error = err, error_code = "INVALID_PARAMS" } end

    if not destination then return { success = false, error_code = "INVALID_PARAMS", error = "Missing destination address" } end

    if type(destination) == "string" then destination = getAddressSafe(destination) end
    if not destination then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid destination address" } end

    local ok, bytes_read = pcall(readRegionFromFile, sanitized, destination)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "readRegionFromFile failed: " .. tostring(bytes_read) }
    end

    return { success = true, bytes_read = bytes_read or 0 }
end

function cmd_md5_memory(params)
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then return { success = false, error_code = "NO_PROCESS", error = "No process attached" } end

    local addr = params.address
    local size = params.size

    if not addr then return { success = false, error_code = "INVALID_PARAMS", error = "Missing address" } end
    if not size or size <= 0 then return { success = false, error_code = "INVALID_PARAMS", error = "Missing or invalid size" } end

    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local ok, result = pcall(md5memory, addr, size)
    if not ok or not result then
        return { success = false, error_code = "CE_API_ERROR", error = "md5memory failed: " .. tostring(result) }
    end

    return { success = true, md5 = tostring(result) }
end

function cmd_md5_file(params)
    local filename = params.filename

    local sanitized, err = sanitizeFilename(filename)
    if not sanitized then return { success = false, error_code = "INVALID_PARAMS", error = err } end

    local ok, result = pcall(md5file, sanitized)
    if not ok or not result then
        return { success = false, error_code = "CE_API_ERROR", error = "md5file failed: " .. tostring(result) }
    end

    return { success = true, md5 = tostring(result) }
end

function cmd_create_section(params)
    local blocked = _checkSecurity("allow_kernel", "CE_MCP_ALLOW_KERNEL", "Creating kernel memory sections")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then return { success = false, error_code = "NO_PROCESS", error = "No process attached" } end

    local size = params.size
    if not size or size <= 0 then return { success = false, error_code = "INVALID_PARAMS", error = "Missing or invalid size" } end

    local ok, handle = pcall(createSection, size)
    if not ok or not handle then
        return { success = false, error_code = "CE_API_ERROR", error = "createSection failed: " .. tostring(handle) }
    end

    return { success = true, handle = toHex(handle) }
end

function cmd_map_view_of_section(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Mapping memory sections")
    if blocked then return blocked end
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then return { success = false, error = "No process attached", error_code = "NO_PROCESS" } end

    local handle = params.handle
    local address = params.address  -- optional preferred base

    if not handle then return { success = false, error = "Missing handle", error_code = "INVALID_PARAMS" } end

    handle = parseHexOrInt(handle)
    if not handle then return { success = false, error = "Invalid handle", error_code = "INVALID_PARAMS" } end

    local prefAddr = nil
    if address ~= nil then
        if type(address) == "string" then prefAddr = getAddressSafe(address)
        else prefAddr = address end
        if not prefAddr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    end

    local ok, mapped
    if prefAddr then
        ok, mapped = pcall(mapViewOfSection, handle, prefAddr)
    else
        ok, mapped = pcall(mapViewOfSection, handle)
    end

    if not ok or not mapped then
        return { success = false, error_code = "CE_API_ERROR", error = "mapViewOfSection failed: " .. tostring(mapped) }
    end

    return { success = true, mapped_address = toHex(mapped) }
end

-- >>> END UNIT-14 <<<

-- >>> BEGIN UNIT-13 Assembly & Compilation <<<
-- ============================================================================
-- ASSEMBLY & COMPILATION TOOLS (Unit 13)
-- ============================================================================
-- requireProcess() is shared from UNIT-05.
-- >>> BEGIN UNIT-12 Symbol Management <<<
function cmd_register_symbol(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Registering symbols")
    if blocked then return blocked end
    local name = params.name
    local address = params.address
    local do_not_save = params.do_not_save
    if do_not_save == nil then do_not_save = false end
    if type(name) ~= "string" or name == "" then
        return { success = false, error = "Parameter 'name' must be a non-empty string", error_code = "INVALID_PARAMS" }
    end
    if type(address) ~= "string" and type(address) ~= "number" then
        return { success = false, error = "Parameter 'address' must be a string or integer", error_code = "INVALID_PARAMS" }
    end
    local resolvedAddr = address
    if type(address) == "string" then
        resolvedAddr = getAddressSafe(address)
    end
    if not resolvedAddr or resolvedAddr == 0 then
        return { success = false, error = "Invalid address: " .. tostring(address), error_code = "INVALID_ADDRESS" }
    end
    local ok, err = pcall(registerSymbol, name, resolvedAddr, do_not_save)
    if not ok then
        return { success = false, error = "registerSymbol failed: " .. tostring(err), error_code = "INTERNAL_ERROR" }
    end
    return { success = true, name = name, address = toHex(resolvedAddr) }
end

function cmd_unregister_symbol(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Unregistering symbols")
    if blocked then return blocked end
    local name = params.name
    if type(name) ~= "string" or name == "" then
        return { success = false, error = "Parameter 'name' must be a non-empty string", error_code = "INVALID_PARAMS" }
    end
    local ok, err = pcall(unregisterSymbol, name)
    if not ok then
        return { success = false, error = "unregisterSymbol failed: " .. tostring(err), error_code = "INTERNAL_ERROR" }
    end
    return { success = true }
end

function cmd_enum_registered_symbols(params)
    local ok, result = pcall(enumRegisteredSymbols)
    if not ok then
        return { success = false, error = "enumRegisteredSymbols failed: " .. tostring(result), error_code = "INTERNAL_ERROR" }
    end
    local symbols = {}
    if result and type(result) == "table" then
        for i = 1, #result do
            local sym = result[i]
            if sym then
                local addrVal = sym.address or 0
                local modName = sym.module or sym.modulename or ""
                table.insert(symbols, {
                    name    = sym.symbolname or sym.name or "",
                    address = toHex(addrVal),
                    module  = tostring(modName)
                })
            end
        end
    end
    return { success = true, count = #symbols, symbols = symbols }
end

function cmd_delete_all_registered_symbols(params)
    local blocked = _checkSecurity("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Deleting registered symbols")
    if blocked then return blocked end
    -- Count before deleting (CE returns no count from deleteAllRegisteredSymbols)
    local countOk, symResult = pcall(enumRegisteredSymbols)
    local deletedCount = 0
    if countOk and symResult and type(symResult) == "table" then
        deletedCount = #symResult
    end
    local ok, err = pcall(deleteAllRegisteredSymbols)
    if not ok then
        return { success = false, error = "deleteAllRegisteredSymbols failed: " .. tostring(err), error_code = "INTERNAL_ERROR" }
    end
    return { success = true, deleted_count = deletedCount }
end

function cmd_enable_windows_symbols(params)
    local ok, err = pcall(enableWindowsSymbols)
    if not ok then
        return { success = false, error = "enableWindowsSymbols failed: " .. tostring(err), error_code = "INTERNAL_ERROR" }
    end
    return { success = true }
end

function cmd_enable_kernel_symbols(params)
    local ok, err = pcall(enableKernelSymbols)
    if not ok then
        local errMsg = tostring(err)
        if errMsg:lower():find("dbk") or errMsg:lower():find("kernel") or errMsg:lower():find("driver") then
            return { success = false, error = "Kernel driver not loaded", error_code = "DBK_NOT_LOADED" }
        end
        return { success = false, error = "enableKernelSymbols failed: " .. errMsg, error_code = "INTERNAL_ERROR" }
    end
    return { success = true }
end

function cmd_get_symbol_info(params)
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end
    local name = params.name
    if type(name) ~= "string" or name == "" then
        return { success = false, error = "Parameter 'name' must be a non-empty string", error_code = "INVALID_PARAMS" }
    end
    local ok, info = pcall(getSymbolInfo, name)
    if not ok then
        return { success = false, error = "getSymbolInfo failed: " .. tostring(info), error_code = "INTERNAL_ERROR" }
    end
    if not info then
        return { success = false, error = "Symbol not found: " .. name, error_code = "NOT_FOUND" }
    end
    local addrVal = info.address or 0
    local modName = info.modulename or info.module or ""
    return {
        success = true,
        name    = info.searchkey or info.name or name,
        address = toHex(addrVal),
        module  = tostring(modName),
        size    = info.size or 0
    }
end

function cmd_get_module_size(params)
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end
    local module_name = params.module_name
    if type(module_name) ~= "string" or module_name == "" then
        return { success = false, error = "Parameter 'module_name' must be a non-empty string", error_code = "INVALID_PARAMS" }
    end
    local ok, sz = pcall(getModuleSize, module_name)
    if not ok then
        return { success = false, error = "getModuleSize failed: " .. tostring(sz), error_code = "INTERNAL_ERROR" }
    end
    if not sz then
        return { success = false, error = "Module not found: " .. module_name, error_code = "NOT_FOUND" }
    end
    return { success = true, size = sz }
end

function cmd_load_new_symbols(params)
    local ok, err = pcall(loadNewSymbols)
    if not ok then
        return { success = false, error = "loadNewSymbols failed: " .. tostring(err), error_code = "INTERNAL_ERROR" }
    end
    return { success = true }
end

function cmd_reinitialize_symbol_handler(params)
    local ok, err = pcall(reinitializeSymbolhandler)
    if not ok then
        return { success = false, error = "reinitializeSymbolhandler failed: " .. tostring(err), error_code = "INTERNAL_ERROR" }
    end
    return { success = true }
end
-- >>> END UNIT-12 <<<
-- >>> BEGIN UNIT-11 Context + ThreadBPs <<<
-- ============================================================================
-- UNIT-11: DEBUG CONTEXT INSPECTION + PER-THREAD BREAKPOINTS
-- ============================================================================

local function u11_guard()
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return false, { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end
    return true, nil
end

function cmd_assemble_instruction(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local line = params.line
    local address = params.address
    local preference = params.preference or 0
    local skipRangeCheck = params.skip_range_check or false

    if not line or line == "" then
        return { success = false, error_code = "INVALID_PARAMS", error = "No instruction line provided" }
    end

    if type(address) == "string" then address = getAddressSafe(address) end
    if address == nil and params.address ~= nil then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address: " .. tostring(params.address) }
    end

    -- assemble() accepts nil address; it skips relative-offset resolution in that case
    local asmOk, result = pcall(assemble, line, address, preference, skipRangeCheck)

    if not asmOk then
        return { success = false, error_code = "CE_API_ERROR", error = "assemble() raised error: " .. tostring(result) }
    end

    if not result then
        return { success = false, error_code = "CE_API_ERROR", error = "assemble() returned nil (invalid instruction or address)" }
    end

    local bytes = {}
    for i = 1, #result do bytes[i] = result[i] end

    return { success = true, bytes = bytes, size = #bytes }
end

function cmd_auto_assemble_check(params)
    local script = params.script
    local enable = params.enable
    if enable == nil then enable = true end
    local targetSelf = params.target_self or false

    if not script or script == "" then
        return { success = false, error = "No script provided", error_code = "INVALID_PARAMS" }
    end

    -- autoAssembleCheck executes embedded {$lua} / LuaCall blocks during syntax validation,
    -- so enforce the same allow_lua_exec gate as cmd_auto_assemble.
    local luaBlocked = _checkEmbeddedLuaSecurity(script)
    if luaBlocked then return luaBlocked end

    local checkOk, valid, errMsg = pcall(autoAssembleCheck, script, enable, targetSelf)

    if not checkOk then
        return { success=false, valid=false, errors={tostring(valid)}, error=tostring(valid), error_code="CE_API_ERROR" }
    end

    if valid then
        return { success = true, valid = true, errors = {} }
    end

    local errors = {}
    if errMsg then table.insert(errors, tostring(errMsg)) end
    return { success = true, valid = false, errors = errors }
end

function cmd_compile_c_code(params)
    local blocked = _checkSecurity("allow_injection", "CE_MCP_ALLOW_INJECTION", "C code compilation")
    if blocked then return blocked end
    -- No NO_PROCESS guard: pure compilation without an address doesn't require a target process
    local source = params.source
    local address = params.address
    local targetSelf = params.target_self or false
    local kernelMode = params.kernelmode or false

    if not source or source == "" then
        return { success = false, error_code = "INVALID_PARAMS", error = "No source code provided" }
    end

    if type(compile) ~= "function" then
        return { success = false, error = "TCC compiler not available", error_code = "CE_API_UNAVAILABLE" }
    end

    if type(address) == "string" then address = getAddressSafe(address) end
    if address == nil and params.address ~= nil then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address: " .. tostring(params.address) }
    end

    local compOk, symbols, errMsg = pcall(compile, source, address, targetSelf, kernelMode, false)

    if not compOk then
        return { success = false, symbols = asJsonObject({}), errors = { tostring(symbols) } }
    end

    if not symbols then
        local errors = {}
        if errMsg then table.insert(errors, tostring(errMsg)) end
        return { success = false, symbols = asJsonObject({}), errors = errors }
    end

    local symResult = asJsonObject({})
    for name, addr in pairs(symbols) do
        symResult[tostring(name)] = toHex(addr)
    end

    return { success = true, symbols = symResult, errors = {} }
end

function cmd_compile_cs_code(params)
    local blocked = _checkSecurity("allow_injection", "CE_MCP_ALLOW_INJECTION", "C# code compilation")
    if blocked then return blocked end
    local source = params.source
    local references = params.references or {}
    local coreAssembly = params.core_assembly

    if not source or source == "" then
        return { success = false, error_code = "INVALID_PARAMS", error = "No source code provided" }
    end

    if type(compileCS) ~= "function" then
        return { success = false, error = ".NET runtime or compileCS not available", error_code = "CE_API_UNAVAILABLE" }
    end

    -- compileCS(text, references, coreAssembly OPTIONAL); pass coreAssembly only when provided
    local csOk, result = pcall(compileCS, source, references, coreAssembly)

    if not csOk then
        return { success = false, error_code = "CE_API_ERROR", assembly_handle = nil, error = tostring(result) }
    end

    if not result then
        return { success = false, error_code = "CE_API_ERROR", assembly_handle = nil, error = "compileCS returned nil" }
    end

    return { success = true, assembly_handle = tostring(result) }
end

function cmd_generate_api_hook_script(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local address = params.address
    local targetAddress = params.target_address
    local codeToExecute = params.code_to_execute or ""

    if not address then return { success = false, error_code = "INVALID_PARAMS", error = "No address provided" } end
    if not targetAddress then return { success = false, error_code = "INVALID_PARAMS", error = "No target_address provided" } end

    if type(address) == "string" then address = getAddressSafe(address) end
    if type(targetAddress) == "string" then targetAddress = getAddressSafe(targetAddress) end

    if not address then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address: " .. tostring(params.address) } end
    if not targetAddress then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid target_address: " .. tostring(params.target_address) } end

    -- CE signature: generateAPIHookScript(address:string, addresstojumpto:string, addresstogetnewcalladdress OPT, ext OPT, targetself OPT)
    -- Pass hex strings via toHex() so Lua doesn't coerce integer addresses to decimal strings
    -- (which CE AutoAssembler would misinterpret as hexadecimal!).
    local ext = codeToExecute ~= "" and codeToExecute or nil
    local genOk, result = pcall(generateAPIHookScript, toHex(address), toHex(targetAddress), nil, ext)

    if not genOk then
        return { success = false, error_code = "CE_API_ERROR", error = "generateAPIHookScript failed: " .. tostring(result) }
    end

    if not result then
        return { success = false, error_code = "CE_API_ERROR", error = "generateAPIHookScript returned nil" }
    end

    return { success = true, script = tostring(result) }
end

function cmd_generate_code_injection_script(params)
    local ok, err = requireProcess()
    if not ok then return err end

    local address = params.address
    if not address then return { success = false, error_code = "INVALID_PARAMS", error = "No address provided" } end

    if type(address) == "string" then address = getAddressSafe(address) end
    if not address then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address: " .. tostring(params.address) } end

    -- generateCodeInjectionScript(script: TStrings, address: string, farjmp) mutates TStrings in-place
    local sl = createStringlist()
    local genOk, genErr = pcall(generateCodeInjectionScript, sl, toHex(address))

    if not genOk then
        sl.destroy()
        return { success = false, error_code = "CE_API_ERROR", error = "generateCodeInjectionScript failed: " .. tostring(genErr) }
    end

    local script = sl.Text
    sl.destroy()

    if not script or script == "" then
        return { success = false, error_code = "CE_API_ERROR", error = "generateCodeInjectionScript produced empty script" }
    end

    return { success = true, script = script }
end

-- >>> END UNIT-13 <<<

-- All settable register names shared between get and set handlers
local U11_REG_NAMES = {
    "RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP","RIP",
    "R8","R9","R10","R11","R12","R13","R14","R15",
    "EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP","EIP",
    "EFLAGS"
}

function cmd_debug_get_context(params)
    local extraRegs = params.extra_regs == true

    local ok, err = u11_guard()
    if not ok then return err end

    local callOk, callErr = pcall(debug_getContext, extraRegs)
    if not callOk then
        return { success = false, error = "debug_getContext failed: " .. tostring(callErr), error_code = "CE_API_ERROR" }
    end

    -- captureRegisters() reads the same CE globals that debug_getContext just populated
    local regs = captureRegisters()
    local arch  = regs.arch
    regs.arch   = nil  -- arch is returned at top level, not inside registers

    local result = { success = true, arch = arch, registers = regs }

    if extraRegs then
        local extra = {}
        local is64  = arch == "x64"
        -- XMM0-15 (0-7 on 32-bit): each pointer is a CE-local address of 16 raw bytes
        local maxXmm = is64 and 15 or 7
        for i = 0, maxXmm do
            local xmmOk, xmmPtr = pcall(debug_getXMMPointer, i)
            if xmmOk and xmmPtr then
                local rawOk, rawBytes = pcall(readBytesLocal, xmmPtr, 16, true)
                if rawOk and rawBytes then
                    local parts = {}
                    for _, b in ipairs(rawBytes) do
                        parts[#parts + 1] = string.format("%02X", b)
                    end
                    extra["xmm" .. i] = table.concat(parts)
                end
            end
        end
        -- FP0-FP7 are globals populated by debug_getContext(true)
        local fpVars = { FP0, FP1, FP2, FP3, FP4, FP5, FP6, FP7 }
        for i, v in ipairs(fpVars) do
            if v ~= nil then extra["fp" .. (i - 1)] = tostring(v) end
        end
        result.extra = extra
    end

    return result
end

function cmd_debug_set_context(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Modifying thread register context")
    if blocked then return blocked end
    local registers = params.registers
    if type(registers) ~= "table" then
        return { success = false, error = "registers must be an object/dict", error_code = "INVALID_PARAMS" }
    end

    local ok, err = u11_guard()
    if not ok then return err end

    for _, name in ipairs(U11_REG_NAMES) do
        local val = registers[name]
        if val ~= nil then
            local numVal
            if type(val) == "string" then
                numVal = tonumber(val, 16) or tonumber(val)
            elseif type(val) == "number" then
                numVal = val
            end
            if numVal then _G[name] = numVal end
        end
    end

    local setOk, setErr = pcall(debug_setContext)
    if not setOk then
        return { success = false, error = "debug_setContext failed: " .. tostring(setErr), error_code = "CE_API_ERROR" }
    end

    return { success = true }
end

function cmd_debug_get_xmm_pointer(params)
    local xmmNr = params.xmm_nr or 0

    local ok, err = u11_guard()
    if not ok then return err end

    local ptrOk, ptr = pcall(debug_getXMMPointer, xmmNr)
    if not ptrOk then
        return { success = false, error = "debug_getXMMPointer failed: " .. tostring(ptr), error_code = "CE_API_ERROR" }
    end

    return { success = true, xmm_nr = xmmNr, pointer = toHex(ptr) }
end

function cmd_debug_set_last_branch_recording(params)
    local enable = params.enable == true

    local ok, err = u11_guard()
    if not ok then return err end

    -- LBR only works under kernel-mode debugger (interface == 3)
    local iface = debug_getCurrentDebuggerInterface and debug_getCurrentDebuggerInterface() or nil
    if iface ~= 3 then
        return {
            success            = false,
            error              = "LBR requires kernel debugger",
            error_code         = "CE_API_UNAVAILABLE",
            debugger_interface = iface
        }
    end

    local lbrOk, lbrErr = pcall(debug_setLastBranchRecording, enable)
    if not lbrOk then
        return { success = false, error = "debug_setLastBranchRecording failed: " .. tostring(lbrErr), error_code = "CE_API_ERROR" }
    end

    return { success = true, enabled = enable }
end

function cmd_debug_get_last_branch_record(params)
    local index = params.index or 0

    local ok, err = u11_guard()
    if not ok then return err end

    local recOk, record = pcall(debug_getLastBranchRecord, index)
    if not recOk then
        return { success = false, error = "debug_getLastBranchRecord failed: " .. tostring(record), error_code = "CE_API_ERROR" }
    end

    if type(record) == "number" then
        return {
            success = true,
            index   = index,
            value   = toHex(record),
            from    = toHex(record),
            to      = nil,
        }
    end

    if type(record) ~= "table" then
        return { success = false, error = "Unexpected return from debug_getLastBranchRecord: " .. tostring(record), error_code = "CE_API_ERROR" }
    end

    return {
        success = true,
        index   = index,
        from    = record.from and toHex(record.from) or nil,
        to      = record.to   and toHex(record.to)   or nil,
    }
end

function cmd_debug_set_breakpoint_for_thread(params)
    return ops.breakpoint(params,"thread_bp")
end

function cmd_debug_remove_breakpoint_for_thread(params)
    local addr=ops.address(params.address)
    if not addr or not params.thread_id then return ops.invalid("Expected thread_id and address") end
    local id="thread_"..tostring(params.thread_id).."_"..toHex(addr)
    local bp=serverState.breakpoints[id]
    if not bp or bp.thread_id~=params.thread_id then return ops.failure("NOT_FOUND","No owned thread breakpoint") end
    local r=cmd_remove_breakpoint({id=id})
    r.address,r.thread_id=toHex(addr),params.thread_id
    return r
end

-- >>> END UNIT-11 <<<
-- >>> BEGIN UNIT-10 Debugger Control <<<
-- ============================================================================
-- COMMAND HANDLERS - DEBUGGER CONTROL (Unit 10)
-- ============================================================================
-- Wraps CE's native debugger control APIs: debugProcess, debug_isDebugging,
-- debug_getCurrentDebuggerInterface, debug_breakThread,
-- debug_continueFromBreakpoint, detachIfPossible, pause, unpause.
--
-- pause() and unpause() are confirmed CE global functions (celua.txt lines 441-442).
-- co_run, co_stepinto, co_stepover are CE global constants used by
-- debug_continueFromBreakpoint (celua.txt line 822).

-- Maps debugProcess interface int to a readable name.
-- Input domain: 0=default, 1=Windows(native), 2=VEH, 3=Kernel(DBK), 4=DBVM
local DEBUGGER_INTERFACE_INPUT_NAME = {
    [0] = "default",
    [1] = "windows_native",
    [2] = "veh",
    [3] = "kernel_dbk",
    [4] = "dbvm",
}

-- Maps debug_getCurrentDebuggerInterface() output to a readable name.
-- CE docs: 1=windows, 2=VEH, 3=Kernel, 4=mac_native, 5=gdb, nil=none
local DEBUGGER_INTERFACE_CURRENT_NAME = {
    [1] = "windows_native",
    [2] = "veh",
    [3] = "kernel",
    [4] = "mac_native",
    [5] = "gdb",
}

function cmd_debug_process(params)
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return { success = false, error_code = "NO_PROCESS", error = "No process attached" }
    end
    local iface = params.interface or 0
    if type(iface) ~= "number" then iface = tonumber(iface) or 0 end
    local ok, err = pcall(debugProcess, iface)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(err) }
    end
    return {
        success = true,
        interface_used = iface,
        interface_name = DEBUGGER_INTERFACE_INPUT_NAME[iface] or "unknown",
    }
end

function cmd_debug_is_debugging(params)
    local ok, result = pcall(debug_isDebugging)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(result) }
    end
    return { success = true, is_debugging = result == true }
end

function cmd_debug_get_current_debugger_interface(params)
    local ok, iface = pcall(debug_getCurrentDebuggerInterface)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = tostring(iface) }
    end
    local ifaceName = iface ~= nil
        and (DEBUGGER_INTERFACE_CURRENT_NAME[iface] or ("unknown_" .. tostring(iface)))
        or "none"
    return {
        success = true,
        interface = iface,
        interface_name = ifaceName,
    }
end

-- Returns nil when the debugger is active, or an error table when it is not.
local function requireDebugger()
    local ok, isDbg = pcall(debug_isDebugging)
    if not ok or not isDbg then
        return { success = false, error_code = "NOT_FOUND", error = "Debugger is not attached" }
    end
end

-- Calls fn() with no args, guarded by a NO_PROCESS check. Returns {success}.
local function callWithProcessGuard(fn)
    local pid = getValidOpenedProcessID()
    if not pid or pid == 0 then
        return { success = false, error_code = "NO_PROCESS", error = "No process attached" }
    end
    local ok, err = pcall(fn)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_debug_break_thread(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Breaking target thread")
    if blocked then return blocked end
    local guard = requireDebugger()
    if guard then return guard end
    local tid = params.thread_id
    if type(tid) ~= "number" then tid = tonumber(tid) end
    if not tid then
        return { success = false, error_code = "INVALID_PARAMS", error = "Missing required param: thread_id" }
    end
    local ok, err = pcall(debug_breakThread, tid)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_debug_continue(params)
    local guard = requireDebugger()
    if guard then return guard end
    local method = params.method or "run"
    -- Map string to CE constant. co_run, co_stepinto, co_stepover are CE globals.
    local ceMethod
    if method == "run" then
        ceMethod = co_run
    elseif method == "step_into" then
        ceMethod = co_stepinto
    elseif method == "step_over" then
        ceMethod = co_stepover
    else
        return { success = false, error_code = "INVALID_PARAMS", error = "Unknown method: " .. tostring(method) .. ". Valid: run, step_into, step_over" }
    end
    local ok, err = pcall(debug_continueFromBreakpoint, ceMethod)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end
    return { success = true }
end

function cmd_debug_detach(params)
    local ok, result = pcall(detachIfPossible)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(result) } end
    return { success = true, detached = result == true }
end

function cmd_pause_process(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Pausing target process")
    if blocked then return blocked end
    return callWithProcessGuard(pause)
end
function cmd_unpause_process(params) return callWithProcessGuard(unpause) end

-- >>> END UNIT-10 <<<
-- >>> BEGIN UNIT-09 Code Injection <<<
-- ============================================================================
-- COMMAND HANDLERS - CODE INJECTION & EXECUTION
-- ============================================================================

-- Lua 5.1 compat: 'unpack' moved to 'table.unpack' in Lua 5.2+
local unpack = unpack or table.unpack

local function _checkInjectionAllowed()
    return _checkSecurity("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution")
end

function cmd_inject_dll(params)
    local blocked = _checkInjectionAllowed()
    if blocked then return blocked end
    local okProc, errProc = requireProcess()
    if not okProc then return errProc end
    local filepath = params.filepath
    if not filepath then return { success = false, error_code = "INVALID_PARAMS", error = "No filepath provided" } end
    local skip = params.skip_symbol_reload or false

    local ok, result = pcall(injectDLL, filepath, skip)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "injectDLL failed: " .. tostring(result) }
    end
    return { success = result == true }
end

function cmd_inject_dotnet_dll(params)
    local blocked = _checkInjectionAllowed()
    if blocked then return blocked end
    local okProc, errProc = requireProcess()
    if not okProc then return errProc end
    local dllpath    = params.filepath
    local className  = params.class_name
    local methodName = params.method_name
    local param      = params.param or ""
    local timeout    = params.timeout
    if timeout == nil then timeout = -1 end

    if not dllpath    then return { success = false, error_code = "INVALID_PARAMS", error = "No filepath provided" } end
    if not className  then return { success = false, error_code = "INVALID_PARAMS", error = "No class_name provided" } end
    if not methodName then return { success = false, error_code = "INVALID_PARAMS", error = "No method_name provided" } end

    local ok, result = pcall(injectDotNetDLL, dllpath, className, methodName, param, timeout)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "injectDotNetDLL failed: " .. tostring(result) }
    end
    return { success = true, result = result }
end

function cmd_execute_code(params)
    local blocked = _checkInjectionAllowed()
    if blocked then return blocked end
    local okProc, errProc = requireProcess()
    if not okProc then return errProc end
    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local param   = params.param   or 0
    local timeout = params.timeout
    if timeout == nil then timeout = -1 end

    local ok, retval = pcall(executeCode, addr, param, timeout)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "executeCode failed: " .. tostring(retval) }
    end
    return { success = true, return_value = retval }
end

function cmd_execute_code_ex(params)
    local blocked = _checkInjectionAllowed()
    if blocked then return blocked end
    local okProc, errProc = requireProcess()
    if not okProc then return errProc end
    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local callMethod = params.call_method or 0
    local timeout    = params.timeout
    if timeout == nil then timeout = -1 end
    local args = params.args or {}

    local ok, retval = pcall(executeCodeEx, callMethod, timeout, addr, unpack(args))
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "executeCodeEx failed: " .. tostring(retval) }
    end
    return { success = true, return_value = retval }
end

function cmd_execute_method(params)
    local blocked = _checkInjectionAllowed()
    if blocked then return blocked end
    local okProc, errProc = requireProcess()
    if not okProc then return errProc end
    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local instance = params.instance
    if type(instance) == "string" then instance = getAddressSafe(instance) end

    local callMethod = params.call_method or 0
    local timeout    = params.timeout
    if timeout == nil then timeout = -1 end
    local args = params.args or {}

    local ok, retval = pcall(executeMethod, callMethod, timeout, addr, instance, unpack(args))
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "executeMethod failed: " .. tostring(retval) }
    end
    return { success = true, return_value = retval }
end

-- No requireProcess() guard: runs in CE's own process, not the target.
function cmd_execute_code_local(params)
    local blocked = _checkInjectionAllowed()
    if blocked then return blocked end
    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local param = params.param or 0

    local ok, retval = pcall(executeCodeLocal, addr, param)
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "executeCodeLocal failed: " .. tostring(retval) }
    end
    return { success = true, return_value = retval }
end

-- No requireProcess() guard: runs in CE's own process, not the target.
function cmd_execute_code_local_ex(params)
    local blocked = _checkInjectionAllowed()
    if blocked then return blocked end
    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end

    local callMethod = params.call_method or 0
    local args = params.args or {}

    local ok, retval = pcall(executeCodeLocalEx, callMethod, addr, unpack(args))
    if not ok then
        return { success = false, error_code = "CE_API_ERROR", error = "executeCodeLocalEx failed: " .. tostring(retval) }
    end
    return { success = true, return_value = retval }
end

-- >>> END UNIT-09 <<<
-- >>> BEGIN UNIT-08 Memory Allocation <<<

-- Windows PAGE_* protection constants used by allocateMemory
local PROT_CONSTANTS = {
    r   = 0x02,  -- PAGE_READONLY
    rw  = 0x04,  -- PAGE_READWRITE
    rx  = 0x20,  -- PAGE_EXECUTE_READ
    rwx = 0x40,  -- PAGE_EXECUTE_READWRITE
}

-- Reconstruct a PAGE_* name string from r/w/x booleans
local function protectionName(r, w, x)
    if x and w and r then return "PAGE_EXECUTE_READWRITE" end
    if x and r        then return "PAGE_EXECUTE_READ"      end
    if w and r        then return "PAGE_READWRITE"         end
    if r              then return "PAGE_READONLY"          end
    if x              then return "PAGE_EXECUTE"           end
    if w              then return "PAGE_WRITECOPY"         end
    return "PAGE_NOACCESS"
end

function cmd_allocate_memory(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory allocation")
    if blocked then return blocked end
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local size = params.size
    if not size or type(size) ~= "number" or size <= 0 then
        return { success = false, error = "Invalid size parameter", error_code = "INVALID_PARAMS" }
    end

    local baseAddr = params.base_address
    if baseAddr ~= nil then
        if type(baseAddr) == "string" then baseAddr = getAddressSafe(baseAddr) end
        if not baseAddr then
            return { success = false, error = "Invalid base_address: " .. tostring(params.base_address), error_code = "INVALID_ADDRESS" }
        end
    end

    local protStr = params.protection or "rwx"
    local protConst = PROT_CONSTANTS[protStr]
    if not protConst then
        return { success = false, error = "Invalid protection string; use r, rw, rx, or rwx", error_code = "INVALID_PARAMS" }
    end

    local ok, result = pcall(allocateMemory, size, baseAddr, protConst)
    if not ok then
        return { success = false, error = tostring(result), error_code = "OUT_OF_RESOURCES" }
    end
    if not result or result == 0 then
        return { success = false, error = "Allocation returned null address", error_code = "OUT_OF_RESOURCES" }
    end

    return { success = true, address = toHex(result) }
end

function cmd_free_memory(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Freeing memory")
    if blocked then return blocked end
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr or addr == 0 then
        return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" }
    end

    local size = params.size or 0

    local ok, err = pcall(deAlloc, addr, size)
    if not ok then
        return { success = false, error = tostring(err), error_code = "INTERNAL_ERROR" }
    end

    return { success = true }
end

function cmd_allocate_shared_memory(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Shared memory allocation")
    if blocked then return blocked end
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local name = params.name
    if not name or name == "" then
        return { success = false, error = "Invalid name parameter", error_code = "INVALID_PARAMS" }
    end

    local size = params.size
    if not size or type(size) ~= "number" or size <= 0 then
        return { success = false, error = "Invalid size parameter", error_code = "INVALID_PARAMS" }
    end

    local ok, result = pcall(allocateSharedMemory, name, size)
    if not ok then
        return { success = false, error = tostring(result), error_code = "OUT_OF_RESOURCES" }
    end
    if not result or result == 0 then
        return { success = false, error = "Shared memory allocation returned null address", error_code = "OUT_OF_RESOURCES" }
    end

    return { success = true, address = toHex(result) }
end

function cmd_get_memory_protection(params)
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr or addr == 0 then
        return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" }
    end

    local ok, prot = pcall(getMemoryProtection, addr)
    if not ok or not prot then
        return { success = false, error = tostring(prot), error_code = "INTERNAL_ERROR" }
    end

    local r = prot.r == true
    local w = prot.w == true
    local x = prot.x == true

    return {
        success = true,
        read    = r,
        write   = w,
        execute = x,
        raw     = protectionName(r, w, x)
    }
end

function cmd_set_memory_protection(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Changing memory protection")
    if blocked then return blocked end
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr or addr == 0 then
        return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" }
    end

    local size = params.size
    if not size or type(size) ~= "number" or size <= 0 then
        return { success = false, error = "Invalid size parameter", error_code = "INVALID_PARAMS" }
    end

    local r = params.read  ~= false
    local w = params.write ~= false
    local x = params.execute ~= false

    local ok, err = pcall(setMemoryProtection, addr, size, { r = r, w = w, x = x })
    if not ok then
        return { success = false, error = tostring(err), error_code = "INTERNAL_ERROR" }
    end

    return { success = true }
end

function cmd_full_access(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Changing memory protection")
    if blocked then return blocked end
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    local addr = params.address
    if type(addr) == "string" then addr = getAddressSafe(addr) end
    if not addr or addr == 0 then
        return { success = false, error = "Invalid address", error_code = "INVALID_ADDRESS" }
    end

    local size = params.size
    if not size or type(size) ~= "number" or size <= 0 then
        return { success = false, error = "Invalid size parameter", error_code = "INVALID_PARAMS" }
    end

    local ok, err = pcall(fullAccess, addr, size)
    if not ok then
        return { success = false, error = tostring(err), error_code = "INTERNAL_ERROR" }
    end

    return { success = true }
end

function cmd_allocate_kernel_memory(params)
    local blocked = _checkSecurity("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Kernel memory allocation")
    if blocked then return blocked end
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end

    if not dbk_initialized() then
        return { success = false, error = "Kernel driver (DBK) not loaded", error_code = "DBK_NOT_LOADED" }
    end

    local size = params.size
    if not size or type(size) ~= "number" or size <= 0 then
        return { success = false, error = "Invalid size parameter", error_code = "INVALID_PARAMS" }
    end

    local ok, result = pcall(allocateKernelMemory, size)
    if not ok then
        return { success = false, error = tostring(result), error_code = "OUT_OF_RESOURCES" }
    end
    if not result or result == 0 then
        return { success = false, error = "Kernel allocation returned null address", error_code = "OUT_OF_RESOURCES" }
    end

    return { success = true, address = toHex(result) }
end

-- >>> END UNIT-08 <<<
-- >>> BEGIN UNIT-07 Process Lifecycle <<<

function cmd_open_process(params)
    if ops.busy() then return ops.failure("BRIDGE_BUSY", "Release jobs and watches before attaching") end
    local target = params.process_id_or_name
    if not target or tostring(target) == "" then
        return { success = false, error = "Missing process_id_or_name", error_code = "INVALID_PARAMS" }
    end

    local numeric = tonumber(target)
    local expectedPid = numeric
    if not expectedPid and type(getProcessIDFromProcessName) == "function" then
        local okLookup, foundPid = pcall(getProcessIDFromProcessName, tostring(target))
        if okLookup and (not foundPid or foundPid == 0) then
            return { success = false, error = "Process not found: " .. tostring(target), error_code = "NOT_FOUND" }
        elseif okLookup and foundPid and foundPid > 0 then
            expectedPid = foundPid
        end
    end

    local ok, err = pcall(openProcess, numeric or target)
    if not ok then return { success = false, error = tostring(err), error_code = "INTERNAL_ERROR" } end

    local ok2, pid = pcall(getOpenedProcessID)
    if not ok2 or not pid or pid == 0 then
        return { success = false, error = "Process not found or could not be opened", error_code = "NOT_FOUND" }
    end
    if expectedPid and pid ~= expectedPid then
        return {
            success = false,
            error = "Failed to open requested process '" .. tostring(target) .. "' (still attached to PID " .. tostring(pid) .. ")",
            error_code = "PERMISSION_DENIED"
        }
    end

    ops.refreshTarget()
    local name = (process ~= "" and process) or tostring(target)
    return { success = true, process_id = pid, process_name = name }
end

function cmd_get_process_list(params)
    local ok, list = pcall(getProcesslist)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(list) } end

    local processes = {}
    if list then
        for k, v in pairs(list) do
            local pid, name
            if type(k) == "number" and type(v) == "string" then
                pid = k
                name = v
            elseif type(v) == "string" then
                local hex_pid, pname = v:match("^(%x+)-(.+)$")
                if hex_pid then
                    pid = tonumber(hex_pid, 16)
                    name = pname
                end
            end
            if pid and name then
                table.insert(processes, { pid = pid, name = name })
            end
        end
    end

    return { success = true, count = #processes, processes = processes }
end

function cmd_get_processid_from_name(params)
    local name = params.name
    if not name then return { success = false, error_code = "INVALID_PARAMS", error = "Missing name" } end

    local ok, pid = pcall(getProcessIDFromProcessName, name)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(pid) } end
    if not pid or pid == 0 then
        return { success = false, error = "Process not found", error_code = "NOT_FOUND" }
    end

    return { success = true, process_id = pid }
end

function cmd_get_foreground_process(params)
    local ok, pid = pcall(getForegroundProcess)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(pid) } end

    local hwnd = 0
    local ok2, wh = pcall(getForegroundWindow)
    if ok2 and wh then hwnd = wh end

    return { success = true, process_id = pid or 0, window_handle = toHex(hwnd) }
end

function cmd_create_process(params)
    local blocked = _checkSecurity("allow_shell", "CE_MCP_ALLOW_SHELL", "Process creation")
    if blocked then return blocked end
    local path = params.path
    if not path then return { success = false, error = "Missing path", error_code = "INVALID_PARAMS" } end
    local args = params.args or ""
    local debug_flag = params.debug or false
    local break_on_entry = params.break_on_entry or false

    local ok, err = pcall(createProcess, path, args, debug_flag, break_on_entry)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(err) } end

    local ok2, pid = pcall(getOpenedProcessID)
    local result_pid = (ok2 and pid) or 0

    return { success = true, process_id = result_pid }
end

function cmd_get_opened_process_id(params)
    if type(getOpenedProcessID) ~= "function" then
        return { success = false, error_code = "CE_API_UNAVAILABLE", error = "getOpenedProcessID unavailable" }
    end
    local pid = getValidOpenedProcessID()
    if pid == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end
    return { success = true, process_id = pid }
end

function cmd_get_opened_process_handle(params)
    if getValidOpenedProcessID() == 0 then
        return { success = false, error = "No process attached", error_code = "NO_PROCESS" }
    end
    local ok, handle = pcall(getOpenedProcessHandle)
    if not ok then return { success = false, error_code = "CE_API_ERROR", error = tostring(handle) } end
    return { success = true, handle = toHex(handle or 0) }
end

-- >>> END UNIT-07 <<<

-- >>> BEGIN UNIT-24 Pointer Analysis <<<

-- Bidirectional 32<->64-bit general-purpose register name aliases (uppercase keys).
-- Global (not local) to avoid the >200-local chunk compile limit.
POINTER_REG_ALIASES = {
    RAX="EAX", EAX="RAX", RBX="EBX", EBX="RBX", RCX="ECX", ECX="RCX",
    RDX="EDX", EDX="RDX", RSI="ESI", ESI="RSI", RDI="EDI", EDI="RDI",
    RBP="EBP", EBP="RBP", RSP="ESP", ESP="RSP", RIP="EIP", EIP="RIP",
    R8="R8D", R8D="R8", R9="R9D", R9D="R9", R10="R10D", R10D="R10",
    R11="R11D", R11D="R11", R12="R12D", R12D="R12", R13="R13D", R13D="R13",
    R14="R14D", R14D="R14", R15="R15D", R15D="R15",
}

function isPointerRegister(name)
    return name ~= nil and POINTER_REG_ALIASES[name:upper()] ~= nil
end

-- Parse a signed hex displacement string like "+1A" or "-08" -> integer.
function parseHexDisp(s)
    local sign, hex = s:match("^([%+%-])(%x+)$")
    if not hex then return nil end
    local v = tonumber(hex, 16)
    if sign == "-" then return -v end
    return v
end

-- Parse the first [...] memory operand of an instruction string.
-- Returns a table { form, base, index, scale, disp } or (nil, errmsg).
-- Displacements are hex (CE disassembly convention).
function parseMemoryOperand(instruction)
    if type(instruction) ~= "string" then
        return nil, "instruction must be a string"
    end
    local raw = instruction:match("%[([^%]]+)%]")
    if not raw then
        return nil, "no memory operand found in: " .. instruction
    end
    -- Normalize: drop spaces, lowercase, strip segment override (e.g. ds:).
    local op = raw:gsub("%s+", ""):lower():gsub("^[cdsefg]s:", "")

    local b, i, s, d

    -- [base+index*scale+disp] / [base+index*scale-disp]
    b, i, s, d = op:match("^(%w+)%+(%w+)%*(%d+)([%+%-]%x+)$")
    if b then
        return { form="indexed", base=b, index=i, scale=tonumber(s), disp=parseHexDisp(d) }
    end
    -- [base+index*scale]
    b, i, s = op:match("^(%w+)%+(%w+)%*(%d+)$")
    if b then
        return { form="indexed", base=b, index=i, scale=tonumber(s), disp=0 }
    end
    -- [base+disp] / [base-disp]  (base must be a register)
    b, d = op:match("^(%w+)([%+%-]%x+)$")
    if b and isPointerRegister(b) then
        local form = (b=="rip" or b=="eip") and "rip_relative" or "register_indirect"
        return { form=form, base=b, index=nil, scale=nil, disp=parseHexDisp(d) }
    end
    -- [base]  (register)
    b = op:match("^(%w+)$")
    if b and isPointerRegister(b) then
        return { form="register_indirect", base=b, index=nil, scale=nil, disp=0 }
    end
    -- [disp]  (absolute / direct address; all hex digits)
    local abs = op:match("^(%x+)$")
    if abs then
        return { form="absolute", base=nil, index=nil, scale=nil, disp=tonumber(abs, 16) }
    end

    return nil, "unrecognized memory operand: " .. raw
end

-- Coerce a hex-string ("0x..."), decimal string, or number to a number.
function toNumberAny(v)
    if type(v) == "number" then return v end
    if type(v) == "string" then return tonumber(v) or tonumber(v, 16) end
    return nil
end

-- Look up a register value from a hit snapshot, trying the 32/64-bit alias.
function resolveRegisterValue(registers, regName)
    local up = regName:upper()
    local v = registers[up]
    if v == nil then
        local alias = POINTER_REG_ALIASES[up]
        if alias then v = registers[alias] end
    end
    return toNumberAny(v)
end

-- Format a signed displacement as "+0xN" / "-0xN".
function formatHexDisp(disp)
    if disp == nil then return nil end
    if disp < 0 then return string.format("-0x%X", -disp) end
    return string.format("+0x%X", disp)
end

-- Turn one captured memory access into pointer-walk-back facts. Pure: no CE API calls.
function cmd_analyze_pointer_access(params)
    local instruction = params.instruction
    local registers = params.registers
    if type(instruction) ~= "string" then
        return { success=false, error="instruction (string) is required", error_code="INVALID_PARAMS" }
    end
    if type(registers) ~= "table" then
        return { success=false, error="registers (object) is required", error_code="INVALID_PARAMS" }
    end

    local op, err = parseMemoryOperand(instruction)
    if not op then
        return { success=false, error=err, error_code="INVALID_PARAMS" }
    end

    local warnings = {}
    local result = {
        success = true,
        access_type = op.form,
        base_register = op.base and op.base:upper() or nil,
        index_register = op.index and op.index:upper() or nil,
        scale = op.scale,
        displacement = op.disp,
        hex_displacement = formatHexDisp(op.disp),
        struct_base = nil,
        accessed_address = nil,
        next_scan_value = nil,
        is_static = (op.form == "rip_relative" or op.form == "absolute"),
        has_dynamic_index = (op.form == "indexed"),
        warnings = warnings,
    }
    if params.is_64bit ~= nil then
        result.scan_type = params.is_64bit and "qword" or "dword"
    end

    -- Static roots terminate the chain; nothing to scan for.
    if op.form == "absolute" then
        result.accessed_address = toHex(op.disp)
        result.note = "Absolute/global address. Chain root: map with get_address_info."
        return result
    end
    if op.form == "rip_relative" then
        if params.accessed_address ~= nil then
            result.accessed_address = toHex(toNumberAny(params.accessed_address) or 0)
        else
            table.insert(warnings, "rip_relative: accessed_address not provided and cannot be computed without instruction length")
        end
        result.note = "RIP-relative/global. Chain root: map with get_address_info."
        return result
    end

    -- register_indirect / indexed: climb one level.
    local baseVal = resolveRegisterValue(registers, op.base)
    if baseVal == nil then
        return { success=false, error="register value not provided: " .. result.base_register, error_code="INVALID_PARAMS" }
    end
    result.struct_base = toHex(baseVal)
    result.next_scan_value = toHex(baseVal)

    local accessed = baseVal + (op.disp or 0)
    if op.form == "indexed" then
        local idxVal = resolveRegisterValue(registers, op.index)
        if idxVal ~= nil then
            accessed = baseVal + idxVal * (op.scale or 1) + (op.disp or 0)
        else
            accessed = nil
            table.insert(warnings, "index register value not provided; accessed_address not computed")
        end
        table.insert(warnings, "indexed access: this level's offset (index*scale+disp) is index-dependent")
    end
    if accessed ~= nil then
        result.accessed_address = toHex(accessed)
    end

    if params.accessed_address ~= nil and accessed ~= nil then
        local given = toNumberAny(params.accessed_address)
        if given ~= nil and given ~= accessed then
            table.insert(warnings, "computed accessed_address differs from provided value; register state may lag the access")
        end
    end

    result.note = "Scan for a pointer equal to next_scan_value to find the holder one level up. Repeat until struct_base lands in a static module (check with get_address_info)."
    return result
end

-- Resolve a pointer chain (CE convention: deref, then add offset). Uses CE's
-- readPointer / getAddressSafe. Returns a table: ok + (final_address number,
-- final_address_hex, final_value, chain) or (error, chain, failed_at).
function resolveChain(base, offsets)
    local baseNum = base
    if type(baseNum) == "string" then baseNum = getAddressSafe(baseNum) end
    if not baseNum then
        return { ok=false, error="Invalid base address" }
    end
    local cur = baseNum
    local chain = { { step=0, address=toHex(cur), description="base" } }
    for i, offset in ipairs(offsets or {}) do
        local ptr = readPointer(cur)
        if not ptr then
            return { ok=false, error="Failed to read pointer at step " .. i, chain=chain, failed_at=toHex(cur) }
        end
        cur = ptr + offset
        table.insert(chain, {
            step=i, address=toHex(cur), offset=offset,
            hex_offset=formatHexDisp(offset), pointer_value=toHex(ptr),
        })
    end
    local finalValue = nil
    pcall(function() finalValue = readPointer(cur) end)
    return { ok=true, base=toHex(baseNum), final_address=cur, final_address_hex=toHex(cur), final_value=finalValue, chain=chain }
end

-- Resolve many candidate chains; report which land on target (matches only by default).
function cmd_validate_pointer_chains(params)
    local chains = params.chains
    if type(chains) ~= "table" then
        return { success=false, error="chains (array) is required", error_code="INVALID_PARAMS" }
    end
    if #chains > 5000 then
        return { success=false, error="Too many chains (max 5000); page the input.", error_code="INVALID_PARAMS" }
    end
    local target = params.target
    if type(target) == "string" then target = getAddressSafe(target) end
    if not target then
        return { success=false, error="Invalid target address", error_code="INVALID_ADDRESS" }
    end
    local includeMisses = params.include_misses == true

    local matched, unreadable = 0, 0
    local matches = {}
    local misses = includeMisses and {} or nil

    for _, c in ipairs(chains) do
        local offs = c.offsets or {}
        local r = resolveChain(c.base, offs)
        if not r.ok then
            unreadable = unreadable + 1
            if includeMisses then
                table.insert(misses, { base=c.base, offsets=offs, error=r.error })
            end
        elseif r.final_address == target then
            matched = matched + 1
            table.insert(matches, { base=r.base, offsets=offs, final_address=r.final_address_hex, final_value=r.final_value })
        elseif includeMisses then
            table.insert(misses, { base=r.base, offsets=offs, final_address=r.final_address_hex, final_value=r.final_value })
        end
    end

    local out = {
        success = true,
        target = toHex(target),
        total = #chains,
        matched = matched,
        unreadable = unreadable,
        matches = matches,
    }
    if includeMisses then out.misses = misses end
    return out
end

-- >>> END UNIT-24 <<<

-- >>> BEGIN UNIT-25 Composite Analysis Tools <<<
function cmd_inspect_address(params)
    local okProc, procErr = requireProcess()
    if not okProc then return procErr end

    local addr, aerr = parseAddress(params.address)
    if not addr then
        return { success = false, error = aerr or "Invalid address", error_code = "INVALID_ADDRESS" }
    end

    local okSym, sym = pcall(getNameFromAddress, addr, true, true, false)
    local protRes = cmd_get_memory_protection({ address = addr })
    local rttiRes = cmd_get_rtti_classname({ address = addr })

    local arch = getArchInfo()
    local rawBytes = readBytes(addr, 16, true)
    local hexParts = {}
    if rawBytes then
        for i = 1, #rawBytes do
            hexParts[i] = string.format("%02X", rawBytes[i])
        end
    end

    local ptrVal = readPointer(addr)
    local ptrSym = nil
    if ptrVal and ptrVal ~= 0 then
        local okPS, ps = pcall(getNameFromAddress, ptrVal, true, true, false)
        if okPS and ps and ps ~= "" then ptrSym = ps end
    end

    local strPreview = nil
    local okStr, s = pcall(readString, addr, 64, false)
    if okStr and type(s) == "string" and #s > 0 then
        strPreview = s
    end

    return {
        success = true,
        address = toHex(addr),
        arch = arch.is64bit and "x64" or "x86",
        symbol = (okSym and sym) or "",
        protection = protRes.success and {
            read = protRes.read,
            write = protRes.write,
            execute = protRes.execute,
            raw = protRes.raw,
        } or nil,
        rtti_classname = (rttiRes and rttiRes.success) and rttiRes.class_name or nil,
        readable = rawBytes ~= nil,
        hex_bytes = table.concat(hexParts, " "),
        values = rawBytes and {
            byte = rawBytes[1],
            word = readSmallInteger(addr),
            dword = readInteger(addr),
            qword = readQword(addr),
            float = readFloat(addr),
            double = readDouble(addr),
            pointer = ptrVal and toHex(ptrVal) or nil,
            pointer_symbol = ptrSym,
            string_preview = strPreview,
        } or nil,
    }
end

function cmd_diff_instances(params)
    local okProc, procErr = requireProcess()
    if not okProc then return procErr end

    local addrA, errA = parseAddress(params.addr_a)
    if not addrA then
        return { success = false, error = "Invalid addr_a: " .. tostring(errA), error_code = "INVALID_ADDRESS" }
    end
    local addrB, errB = parseAddress(params.addr_b)
    if not addrB then
        return { success = false, error = "Invalid addr_b: " .. tostring(errB), error_code = "INVALID_ADDRESS" }
    end

    local stride = tonumber(params.stride) or 4
    if stride ~= 1 and stride ~= 2 and stride ~= 4 and stride ~= 8 then
        return { success = false, error = "stride must be 1, 2, 4, or 8", error_code = "INVALID_PARAMS" }
    end
    local size = math.max(stride, math.min(tonumber(params.size) or 256, 4096))
    local maxDiffs = math.max(1, math.min(tonumber(params.max_diffs) or 100, 500))

    local bufA = readBytes(addrA, size, true)
    if not bufA then
        return { success = false, error = "Failed to read addr_a at " .. toHex(addrA), error_code = "INVALID_ADDRESS" }
    end
    local bufB = readBytes(addrB, size, true)
    if not bufB then
        return { success = false, error = "Failed to read addr_b at " .. toHex(addrB), error_code = "INVALID_ADDRESS" }
    end

    local effSize = math.min(#bufA, #bufB)
    local totalSlots = math.floor(effSize / stride)
    local differingSlots = 0
    local diffs = {}

    local function bytesToRawStr(buf, startIdx, count)
        local chars = {}
        for j = 0, count - 1 do
            chars[j + 1] = string.char(buf[startIdx + j] or 0)
        end
        return table.concat(chars)
    end

    local function bytesToHex(buf, startIdx, count)
        local parts = {}
        for j = 0, count - 1 do
            parts[j + 1] = string.format("%02X", buf[startIdx + j] or 0)
        end
        return table.concat(parts, " ")
    end

    for slot = 0, totalSlots - 1 do
        local off = slot * stride
        local idx = off + 1
        local same = true
        for j = 0, stride - 1 do
            if bufA[idx + j] ~= bufB[idx + j] then
                same = false
                break
            end
        end
        if not same then
            differingSlots = differingSlots + 1
            if #diffs < maxDiffs then
                local entry = {
                    offset = off,
                    hex_offset = string.format("+0x%X", off),
                    bytes_a = bytesToHex(bufA, idx, stride),
                    bytes_b = bytesToHex(bufB, idx, stride),
                }
                if string.unpack then
                    local rawA = bytesToRawStr(bufA, idx, stride)
                    local rawB = bytesToRawStr(bufB, idx, stride)
                    if stride == 4 then
                        entry.int32_a = string.unpack("<i4", rawA)
                        entry.int32_b = string.unpack("<i4", rawB)
                        entry.float_a = string.unpack("<f", rawA)
                        entry.float_b = string.unpack("<f", rawB)
                    elseif stride == 8 then
                        entry.qword_a = toHex(string.unpack("<I8", rawA))
                        entry.qword_b = toHex(string.unpack("<I8", rawB))
                        entry.double_a = string.unpack("<d", rawA)
                        entry.double_b = string.unpack("<d", rawB)
                    elseif stride == 2 then
                        entry.int16_a = string.unpack("<i2", rawA)
                        entry.int16_b = string.unpack("<i2", rawB)
                    else
                        entry.byte_a = bufA[idx]
                        entry.byte_b = bufB[idx]
                    end
                end
                diffs[#diffs + 1] = entry
            end
        end
    end

    return {
        success = true,
        addr_a = toHex(addrA),
        addr_b = toHex(addrB),
        size = effSize,
        stride = stride,
        total_slots = totalSlots,
        matching_slots = totalSlots - differingSlots,
        differing_slots = differingSlots,
        returned = #diffs,
        diffs = diffs,
    }
end
-- >>> END UNIT-25 <<<

-- ============================================================================
-- COMMAND DISPATCHER
-- ============================================================================

-- >>> BEGIN UNIT-25 Private scans <<<
function cmd_scan_pointers_to(params)
    local ok,err=requireProcess()
    if not ok then return err end
    local target=ops.address(params.target)
    local width=getArchInfo().ptrSize
    local ceiling=width==4 and 0xFFFFFFFF or math.maxinteger
    if not target or target>ceiling then return ops.failure("INVALID_ADDRESS","Invalid target") end
    local delta,offset,limit=ops.default(params.max_offset,4096),ops.default(params.offset,0),ops.default(params.limit,100)
    if not ops.int(delta,0,1048576) or not ops.int(offset,0,9007199254740991) or not ops.int(limit,1,1000) then
        return ops.invalid("Invalid displacement or page")
    end
    local low=math.max(1,target-delta)
    local function collect(j,total)
        local modules,why=ops.modules()
        if not modules then return why end
        local rows={}
        for i=offset,math.min(total,offset+limit)-1 do
            local a=ops.foundAddress(j.fl,i)
            local read,value=pcall(function() return readPointer(assert(a)) end)
            local row
            if read and ops.int(value,low,target) then
                row={success=true,address=toHex(a),value=toHex(value),offset=target-value,is_static=false}
                for _,m in ipairs(modules) do
                    if a>=m.base and a<=m.last then
                        row.is_static,row.module,row.module_offset=true,m.name,a-m.base
                        break
                    end
                end
            else
                row=ops.failure("INVALID_ADDRESS","Unreadable or changed pointer")
                row.index,row.address=i,a and toHex(a)
            end
            rows[#rows+1]=row
        end
        return {success=true,total=total,offset=offset,limit=limit,returned=#rows,results=rows}
    end
    return ops.launch(params,{option=low==target and soExactValue or soValueBetween,
        kind=width==4 and vtDword or vtQword,align=tostring(width),lo=0,hi=ceiling,
        a=tostring(low),b=low~=target and tostring(target) or nil,protection="+W-C",complete=collect})
end

function ops.byteString(bytes)
    local parts={}
    for i,b in ipairs(bytes) do parts[i]=string.format("%02X",b) end
    return table.concat(parts," ")
end

-- Only register-direct moves and an unprefixed NOP have an automatic review
-- path. Do not infer relocation safety from rendered operand text.
function ops.risk(d)
    if d.isJump or d.isCall or d.isRet or d.isConditionalJump then return "control_flow" end
    local bytes=d.bytes
    if #bytes==1 and bytes[1]==0x90 then return end
    local i=1
    if bytes[i]>=0x40 and bytes[i]<=0x4F then i=i+1 end
    local op,m=bytes[i],bytes[i+1]
    if op and op>=0x88 and op<=0x8B and m and m>=0xC0 and #bytes==i+1 then return end
    if tostring(d.parameters):lower():find("rip",1,true) or
        (m and (m & 0xC7)==5 and (op==0x8D or (op>=0x88 and op<=0x8B))) then return "rip_relative" end
    return "unverified_relocation"
end

function ops.decodeSite(dis,a,mod,minimum)
    local result={success=true,address=toHex(a),instructions={},warnings={},unique=false,validated=false}
    local bytes,pattern={},{}
    local span=math.max(14,minimum)
    while a+#pattern<=mod.last and #pattern<64 do
        local site=a+#pattern
        local ok,d=pcall(function()
            assert(getMemoryProtection(site).x)
            dis.disassemble(site)
            local data=dis.getLastDisassembleData()
            local n=#data.bytes
            assert(data.address==site and n>=1 and n<=15 and n==getInstructionSize(site))
            assert(n-1<=mod.last-site and getMemoryProtection(site+n-1).x)
            assert(ops.byteString(data.bytes)==ops.byteString(readBytes(site,n,true)))
            return data
        end)
        if not ok or #pattern+#d.bytes>64 then break end
        if #bytes<span then
            local risk=ops.risk(d)
            result.instructions[#result.instructions+1]={address=toHex(site),size=#d.bytes,risk=risk or "none"}
            if risk then result.warnings[#result.warnings+1]=risk.." at "..toHex(site) end
            for _,b in ipairs(d.bytes) do bytes[#bytes+1]=b end
        end
        for i,b in ipairs(d.bytes) do
            pattern[#pattern+1]=(d.wildcard and d.wildcard[i]) and "??" or string.format("%02X",b)
        end
    end
    if #bytes<minimum then return ops.failure("INVALID_ADDRESS","Incomplete or inconsistent instruction span") end
    if #bytes<span then result.warnings[#result.warnings+1]="Insufficient fallback span" end
    result.covered_bytes=#bytes
    result.original_bytes=ops.byteString(bytes)
    return result,table.concat(pattern," ")
end

function ops.reviewTemplate(r,mod,pattern)
    -- Review only. The site remains unpatched, even in the syntax fixture.
    local sym="review_"..r.address:sub(3)
    local mem=sym.."_memory"
    local script=table.concat({
        "[ENABLE]", "aobscanmodule("..sym..","..mod.name..","..pattern..")",
        "assert("..sym..","..r.original_bytes..")", "alloc("..mem..",2048,"..sym..")",
        "registersymbol("..sym..")",
        "[DISABLE]", "assert("..sym..","..r.original_bytes..")",
        "unregistersymbol("..sym..")", "dealloc("..mem..")"
    },"\n")
    for _,enable in ipairs({true,false}) do
        local check=cmd_auto_assemble_check({script=script,enable=enable,target_self=false})
        if not check.success or not check.valid then
            r.warnings[#r.warnings+1]=(enable and "Enable" or "Disable").." syntax not independently verified"
            return
        end
    end
    r.validated,r.skeleton=true,script
end

function cmd_prepare_hook(params)
    local ok,err=requireProcess()
    if not ok then return err end
    local a,minimum=ops.address(params.address),ops.default(params.min_bytes,5)
    if not a then return ops.failure("INVALID_ADDRESS","Invalid instruction address") end
    if not ops.int(minimum,5,32) then return ops.invalid("min_bytes must be 5..32") end
    if not targetIs64Bit() or not createDisassembler or not getMemoryProtection or not getInstructionSize then
        return ops.failure("CE_API_UNAVAILABLE","Requires x64 disassembly and protection information")
    end
    local modules,why=ops.modules()
    if not modules then return why end
    local mod
    for _,m in ipairs(modules) do
        if a>=m.base and a<=m.last then
            if mod then return ops.invalid("Ambiguous instruction module") end
            mod=m
        end
    end
    if not mod then return ops.failure("NOT_FOUND","Instruction outside loaded modules") end
    if not mod.name:match("^[%w_%.%-]+$") then return ops.invalid("Unsupported module name") end
    for _,m in ipairs(modules) do
        if m~=mod and m.name:lower()==mod.name:lower() then return ops.invalid("Ambiguous module name") end
    end
    local made,dis=pcall(createDisassembler)
    if not made or not dis then return ops.failure("CE_API_UNAVAILABLE","Cannot create disassembler") end
    local decoded,r,pattern=pcall(ops.decodeSite,dis,a,mod,minimum)
    local released=pcall(function() dis.destroy() end)
    if not decoded or not released then return ops.failure("CE_API_ERROR","Disassembly failed") end
    if not r.success then return r end
    local function collect(j,total)
        r.unique=total==1 and ops.foundAddress(j.fl,0)==a
        if not r.unique then
            r.warnings[#r.warnings+1]="No unique module match at site"
        else
            r.signature=pattern
            if #r.warnings==0 then ops.reviewTemplate(r,mod,pattern) end
        end
        local current=readBytes(a,r.covered_bytes,true)
        if not current or ops.byteString(current)~=r.original_bytes then
            return ops.failure("SCAN_ERROR","Instruction bytes changed during review")
        end
        return r
    end
    return ops.launch(params,{option=soExactValue,kind=vtByteArray,align="1",lo=mod.base,hi=mod.last,
        scoped=true,hex=true,a=pattern,protection="*X*W*C",complete=collect})
end
-- <<< END UNIT-25 >>>

local commandHandlers = {
    -- >>> BEGIN UNIT-25 Bounded operations <<<
    start_scan = cmd_start_scan,
    poll_scan = cmd_poll_scan,
    batch_read = cmd_batch_read,
    sample_addresses = cmd_sample_addresses,
    trace_access_once = cmd_trace_access_once,
    scan_pointers_to = cmd_scan_pointers_to,
    prepare_hook = cmd_prepare_hook,
    export_table_xml = cmd_export_table_xml,
    -- <<< END UNIT-25 >>>
    -- Process & Modules
    get_process_info = cmd_get_process_info,
    enum_modules = cmd_enum_modules,
    get_symbol_address = cmd_get_symbol_address,

    -- >>> BEGIN UNIT-07 Process Lifecycle <<<
    open_process = cmd_open_process,
    get_process_list = cmd_get_process_list,
    get_processid_from_name = cmd_get_processid_from_name,
    get_foreground_process = cmd_get_foreground_process,
    create_process = cmd_create_process,
    get_opened_process_id = cmd_get_opened_process_id,
    get_opened_process_handle = cmd_get_opened_process_handle,
    -- >>> END UNIT-07 <<<
    
    -- Memory Read
    read_memory = cmd_read_memory,
    read_bytes = cmd_read_memory,  -- Alias
    read_integer = cmd_read_integer,
    read_string = cmd_read_string,
    read_pointer = cmd_read_pointer,
    
    -- Pattern Scanning
    aob_scan = cmd_aob_scan,
    pattern_scan = cmd_aob_scan,  -- Alias
    scan_all = cmd_scan_all,
    next_scan = cmd_next_scan,
    next_scan_by_id = cmd_next_scan,
    write_integer = cmd_write_integer,
    write_memory = cmd_write_memory,
    write_string = cmd_write_string,
    get_scan_results = cmd_get_scan_results,
    get_scan_results_by_id = cmd_get_scan_results,
    search_string = cmd_search_string,
    
    -- Disassembly & Analysis
    disassemble = cmd_disassemble,
    get_instruction_info = cmd_get_instruction_info,
    find_function_boundaries = cmd_find_function_boundaries,
    analyze_function = cmd_analyze_function,
    
    -- Reference Finding
    find_references = cmd_find_references,
    find_call_references = cmd_find_call_references,
    
    -- Breakpoints
    set_breakpoint = cmd_set_breakpoint,
    set_execution_breakpoint = cmd_set_breakpoint,  -- Alias
    set_data_breakpoint = cmd_set_data_breakpoint,
    set_write_breakpoint = cmd_set_data_breakpoint,  -- Alias
    remove_breakpoint = cmd_remove_breakpoint,
    get_breakpoint_hits = cmd_get_breakpoint_hits,
    list_breakpoints = cmd_list_breakpoints,
    clear_all_breakpoints = cmd_clear_all_breakpoints,
    
    -- Memory Regions
    get_memory_regions = cmd_get_memory_regions,
    enum_memory_regions_full = cmd_enum_memory_regions_full,  -- More accurate, uses native API
    
    -- Lua Evaluation
    evaluate_lua = cmd_evaluate_lua,

    -- Threading & Synchronization (Unit-22)
    create_thread           = cmd_create_thread,
    get_global_variable     = cmd_get_global_variable,
    set_global_variable     = cmd_set_global_variable,
    queue_to_main_thread    = cmd_queue_to_main_thread,
    check_synchronize       = cmd_check_synchronize,
    in_main_thread          = cmd_in_main_thread,
    
    -- High-Level Analysis Tools
    dissect_structure = cmd_dissect_structure,
    get_thread_list = cmd_get_thread_list,
    auto_assemble = cmd_auto_assemble,
    read_pointer_chain = cmd_read_pointer_chain,
    analyze_pointer_access = cmd_analyze_pointer_access,
    validate_pointer_chains = cmd_validate_pointer_chains,
    get_rtti_classname = cmd_get_rtti_classname,
    get_address_info = cmd_get_address_info,
    checksum_memory = cmd_checksum_memory,
    generate_signature = cmd_generate_signature,
    
    -- DBVM Hypervisor Tools (Safe Dynamic Tracing - Ring -1)
    get_physical_address = cmd_get_physical_address,
    start_dbvm_watch = cmd_start_dbvm_watch,
    poll_dbvm_watch = cmd_poll_dbvm_watch,  -- Poll logs without stopping watch
    stop_dbvm_watch = cmd_stop_dbvm_watch,
    -- Semantic aliases for ease of use
    find_what_writes_safe = cmd_start_dbvm_watch,  -- Alias: start watching for writes
    find_what_accesses_safe = cmd_start_dbvm_watch,  -- Alias: start watching for accesses
    get_watch_results = cmd_stop_dbvm_watch,  -- Alias: retrieve results and stop
    
    -- Utility
    ping = cmd_ping,

    -- Debug Output & Multimedia (Unit 23)
    output_debug_string = cmd_output_debug_string,
    speak_text = cmd_speak_text,
    play_sound = cmd_play_sound,
    beep = cmd_beep,
    set_progress_state = cmd_set_progress_state,
    set_progress_value = cmd_set_progress_value,
    -- Unit-21: Kernel Mode / DBVM Extensions
    dbk_get_cr0 = cmd_dbk_get_cr0,
    dbk_get_cr3 = cmd_dbk_get_cr3,
    dbk_get_cr4 = cmd_dbk_get_cr4,
    read_process_memory_cr3 = cmd_read_process_memory_cr3,
    write_process_memory_cr3 = cmd_write_process_memory_cr3,
    map_memory = cmd_map_memory,
    unmap_memory = cmd_unmap_memory,
    dbk_writes_ignore_write_protection = cmd_dbk_writes_ignore_write_protection,
    get_physical_address_cr3 = cmd_get_physical_address_cr3,

    -- Shell Execution (UNIT-20b) - Security gate enforced on Python side
    run_command = cmd_run_command,
    shell_execute = cmd_shell_execute,
    file_exists = cmd_file_exists,
    delete_file = cmd_delete_file,
    get_file_list = cmd_get_file_list,
    get_directory_list = cmd_get_directory_list,
    get_temp_folder = cmd_get_temp_folder,
    get_file_version = cmd_get_file_version,
    read_clipboard = cmd_read_clipboard,
    write_clipboard = cmd_write_clipboard,

    -- >>> BEGIN UNIT-19 dispatcher entries <<<
    create_structure           = cmd_create_structure,
    get_structure_by_name      = cmd_get_structure_by_name,
    add_element_to_structure   = cmd_add_element_to_structure,
    get_structure_elements     = cmd_get_structure_elements,
    export_structure_to_xml    = cmd_export_structure_to_xml,
    delete_structure           = cmd_delete_structure,
    -- >>> END UNIT-19 <<<
    -- >>> BEGIN UNIT-18 dispatcher entries <<<
    load_table               = cmd_load_table,
    save_table               = cmd_save_table,
    get_address_list         = cmd_get_address_list,
    get_memory_record        = cmd_get_memory_record,
    create_memory_record     = cmd_create_memory_record,
    create_pointer_record    = cmd_create_pointer_record,
    create_script_record     = cmd_create_script_record,
    create_group_header      = cmd_create_group_header,
    delete_memory_record     = cmd_delete_memory_record,
    get_memory_record_value  = cmd_get_memory_record_value,
    set_memory_record_value  = cmd_set_memory_record_value,
    set_memory_record_active = cmd_set_memory_record_active,
    -- >>> END UNIT-18 <<<
    -- Input Automation (Unit-17): system-wide, no process guard required
    get_pixel = cmd_get_pixel,
    get_mouse_pos = cmd_get_mouse_pos,
    set_mouse_pos = cmd_set_mouse_pos,
    is_key_pressed = cmd_is_key_pressed,
    key_down = cmd_key_down,
    key_up = cmd_key_up,
    do_key_press = cmd_do_key_press,
    get_screen_info = cmd_get_screen_info,

    -- Window / GUI (Unit-16)
    find_window             = cmd_find_window,
    get_window_caption      = cmd_get_window_caption,
    get_window_class_name   = cmd_get_window_class_name,
    get_window_process_id   = cmd_get_window_process_id,
    send_window_message     = cmd_send_window_message,
    show_message            = cmd_show_message,
    input_query             = cmd_input_query,
    show_selection_list     = cmd_show_selection_list,
    -- Unit 15: Advanced Scanning
    aob_scan_unique           = cmd_aob_scan_unique,
    aob_scan_module           = cmd_aob_scan_module,
    aob_scan_module_unique    = cmd_aob_scan_module_unique,
    pointer_rescan            = cmd_pointer_rescan,
    create_persistent_scan    = cmd_create_persistent_scan,
    persistent_scan_first_scan    = cmd_persistent_scan_first_scan,
    persistent_scan_next_scan     = cmd_persistent_scan_next_scan,
    persistent_scan_get_results   = cmd_persistent_scan_get_results,
    persistent_scan_destroy       = cmd_persistent_scan_destroy,
    -- Memory Operations (Unit 14)
    copy_memory = cmd_copy_memory,
    compare_memory = cmd_compare_memory,
    write_region_to_file = cmd_write_region_to_file,
    read_region_from_file = cmd_read_region_from_file,
    md5_memory = cmd_md5_memory,
    md5_file = cmd_md5_file,
    create_section = cmd_create_section,
    map_view_of_section = cmd_map_view_of_section,
    -- Assembly & Compilation (Unit 13)
    assemble_instruction = cmd_assemble_instruction,
    auto_assemble_check = cmd_auto_assemble_check,
    compile_c_code = cmd_compile_c_code,
    compile_cs_code = cmd_compile_cs_code,
    generate_api_hook_script = cmd_generate_api_hook_script,
    generate_code_injection_script = cmd_generate_code_injection_script,
    -- >>> BEGIN UNIT-12 dispatcher entries <<<
    register_symbol                = cmd_register_symbol,
    unregister_symbol              = cmd_unregister_symbol,
    enum_registered_symbols        = cmd_enum_registered_symbols,
    delete_all_registered_symbols  = cmd_delete_all_registered_symbols,
    enable_windows_symbols         = cmd_enable_windows_symbols,
    enable_kernel_symbols          = cmd_enable_kernel_symbols,
    get_symbol_info                = cmd_get_symbol_info,
    get_module_size                = cmd_get_module_size,
    load_new_symbols               = cmd_load_new_symbols,
    reinitialize_symbol_handler    = cmd_reinitialize_symbol_handler,
    -- >>> END UNIT-12 <<<
    -- Unit-11: Debug Context + Per-Thread Breakpoints
    debug_get_context                  = cmd_debug_get_context,
    debug_set_context                  = cmd_debug_set_context,
    debug_get_xmm_pointer              = cmd_debug_get_xmm_pointer,
    debug_set_last_branch_recording    = cmd_debug_set_last_branch_recording,
    debug_get_last_branch_record       = cmd_debug_get_last_branch_record,
    debug_set_breakpoint_for_thread    = cmd_debug_set_breakpoint_for_thread,
    debug_remove_breakpoint_for_thread = cmd_debug_remove_breakpoint_for_thread,
    -- Debugger Control (Unit 10)
    debug_process                      = cmd_debug_process,
    debug_is_debugging                 = cmd_debug_is_debugging,
    debug_get_current_debugger_interface = cmd_debug_get_current_debugger_interface,
    debug_break_thread                 = cmd_debug_break_thread,
    debug_continue                     = cmd_debug_continue,
    debug_detach                       = cmd_debug_detach,
    pause_process                      = cmd_pause_process,
    unpause_process                    = cmd_unpause_process,
    -- Code Injection & Execution (Unit-09)
    inject_dll            = cmd_inject_dll,
    inject_dotnet_dll     = cmd_inject_dotnet_dll,
    execute_code          = cmd_execute_code,
    execute_code_ex       = cmd_execute_code_ex,
    execute_method        = cmd_execute_method,
    execute_code_local    = cmd_execute_code_local,
    execute_code_local_ex = cmd_execute_code_local_ex,
    -- >>> BEGIN UNIT-08 dispatcher entries <<<
    allocate_memory        = cmd_allocate_memory,
    free_memory            = cmd_free_memory,
    allocate_shared_memory = cmd_allocate_shared_memory,
    get_memory_protection  = cmd_get_memory_protection,
    set_memory_protection  = cmd_set_memory_protection,
    full_access            = cmd_full_access,
    allocate_kernel_memory = cmd_allocate_kernel_memory,
    -- >>> END UNIT-08 <<<
    -- >>> BEGIN UNIT-25 dispatcher entries <<<
    inspect_address        = cmd_inspect_address,
    diff_instances         = cmd_diff_instances,
    -- >>> END UNIT-25 <<<
}

-- ============================================================================
-- MAIN COMMAND PROCESSOR
-- ============================================================================

local deferred = {
    scan_all=true, next_scan=true, next_scan_by_id=true, scan_pointers_to=true, prepare_hook=true,
    trace_access_once=true, sample_addresses=true
}

-- One budget across pipe clients and reconnects. Both dispatch paths run
-- this on the CE main thread, before invoking any command handler.
function ops.toolLimit(key, fallback)
    local value = os and os.getenv and os.getenv(key)
    if not value or value=="" then return fallback end
    local n=tonumber(value)
    assert(ops.int(n,1,10000),key.." must be an integer in 1..10000")
    return n
end

ops.toolBudget = {
    rate=ops.toolLimit("CE_MCP_TOOL_RATE",16),
    burst=ops.toolLimit("CE_MCP_TOOL_BURST",32)
}

function ops.admit(b)
    local now=getTickCount and getTickCount() or os.time()*1000
    local elapsed=b.last and ((now-b.last) & 0xFFFFFFFF) or 0
    b.tokens=math.min(b.burst,(b.tokens or b.burst)+elapsed*b.rate/1000)
    b.last=now
    if b.tokens<1 then return false end
    b.tokens=b.tokens-1
    return true
end

function ops.dispatch(method, handler, params, canWait, budget)
    if budget and not ops.admit(budget) then
        return ops.failure("RATE_LIMITED","Bridge rate limit reached. Retry later.")
    end
    if type(params) ~= "table" then return ops.invalid("Expected parameter object") end
    if (method=="next_scan_by_id" or method=="get_scan_results_by_id") and not ops.text(params.scan_id) then
        return ops.invalid("Expected scan_id")
    end
    if not canWait and deferred[method] then
        return ops.failure("CE_API_UNAVAILABLE", "Deferred operation needs the pipe worker")
    end
    ops.refreshTarget()
    local r = handler(params)
    if type(r) == "table" and r.pending and serverState.jobs[r.pending] then return r end
    return ops.normalize(r)
end

local function executeCommand(jsonRequest)
    local ok, request = pcall(json.decode, jsonRequest)
    if not ok or type(request) ~= "table" then
        return json.encode({ jsonrpc = "2.0", error = { code = -32700, message = "Parse error" }, id = nil })
    end
    
    local method = request.method
    local params = request.params or {}
    local id = request.id
    
    local handler = commandHandlers[method]
    if not handler then
        return json.encode({ jsonrpc = "2.0", error = { code = -32601, message = "Method not found: " .. tostring(method) }, id = id })
    end
    
    local ok2, result = pcall(ops.dispatch, method, handler, params, false, ops.toolBudget)
    if not ok2 then
        return json.encode({ jsonrpc = "2.0", error = { code = -32603, message = "Internal bridge error" }, id = id })
    end
    
    local okEnc, encoded = pcall(json.encode, { jsonrpc = "2.0", result = result, id = id })
    if not okEnc then
        return json.encode({ jsonrpc = "2.0", error = { code = -32603, message = "Internal bridge error" }, id = id })
    end
    return encoded
end

-- Finish logging on the main thread before the worker reads the next frame.
-- A queued callback can overlap the worker's Lua calls on rapid reconnects.
local function workerLog(msg)
    if type(synchronize) == "function" then
        pcall(synchronize, function() log(msg) end)
    end
end

-- ============================================================================
-- THREAD-BASED PIPE SERVER (NON-BLOCKING GUI)
-- ============================================================================
-- Replaces v10 Timer architecture to prevent GUI Freezes.
-- I/O happens in Worker Thread. Execution happens in Main Thread.

local function PipeWorker(thread, myGen)
    workerLog("Worker Thread Started - Waiting for connection...")

    local function isStale()
        return thread.Terminated or (myGen ~= nil and serverState.generation ~= myGen)
    end

    while not isStale() do
        -- Create Pipe Instance per connection attempt
        -- Increased buffer size to 256KB for better throughput
        local pipe = createPipe(PIPE_NAME, 262144, 262144)  -- 256 KB buffers (was 64 KB)
        if not pipe then
            workerLog("Fatal: Failed to create pipe")
            return
        end

        if isStale() then
            pcall(function() pipe.destroy() end)
            return
        end

        -- The worker owns the native pipe until all blocking I/O has returned.
        -- Publish the accept phase separately so shutdown can wake an idle listener.
        serverState.workerPipe = pipe
        serverState.acceptingPipe = pipe
        if not isStale() then
            pcall(function() pipe.acceptConnection() end)
        end
        if serverState.acceptingPipe == pipe then serverState.acceptingPipe = nil end

        if not isStale() and pipe.Connected then
            workerLog("Client Connected")
            serverState.connected = true

            while not isStale() and pipe.Connected do
                -- Read 4-byte little-endian frame length; break immediately on disconnect or error
                local ok, lenBytes = pcall(function() return pipe.readBytes(4) end)
                if not ok or not lenBytes or #lenBytes ~= 4 or isStale() then
                    break
                end

                local len = lenBytes[1] + (lenBytes[2] * 256) + (lenBytes[3] * 65536) + (lenBytes[4] * 16777216)
                if len <= 0 or len > 32 * 1024 * 1024 then
                    workerLog("Invalid frame length (" .. tostring(len) .. "); closing client connection")
                    break
                end

                local okPayload, payload = pcall(function() return pipe.readString(len) end)
                if not okPayload or not payload or #payload ~= len or isStale() then
                    break
                end

                -- Decode JSON on the worker thread (keeps CE's main GUI thread responsive)
                local response = nil
                local reqId = nil
                local okDec, request = pcall(json.decode, payload)
                if not okDec or type(request) ~= "table" then
                    response = json.encode({ jsonrpc = "2.0", error = { code = -32700, message = "Parse error" }, id = nil })
                else
                    local method = request.method
                    local params = request.params or {}
                    local id = request.id
                    reqId = id
                    local handler = commandHandlers[method]

                    if not handler then
                        response = json.encode({ jsonrpc = "2.0", error = { code = -32601, message = "Method not found: " .. tostring(method) }, id = id })
                    else
                        -- CRITICAL: Execute ONLY the CE API handler on the main GUI thread
                        local okHandler, result = false, nil
                        local okSync = pcall(function()
                            thread.synchronize(function()
                                if isStale() then return end
                                okHandler, result = pcall(ops.dispatch, method, handler, params, true, ops.toolBudget)
                            end)
                            if okHandler and result.pending then
                                local job = result.pending
                                result = nil
                                while not isStale() and not result do
                                    sleep(25)
                                    if not isStale() then
                                        thread.synchronize(function()
                                            if not isStale() then result = job.result end
                                        end)
                                    end
                                end
                            end
                        end)

                        if isStale() then
                            break
                        end

                        -- Encode JSON response on the worker thread
                        if not okSync then
                            response = json.encode({
                                jsonrpc = "2.0",
                                error = { code = -32603, message = "Internal bridge error" },
                                id = id
                            })
                        elseif not okHandler then
                            response = json.encode({
                                jsonrpc = "2.0",
                                error = { code = -32603, message = "Internal bridge error" },
                                id = id
                            })
                        else
                            local okEnc, encoded = pcall(json.encode, { jsonrpc = "2.0", result = result, id = id })
                            if not okEnc then
                                response = json.encode({
                                    jsonrpc = "2.0",
                                    error = { code = -32603, message = "Internal bridge error" },
                                    id = id
                                })
                            else
                                response = encoded
                            end
                        end
                    end
                end

                if isStale() then
                    break
                end

                -- Write length-prefixed response back (Worker Thread); break on broken pipe
                if response then
                    local rLen = #response
                    if rLen > 32 * 1024 * 1024 then
                        response = json.encode({
                            jsonrpc = "2.0",
                            error = { code = -32603, message = "Response exceeded 32 MB limit (" .. tostring(rLen) .. " bytes)" },
                            id = reqId
                        })
                        rLen = #response
                    end
                    local b1 = rLen % 256
                    local b2 = math.floor(rLen / 256) % 256
                    local b3 = math.floor(rLen / 65536) % 256
                    local b4 = math.floor(rLen / 16777216) % 256

                    local okW1, w1 = pcall(function() return pipe.writeBytes({b1, b2, b3, b4}) end)
                    local okW2, w2 = false, nil
                    if okW1 and w1 == 4 then
                        okW2, w2 = pcall(function() return pipe.writeString(response) end)
                    end
                    if not okW1 or w1 ~= 4 or not okW2 or w2 ~= rLen then
                        break
                    end
                end
            end

            if not isStale() then
                serverState.connected = false
                workerLog("Client Disconnected")
            end
        end

        -- A new listener may start only after the old native handle is gone.
        local released = pcall(function() pipe.destroy() end)
        if not released then
            workerLog("Pipe cleanup failed. Restart CE before reloading the bridge.")
            return
        end
        if serverState.workerPipe == pipe then serverState.workerPipe = nil end

        -- Brief sleep before recreating pipe to accept new connection
        if not isStale() then sleep(50) end
    end

    workerLog("Worker Thread Terminated")
end

-- ============================================================================
-- MAIN CONTROL
-- ============================================================================

function StopMCPBridge()
    -- Retire the worker before waking it so it can only release its own pipe.
    serverState.generation = (serverState.generation or 0) + 1

    if serverState.workerThread then
        log("Stopping Server (Terminating Thread)...")
        local t = serverState.workerThread
        serverState.workerThread = nil
        serverState.running = false
        pcall(function() t.terminate() end)

        serverState.connected = false
    end

    -- On CE 7.7 destroying a pipe from this thread can hang forever while
    -- acceptConnection owns its lock. Connect without sending a command.
    if serverState.acceptingPipe and type(connectToPipe)=="function" then
        local ok, wake = pcall(connectToPipe, PIPE_NAME, 100)
        if ok and wake then pcall(function() wake.destroy() end) end
    end
    for _=1,25 do
        if not serverState.workerPipe or type(sleep)~="function" then break end
        sleep(10)
    end

    -- CRITICAL: Cleanup all zombie resources (breakpoints, DBVM watches, scans, MDLs, structures, threads)
    cleanupZombieState()

    if serverState.workerPipe then
        log("Pipe shutdown pending. Close connected clients and retry after the worker exits.")
        return false
    end
    if next(serverState.failedScans) then
        log("Cannot verify native scan cleanup. Restart CE.")
        return false
    end
    if ops.busy() then
        log("Cleanup pending. Wait for native operations to drain before restart.")
        return false
    end
    ops.stopTimer()
    log("Server Stopped")
    return true
end

-- Persist teardown hook in global scope so future dofile() reloads stop this exact instance
_G.__CE_MCP_BRIDGE_STOP = StopMCPBridge

function StartMCPBridge()
    if not StopMCPBridge() then return false end

    -- Update Global State
    log("Starting MCP Bridge v" .. VERSION)

    serverState.running = true
    ops.startTimer()
    serverState.connected = false
    local myGen = serverState.generation

    -- Create the Worker Thread bound to this generation
    serverState.workerThread = createThread(function(thread)
        PipeWorker(thread, myGen)
    end)
    
    log("===========================================")
    log("MCP Server Listening on: " .. PIPE_NAME)
    log("Architecture: Threaded I/O + Synchronized Execution")
    log("Cleanup: Zombie Prevention Active")
    log("===========================================")
end

-- Auto-start
StartMCPBridge()
