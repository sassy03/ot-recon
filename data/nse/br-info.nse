local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local table = require "table"

description = [[
Probes B&R Automation web endpoints (System Diagnostics Manager, mapp View,
mapp Cockpit) for identifying content. Used by OT-Recon for vendor/device
fingerprinting when no dedicated industrial protocol (like S7 or EtherNet/IP)
is available.

Components are reported by the signature that actually matched in the
response body - never inferred from the port number.

This script does NOT attempt to probe B&R's proprietary PVI, ANSL, or
SafeDESIGNER protocols - no public spec exists for those, so only port-
signature evidence is used for them (handled in Python, not here).
]]

author = "OT-Recon Project"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

---
-- @usage
-- nmap --script br-info -p 80,81,8084 <target>
--
-- @output
-- | br-info:
-- |   Vendor: B&R Automation
-- |   Component: System Diagnostics Manager (SDM) on port 80
-- |_  Title (/sdm): System Diagnostics Manager

-- Runs on the three ports where B&R exposes web interfaces, and on any
-- port nmap identified as HTTP.
portrule = shortport.port_or_service({80, 81, 8084}, {"http", "http-alt"})

-- Path requested per port (SDM lives under /sdm on port 80).
local PROBE_PATHS = {
    [80]   = "/sdm",
    [81]   = "/",
    [8084] = "/",
}

-- Plain-text strings (NOT Lua patterns) that identify B&R as the vendor.
-- "B&amp;R" covers HTML-escaped pages, "B%26R" URL-encoded ones.
local VENDOR_SIGNATURES = {"Bernecker", "B&R", "B&amp;R", "B%26R"}

-- Plain-text strings that identify a specific B&R web component. A bare
-- "SDM" is deliberately not used: three letters match far too much
-- unrelated content (scripts, base64, other products).
local COMPONENT_SIGNATURES = {
    {match = "System Diagnostics Manager", name = "System Diagnostics Manager (SDM)"},
    {match = "mapp View",                  name = "mapp View"},
    {match = "mapp Cockpit",               name = "mapp Cockpit"},
}

local function contains(body, needle)
    return body:find(needle, 1, true) ~= nil   -- plain find, no pattern magic
end

local function extract_title(body)
    local title = body:match("<[Tt][Ii][Tt][Ll][Ee]>(.-)</[Tt][Ii][Tt][Ll][Ee]>")
    if title then
        return title:match("^%s*(.-)%s*$")  -- trim whitespace
    end
    return nil
end

action = function(host, port)
    local path = PROBE_PATHS[port.number] or "/"

    local response = http.get(host, port, path)
    if not response or not response.body then
        return nil
    end

    local body = response.body

    local vendor_confirmed = false
    for _, sig in ipairs(VENDOR_SIGNATURES) do
        if contains(body, sig) then
            vendor_confirmed = true
            break
        end
    end

    local components = {}
    for _, sig in ipairs(COMPONENT_SIGNATURES) do
        if contains(body, sig.match) then
            table.insert(components, sig.name)
        end
    end

    -- Only produce output if we found at least one B&R indicator.
    if not vendor_confirmed and #components == 0 then
        return nil
    end

    local output = {}

    if vendor_confirmed then
        table.insert(output, "Vendor: B&R Automation")
    end

    for _, name in ipairs(components) do
        table.insert(output, ("Component: %s on port %d"):format(name, port.number))
    end

    local title = extract_title(body)
    if title and #title > 0 then
        table.insert(output, ("Title (%s): %s"):format(path, title))
    end

    return stdnse.format_output(true, output)
end
