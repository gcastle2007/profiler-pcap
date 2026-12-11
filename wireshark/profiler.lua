-- WLAN Pi Profiler for Wireshark
--
-- Shows the profiler-pcap client capability report for 802.11
-- (re)association requests: a "WLAN Pi Profiler" tree in the packet details,
-- filterable fields (profiler.dot11ax == "Supported"), and a text report of
-- every client in the capture (Tools > WLAN Pi Profiler, or tshark, see
-- README.md next to this file).
--
-- The analysis is a port of profiler/profiler.py; keep the two in step.
-- License: BSD-3-Clause. Based on wlanpi-profiler by Josh Schmelzle.

local VERSION = "1.0.0"

set_plugin_info({
    version = VERSION,
    description = "WLAN Pi Profiler client capability report for association requests",
    repository = "https://github.com/gcastle2007/profiler-pcap",
})

local script_args = { ... }

local ASSOC_REQ, REASSOC_REQ, PROBE_REQ = 0x0000, 0x0002, 0x0004
-- Capability Information + Listen Interval; reassociation adds Current AP.
local FIXED_LEN = { [ASSOC_REQ] = 4, [REASSOC_REQ] = 10, [PROBE_REQ] = 0 }

local VENDOR_SPECIFIC, IE_EXT = 221, 255

local REPORT_FOOTNOTES = {
    "* Reported client capabilities are dependent on available features at the time of client association.",
    "** Reported channels do not factor local regulatory domain. Detected channel sets are assumed contiguous.",
}

-- profiler.constants._20MHZ_FREQUENCY_CHANNEL_MAP
local FREQ_CHANNEL = {
  [2412]=1, [2417]=2, [2422]=3, [2427]=4, [2432]=5, [2437]=6, [2442]=7,
  [2447]=8, [2452]=9, [2457]=10, [2462]=11, [2467]=12, [2472]=13, [2484]=14,
  [5160]=32, [5170]=34, [5180]=36, [5190]=38, [5200]=40, [5210]=42,
  [5220]=44, [5230]=46, [5240]=48, [5250]=50, [5260]=52, [5270]=54,
  [5280]=56, [5290]=58, [5300]=60, [5310]=62, [5320]=64, [5340]=68,
  [5480]=96, [5500]=100, [5510]=102, [5520]=104, [5530]=106, [5540]=108,
  [5550]=110, [5560]=112, [5570]=114, [5580]=116, [5590]=118, [5600]=120,
  [5610]=122, [5620]=124, [5630]=126, [5640]=128, [5660]=132, [5670]=134,
  [5680]=136, [5700]=140, [5710]=142, [5720]=144, [5745]=149, [5755]=151,
  [5765]=153, [5775]=155, [5785]=157, [5795]=159, [5805]=161, [5825]=165,
  [5955]=1, [5975]=5, [5995]=9, [6015]=13, [6035]=17, [6055]=21, [6075]=25,
  [6095]=29, [6115]=33, [6135]=37, [6155]=41, [6175]=45, [6195]=49,
  [6215]=53, [6235]=57, [6255]=61, [6275]=65, [6295]=69, [6315]=73,
  [6335]=77, [6355]=81, [6375]=85, [6395]=89, [6415]=93, [6435]=97,
  [6455]=101, [6475]=105, [6495]=109, [6515]=113, [6535]=117, [6555]=121,
  [6575]=125, [6595]=129, [6615]=133, [6635]=137, [6655]=141, [6675]=145,
  [6695]=149, [6715]=153, [6735]=157, [6755]=161, [6775]=165, [6795]=169,
  [6815]=173, [6835]=177, [6855]=181, [6875]=185, [6895]=189, [6915]=193,
  [6935]=197, [6955]=201, [6975]=205, [6995]=209, [7015]=213, [7035]=217,
  [7055]=221, [7075]=225, [7095]=229, [7115]=233
}

-- Capability fields in report order: key = profiler JSON/CSV key.
local CAPABILITY_FIELDS = {
    { "dot11k", "802.11k" },
    { "dot11r", "802.11r" },
    { "dot11v", "802.11v" },
    { "dot11aa_scs_support", "802.11aa/SCS" },
    { "qos_r1_mscs_support", "QoS R1/MSCS" },
    { "group_cipher", "Group Cipher" },
    { "pairwise_cipher", "Pairwise Cipher" },
    { "akm", "AKM" },
    { "dot11w", "802.11w/MFP" },
    { "rsnx_sae_h2e", "RSNX SAE H2E" },
    { "dot11n", "802.11n" },
    { "dot11n_nss", "802.11n/HT NSS" },
    { "dot11ac", "802.11ac" },
    { "dot11ac_nss", "802.11ac/VHT NSS" },
    { "dot11ac_160_mhz", "802.11ac/160 MHz" },
    { "dot11ac_mcs", "802.11ac/VHT MCS" },
    { "dot11ac_su_bf", "802.11ac/SU Beamformee" },
    { "dot11ac_mu_bf", "802.11ac/MU Beamformee" },
    { "dot11ax", "802.11ax" },
    { "dot11ax_nss", "802.11ax/HE NSS" },
    { "dot11ax_mcs", "802.11ax/HE MCS" },
    { "dot11ax_twt", "802.11ax/TWT" },
    { "dot11ax_uora", "802.11ax/UORA" },
    { "dot11ax_bsr", "802.11ax/BSR" },
    { "dot11ax_punctured_preamble", "802.11ax/Punctured Preamble" },
    { "dot11ax_he_su_beamformee", "802.11ax/SU Beamformee" },
    { "dot11ax_he_er_su_ppdu", "802.11ax/HE ER SU PPDU" },
    { "dot11ax_six_ghz", "6 GHz Capability" },
    { "dot11ax_160_mhz", "802.11ax/160 MHz" },
    { "dot11be", "802.11be" },
    { "dot11be_nss", "802.11be/EHT NSS" },
    { "dot11be_mcs", "802.11be/EHT MCS" },
    { "dot11be_320_mhz", "802.11be/320 MHz in 6 GHz" },
    { "dot11be_su_beamformee", "802.11be/SU Beamformee" },
    { "dot11be_epcs_support", "802.11be/EPCS Support" },
    { "dot11be_om_support", "802.11be/EHT OM Control" },
    { "dot11be_rtwt_support", "802.11be/R-TWT Support" },
    { "dot11be_scs_traffic_description_support", "802.11be/SCS Traffic Desc" },
    { "dot11be_mcs15_support", "802.11be/EHT-MCS 15 In MRU" },
    { "dot11be_mcs14_support", "802.11be/EHT DUP (MCS 14) 6 GHz" },
    { "dot11be_mle", "802.11be/MLE" },
    { "dot11be_mle_mlc_type", "802.11be/MLE/MLC Type" },
    { "dot11be_mle_emlsr_support", "802.11be/MLE/EMLSR" },
    { "dot11be_mle_emlsr_padding_delay", "802.11be/MLE/EMLSR Padding Delay" },
    { "dot11be_mle_emlsr_transition_delay", "802.11be/MLE/EMLSR Transition Delay" },
    { "dot11be_mle_emlmr_support", "802.11be/MLE/EMLMR" },
    { "dot11be_mle_max_simultaneous_links", "802.11be/MLE/Max Sim. Links" },
    { "dot11be_mle_t2lm_negotiation_support", "802.11be/MLE/T2LM Negot." },
    { "dot11be_mle_link_reconfig_support", "802.11be/MLE/Link Reconfig" },
    { "six_ghz_operating_class_supported", "6 GHz Operating Class" },
    { "max_power", "Max Power" },
    { "supported_channels", "Supported Channels" },
    { "number_of_channels", "Number of Channels" },
}

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

local function get_bit(byte, index)
    return (byte >> index) & 1 == 1
end

local function supported(flag)
    return flag and "Supported" or "Not supported"
end

local function latin1_to_utf8(s)
    return (s:gsub("[\128-\255]", function(c)
        return utf8.char(c:byte())
    end))
end

-- Python's bytes.decode("utf-8", "replace"): one U+FFFD per invalid byte.
local function utf8_replace(s)
    if utf8.len(s) then
        return s
    end
    local out, i, n = {}, 1, #s
    while i <= n do
        local ok = false
        for len = 1, 4 do
            if i + len - 1 <= n and utf8.len(s:sub(i, i + len - 1)) == 1 then
                out[#out + 1] = s:sub(i, i + len - 1)
                i = i + len
                ok = true
                break
            end
        end
        if not ok then
            out[#out + 1] = "\u{FFFD}"
            i = i + 1
        end
    end
    return table.concat(out)
end

local function bytes_to_string(data, first, last)
    local chars = {}
    for i = first or 0, last or data.n - 1 do
        chars[#chars + 1] = string.char(data[i])
    end
    return table.concat(chars)
end

local function sorted_unique(list)
    local seen, out = {}, {}
    for _, item in ipairs(list) do
        if not seen[item] then
            seen[item] = true
            out[#out + 1] = item
        end
    end
    table.sort(out)
    return out
end

local function format_mac(bytes)
    local parts = {}
    for i = 0, 5 do
        parts[#parts + 1] = string.format("%02x", bytes:get_index(i))
    end
    return table.concat(parts, ":")
end

-- profiler.helpers.is_valid_mac
local function is_valid_mac(mac)
    if mac == "00:00:00:00:00:00" or mac == "ff:ff:ff:ff:ff:ff" then
        return false
    end
    if mac:sub(1, 8) == "00:00:00" then
        return false
    end
    local zeros = 0
    for octet in mac:gmatch("%x%x") do
        if octet == "00" then
            zeros = zeros + 1
        end
    end
    return zeros < 5
end

-- profiler.helpers.is_randomized
local function is_randomized(mac)
    local second = mac:sub(2, 2)
    return second == "2" or second == "6" or second == "a" or second == "e"
end

-- profiler.helpers.is_valid_ssid
local function is_valid_ssid(ssid)
    if ssid == "" then
        return true
    end
    if #ssid > 32 then
        return false
    end
    local chars, printable = 0, 0
    for _, code in utf8.codes(ssid) do
        chars = chars + 1
        if code >= 0x20 and code <= 0x7E then
            printable = printable + 1
        end
    end
    if chars <= 2 then
        return printable == chars
    end
    return printable >= chars * 0.5
end

-- Short manufacturer name from Wireshark's manuf database (the same data
-- profiler reads through manuf2). Needs "Resolve physical addresses" on.
local function manuf_short_name(mac)
    local ok, resolved = pcall(function()
        return tostring(Address.ether(mac))
    end)
    if not ok then
        return nil
    end
    return resolved:match("^(.+)_%x%x:%x%x:%x%x$")
end

local function oui_short_name(data)
    if data.n < 3 then
        return nil
    end
    return manuf_short_name(string.format("%02x:%02x:%02x:00:00:00", data[0], data[1], data[2]))
end

local function frame_band(freq)
    if freq then
        if freq > 2411 and freq < 2485 then return "2.4GHz" end
        if freq > 5100 and freq < 5900 then return "5GHz" end
        if freq > 5900 and freq < 7120 then return "6GHz" end
    end
    return "unknown"
end

local function band_label(band)
    return ({ ["2"] = "2.4 GHz", ["5"] = "5 GHz", ["6"] = "6 GHz" })[band:sub(1, 1)] or "Unknown"
end

------------------------------------------------------------------------------
-- Information elements: profiler.Profiler.process_information_elements
------------------------------------------------------------------------------

-- Element data is a 0-based table {n = length, [0] = first byte, ...}.
-- Like profiler, an element counts only if a byte follows its length octet,
-- and a truncated last element keeps the bytes that are there.
local function parse_ies(bytes)
    local ies, n, pos = {}, bytes:len(), 0
    while pos + 2 < n do
        local id, len = bytes:get_index(pos), bytes:get_index(pos + 1)
        local start = pos + 2
        local avail = math.min(len, n - start)
        local data = { n = avail }
        for i = 0, avail - 1 do
            data[i] = bytes:get_index(start + i)
        end
        if id == VENDOR_SPECIFIC or id == IE_EXT then
            ies[id] = ies[id] or {}
            table.insert(ies[id], data)
        else
            ies[id] = data
        end
        pos = start + len
    end
    return ies
end

------------------------------------------------------------------------------
-- Analysis: one function per profiler.Profiler.analyze_* method
------------------------------------------------------------------------------

local function cap(key, value)
    return { key = key, value = value }
end

local function resolve_oui_manuf(mac, ies)
    local oui_manuf = manuf_short_name(mac)
    local sanitize = { intelwir = "Intel", intelcor = "Intel", samsunge = "Samsung", samsungelect = "Samsung" }
    local lower = oui_manuf and oui_manuf:lower()
    if (not oui_manuf or lower:sub(1, 8) == "muratama" or sanitize[lower]) and ies[VENDOR_SPECIFIC] then
        for _, data in ipairs(ies[VENDOR_SPECIFIC]) do
            local vendor = oui_short_name(data)
            if vendor then
                local v = vendor:lower()
                if v:sub(1, 5) == "apple" or v:sub(1, 7) == "samsung" or v:sub(1, 5) == "intel" then
                    oui_manuf = sanitize[v] or vendor
                end
            end
        end
    end
    return oui_manuf
end

local function resolve_chipset(ies)
    for _, data in ipairs(ies[VENDOR_SPECIFIC] or {}) do
        local manuf = oui_short_name(data)
        if manuf then
            local lower = manuf:lower()
            for _, match in ipairs({ "broadcom", "qualcomm", "mediatek", "intel", "infineon" }) do
                if lower:sub(1, #match) == match then
                    return match:sub(1, 1):upper() .. match:sub(2)
                end
            end
        end
    end
    return ""
end

local function analyze_ssid(ies)
    local data = ies[0]
    if not data then
        return ""
    end
    local raw = bytes_to_string(data)
    return utf8.len(raw) and raw or latin1_to_utf8(raw)
end

local function analyze_rm(ies)
    return { cap("dot11k", ies[70] and "Supported"
        or "Not reported* - treat with caution, many clients lie about this") }
end

local function analyze_ft(ies)
    return { cap("dot11r", ies[54] and "Supported" or "Not reported*") }
end

local function analyze_ext_caps(ies)
    local v, scs, mscs = "Not reported*", "Not reported*", "Not reported*"
    local data = ies[127]
    if data then
        if data.n >= 3 then v = supported(data[2] & 0x08 ~= 0) end
        if data.n >= 7 then scs = supported(data[6] & 0x40 ~= 0) end
        if data.n >= 11 then mscs = supported(data[10] & 0x20 ~= 0) end
    end
    return { cap("dot11v", v), cap("dot11aa_scs_support", scs), cap("qos_r1_mscs_support", mscs) }
end

local CIPHER_TYPES = {
    [0] = "Use group", "WEP-40", "TKIP", "Reserved", "CCMP-128", "WEP-104", "BIP-CMAC-128",
    "Group not allowed", "GCMP-128", "GCMP-256", "CCMP-256", "BIP-GMAC-128", "BIP-GMAC-256",
    "BIP-CMAC-256", "Reserved", "Reserved",
}

local AKM_TYPES = {
    [0] = "Reserved", ".1X-SHA-1", "PSK", "FT-.1X-SHA-256", "FT-PSK", ".1X-SHA-256", "PSK-SHA-256",
    "TDLS-SHA-256", "SAE", "FT-SAE", "APPeerKey", ".1X-SuiteB-SHA-256", ".1X-CNSA-SHA-384",
    "FT-.1X-SHA-384", "FILS-SHA-256", "FILS-SHA-384", "FT-FILS-SHA-256", "FT-FILS-SHA-384", "OWE",
    "FT-PSK-SHA-384", "PSK-SHA-384", "PASN", "FT-.1X-SHA-384", ".1X-SHA-384", "SAE-GDH", "FT-SAE-GDH",
}

local function is_ieee_oui(data, offset)
    return data[offset] == 0x00 and data[offset + 1] == 0x0F and data[offset + 2] == 0xAC
end

local function analyze_rsn(ies)
    local group, pairwise, akm, mfp = "Not reported", "Not reported", "Not reported", "Not reported"
    local data = ies[48]
    if data and data.n >= 8 then
        if is_ieee_oui(data, 2) then
            group = string.format("%s (%d)", CIPHER_TYPES[data[5]] or "Unknown", data[5])
        end
        if data.n >= 10 then
            local count, offset, names = data[6] | (data[7] << 8), 8, {}
            for _ = 1, count do
                if offset + 4 > data.n then break end
                if is_ieee_oui(data, offset) then
                    local suite = data[offset + 3]
                    names[#names + 1] = string.format("%s (%d)", CIPHER_TYPES[suite] or "Unknown", suite)
                end
                offset = offset + 4
            end
            if #names > 0 then pairwise = table.concat(names, ", ") end

            if offset + 2 <= data.n then
                local akm_count, akms = data[offset] | (data[offset + 1] << 8), {}
                offset = offset + 2
                for _ = 1, akm_count do
                    if offset + 4 > data.n then break end
                    if is_ieee_oui(data, offset) then
                        local suite = data[offset + 3]
                        akms[#akms + 1] = string.format("%s (%d)", AKM_TYPES[suite] or "Unknown", suite)
                    end
                    offset = offset + 4
                end
                if #akms > 0 then akm = table.concat(akms, ", ") end
            end

            if offset + 2 <= data.n then
                mfp = supported(data[offset] & 0x80 ~= 0)
            end
        end
    end
    return { cap("group_cipher", group), cap("pairwise_cipher", pairwise), cap("akm", akm), cap("dot11w", mfp) }
end

local function analyze_rsnx(ies)
    local data = ies[244]
    local value = "Not reported"
    if data and data.n > 0 then
        value = supported(get_bit(data[0], 5))
    end
    return { cap("rsnx_sae_h2e", value) }
end

local function analyze_ht(ies)
    local dot11n, nss = "Not reported*", ""
    local data = ies[45]
    if data then
        dot11n = "Supported"
        if data.n >= 7 then
            local streams = 0
            for octet = 3, 6 do
                if data[octet] ~= 0 then streams = streams + 1 end
            end
            nss = tostring(streams)
        end
    end
    return { cap("dot11n", dot11n), cap("dot11n_nss", nss) }
end

-- Two bits per stream: 0b11 none, 0b00 MCS 0-7, 0b01 label9, 0b10 label11.
local function parse_mcs_nss(octets, label9, label11)
    local nss, mcs = 0, {}
    for _, octet in ipairs(octets) do
        for position = 0, 6, 2 do
            local bit1, bit2 = get_bit(octet, position), get_bit(octet, position + 1)
            if not (bit1 and bit2) then
                if not bit1 and not bit2 then
                    mcs[#mcs + 1] = "0-7"
                elseif bit1 then
                    mcs[#mcs + 1] = label9
                else
                    mcs[#mcs + 1] = label11
                end
                nss = nss + 1
            end
        end
    end
    return nss, table.concat(sorted_unique(mcs), ", ")
end

local function analyze_vht(ies)
    local data = ies[191]
    local ac, su, mu, mhz160 = "Not reported*", "Not reported*", "Not reported*", "Not reported*"
    if not data then
        return { cap("dot11ac", ac), cap("dot11ac_nss", ""), cap("dot11ac_160_mhz", mhz160),
            cap("dot11ac_mcs", ""), cap("dot11ac_su_bf", su), cap("dot11ac_mu_bf", mu) }
    end
    if data.n < 12 then
        -- profiler returns early, in this order, for a truncated element
        return { cap("dot11ac", ac), cap("dot11ac_nss", ""), cap("dot11ac_mcs", ""),
            cap("dot11ac_su_bf", su), cap("dot11ac_mu_bf", mu), cap("dot11ac_160_mhz", mhz160) }
    end
    local nss, mcs = parse_mcs_nss({ data[4], data[5] }, "0-8", "0-9")
    return {
        cap("dot11ac", "Supported"),
        cap("dot11ac_nss", tostring(nss)),
        cap("dot11ac_160_mhz", supported(get_bit(data[0], 2))),
        cap("dot11ac_mcs", mcs),
        cap("dot11ac_su_bf", supported(data[1] & 16 ~= 0)),
        cap("dot11ac_mu_bf", supported(data[2] & 16 ~= 0)),
    }
end

local function analyze_he(ies)
    local r = {
        dot11ax = "Not reported*", dot11ax_nss = "", dot11ax_mcs = "",
        dot11ax_twt = "Not reported*", dot11ax_uora = "Not reported*", dot11ax_bsr = "Not reported*",
        dot11ax_punctured_preamble = "Not reported*", dot11ax_he_su_beamformee = "Not reported*",
        dot11ax_he_er_su_ppdu = "Not reported*", dot11ax_six_ghz = "", dot11ax_160_mhz = "Not reported*",
    }
    for _, data in ipairs(ies[IE_EXT] or {}) do
        if data.n > 0 then
            local id = data[0]
            if id == 35 and data.n >= 20 then
                local nss, mcs = parse_mcs_nss({ data[18], data[19] }, "0-9", "0-11")
                r.dot11ax, r.dot11ax_nss, r.dot11ax_mcs = "Supported", tostring(nss), mcs
                r.dot11ax_160_mhz = supported(get_bit(data[7], 3))
                r.dot11ax_twt = supported(get_bit(data[1], 1))
                r.dot11ax_punctured_preamble = supported(data[8] & 0x0F ~= 0)
                r.dot11ax_he_su_beamformee = supported(get_bit(data[11], 0))
                r.dot11ax_he_er_su_ppdu = supported(get_bit(data[15], 0))
                r.dot11ax_uora = supported(get_bit(data[4], 2))
                r.dot11ax_bsr = supported(get_bit(data[3], 3))
            elseif id == 59 then
                r.dot11ax_six_ghz = "Supported"
            end
        end
    end
    local out = {}
    for _, key in ipairs({ "dot11ax", "dot11ax_nss", "dot11ax_mcs", "dot11ax_twt", "dot11ax_uora",
        "dot11ax_bsr", "dot11ax_punctured_preamble", "dot11ax_he_su_beamformee",
        "dot11ax_he_er_su_ppdu", "dot11ax_six_ghz", "dot11ax_160_mhz" }) do
        out[#out + 1] = cap(key, r[key])
    end
    return out
end

local EHT_KEYS = {
    "dot11be", "dot11be_nss", "dot11be_mcs", "dot11be_320_mhz", "dot11be_su_beamformee",
    "dot11be_epcs_support", "dot11be_om_support", "dot11be_rtwt_support",
    "dot11be_scs_traffic_description_support", "dot11be_mcs15_support", "dot11be_mcs14_support",
    "dot11be_mle", "dot11be_mle_mlc_type", "dot11be_mle_emlsr_support",
    "dot11be_mle_emlsr_padding_delay", "dot11be_mle_emlsr_transition_delay",
    "dot11be_mle_emlmr_support", "dot11be_mle_max_simultaneous_links",
    "dot11be_mle_t2lm_negotiation_support", "dot11be_mle_link_reconfig_support",
}

local function analyze_eht(ies)
    local r = {}
    for _, key in ipairs(EHT_KEYS) do r[key] = "Not reported*" end
    r.dot11be_nss, r.dot11be_mcs = "", ""

    for _, data in ipairs(ies[IE_EXT] or {}) do
        if data.n > 0 and data[0] == 108 then
            r.dot11be = "Supported"
            if data.n >= 3 then
                local mac_caps = data[1] | (data[2] << 8)
                r.dot11be_epcs_support = supported(mac_caps & 0x0001 ~= 0)
                r.dot11be_om_support = supported(mac_caps & 0x0002 ~= 0)
                r.dot11be_rtwt_support = supported(mac_caps & 0x0010 ~= 0)
                r.dot11be_scs_traffic_description_support = supported(mac_caps & 0x0020 ~= 0)
            end
            if data.n >= 5 then
                local phy = data[3] | (data[4] << 8)
                r.dot11be_su_beamformee = supported(phy & 0x0040 ~= 0)
                r.dot11be_320_mhz = supported(phy & 0x0002 ~= 0)
            end
            if data.n >= 11 then
                local phy = data[8] | (data[9] << 8) | (data[10] << 16)
                r.dot11be_mcs15_support = supported((phy & 0x007800) >> 11 > 0)
                r.dot11be_mcs14_support = supported(phy & 0x008000 ~= 0)
            end
            if data.n >= 15 then
                local nss, mcs = 0, {}
                local labels = { [0] = "0-9", "10-11", "12-13" }
                for i = 0, 2 do
                    local rx_nss = data[12 + i] & 0x0F
                    if rx_nss < 15 then nss = math.max(nss, rx_nss) end
                    if rx_nss > 0 then mcs[#mcs + 1] = labels[i] end
                end
                if nss > 0 and #mcs > 0 then
                    r.dot11be_nss = tostring(nss)
                    r.dot11be_mcs = table.concat(sorted_unique(mcs), ", ")
                end
            end
        elseif data.n > 0 and data[0] == 107 then
            r.dot11be_mle = "Supported"
            if data.n >= 3 then
                local control = data[1] | (data[2] << 8)
                local mlc_type = control & 0x0007
                r.dot11be_mle_mlc_type = tostring(mlc_type)
                if data.n >= 4 then
                    -- profiler's offsets into the Basic multi-link Common Info
                    local offset = 4
                    if mlc_type == 0 then offset = offset + 6 end
                    if control & 0x0010 ~= 0 then offset = offset + 1 end
                    if control & 0x0020 ~= 0 then offset = offset + 1 end
                    if control & 0x0040 ~= 0 then offset = offset + 2 end
                    if control & 0x0080 ~= 0 and offset + 2 <= data.n then
                        local eml = data[offset] | (data[offset + 1] << 8)
                        offset = offset + 2
                        r.dot11be_mle_emlsr_support = supported(eml & 0x0001 ~= 0)
                        r.dot11be_mle_emlsr_padding_delay = tostring((eml >> 1) & 0x7)
                        r.dot11be_mle_emlsr_transition_delay = tostring((eml >> 4) & 0x7)
                        r.dot11be_mle_emlmr_support = supported(eml & 0x0080 ~= 0)
                    end
                    if control & 0x0100 ~= 0 and offset + 2 <= data.n then
                        local mld = data[offset] | (data[offset + 1] << 8)
                        r.dot11be_mle_max_simultaneous_links = tostring(mld & 0x000F)
                        r.dot11be_mle_t2lm_negotiation_support = tostring((mld >> 5) & 0x3)
                        r.dot11be_mle_link_reconfig_support = supported(mld & 0x2000 ~= 0)
                    end
                end
            end
        end
    end
    local out = {}
    for _, key in ipairs(EHT_KEYS) do out[#out + 1] = cap(key, r[key]) end
    return out
end

local function analyze_operating_classes(ies)
    local data = ies[59]
    if data then
        for i = 1, data.n - 1 do
            if data[i] >= 131 and data[i] <= 135 then
                return { cap("six_ghz_operating_class_supported", "Supported") }
            end
        end
    end
    return {}
end

local function analyze_power(ies)
    local data = ies[33]
    if data and data.n >= 2 then
        local max = data[1] > 127 and data[1] - 256 or data[1]
        return { cap("max_power", string.format("%d dBm", max)) }
    end
    return { cap("max_power", "Not reported") }
end

local function analyze_supported_channels(ies, is_6ghz)
    local data = ies[36]
    if not data then
        return { cap("supported_channels", "Not reported") }
    end
    local channels, count, multiplier = {}, 0, nil
    local is_2ghz, is_5ghz = false, false
    for i = 0, data.n - 2, 2 do
        local start, range = data[i], data[i + 1]
        if start > 14 or is_6ghz then
            if not is_6ghz then is_5ghz = true end
            multiplier = 4
        else
            is_2ghz = true
            multiplier = 1
        end
        count = count + range
        for k = 0, range - 1 do
            channels[#channels + 1] = start + k * multiplier
        end
    end

    -- profiler's grouping, including its quirks: a final channel that does
    -- not continue the previous run is dropped.
    local ranges, run = {}, {}
    for index, channel in ipairs(channels) do
        if index == 1 then
            run[1] = channel
        else
            if is_2ghz and is_5ghz then
                multiplier = channel < 15 and 1 or 4
            end
            if channel - run[#run] == multiplier then
                run[#run + 1] = channel
                if channel == channels[#channels] then
                    ranges[#ranges + 1] = run
                end
            else
                ranges[#ranges + 1] = run
                run = { channel }
            end
        end
    end
    local text = {}
    for _, r in ipairs(ranges) do
        text[#text + 1] = string.format("%d-%d", r[1], r[#r])
    end
    local result = { cap("supported_channels", table.concat(text, ", ") .. "**") }
    if count > 0 then
        result[#result + 1] = cap("number_of_channels", tostring(count))
    end
    return result
end

------------------------------------------------------------------------------
-- WPS model: profiler.profiler.wps_model
------------------------------------------------------------------------------

local function wps_model(ies)
    local attrs = {}
    for _, data in ipairs(ies[VENDOR_SPECIFIC] or {}) do
        if data.n >= 4 and data[0] == 0x00 and data[1] == 0x50 and data[2] == 0xF2 and data[3] == 0x04 then
            local offset = 4
            while offset + 4 <= data.n do
                local attr = (data[offset] << 8) | data[offset + 1]
                local len = (data[offset + 2] << 8) | data[offset + 3]
                local last = math.min(offset + 4 + len, data.n) - 1
                local value = utf8_replace(bytes_to_string(data, offset + 4, last))
                attrs[attr] = value:gsub("^[\0 ]+", ""):gsub("[\0 ]+$", "")
                offset = offset + 4 + len
            end
        end
    end
    local name, number = attrs[0x1023] or "", attrs[0x1024] or ""
    local model
    if number == "" or name:find(number, 1, true) then
        model = name
    else
        model = (name .. " " .. number):gsub("^%s+", ""):gsub("%s+$", "")
    end
    if model == "" then
        model = attrs[0x1011] or ""
    end
    return model
end

------------------------------------------------------------------------------
-- Frame analysis
------------------------------------------------------------------------------

local f_subtype = Field.new("wlan.fc.type_subtype")
local f_mgt = Field.new("wlan.mgt")
local f_sa = Field.new("wlan.sa")
local f_freq = Field.new("wlan_radio.frequency")

-- Returns nil for frames other than (re)association and probe requests.
local function analyze_frame()
    local subtype = f_subtype()
    if not subtype or not FIXED_LEN[subtype.value] then
        return nil
    end
    local mgt, sa = f_mgt(), f_sa()
    if not mgt or not sa then
        return nil
    end
    local body = mgt.range:bytes()
    local skip = FIXED_LEN[subtype.value]
    if body:len() < skip then
        return nil
    end
    local ies = parse_ies(body:subset(skip, body:len() - skip))
    local mac = format_mac(sa.range:bytes())
    local result = {
        subtype = subtype.value,
        mac = mac,
        model = wps_model(ies),
    }
    if subtype.value == PROBE_REQ then
        return result
    end

    local freq_field = f_freq()
    local freq = freq_field and freq_field.value or nil
    result.band = frame_band(freq)
    result.channel = freq and FREQ_CHANNEL[freq] or 0
    result.ssid = analyze_ssid(ies)

    local oui_manuf = resolve_oui_manuf(mac, ies)
    result.randomized = is_randomized(mac)
    if result.randomized then
        result.manuf_label = oui_manuf and (oui_manuf .. " (Randomized MAC)") or "Randomized MAC"
    else
        result.manuf_label = oui_manuf
    end
    result.chipset = resolve_chipset(ies)

    local caps = {}
    for _, analyze in ipairs({ analyze_rm, analyze_ft, analyze_ext_caps, analyze_rsn, analyze_rsnx,
        analyze_ht, analyze_vht, analyze_he, analyze_eht, analyze_operating_classes, analyze_power }) do
        for _, c in ipairs(analyze(ies)) do caps[#caps + 1] = c end
    end
    for _, c in ipairs(analyze_supported_channels(ies, result.band == "6GHz")) do
        caps[#caps + 1] = c
    end
    result.capabilities = caps

    if not is_valid_mac(mac) then
        result.skipped = "invalid client MAC"
    elseif not is_valid_ssid(result.ssid) then
        result.skipped = "corrupted SSID"
    end
    return result
end

local CAPABILITY_NAMES = {}
for _, f in ipairs(CAPABILITY_FIELDS) do
    CAPABILITY_NAMES[f[1]] = f[2]
end

local function reported(capabilities)
    local out = {}
    for _, c in ipairs(capabilities) do
        if c.value ~= "" then out[#out + 1] = c end
    end
    return out
end

local function header_lines(client)
    local lines = {
        { "ssid", "SSID: " .. client.ssid },
        { "client_mac", "Client MAC: " .. client.mac },
        { "manuf", "OUI manufacturer lookup: " .. (client.manuf_label or "Unknown") },
    }
    if client.model ~= "" then
        lines[#lines + 1] = { "model", "Model (WPS): " .. client.model }
    end
    lines[#lines + 1] = { "chipset", "Chipset lookup: " .. (client.chipset ~= "" and client.chipset or "Unknown") }
    lines[#lines + 1] = { "band", "Frequency band: " .. band_label(client.band) }
    lines[#lines + 1] = { "channel", "Capture channel: " .. client.channel }
    return lines
end

local function capability_line(c)
    return string.format("%-40s %s", CAPABILITY_NAMES[c.key], c.value)
end

-- profiler.Profiler.generate_text_report
local function text_report(client)
    local out = { string.rep("-", 45) }
    for _, line in ipairs(header_lines(client)) do
        out[#out + 1] = " - " .. line[2]
    end
    out[#out + 1] = string.rep("-", 45)
    for _, c in ipairs(reported(client.capabilities)) do
        out[#out + 1] = capability_line(c)
    end
    out[#out + 1] = ""
    for _, note in ipairs(REPORT_FOOTNOTES) do
        out[#out + 1] = note
    end
    return table.concat(out, "\n")
end

------------------------------------------------------------------------------
-- Packet details tree
------------------------------------------------------------------------------

local proto = Proto("profiler", "WLAN Pi Profiler")

local header_fields = {
    ssid = ProtoField.string("profiler.ssid", "SSID"),
    client_mac = ProtoField.string("profiler.client_mac", "Client MAC"),
    manuf = ProtoField.string("profiler.manuf", "OUI manufacturer lookup"),
    model = ProtoField.string("profiler.model", "Model (WPS)"),
    chipset = ProtoField.string("profiler.chipset", "Chipset lookup"),
    band = ProtoField.string("profiler.band", "Frequency band"),
    channel = ProtoField.uint16("profiler.channel", "Capture channel"),
    skipped = ProtoField.string("profiler.skipped", "Not profiled"),
    footnote = ProtoField.string("profiler.footnote", "Footnote"),
}
local capability_fields = {}
local all_fields = {}
for _, f in pairs(header_fields) do all_fields[#all_fields + 1] = f end
for _, f in ipairs(CAPABILITY_FIELDS) do
    capability_fields[f[1]] = ProtoField.string("profiler." .. f[1], f[2])
    all_fields[#all_fields + 1] = capability_fields[f[1]]
end
proto.fields = all_fields

local header_values = {
    ssid = function(c) return c.ssid end,
    client_mac = function(c) return c.mac end,
    manuf = function(c) return c.manuf_label or "Unknown" end,
    model = function(c) return c.model end,
    chipset = function(c) return c.chipset ~= "" and c.chipset or "Unknown" end,
    band = function(c) return band_label(c.band) end,
    channel = function(c) return c.channel end,
}

function proto.dissector(_, pinfo, tree)
    local client = analyze_frame()
    if not client or client.subtype == PROBE_REQ then
        return
    end
    local subtree = tree:add(proto, f_mgt().range, "WLAN Pi Profiler: " .. client.mac
        .. " - " .. (client.manuf_label or "Unknown") .. " - " .. band_label(client.band))
    if client.skipped then
        subtree:add(header_fields.skipped, client.skipped):set_text(
            "Not profiled: " .. client.skipped .. " (profiler skips this frame)")
    end
    for _, line in ipairs(header_lines(client)) do
        subtree:add(header_fields[line[1]], header_values[line[1]](client)):set_text(line[2])
    end
    for _, c in ipairs(reported(client.capabilities)) do
        subtree:add(capability_fields[c.key], c.value):set_text(capability_line(c))
    end
    for _, note in ipairs(REPORT_FOOTNOTES) do
        subtree:add(header_fields.footnote, note):set_text(note)
    end
end

register_postdissector(proto)

------------------------------------------------------------------------------
-- Report of every client: Tools menu in Wireshark, script argument in tshark
------------------------------------------------------------------------------

local TAP_FILTER = "wlan.fc.type_subtype == 0x0000 || wlan.fc.type_subtype == 0x0002"
    .. " || wlan.fc.type_subtype == 0x0004"

-- Same selection as profiler-pcap: valid frames, one profile per client,
-- band and capability set; WPS model from any request in the capture.
local function collect_reports(on_done)
    local requests, models = {}, {}
    local listener = Listener.new("frame", TAP_FILTER)
    function listener.reset()
        requests, models = {}, {}
    end
    function listener.packet(pinfo)
        local client = analyze_frame()
        if not client or not is_valid_mac(client.mac) then
            return
        end
        if client.model ~= "" and not models[client.mac] then
            models[client.mac] = client.model
        end
        if client.subtype ~= PROBE_REQ then
            client.frame = pinfo.number
            requests[#requests + 1] = client
        end
    end
    function listener.draw()
        local seen, reports = {}, {}
        for _, client in ipairs(requests) do
            if not client.skipped then
                -- ponytail: keyed on reported values; profiler also hashes values
                -- it does not print (beamformee STS), so two requests that differ
                -- only there are one report here.
                local key = { client.mac, client.band }
                for _, c in ipairs(client.capabilities) do key[#key + 1] = c.key .. "=" .. c.value end
                key = table.concat(key, "|")
                if not seen[key] then
                    seen[key] = true
                    if client.model == "" then client.model = models[client.mac] or "" end
                    reports[#reports + 1] = "Frame " .. client.frame .. "\n" .. text_report(client)
                end
            end
        end
        on_done(reports, listener)
    end
    return listener
end

if gui_enabled() then
    register_menu("WLAN Pi Profiler/Client reports", function()
        local window = TextWindow.new("WLAN Pi Profiler")
        local listener
        listener = collect_reports(function(reports)
            window:set(#reports > 0 and table.concat(reports, "\n\n")
                or "No association requests from valid clients in this capture.")
        end)
        window:set_atclose(function() listener:remove() end)
        retap_packets()
    end, MENU_TOOLS_UNSORTED)
elseif script_args[1] == "report" then
    collect_reports(function(reports)
        print(table.concat(reports, "\n\n"))
    end)
end
