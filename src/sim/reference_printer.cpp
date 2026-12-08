#include "pl/reference_printer.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace pl {

uint32_t ReferenceLabelPrinter::crc32_ieee(std::span<const uint8_t> data) {
    static const uint32_t kTable[16] = {
        0x00000000u, 0x1DB71064u, 0x3B6E20C8u, 0x26D930ACu,
        0x76DC4190u, 0x6B6B51F4u, 0x4DB26158u, 0x5005713Cu,
        0xEDB88320u, 0xF00F9344u, 0xD6D6A3E8u, 0xCB61B38Cu,
        0x9B64C2B0u, 0x86D3D2D4u, 0xA00AE278u, 0xBDBDF21Cu
    };
    uint32_t crc = 0xFFFFFFFFu;
    for (uint8_t b : data) {
        crc ^= b;
        crc = (crc >> 4) ^ kTable[crc & 0x0Fu];
        crc = (crc >> 4) ^ kTable[crc & 0x0Fu];
    }
    return crc ^ 0xFFFFFFFFu;
}

ReferenceLabelPrinter::ReferenceLabelPrinter(std::string serial_number)
    : serial_number_(std::move(serial_number)) {
    vars_["media.darkness"] = "12";
    vars_["media.speed"] = "4";
    vars_["media.width_mm"] = "102";
    vars_["net.mode"] = "static";
    vars_["net.ip"] = "192.0.2.10";
    vars_["device.name"] = "PL-REF-LP1";
    vars_["echo"] = "off";
    vars_["line_ending"] = "CRLF";
}

std::string ReferenceLabelPrinter::format_reply_locked(std::string_view cmd, const std::string& reply_body) const {
    std::string eol(line_ending_bytes(traits_.session_line_ending));
    std::string out;
    if (traits_.session_echo_commands && !cmd.empty()) {
        out += std::string(cmd) + eol;
    }
    if (!reply_body.empty()) {
        out += reply_body + eol;
    }
    return out;
}

std::string ReferenceLabelPrinter::process_command_locked(std::string_view iface, std::string_view raw_cmd, bool& out_reboot) {
    out_reboot = false;
    while (!raw_cmd.empty() && (raw_cmd.front() == ' ' || raw_cmd.front() == '\t')) raw_cmd.remove_prefix(1);
    while (!raw_cmd.empty() && (raw_cmd.back() == ' ' || raw_cmd.back() == '\t' || raw_cmd.back() == '\r' || raw_cmd.back() == '\n')) raw_cmd.remove_suffix(1);
    if (raw_cmd.empty()) return "";

    if (raw_cmd == "@ID?") {
        return model_ + " FW=" + firmware_version_ + " SN=" + serial_number_ + " PROTO=PLDL-1";
    }
    if (raw_cmd == "@STAT?") {
        std::string state = (paper_out_ || cover_open_) ? "FAULT" : "READY";
        return "STATE=" + state +
               " PAPER=" + std::string(paper_out_ ? "OUT" : "OK") +
               " COVER=" + std::string(cover_open_ ? "OPEN" : "CLOSED") +
               " RIBBON=OK JOBS=" + std::to_string(jobs_completed_) +
               " LABELS=" + std::to_string(labels_printed_) +
               " IFACE=" + std::string(iface) +
               " TEMP_C=31";
    }
    if (raw_cmd.starts_with("@GET ")) {
        std::string key(raw_cmd.substr(5));
        auto it = vars_.find(key);
        if (it == vars_.end()) return "ERR NOT_FOUND " + key;
        return key + "=" + it->second;
    }
    if (raw_cmd.starts_with("@SET ")) {
        auto body = raw_cmd.substr(5);
        auto eq = body.find('=');
        if (eq == std::string_view::npos || eq == 0) return "ERR SYNTAX";
        std::string key(body.substr(0, eq));
        std::string val(body.substr(eq + 1));
        if (contains_control_chars(key) || contains_control_chars(val) || key.size() > 64 || val.size() > 256) {
            return "ERR INVALID_VALUE";
        }
        vars_[key] = val;
        if (key == "echo") traits_.session_echo_commands = (val == "on" || val == "1" || val == "true");
        if (key == "line_ending") {
            if (val == "CR") traits_.session_line_ending = LineEnding::CR;
            else if (val == "LF") traits_.session_line_ending = LineEnding::LF;
            else traits_.session_line_ending = LineEnding::CRLF;
        }
        if (key == "net.ip" && traits_.net_dhcp_address_change) {
            wifi_.ip_address = val;
            out_reboot = true;
        }
        return "OK " + key + "=" + val;
    }
    if (raw_cmd == "@PRINT" || raw_cmd.starts_with("@PRINT ")) {
        if (paper_out_) return "ERR PAPER_OUT";
        if (cover_open_) return "ERR COVER_OPEN";
        uint64_t copies = 1;
        if (raw_cmd.size() > 7) {
            std::string arg(raw_cmd.substr(7));
            char* endp = nullptr;
            long long parsed = std::strtoll(arg.c_str(), &endp, 10);
            if (!endp || endp == arg.c_str() || *endp != '\0' || parsed < 1 || parsed > 1000) {
                return "ERR INVALID_COPIES";
            }
            copies = static_cast<uint64_t>(parsed);
        }
        jobs_completed_++;
        labels_printed_ += copies;
        return "OK PRINTED " + std::to_string(copies);
    }
    if (raw_cmd == "@LIST") {
        if (objects_.empty()) return "OBJ NONE";
        std::ostringstream oss;
        bool first = true;
        for (const auto& [name, obj] : objects_) {
            if (!first) oss << "\n";
            first = false;
            char hex[16];
            std::snprintf(hex, sizeof(hex), "%08X", obj.crc32);
            oss << "OBJ " << name << " " << obj.data.size() << " " << hex;
        }
        return oss.str();
    }
    if (raw_cmd.starts_with("@DEL ")) {
        std::string name(raw_cmd.substr(5));
        if (objects_.erase(name) == 0) return "ERR NOT_FOUND " + name;
        return "OK DELETED " + name;
    }
    if (raw_cmd.starts_with("@FETCH ")) {
        std::string name(raw_cmd.substr(7));
        auto it = objects_.find(name);
        if (it == objects_.end()) return "ERR NOT_FOUND " + name;
        char hex[16];
        std::snprintf(hex, sizeof(hex), "%08X", it->second.crc32);
        return "OK OBJECT " + name + " " + std::to_string(it->second.data.size()) + " " + hex;
    }
    if (raw_cmd == "@RESET") {
        out_reboot = true;
        return "OK RESETTING";
    }
    return "ERR UNKNOWN_CMD";
}

PrinterResponse ReferenceLabelPrinter::execute_line(std::string_view interface_name, std::string_view line) {
    std::lock_guard lk(mu_);
    PrinterResponse resp;
    resp.suggested_delay_ms = traits_.session_reply_delay_ms;

    bool reboot = false;
    std::string reply = process_command_locked(interface_name, line, reboot);
    resp.triggered_reboot = reboot;

    /* Parallel is forward-only; send-only serial is silent (Section 3.2 & 3.3) */
    if (interface_name == "parallel" || (interface_name == "serial" && traits_.serial_send_only_silent)) {
        return resp;
    }

    std::string out;
    if (traits_.session_unsolicited_events && !unsolicited_.empty()) {
        std::string eol(line_ending_bytes(traits_.session_line_ending));
        while (!unsolicited_.empty()) {
            out += "!EVENT " + unsolicited_.front() + eol;
            unsolicited_.pop_front();
        }
    }
    out += format_reply_locked(line, reply);
    resp.bytes.assign(out.begin(), out.end());
    return resp;
}

PrinterResponse ReferenceLabelPrinter::feed_bytes(std::string_view interface_name, std::span<const uint8_t> input) {
    std::lock_guard lk(mu_);
    PrinterResponse resp;
    resp.suggested_delay_ms = traits_.session_reply_delay_ms;

    auto& rx = iface_rx_[std::string(interface_name)];
    std::string accumulated_out;
    std::string eol(line_ending_bytes(traits_.session_line_ending));

    auto flush_unsolicited = [&]() {
        if (traits_.session_unsolicited_events && !unsolicited_.empty()) {
            while (!unsolicited_.empty()) {
                accumulated_out += "!EVENT " + unsolicited_.front() + eol;
                unsolicited_.pop_front();
            }
        }
    };

    for (size_t i = 0; i < input.size(); ++i) {
        uint8_t b = input[i];

        /* Skip lone LF belonging to CRLF across chunk boundaries before binary payload starts */
        if (rx.skip_lf_after_cr) {
            rx.skip_lf_after_cr = false;
            if (b == '\n') continue;
        }

        if (rx.in_binary_put) {
            rx.bin_buf.push_back(b);
            if (rx.bin_buf.size() >= rx.expected_bin_len) {
                uint32_t actual_crc = crc32_ieee(rx.bin_buf);
                if (rx.is_fw_download) {
                    if (rx.expected_fw_crc != 0 && actual_crc != rx.expected_fw_crc) {
                        accumulated_out += "ERR CRC_MISMATCH" + eol;
                    } else {
                        firmware_version_ = "1.1.0";
                        if (traits_.fw_reboot_new_serial) {
                            serial_generation_++;
                            char snbuf[32];
                            std::snprintf(snbuf, sizeof(snbuf), "PLREF-%06u", serial_generation_);
                            serial_number_ = snbuf;
                            resp.triggered_reboot = true;
                        }
                        accumulated_out += "OK FW_ACCEPTED" + std::string(resp.triggered_reboot ? " REBOOTING" : "") + eol;
                    }
                } else {
                    objects_[rx.put_name] = StoredObject{rx.put_name, rx.bin_buf, actual_crc};
                    char hex[16];
                    std::snprintf(hex, sizeof(hex), "%08X", actual_crc);
                    accumulated_out += "OK STORED " + rx.put_name + " " + std::to_string(rx.bin_buf.size()) + " " + hex + eol;
                }
                rx.in_binary_put = false;
                rx.is_fw_download = false;
                rx.put_name.clear();
                rx.bin_buf.clear();
                rx.expected_bin_len = 0;
            }
            continue;
        }

        if (b == '\r' || b == '\n') {
            if (rx.line_buf.empty()) continue;
            std::string cmd = std::move(rx.line_buf);
            rx.line_buf.clear();

            /* Check binary-ingestion commands: @PUT <name> <len> and @FWBEGIN <len> <crc32_hex> */
            if (cmd.starts_with("@PUT ")) {
                std::istringstream iss(cmd.substr(5));
                std::string name;
                size_t len = 0;
                if ((iss >> name >> len) && len <= 2u * 1024u * 1024u && !contains_control_chars(name)) {
                    rx.in_binary_put = true;
                    rx.is_fw_download = false;
                    rx.put_name = name;
                    rx.expected_bin_len = len;
                    rx.bin_buf.clear();
                    rx.bin_buf.reserve(len);
                    /* Skip single LF right after CR in CRLF (even across chunk boundary) */
                    if (b == '\r') {
                        if (i + 1 < input.size() && input[i + 1] == '\n') ++i;
                        else if (i + 1 == input.size()) rx.skip_lf_after_cr = true;
                    }
                    if (len == 0) {
                        objects_[name] = StoredObject{name, {}, crc32_ieee({})};
                        rx.in_binary_put = false;
                        accumulated_out += "OK STORED " + name + " 0 00000000" + eol;
                    }
                } else {
                    accumulated_out += "ERR INVALID_PUT" + eol;
                }
                continue;
            }
            if (cmd.starts_with("@FWBEGIN ")) {
                std::istringstream iss(cmd.substr(9));
                size_t len = 0;
                std::string crc_hex;
                if ((iss >> len) && len > 0 && len <= 2u * 1024u * 1024u) {
                    uint32_t expected_crc = 0;
                    if (iss >> crc_hex) expected_crc = static_cast<uint32_t>(std::strtoul(crc_hex.c_str(), nullptr, 16));
                    rx.in_binary_put = true;
                    rx.is_fw_download = true;
                    rx.expected_bin_len = len;
                    rx.expected_fw_crc = expected_crc;
                    rx.bin_buf.clear();
                    rx.bin_buf.reserve(len);
                    if (b == '\r') {
                        if (i + 1 < input.size() && input[i + 1] == '\n') ++i;
                        else if (i + 1 == input.size()) rx.skip_lf_after_cr = true;
                    }
                } else {
                    accumulated_out += "ERR INVALID_FWBEGIN" + eol;
                }
                continue;
            }

            flush_unsolicited();
            bool reboot = false;
            std::string reply = process_command_locked(interface_name, cmd, reboot);
            if (reboot) resp.triggered_reboot = true;
            accumulated_out += format_reply_locked(cmd, reply);
        } else {
            if (rx.line_buf.size() < 8192) rx.line_buf.push_back(static_cast<char>(b));
        }
    }

    if (interface_name == "parallel" || (interface_name == "serial" && traits_.serial_send_only_silent)) {
        return resp;
    }
    resp.bytes.assign(accumulated_out.begin(), accumulated_out.end());
    return resp;
}

std::string ReferenceLabelPrinter::ieee1284_device_id() const {
    std::lock_guard lk(mu_);
    return "MFG:" + manufacturer_ + ";CMD:PLDL-1;MDL:" + model_ +
           ";CLS:PRINTER;DES:Reference Generic Label Printer;SN:" + serial_number_ + ";";
}

Result<std::vector<uint8_t>> ReferenceLabelPrinter::usb_get_device_id() const {
    std::string id = ieee1284_device_id();
    uint16_t total = static_cast<uint16_t>(id.size() + 2);
    std::vector<uint8_t> out;
    out.reserve(total);
    /* USB Printer Class 1.1: 2-byte big-endian length including length field */
    out.push_back(static_cast<uint8_t>((total >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(total & 0xFFu));
    out.insert(out.end(), id.begin(), id.end());
    return out;
}

Result<uint8_t> ReferenceLabelPrinter::usb_get_port_status() const {
    std::lock_guard lk(mu_);
    /* USB Printer Class 1.1 Port Status byte: bit5=PaperEmpty, bit4=Select(1), bit3=NotError(1) */
    uint8_t status = 0x18u; /* Select=1, NotError=1 */
    if (paper_out_) {
        status |= 0x20u;
        status &= static_cast<uint8_t>(~0x08u);
    }
    if (cover_open_) {
        status &= static_cast<uint8_t>(~0x08u);
    }
    return status;
}

VoidResult ReferenceLabelPrinter::usb_soft_reset() {
    std::lock_guard lk(mu_);
    if (traits_.usb_stall_soft_reset) {
        /* Some USB printer devices stall SOFT_RESET; treat as normal */
        return std::unexpected(Error::make(ErrorCode::Stalled, "USB SOFT_RESET stalled by device (normal trait)", "ref_printer", "usb_soft_reset"));
    }
    iface_rx_.erase("usb");
    return {};
}

uint8_t ReferenceLabelPrinter::parallel_status_byte() const {
    std::lock_guard lk(mu_);
    uint8_t st = 0x18u; /* Select + NoFault */
    if (traits_.parallel_stuck_busy) st |= 0x80u;
    if (paper_out_) st |= 0x20u;
    if (cover_open_) st &= static_cast<uint8_t>(~0x08u);
    return st;
}

Result<std::string> ReferenceLabelPrinter::snmp_get(std::string_view oid) const {
    std::lock_guard lk(mu_);
    if (oid == "1.3.6.1.2.1.1.1.0") return "PeripheralLink Reference Label Printer " + model_ + " FW " + firmware_version_;
    if (oid == "1.3.6.1.2.1.1.2.0") return "1.3.6.1.4.1.32473.1.1";
    if (oid == "1.3.6.1.2.1.1.3.0") return "123456";
    if (oid == "1.3.6.1.2.1.1.5.0") {
        auto it = vars_.find("device.name");
        return it != vars_.end() ? it->second : model_;
    }
    if (oid == "1.3.6.1.4.1.32473.1.1.1.0") return serial_number_;
    if (oid == "1.3.6.1.4.1.32473.1.1.2.0") return (paper_out_ || cover_open_) ? "FAULT" : "READY";
    if (oid == "1.3.6.1.4.1.32473.1.1.3.0") return std::to_string(labels_printed_);
    if (oid == "1.3.6.1.4.1.32473.1.1.4.0") {
        auto it = vars_.find("media.darkness");
        return it != vars_.end() ? it->second : "12";
    }
    return std::unexpected(Error::make(ErrorCode::NotFound, "SNMP noSuchName: " + std::string(oid), "snmp", "get"));
}

Result<std::pair<std::string, std::string>> ReferenceLabelPrinter::snmp_get_next(std::string_view oid) const {
    static const char* kOids[] = {
        "1.3.6.1.2.1.1.1.0",
        "1.3.6.1.2.1.1.2.0",
        "1.3.6.1.2.1.1.3.0",
        "1.3.6.1.2.1.1.5.0",
        "1.3.6.1.4.1.32473.1.1.1.0",
        "1.3.6.1.4.1.32473.1.1.2.0",
        "1.3.6.1.4.1.32473.1.1.3.0",
        "1.3.6.1.4.1.32473.1.1.4.0"
    };
    /* Numeric OID arc lexicographical comparison (not ASCII string order) */
    auto parse_arcs = [](std::string_view s) {
        std::vector<uint32_t> arcs;
        size_t p = 0;
        while (p < s.size()) {
            size_t dot = s.find('.', p);
            std::string_view tok = (dot == std::string_view::npos) ? s.substr(p) : s.substr(p, dot - p);
            if (!tok.empty()) arcs.push_back(static_cast<uint32_t>(std::strtoul(std::string(tok).c_str(), nullptr, 10)));
            if (dot == std::string_view::npos) break;
            p = dot + 1;
        }
        return arcs;
    };
    auto target_arcs = parse_arcs(oid);
    for (const char* candidate : kOids) {
        if (parse_arcs(candidate) > target_arcs) {
            auto val = snmp_get(candidate);
            if (val) return std::make_pair(std::string(candidate), *val);
        }
    }
    return std::unexpected(Error::make(ErrorCode::NotFound, "SNMP endOfMibView", "snmp", "get_next"));
}

VoidResult ReferenceLabelPrinter::snmp_set(std::string_view oid, std::string_view value) {
    if (contains_control_chars(value)) return std::unexpected(Error::make(ErrorCode::Security, "Control chars rejected in SNMP SET", "snmp", "set"));
    std::lock_guard lk(mu_);
    if (oid == "1.3.6.1.2.1.1.5.0") { vars_["device.name"] = std::string(value); return {}; }
    if (oid == "1.3.6.1.4.1.32473.1.1.4.0") { vars_["media.darkness"] = std::string(value); return {}; }
    return std::unexpected(Error::make(ErrorCode::PermissionDenied, "OID is read-only or unknown", "snmp", "set"));
}

ReferenceLabelPrinter::HttpReply ReferenceLabelPrinter::handle_http(std::string_view method,
                                                                    std::string_view path,
                                                                    std::string_view body,
                                                                    bool client_requested_chunked) {
    std::lock_guard lk(mu_);
    HttpReply rep;
    std::ostringstream oss;

    if (path == "/status") {
        rep.content_type = "application/json";
        JsonValue j = JsonValue::object();
        j["model"] = model_;
        j["serial_number"] = serial_number_;
        j["firmware"] = firmware_version_;
        j["paper_out"] = paper_out_;
        j["cover_open"] = cover_open_;
        j["jobs_completed"] = static_cast<int64_t>(jobs_completed_);
        j["labels_printed"] = static_cast<int64_t>(labels_printed_);
        JsonValue vars = JsonValue::object();
        for (const auto& [k, v] : vars_) vars[k] = v;
        j["variables"] = std::move(vars);
        /* Add verbose diagnostics block so small fixed-buffer truncation trait is observable */
        j["diagnostics_padding"] = std::string(384, 'D');
        oss << j.dump();
    } else if (path == "/config" && method == "POST") {
        /* form body: key=value&key2=value2 */
        std::istringstream iss{std::string(body)};
        std::string pair;
        while (std::getline(iss, pair, '&')) {
            auto eq = pair.find('=');
            if (eq != std::string::npos && eq > 0) {
                std::string k = pair.substr(0, eq);
                std::string v = pair.substr(eq + 1);
                if (!contains_control_chars(k) && !contains_control_chars(v)) {
                    vars_[k] = v;
                }
            }
        }
        oss << "OK CONFIG_UPDATED";
    } else if (path == "/cmd" && method == "POST") {
        bool reboot = false;
        oss << process_command_locked("http", body, reboot);
    } else {
        rep.status_code = 404;
        oss << "NOT_FOUND";
    }

    rep.body = oss.str();
    if (client_requested_chunked) {
        rep.chunked = true;
    } else if (traits_.http_fixed_buffer_bytes > 0 && rep.body.size() > traits_.http_fixed_buffer_bytes) {
        /* Section 3.4 trait: small fixed HTTP buffer truncates replies unless chunked requested */
        rep.body.resize(traits_.http_fixed_buffer_bytes);
        rep.truncated = true;
    }
    return rep;
}

std::vector<StoredObject> ReferenceLabelPrinter::list_objects() const {
    std::lock_guard lk(mu_);
    std::vector<StoredObject> out;
    for (const auto& [_, o] : objects_) out.push_back(o);
    return out;
}

Result<StoredObject> ReferenceLabelPrinter::get_object(std::string_view name) const {
    std::lock_guard lk(mu_);
    auto it = objects_.find(name);
    if (it == objects_.end()) return std::unexpected(Error::make(ErrorCode::NotFound, "Object not found", "ref_printer", "get_object"));
    return it->second;
}

VoidResult ReferenceLabelPrinter::put_object(std::string_view name, std::span<const uint8_t> data) {
    if (name.empty() || contains_control_chars(name) || data.size() > 2u * 1024u * 1024u) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid object name or size", "ref_printer", "put_object"));
    }
    std::lock_guard lk(mu_);
    StoredObject obj;
    obj.name = std::string(name);
    obj.data.assign(data.begin(), data.end());
    obj.crc32 = crc32_ieee(data);
    objects_[obj.name] = std::move(obj);
    return {};
}

VoidResult ReferenceLabelPrinter::delete_object(std::string_view name) {
    std::lock_guard lk(mu_);
    if (objects_.erase(std::string(name)) == 0) {
        return std::unexpected(Error::make(ErrorCode::NotFound, "Object not found", "ref_printer", "delete_object"));
    }
    return {};
}

WifiProvisionState ReferenceLabelPrinter::wifi_state() const {
    std::lock_guard lk(mu_);
    return wifi_;
}

void ReferenceLabelPrinter::set_wifi_config(std::string ssid, std::string passphrase, uint32_t security_type) {
    std::lock_guard lk(mu_);
    (void)passphrase; /* Stored conceptually; never echoed back in cleartext */
    wifi_.ssid = std::move(ssid);
    wifi_.security_type = security_type;
    wifi_.provisioned = !wifi_.ssid.empty();
    wifi_.connected = wifi_.provisioned;
    wifi_.last_error = 0;
    vars_["wifi.ssid"] = wifi_.ssid;
    vars_["wifi.state"] = wifi_.connected ? "CONNECTED" : "DISCONNECTED";
}

void ReferenceLabelPrinter::forget_wifi_config() {
    std::lock_guard lk(mu_);
    wifi_.ssid.clear();
    wifi_.provisioned = false;
    wifi_.connected = false;
    vars_["wifi.ssid"] = "";
    vars_["wifi.state"] = "UNPROVISIONED";
}

uint8_t ReferenceLabelPrinter::ble_advertisement_flags() const {
    std::lock_guard lk(mu_);
    uint8_t flags = 0;
    if (wifi_.provisioned) flags |= 0x01u;
    if (wifi_.connected) flags |= 0x02u;
    return flags;
}

void ReferenceLabelPrinter::push_unsolicited_event(std::string event_body) {
    std::lock_guard lk(mu_);
    if (unsolicited_.size() < 256) unsolicited_.push_back(std::move(event_body));
}

std::vector<std::string> ReferenceLabelPrinter::drain_unsolicited() {
    std::lock_guard lk(mu_);
    std::vector<std::string> out(unsolicited_.begin(), unsolicited_.end());
    unsolicited_.clear();
    return out;
}

ReferencePrinterTraits ReferenceLabelPrinter::traits() const { std::lock_guard lk(mu_); return traits_; }
void ReferenceLabelPrinter::set_traits(const ReferencePrinterTraits& t) { std::lock_guard lk(mu_); traits_ = t; }
void ReferenceLabelPrinter::set_paper_out(bool out) { std::lock_guard lk(mu_); paper_out_ = out; }
void ReferenceLabelPrinter::set_cover_open(bool open) { std::lock_guard lk(mu_); cover_open_ = open; }
void ReferenceLabelPrinter::set_variable(std::string key, std::string value) { std::lock_guard lk(mu_); vars_[std::move(key)] = std::move(value); }
std::string ReferenceLabelPrinter::get_variable(std::string_view key) const {
    std::lock_guard lk(mu_);
    auto it = vars_.find(key);
    return it == vars_.end() ? "" : it->second;
}
std::string ReferenceLabelPrinter::serial_number() const { std::lock_guard lk(mu_); return serial_number_; }
std::string ReferenceLabelPrinter::firmware_version() const { std::lock_guard lk(mu_); return firmware_version_; }
uint64_t ReferenceLabelPrinter::jobs_completed() const { std::lock_guard lk(mu_); return jobs_completed_; }
uint64_t ReferenceLabelPrinter::labels_printed() const { std::lock_guard lk(mu_); return labels_printed_; }

JsonValue ReferenceLabelPrinter::snapshot() const {
    std::lock_guard lk(mu_);
    JsonValue j = JsonValue::object();
    j["serial_number"] = serial_number_;
    j["firmware_version"] = firmware_version_;
    j["jobs_completed"] = static_cast<int64_t>(jobs_completed_);
    j["labels_printed"] = static_cast<int64_t>(labels_printed_);
    j["paper_out"] = paper_out_;
    j["cover_open"] = cover_open_;
    JsonValue v = JsonValue::object();
    for (const auto& [k, val] : vars_) v[k] = val;
    j["vars"] = std::move(v);
    return j;
}

void ReferenceLabelPrinter::restore(const JsonValue& j) {
    if (!j.is_object()) return;
    std::lock_guard lk(mu_);
    if (auto* v = j.find("serial_number"); v && v->is_string()) serial_number_ = v->as_string();
    if (auto* v = j.find("firmware_version"); v && v->is_string()) firmware_version_ = v->as_string();
    if (auto* v = j.find("jobs_completed"); v && v->is_int()) jobs_completed_ = static_cast<uint64_t>(v->as_int());
    if (auto* v = j.find("labels_printed"); v && v->is_int()) labels_printed_ = static_cast<uint64_t>(v->as_int());
    if (auto* v = j.find("paper_out"); v && v->is_bool()) paper_out_ = v->as_bool();
    if (auto* v = j.find("cover_open"); v && v->is_bool()) cover_open_ = v->as_bool();
    if (auto* vs = j.find("vars"); vs && vs->is_object()) {
        vars_.clear();
        for (const auto& [k, val] : vs->as_object()) {
            if (val.is_string()) vars_[k] = val.as_string();
        }
    }
}

} // namespace pl
