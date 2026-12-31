#include "pl/profile.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace pl {
namespace {

constexpr size_t kMaxProfileMatchInput = 65536u;

std::string to_lower_copy(std::string_view sv) {
    std::string out(sv);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

bool linear_icase_branch_match(std::string_view branch, std::string_view text_lower) {
    if (branch.empty()) return false;
    bool anchor_start = false;
    bool anchor_end = false;
    if (branch.front() == '^') { anchor_start = true; branch.remove_prefix(1); }
    if (!branch.empty() && branch.back() == '$') { anchor_end = true; branch.remove_suffix(1); }
    if (branch == ".+") return !text_lower.empty();
    if (branch == ".*") return true;

    std::vector<std::string> parts;
    std::string cur;
    for (size_t i = 0; i < branch.size(); ++i) {
        if (branch[i] == '\\' && i + 1 < branch.size()) {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(branch[++i]))));
        } else if (branch[i] == '.' && i + 1 < branch.size() && (branch[i + 1] == '*' || branch[i + 1] == '+')) {
            parts.push_back(std::move(cur));
            cur.clear();
            ++i;
        } else {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(branch[i]))));
        }
    }
    parts.push_back(std::move(cur));

    if (parts.size() == 1) {
        const std::string& lit = parts[0];
        if (anchor_start && anchor_end) return text_lower == lit;
        if (anchor_start) return text_lower.starts_with(lit);
        if (anchor_end) return text_lower.ends_with(lit);
        return text_lower.find(lit) != std::string_view::npos;
    }

    size_t pos = 0;
    for (size_t idx = 0; idx < parts.size(); ++idx) {
        const std::string& seg = parts[idx];
        if (seg.empty()) continue;
        if (idx == 0 && anchor_start) {
            if (!text_lower.substr(pos).starts_with(seg)) return false;
            pos += seg.size();
        } else if (idx + 1 == parts.size() && anchor_end) {
            if (text_lower.size() < pos + seg.size()) return false;
            return text_lower.ends_with(seg);
        } else {
            size_t found = text_lower.find(seg, pos);
            if (found == std::string_view::npos) return false;
            pos = found + seg.size();
        }
    }
    return true;
}

/* Linear-time, non-backtracking identification matcher with capped input length (zero std::regex ReDoS). */
bool regex_matches_safe(const std::string& pat, const std::string& text) {
    if (pat.empty() || text.empty() || pat.size() > 256u) return false;
    std::string text_lower = to_lower_copy(std::string_view(text.data(), std::min(text.size(), kMaxProfileMatchInput)));
    size_t start = 0;
    while (start <= pat.size()) {
        size_t bar = pat.find('|', start);
        std::string_view branch = (bar == std::string::npos)
                                ? std::string_view(pat).substr(start)
                                : std::string_view(pat).substr(start, bar - start);
        if (linear_icase_branch_match(branch, text_lower)) return true;
        if (bar == std::string::npos) break;
        start = bar + 1;
    }
    return false;
}

} // namespace

std::string SerialSettings::format() const {
    std::string s = std::to_string(baud_rate) + "," + std::to_string(data_bits) + parity +
                    (stop_bits == 15 ? "1.5" : std::to_string(stop_bits)) + "," + flow_control;
    if (rs485) s += ",rs485";
    return s;
}

JsonValue SerialSettings::to_json() const {
    JsonValue j = JsonValue::object();
    j["baud_rate"] = static_cast<int64_t>(baud_rate);
    j["data_bits"] = static_cast<int64_t>(data_bits);
    j["stop_bits"] = static_cast<int64_t>(stop_bits);
    j["parity"] = std::string(1, parity);
    j["flow_control"] = flow_control;
    j["rs485"] = rs485;
    j["half_duplex"] = half_duplex;
    return j;
}

Result<SerialSettings> SerialSettings::from_json(const JsonValue& j) {
    if (!j.is_object()) {
        return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "SerialSettings must be an object", "profile", "parse_serial"));
    }
    SerialSettings s;
    if (auto* v = j.find("baud_rate"); v && v->is_int()) {
        int64_t b = v->as_int();
        if (b <= 0 || b > 12000000) return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid baud_rate", "profile", "parse_serial"));
        s.baud_rate = static_cast<uint32_t>(b);
    }
    if (auto* v = j.find("data_bits"); v && v->is_int()) {
        int64_t d = v->as_int();
        if (d < 5 || d > 8) return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid data_bits", "profile", "parse_serial"));
        s.data_bits = static_cast<uint8_t>(d);
    }
    if (auto* v = j.find("stop_bits"); v && v->is_number()) {
        const double n = v->as_double();
        if (n == 1.0) s.stop_bits = 1;
        else if (n == 2.0) s.stop_bits = 2;
        else if (n == 15.0 || (n > 1.2 && n < 1.8)) s.stop_bits = 15;
        else return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid stop_bits", "profile", "parse_serial"));
    }
    if (auto* v = j.find("parity"); v && v->is_string() && !v->as_string().empty()) {
        s.parity = static_cast<char>(std::toupper(static_cast<unsigned char>(v->as_string()[0])));
    }
    if (auto* v = j.find("flow_control"); v && v->is_string()) s.flow_control = to_lower_copy(v->as_string());
    if (auto* v = j.find("rs485"); v && v->is_bool()) s.rs485 = v->as_bool();
    if (auto* v = j.find("half_duplex"); v && v->is_bool()) s.half_duplex = v->as_bool();
    return s;
}

bool DeviceProfile::matches(const DeviceIdentity& dev) const {
    for (const auto& [vid, pid] : identification.usb_vid_pids) {
        if (dev.usb_vid == vid && (pid == 0 || dev.usb_pid == pid)) return true;
    }
    for (const auto& pat : identification.ieee1284_patterns) {
        if (regex_matches_safe(pat, dev.ieee1284_id)) return true;
    }
    for (const auto& arc : identification.snmp_enterprise_arcs) {
        if (!arc.empty() && dev.snmp_sys_object_id.starts_with(arc)) return true;
    }
    for (const auto& pat : identification.snmp_descr_patterns) {
        if (regex_matches_safe(pat, dev.display_name)) return true;
    }
    for (const auto& pfx : identification.mac_prefixes) {
        if (!pfx.empty() && to_lower_copy(dev.mac_address).starts_with(to_lower_copy(pfx))) return true;
    }
    for (const auto& pat : identification.friendly_name_patterns) {
        if (regex_matches_safe(pat, dev.display_name) || regex_matches_safe(pat, dev.model)) return true;
    }
    return is_generic;
}

JsonValue DeviceProfile::to_json() const {
    JsonValue j = JsonValue::object();
    j["schema_version"] = schema_version;
    j["profile_id"] = profile_id;
    j["name"] = name;
    j["description"] = description;
    j["is_generic"] = is_generic;

    JsonValue sess = JsonValue::object();
    sess["line_ending"] = session.line_ending == LineEnding::CR ? "CR"
                        : (session.line_ending == LineEnding::LF ? "LF" : "CRLF");
    sess["idle_gap_ms"] = static_cast<int64_t>(session.idle_gap_ms);
    sess["reply_hard_cap_ms"] = static_cast<int64_t>(session.reply_hard_cap_ms);
    sess["echo_enabled"] = session.echo_enabled;
    sess["probe_command"] = session.probe_command;
    sess["probe_reply_pattern"] = session.probe_reply_pattern;
    sess["liveness_command"] = session.liveness_command;
    sess["download_chunk_bytes"] = static_cast<int64_t>(session.download_chunk_bytes);
    sess["download_pace_ms"] = static_cast<int64_t>(session.download_pace_ms);
    if (std::string_view key; session.reply_framing) {
        std::string value = session.reply_framing.format(key);
        if (session.reply_framing.kind == ReplyFraming::Kind::Length) sess[std::string(key)] = static_cast<int64_t>(session.reply_framing.length);
        else sess[std::string(key)] = std::move(value);
    }
    j["session"] = std::move(sess);

    JsonValue links = JsonValue::object();
    links["default_serial"] = default_serial.to_json();
    links["default_tcp_port"] = static_cast<int64_t>(default_tcp_port);
    links["default_lpd_port"] = static_cast<int64_t>(default_lpd_port);
    links["default_http_port"] = static_cast<int64_t>(default_http_port);
    links["default_snmp_port"] = static_cast<int64_t>(default_snmp_port);
    j["link_defaults"] = std::move(links);
    return j;
}

Result<DeviceProfile> DeviceProfile::from_json(const JsonValue& j, const JsonValue* schema) {
    if (!j.is_object()) {
        return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "Device profile root must be an object", "profile", "load"));
    }
    if (schema && schema->is_object() && !schema->as_object().empty()) {
        auto val = validate_json_schema(*schema, j);
        if (!val.valid) {
            return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "Profile schema validation failed: " + val.summary(), "profile", "load"));
        }
    }

    DeviceProfile p;
    auto* pid = j.find("profile_id");
    auto* pname = j.find("name");
    if (!pid || !pid->is_string() || pid->as_string().empty() || !pname || !pname->is_string()) {
        return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "Profile missing required profile_id or name", "profile", "load"));
    }
    p.profile_id = pid->as_string();
    p.name = pname->as_string();
    if (auto* v = j.find("schema_version"); v && v->is_string()) p.schema_version = v->as_string();
    if (auto* v = j.find("description"); v && v->is_string()) p.description = v->as_string();
    if (auto* v = j.find("is_generic"); v && v->is_bool()) p.is_generic = v->as_bool();
    if (auto* v = j.find("category"); v && v->is_string() && v->as_string() == "generic") p.is_generic = true;

    auto parse_u16_id = [](const JsonValue* v) -> uint16_t {
        if (!v) return 0;
        if (v->is_int()) return static_cast<uint16_t>(v->as_int());
        if (v->is_string()) return static_cast<uint16_t>(std::strtoul(v->as_string().c_str(), nullptr, 0));
        return 0;
    };
    auto parse_u8_id = [](const JsonValue* v) -> uint8_t {
        if (!v) return 0;
        if (v->is_int()) return static_cast<uint8_t>(v->as_int());
        if (v->is_string()) return static_cast<uint8_t>(std::strtoul(v->as_string().c_str(), nullptr, 0));
        return 0;
    };

    if (auto* id = j.find("identification"); id && id->is_object()) {
        auto read_vid_pid_array = [&](const JsonValue* arr) {
            if (!arr || !arr->is_array()) return;
            for (const auto& item : arr->as_array()) {
                if (!item.is_object()) continue;
                uint16_t vid = parse_u16_id(item.find("vid"));
                uint16_t upid = parse_u16_id(item.find("pid"));
                if (vid != 0) p.identification.usb_vid_pids.emplace_back(vid, upid);
            }
        };
        auto read_class_array = [&](const JsonValue* arr) {
            if (!arr || !arr->is_array()) return;
            for (const auto& item : arr->as_array()) {
                if (item.is_object()) {
                    uint8_t cls = parse_u8_id(item.find("class"));
                    if (cls != 0) p.identification.usb_classes.push_back(cls);
                } else if (item.is_int()) {
                    p.identification.usb_classes.push_back(static_cast<uint8_t>(item.as_int()));
                }
            }
        };
        read_vid_pid_array(id->find("usb_vid_pids"));
        read_class_array(id->find("usb_classes"));
        if (auto* usb = id->find("usb"); usb && usb->is_object()) {
            read_vid_pid_array(usb->find("vid_pid_pairs"));
            read_class_array(usb->find("class_triples"));
        }
        auto copy_str_arr = [&](const JsonValue* parent, std::string_view field, std::vector<std::string>& dst) {
            if (!parent || !parent->is_object()) return;
            if (auto* arr = parent->find(field); arr && arr->is_array()) {
                for (const auto& it : arr->as_array()) {
                    if (it.is_string()) dst.push_back(it.as_string());
                    else if (it.is_object() && it.find("pattern") && it.find("pattern")->is_string()) {
                        dst.push_back(it.find("pattern")->as_string());
                    }
                }
            }
        };
        copy_str_arr(id, "ieee1284_patterns", p.identification.ieee1284_patterns);
        copy_str_arr(id, "friendly_name_patterns", p.identification.friendly_name_patterns);
        copy_str_arr(id, "snmp_enterprise_arcs", p.identification.snmp_enterprise_arcs);
        copy_str_arr(id, "snmp_descr_patterns", p.identification.snmp_descr_patterns);
        copy_str_arr(id, "mac_prefixes", p.identification.mac_prefixes);
        copy_str_arr(id, "ble_service_uuids", p.identification.ble_service_uuids);
        copy_str_arr(id, "ble_name_patterns", p.identification.ble_name_patterns);
        if (auto* snmp = id->find("snmp"); snmp && snmp->is_object()) {
            copy_str_arr(snmp, "enterprise_arcs", p.identification.snmp_enterprise_arcs);
            copy_str_arr(snmp, "sys_descr_patterns", p.identification.snmp_descr_patterns);
        }
        if (auto* ble = id->find("ble"); ble && ble->is_object()) {
            copy_str_arr(ble, "service_uuids", p.identification.ble_service_uuids);
            copy_str_arr(ble, "name_patterns", p.identification.ble_name_patterns);
        }
    }

    if (auto* ld = j.find("link_defaults"); ld && ld->is_object()) {
        if (auto* ds = ld->find("default_serial"); ds && ds->is_object()) {
            auto s = SerialSettings::from_json(*ds);
            if (!s) return std::unexpected(s.error());
            p.default_serial = *s;
        }
        if (auto* sw = ld->find("serial_sweep_candidates"); sw && sw->is_array()) {
            for (const auto& c : sw->as_array()) {
                auto s = SerialSettings::from_json(c);
                if (!s) return std::unexpected(s.error());
                p.serial_sweep_candidates.push_back(*s);
            }
        }
        if (auto* ser = ld->find("serial"); ser && ser->is_object()) {
            auto s = SerialSettings::from_json(*ser);
            if (!s) return std::unexpected(s.error());
            p.default_serial = *s;
            if (auto* sw = ser->find("sweep_candidates"); sw && sw->is_array()) {
                for (const auto& c : sw->as_array()) {
                    auto sc = SerialSettings::from_json(c);
                    if (!sc) return std::unexpected(sc.error());
                    p.serial_sweep_candidates.push_back(*sc);
                }
            }
        }
        if (auto* ports = ld->find("ports"); ports && ports->is_object()) {
            if (auto* v = ports->find("raw_tcp"); v && v->is_int()) p.default_tcp_port = static_cast<uint16_t>(v->as_int());
            if (auto* v = ports->find("lpd"); v && v->is_int()) p.default_lpd_port = static_cast<uint16_t>(v->as_int());
            if (auto* v = ports->find("http"); v && v->is_int()) p.default_http_port = static_cast<uint16_t>(v->as_int());
            if (auto* v = ports->find("snmp"); v && v->is_int()) p.default_snmp_port = static_cast<uint16_t>(v->as_int());
        }
        if (auto* tos = ld->find("timeouts"); tos && tos->is_object()) {
            if (auto* v = tos->find("connect_ms"); v && v->is_int()) p.connect_timeout_ms = static_cast<uint32_t>(v->as_int());
            if (auto* v = tos->find("read_ms"); v && v->is_int()) p.io_timeout_ms = static_cast<uint32_t>(v->as_int());
        }
        if (auto* v = ld->find("default_tcp_port"); v && v->is_int()) p.default_tcp_port = static_cast<uint16_t>(v->as_int());
        if (auto* v = ld->find("default_lpd_port"); v && v->is_int()) p.default_lpd_port = static_cast<uint16_t>(v->as_int());
        if (auto* v = ld->find("default_http_port"); v && v->is_int()) p.default_http_port = static_cast<uint16_t>(v->as_int());
        if (auto* v = ld->find("default_snmp_port"); v && v->is_int()) p.default_snmp_port = static_cast<uint16_t>(v->as_int());
        if (auto* v = ld->find("connect_timeout_ms"); v && v->is_int()) p.connect_timeout_ms = static_cast<uint32_t>(v->as_int());
        if (auto* v = ld->find("io_timeout_ms"); v && v->is_int()) p.io_timeout_ms = static_cast<uint32_t>(v->as_int());
    }

    if (auto* se = j.find("session"); se && se->is_object()) {
        if (auto* v = se->find("line_ending"); v && v->is_string()) {
            std::string le = to_lower_copy(v->as_string());
            if (le == "cr") p.session.line_ending = LineEnding::CR;
            else if (le == "lf") p.session.line_ending = LineEnding::LF;
            else p.session.line_ending = LineEnding::CRLF;
        }
        if (auto* v = se->find("idle_gap_ms"); v && v->is_int()) p.session.idle_gap_ms = static_cast<uint32_t>(v->as_int());
        if (auto* v = se->find("reply_hard_cap_ms"); v && v->is_int()) p.session.reply_hard_cap_ms = static_cast<uint32_t>(v->as_int());
        if (auto* v = se->find("echo_enabled"); v && v->is_bool()) p.session.echo_enabled = v->as_bool();
        if (auto* v = se->find("probe_command"); v && v->is_string()) p.session.probe_command = v->as_string();
        if (auto* v = se->find("probe_reply_pattern"); v && v->is_string()) p.session.probe_reply_pattern = v->as_string();
        if (auto* v = se->find("probe_reply_regex"); v && v->is_string()) p.session.probe_reply_pattern = v->as_string();
        if (auto* v = se->find("liveness_command"); v && v->is_string()) p.session.liveness_command = v->as_string();
        if (auto* v = se->find("liveness_interval_ms"); v && v->is_int()) p.session.liveness_interval_ms = static_cast<uint32_t>(v->as_int());
        if (auto* v = se->find("download_chunk_bytes"); v && v->is_int()) p.session.download_chunk_bytes = static_cast<uint32_t>(v->as_int());
        if (auto* v = se->find("download_pace_ms"); v && v->is_int()) p.session.download_pace_ms = static_cast<uint32_t>(v->as_int());
        if (auto* v = se->find("reboot_wait_ms"); v && v->is_int()) p.session.reboot_wait_ms = static_cast<uint32_t>(v->as_int());
        if (auto* v = se->find("unsolicited_prefix"); v && v->is_string()) p.session.unsolicited_prefix = v->as_string();
        for (const std::string_view name : {"reply_length", "reply_until", "reply_frame", "reply_length_at"}) {
            const auto* v = se->find(name);
            if (!v) continue;
            const std::string value = v->is_int() ? std::to_string(v->as_int()) : v->is_string() ? v->as_string() : std::string{};
            auto framing = ReplyFraming::parse(name, value);
            if (!framing || p.session.reply_framing) {
                return std::unexpected(Error::make(ErrorCode::SchemaInvalid,
                    framing ? "Only one of reply_length, reply_until, reply_frame and reply_length_at can be given" : framing.error().message, "profile", "load_profile"));
            }
            p.session.reply_framing = std::move(*framing);
        }
    }

    if (auto* hm = j.find("http_mapping"); hm && hm->is_object()) {
        p.http_mapping.enabled = true;
        if (auto* v = hm->find("enabled"); v && v->is_bool()) p.http_mapping.enabled = v->as_bool();
        if (auto* v = hm->find("base_path"); v && v->is_string()) p.http_mapping.base_path = v->as_string();
        if (auto* v = hm->find("method"); v && v->is_string()) p.http_mapping.method = v->as_string();
        if (auto* v = hm->find("command_field"); v && v->is_string()) p.http_mapping.command_field = v->as_string();
        if (auto* v = hm->find("request_chunked"); v && v->is_bool()) p.http_mapping.request_chunked = v->as_bool();
        if (auto* ch = hm->find("chunked_header"); ch && ch->is_object()) {
            if (auto* n = ch->find("name"); n && n->is_string()) p.http_mapping.chunked_header_name = n->as_string();
            if (auto* val = ch->find("value"); val && val->is_string()) p.http_mapping.chunked_header_value = val->as_string();
        }
        if (auto* fb = hm->find("fixed_buffer_workaround"); fb && fb->is_object()) {
            if (auto* rc = fb->find("request_chunked_encoding"); rc && rc->is_bool()) p.http_mapping.request_chunked = rc->as_bool();
        }
    }

    return p;
}

VoidResult ProfileStore::load_schema_file(std::string_view path) {
    std::ifstream f{std::string(path)};
    if (!f) return std::unexpected(Error::make(ErrorCode::NotFound, "Cannot open profile schema file: " + std::string(path), "profile", "load_schema"));
    std::ostringstream oss;
    oss << f.rdbuf();
    auto parsed = parse_json(oss.str());
    if (!parsed) return std::unexpected(parsed.error());
    schema_ = std::move(*parsed);
    return {};
}

Result<std::string> ProfileStore::load_profile_json(std::string_view json_text) {
    auto parsed = parse_json(json_text);
    if (!parsed) return std::unexpected(parsed.error());
    auto prof = DeviceProfile::from_json(*parsed, schema_.is_object() ? &schema_ : nullptr);
    if (!prof) return std::unexpected(prof.error());
    std::string id = prof->profile_id;
    profiles_[id] = std::move(*prof);
    return id;
}

Result<std::string> ProfileStore::load_profile_file(std::string_view path) {
    std::ifstream f{std::string(path)};
    if (!f) return std::unexpected(Error::make(ErrorCode::NotFound, "Cannot open profile file: " + std::string(path), "profile", "load_file"));
    std::ostringstream oss;
    oss << f.rdbuf();
    return load_profile_json(oss.str());
}

void ProfileStore::register_builtin_profiles() {
    /* Generic serial, generic raw TCP, generic USB printer, and the Reference Label Printer (PL-REF-LP1).
     * Zero vendor-specific or product-specific knowledge. */
    DeviceProfile ref;
    ref.profile_id = "pl-ref-lp1";
    ref.name = "PeripheralLink Reference Label Printer (PL-REF-LP1)";
    ref.description = "Synthetic multi-interface reference label printer speaking PLDL-1";
    ref.is_generic = false;
    /* pid.codes private test ID 0x1209:0x0001 (for private testing only; not unique; never redistribute on physical hardware) */
    ref.identification.usb_vid_pids.emplace_back(static_cast<uint16_t>(0x1209u), static_cast<uint16_t>(0x0001u));
    ref.identification.ieee1284_patterns.push_back("MDL:PL-REF-LP1");
    ref.identification.snmp_enterprise_arcs.push_back("1.3.6.1.4.1.32473.1");
    ref.identification.mac_prefixes.push_back("00:00:5E:00:53");
    ref.identification.mac_prefixes.push_back("02:50:4C");
    ref.identification.ble_service_uuids.push_back("7eda1f2a-8e2a-41aa-bf19-c8bfb27a75e3");
    ref.identification.ble_name_patterns.push_back("^PL-REF-LP1");
    ref.default_serial = SerialSettings{115200, 8, 1, 'N', "none", false, false};
    ref.serial_sweep_candidates = {
        SerialSettings{115200, 8, 1, 'N', "none", false, false},
        SerialSettings{57600,  8, 1, 'N', "none", false, false},
        SerialSettings{38400,  8, 1, 'N', "none", false, false},
        SerialSettings{19200,  8, 1, 'N', "none", false, false},
        SerialSettings{9600,   8, 1, 'N', "none", false, false},
        SerialSettings{115200, 8, 1, 'N', "rtscts", false, false},
        SerialSettings{9600,   8, 1, 'N', "xonxoff", false, false}
    };
    ref.session.line_ending = LineEnding::CRLF;
    ref.session.idle_gap_ms = 50;
    ref.session.reply_hard_cap_ms = 1500;
    ref.session.probe_command = "@ID?";
    ref.session.probe_reply_pattern = "PL-REF-LP1";
    ref.session.liveness_command = "@STAT?";
    ref.session.download_chunk_bytes = 1024;
    ref.http_mapping.enabled = true;
    ref.http_mapping.base_path = "/cmd";
    profiles_[ref.profile_id] = std::move(ref);

    DeviceProfile gen_serial;
    gen_serial.profile_id = "generic-serial";
    gen_serial.name = "Generic Serial Peripheral";
    gen_serial.description = "Vendor-neutral serial line profile";
    gen_serial.is_generic = true;
    gen_serial.default_serial = SerialSettings{9600, 8, 1, 'N', "none", false, false};
    gen_serial.serial_sweep_candidates = {
        SerialSettings{9600, 8, 1, 'N', "none", false, false},
        SerialSettings{19200, 8, 1, 'N', "none", false, false},
        SerialSettings{38400, 8, 1, 'N', "none", false, false},
        SerialSettings{57600, 8, 1, 'N', "none", false, false},
        SerialSettings{115200, 8, 1, 'N', "none", false, false}
    };
    gen_serial.session.probe_command = "";
    profiles_[gen_serial.profile_id] = std::move(gen_serial);

    DeviceProfile gen_tcp;
    gen_tcp.profile_id = "generic-raw-tcp";
    gen_tcp.name = "Generic Raw TCP Peripheral";
    gen_tcp.description = "Vendor-neutral raw port 9100 profile";
    gen_tcp.is_generic = true;
    gen_tcp.default_tcp_port = 9100;
    gen_tcp.session.probe_command = "";
    profiles_[gen_tcp.profile_id] = std::move(gen_tcp);

    DeviceProfile gen_usb;
    gen_usb.profile_id = "generic-usb-printer";
    gen_usb.name = "Generic USB Printer Class Peripheral";
    gen_usb.description = "Vendor-neutral USB Class 0x07/0x01 bidirectional printer profile";
    gen_usb.is_generic = true;
    gen_usb.identification.usb_classes.push_back(0x07u);
    gen_usb.session.probe_command = "";
    profiles_[gen_usb.profile_id] = std::move(gen_usb);
}

Result<DeviceProfile> ProfileStore::get(std::string_view profile_id) const {
    auto it = profiles_.find(profile_id);
    if (it == profiles_.end()) {
        return std::unexpected(Error::make(ErrorCode::NotFound, "Unknown device profile: " + std::string(profile_id), "profile", "get"));
    }
    return it->second;
}

std::vector<DeviceProfile> ProfileStore::list() const {
    std::vector<DeviceProfile> out;
    out.reserve(profiles_.size());
    for (const auto& [_, p] : profiles_) out.push_back(p);
    return out;
}

std::optional<DeviceProfile> ProfileStore::match_best(const DeviceIdentity& dev) const {
    std::optional<DeviceProfile> generic_fallback;
    for (const auto& [_, p] : profiles_) {
        if (!p.is_generic && p.matches(dev)) return p;
        if (p.is_generic && !generic_fallback) generic_fallback = p;
    }
    return generic_fallback;
}

} // namespace pl
