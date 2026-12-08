#include "pl/ble_provisioning.hpp"

#include <algorithm>
#include <cstring>

namespace pl::proto {
namespace {

/* Bounded Protobuf wire helpers (wire types: 0=varint, 2=length-delimited) */
void pb_write_varint(std::vector<uint8_t>& out, uint64_t v) {
    while (v >= 0x80u) {
        out.push_back(static_cast<uint8_t>((v & 0x7Fu) | 0x80u));
        v >>= 7;
    }
    out.push_back(static_cast<uint8_t>(v));
}

void pb_write_tag(std::vector<uint8_t>& out, uint32_t field_num, uint32_t wire_type) {
    pb_write_varint(out, (static_cast<uint64_t>(field_num) << 3) | (wire_type & 0x07u));
}

void pb_write_bytes(std::vector<uint8_t>& out, uint32_t field_num, std::string_view sv) {
    pb_write_tag(out, field_num, 2u);
    pb_write_varint(out, sv.size());
    out.insert(out.end(), sv.begin(), sv.end());
}

void pb_write_submsg(std::vector<uint8_t>& out, uint32_t field_num, const std::vector<uint8_t>& sub) {
    pb_write_tag(out, field_num, 2u);
    pb_write_varint(out, sub.size());
    out.insert(out.end(), sub.begin(), sub.end());
}

bool pb_read_varint(std::span<const uint8_t> in, size_t& pos, uint64_t& out) {
    out = 0;
    int shift = 0;
    while (pos < in.size() && shift < 64) {
        uint8_t b = in[pos++];
        out |= static_cast<uint64_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0u) return true;
        shift += 7;
    }
    return false;
}

bool pb_read_len_delim(std::span<const uint8_t> in, size_t& pos, std::span<const uint8_t>& out) {
    uint64_t len = 0;
    if (!pb_read_varint(in, pos, len)) return false;
    if (len > in.size() - pos) return false;
    out = in.subspan(pos, static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    return true;
}

bool pb_skip_field(std::span<const uint8_t> in, size_t& pos, uint32_t wire_type) {
    uint64_t dummy = 0;
    std::span<const uint8_t> s;
    switch (wire_type) {
        case 0: return pb_read_varint(in, pos, dummy);
        case 1: if (pos + 8 > in.size()) return false; pos += 8; return true;
        case 2: return pb_read_len_delim(in, pos, s);
        case 5: if (pos + 4 > in.size()) return false; pos += 4; return true;
        default: return false;
    }
}

} // namespace

JsonValue WifiScanRecord::to_json() const {
    JsonValue j = JsonValue::object();
    j["ssid"] = ssid;
    j["bssid"] = bssid;
    j["security_type"] = static_cast<int64_t>(security_type);
    j["rssi_dbm"] = static_cast<int64_t>(rssi_dbm);
    j["channel"] = static_cast<int64_t>(channel);
    return j;
}

JsonValue WifiProvResponse::to_json() const {
    JsonValue j = JsonValue::object();
    j["request_op_code"] = static_cast<int64_t>(request_op_code);
    j["status"] = static_cast<int64_t>(status);
    j["provisioned"] = provisioned;
    j["connected"] = wifi_connected;
    j["ssid"] = ssid;
    j["ip_address"] = ip_address;
    j["security_level"] = static_cast<int64_t>(security_level);
    j["unauthenticated_link_warning"] = unauthenticated_link_warning;
    JsonValue arr = JsonValue::array();
    for (const auto& s : scan_results) arr.push_back(s.to_json());
    j["scan_results"] = std::move(arr);
    return j;
}

BleProvAdvFlags parse_wifi_prov_adv_flags(uint8_t flags_byte) {
    BleProvAdvFlags f;
    f.provisioned = (flags_byte & 0x01u) != 0u;
    f.wifi_connected = (flags_byte & 0x02u) != 0u;
    f.protocol_version = 1u;
    return f;
}

Result<std::vector<uint8_t>> wifi_prov_encode_request(const WifiProvRequest& req) {
    if (req.ssid.size() > 64 || req.passphrase.size() > 128) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Wi-Fi SSID or passphrase exceeds bounds", "ble_prov", "encode"));
    }
    std::vector<uint8_t> out;
    /* field 1: op_code (varint) */
    pb_write_tag(out, 1, 0);
    pb_write_varint(out, static_cast<uint32_t>(req.op_code));

    if (req.op_code == WifiProvOpCode::SetConfig) {
        /* field 11: WifiConfig submessage { field 1: WifiInfo{field 1: ssid, field 4: auth}, field 2: passphrase, field 3: volatile } */
        std::vector<uint8_t> info;
        pb_write_bytes(info, 1, req.ssid);
        pb_write_tag(info, 4, 0);
        pb_write_varint(info, req.security_type);

        std::vector<uint8_t> cfg;
        pb_write_submsg(cfg, 1, info);
        if (!req.passphrase.empty()) pb_write_bytes(cfg, 2, req.passphrase);
        if (req.volatile_memory) { pb_write_tag(cfg, 3, 0); pb_write_varint(cfg, 1); }

        pb_write_submsg(out, 11, cfg);
    }
    return out;
}

Result<WifiProvRequest> wifi_prov_decode_request(std::span<const uint8_t> in) {
    if (in.size() > 512) return std::unexpected(Error::make(ErrorCode::ResourceLimit, "Oversized provisioning protobuf", "ble_prov", "decode"));
    WifiProvRequest req;
    size_t pos = 0;
    while (pos < in.size()) {
        uint64_t tag = 0;
        if (!pb_read_varint(in, pos, tag)) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated protobuf tag", "ble_prov", "decode"));
        uint32_t fnum = static_cast<uint32_t>(tag >> 3);
        uint32_t wtype = static_cast<uint32_t>(tag & 0x07u);
        if (fnum == 1 && wtype == 0) {
            uint64_t op = 0;
            if (!pb_read_varint(in, pos, op) || op > 4u) return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid OpCode", "ble_prov", "decode"));
            req.op_code = static_cast<WifiProvOpCode>(op);
        } else if (fnum == 11 && wtype == 2) {
            std::span<const uint8_t> cfg;
            if (!pb_read_len_delim(in, pos, cfg)) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated config submsg", "ble_prov", "decode"));
            size_t cpos = 0;
            while (cpos < cfg.size()) {
                uint64_t ctag = 0;
                if (!pb_read_varint(cfg, cpos, ctag)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad config tag", "ble_prov", "decode"));
                uint32_t cf = static_cast<uint32_t>(ctag >> 3), cw = static_cast<uint32_t>(ctag & 0x07u);
                if (cf == 1 && cw == 2) {
                    std::span<const uint8_t> info;
                    if (!pb_read_len_delim(cfg, cpos, info)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad info submsg", "ble_prov", "decode"));
                    size_t ipos = 0;
                    while (ipos < info.size()) {
                        uint64_t itag = 0;
                        if (!pb_read_varint(info, ipos, itag)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad info tag", "ble_prov", "decode"));
                        uint32_t inf = static_cast<uint32_t>(itag >> 3), inw = static_cast<uint32_t>(itag & 0x07u);
                        if (inf == 1 && inw == 2) {
                            std::span<const uint8_t> ss;
                            if (!pb_read_len_delim(info, ipos, ss)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad ssid", "ble_prov", "decode"));
                            req.ssid.assign(reinterpret_cast<const char*>(ss.data()), ss.size());
                        } else if (inf == 4 && inw == 0) {
                            uint64_t sec = 0;
                            if (!pb_read_varint(info, ipos, sec)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad auth", "ble_prov", "decode"));
                            req.security_type = static_cast<uint32_t>(sec);
                        } else if (!pb_skip_field(info, ipos, inw)) {
                            return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed info field", "ble_prov", "decode"));
                        }
                    }
                } else if (cf == 2 && cw == 2) {
                    std::span<const uint8_t> pw;
                    if (!pb_read_len_delim(cfg, cpos, pw)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad passphrase", "ble_prov", "decode"));
                    req.passphrase.assign(reinterpret_cast<const char*>(pw.data()), pw.size());
                } else if (cf == 3 && cw == 0) {
                    uint64_t vm = 0;
                    if (!pb_read_varint(cfg, cpos, vm)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad volatile", "ble_prov", "decode"));
                    req.volatile_memory = (vm != 0);
                } else if (!pb_skip_field(cfg, cpos, cw)) {
                    return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed config field", "ble_prov", "decode"));
                }
            }
        } else if (!pb_skip_field(in, pos, wtype)) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed protobuf wire field", "ble_prov", "decode"));
        }
    }
    return req;
}

Result<std::vector<uint8_t>> wifi_prov_encode_response(const WifiProvResponse& resp) {
    std::vector<uint8_t> out;
    pb_write_tag(out, 1, 0); pb_write_varint(out, static_cast<uint32_t>(resp.request_op_code));
    pb_write_tag(out, 2, 0); pb_write_varint(out, static_cast<uint32_t>(resp.status));
    /* field 10: DeviceStatus submsg */
    std::vector<uint8_t> dst;
    pb_write_tag(dst, 1, 0); pb_write_varint(dst, resp.wifi_connected ? 4u : (resp.provisioned ? 2u : 0u));
    if (!resp.ssid.empty()) pb_write_bytes(dst, 2, resp.ssid);
    if (!resp.ip_address.empty()) pb_write_bytes(dst, 3, resp.ip_address);
    pb_write_submsg(out, 10, dst);

    /* repeated field 12: scan records */
    for (const auto& sr : resp.scan_results) {
        std::vector<uint8_t> ssub;
        pb_write_bytes(ssub, 1, sr.ssid);
        pb_write_bytes(ssub, 2, sr.bssid);
        pb_write_tag(ssub, 3, 0); pb_write_varint(ssub, sr.security_type);
        pb_write_tag(ssub, 4, 0); pb_write_varint(ssub, static_cast<uint32_t>(sr.rssi_dbm + 128));
        pb_write_tag(ssub, 5, 0); pb_write_varint(ssub, sr.channel);
        pb_write_submsg(out, 12, ssub);
    }
    return out;
}

Result<WifiProvResponse> wifi_prov_decode_response(std::span<const uint8_t> in) {
    if (in.size() > 4096) return std::unexpected(Error::make(ErrorCode::ResourceLimit, "Oversized response protobuf", "ble_prov", "decode"));
    WifiProvResponse r;
    size_t pos = 0;
    while (pos < in.size()) {
        uint64_t tag = 0;
        if (!pb_read_varint(in, pos, tag)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad resp tag", "ble_prov", "decode"));
        uint32_t fnum = static_cast<uint32_t>(tag >> 3), wtype = static_cast<uint32_t>(tag & 0x07u);
        if (fnum == 1 && wtype == 0) {
            uint64_t v = 0; if (!pb_read_varint(in, pos, v) || v > 4u) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad op", "ble_prov", "decode"));
            r.request_op_code = static_cast<WifiProvOpCode>(v);
        } else if (fnum == 2 && wtype == 0) {
            uint64_t v = 0; if (!pb_read_varint(in, pos, v) || v > 3u) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad status", "ble_prov", "decode"));
            r.status = static_cast<WifiProvStatus>(v);
        } else if (fnum == 10 && wtype == 2) {
            std::span<const uint8_t> dst;
            if (!pb_read_len_delim(in, pos, dst)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad status submsg", "ble_prov", "decode"));
            size_t dp = 0;
            while (dp < dst.size()) {
                uint64_t dtag = 0;
                if (!pb_read_varint(dst, dp, dtag)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad dst tag", "ble_prov", "decode"));
                uint32_t df = static_cast<uint32_t>(dtag >> 3), dw = static_cast<uint32_t>(dtag & 0x07u);
                if (df == 1 && dw == 0) {
                    uint64_t st = 0; if (!pb_read_varint(dst, dp, st)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad state", "ble_prov", "decode"));
                    r.provisioned = (st >= 2u);
                    r.wifi_connected = (st == 4u);
                } else if (df == 2 && dw == 2) {
                    std::span<const uint8_t> s; if (!pb_read_len_delim(dst, dp, s)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad ssid", "ble_prov", "decode"));
                    r.ssid.assign(reinterpret_cast<const char*>(s.data()), s.size());
                } else if (df == 3 && dw == 2) {
                    std::span<const uint8_t> s; if (!pb_read_len_delim(dst, dp, s)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad ip", "ble_prov", "decode"));
                    r.ip_address.assign(reinterpret_cast<const char*>(s.data()), s.size());
                } else if (!pb_skip_field(dst, dp, dw)) {
                    return std::unexpected(Error::make(ErrorCode::Protocol, "Bad dst field", "ble_prov", "decode"));
                }
            }
        } else if (fnum == 12 && wtype == 2) {
            std::span<const uint8_t> sb;
            if (!pb_read_len_delim(in, pos, sb)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan submsg", "ble_prov", "decode"));
            WifiScanRecord rec;
            size_t sp = 0;
            while (sp < sb.size()) {
                uint64_t stag = 0;
                if (!pb_read_varint(sb, sp, stag)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan tag", "ble_prov", "decode"));
                uint32_t sf = static_cast<uint32_t>(stag >> 3), sw = static_cast<uint32_t>(stag & 0x07u);
                if (sf == 1 && sw == 2) { std::span<const uint8_t> s; if (!pb_read_len_delim(sb, sp, s)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan ssid", "ble_prov", "decode")); rec.ssid.assign(reinterpret_cast<const char*>(s.data()), s.size()); }
                else if (sf == 2 && sw == 2) { std::span<const uint8_t> s; if (!pb_read_len_delim(sb, sp, s)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan bssid", "ble_prov", "decode")); rec.bssid.assign(reinterpret_cast<const char*>(s.data()), s.size()); }
                else if (sf == 3 && sw == 0) { uint64_t v = 0; if (!pb_read_varint(sb, sp, v)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan sec", "ble_prov", "decode")); rec.security_type = static_cast<uint32_t>(v); }
                else if (sf == 4 && sw == 0) {
                    uint64_t v = 0;
                    if (!pb_read_varint(sb, sp, v)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan rssi", "ble_prov", "decode"));
                    /* Avoid signed int32 overflow when v == 0x80000000 */
                    int64_t raw_rssi = static_cast<int64_t>(v > 255u ? 255u : v) - 128;
                    rec.rssi_dbm = static_cast<int32_t>(std::clamp<int64_t>(raw_rssi, -128, 127));
                }
                else if (sf == 5 && sw == 0) { uint64_t v = 0; if (!pb_read_varint(sb, sp, v)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan ch", "ble_prov", "decode")); rec.channel = static_cast<uint32_t>(v); }
                else if (!pb_skip_field(sb, sp, sw)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad scan field", "ble_prov", "decode"));
            }
            if (r.scan_results.size() < 32) r.scan_results.push_back(std::move(rec));
        } else if (!pb_skip_field(in, pos, wtype)) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Bad resp field", "ble_prov", "decode"));
        }
    }
    return r;
}

std::vector<uint8_t> handle_wifi_prov_peripheral_write(ReferenceLabelPrinter& printer,
                                                       std::span<const uint8_t> req_proto,
                                                       std::vector<std::vector<uint8_t>>& out_data_notifs) {
    WifiProvResponse resp;
    auto dec = wifi_prov_decode_request(req_proto);
    if (!dec) {
        resp.status = WifiProvStatus::InvalidProto;
        return *wifi_prov_encode_response(resp);
    }
    resp.request_op_code = dec->op_code;
    resp.status = WifiProvStatus::Success;

    switch (dec->op_code) {
        case WifiProvOpCode::GetStatus: {
            auto ws = printer.wifi_state();
            resp.provisioned = ws.provisioned;
            resp.wifi_connected = ws.connected;
            resp.ssid = ws.ssid;
            resp.ip_address = ws.ip_address;
            break;
        }
        case WifiProvOpCode::StartScan: {
            WifiProvResponse scan_result;
            scan_result.request_op_code = WifiProvOpCode::StartScan;
            scan_result.status = WifiProvStatus::Success;
            scan_result.scan_results.push_back({"LabTestNet-5G", "02:50:4C:AA:00:01", 3, -44, 36});
            scan_result.scan_results.push_back({"IsolatedBench-2G", "02:50:4C:AA:00:02", 4, -58, 6});
            if (auto enc = wifi_prov_encode_response(scan_result); enc) {
                out_data_notifs.push_back(std::move(*enc));
            }
            resp.scan_results = scan_result.scan_results;
            break;
        }
        case WifiProvOpCode::StopScan:
            break;
        case WifiProvOpCode::SetConfig: {
            if (dec->ssid.empty() || contains_control_chars(dec->ssid)) {
                resp.status = WifiProvStatus::InvalidArgument;
            } else {
                printer.set_wifi_config(dec->ssid, dec->passphrase, dec->security_type);
                auto ws = printer.wifi_state();
                resp.provisioned = ws.provisioned;
                resp.wifi_connected = ws.connected;
                resp.ssid = ws.ssid;
                resp.ip_address = ws.ip_address;
                if (auto enc = wifi_prov_encode_response(resp); enc) {
                    out_data_notifs.push_back(std::move(*enc));
                }
            }
            break;
        }
        case WifiProvOpCode::ForgetConfig: {
            printer.forget_wifi_config();
            resp.provisioned = false;
            resp.wifi_connected = false;
            break;
        }
    }
    return *wifi_prov_encode_response(resp);
}

BleWifiProvisioningClient::BleWifiProvisioningClient(IGattAttribute& gatt) : gatt_(gatt) {}

Result<WifiProvResponse> BleWifiProvisioningClient::transact(const WifiProvRequest& req, Deadline deadline) {
    auto wire = wifi_prov_encode_request(req);
    if (!wire) return std::unexpected(wire.error());

    /* One whole protobuf message per GATT write */
    auto w = gatt_.write_char(kNordicWifiProvServiceUuid, kNordicWifiProvCtrlPtUuid,
                              std::span<const std::byte>(reinterpret_cast<const std::byte*>(wire->data()), wire->size()),
                              true, deadline);
    if (!w && w.error().code == ErrorCode::Security) {
        /* Section 3.5: stale bond recovery — replace bond and retry once! */
        auto rb = gatt_.replace_bond(deadline);
        if (!rb) return std::unexpected(rb.error());
        w = gatt_.write_char(kNordicWifiProvServiceUuid, kNordicWifiProvCtrlPtUuid,
                             std::span<const std::byte>(reinterpret_cast<const std::byte*>(wire->data()), wire->size()),
                             true, deadline);
    }
    if (!w) return std::unexpected(w.error());

    /* Poll GATT notifications until we receive the Control Point response matching req.op_code
     * (filtering out asynchronous Data Out notifications from prior operations). */
    for (int tries = 0; tries < 16 && !deadline.expired(); ++tries) {
        auto notif = gatt_.poll_notification(deadline);
        if (!notif) return std::unexpected(notif.error());
        if (notif->characteristic_uuid != kNordicWifiProvCtrlPtUuid) {
            continue;
        }
        auto resp = wifi_prov_decode_response(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(notif->payload.data()), notif->payload.size()));
        if (!resp) return std::unexpected(resp.error());
        if (resp->request_op_code != req.op_code) {
            continue;
        }
        /* Surface pairing security level explicitly (Section 7.4) */
        if (auto sec = gatt_.security_state(); sec) {
            resp->security_level = sec->security_level;
            resp->unauthenticated_link_warning = !sec->authenticated;
        }
        return resp;
    }
    return std::unexpected(Error::make(ErrorCode::Timeout, "Timed out awaiting matching Control Point response", "ble_prov", "transact"));
}

Result<WifiProvResponse> BleWifiProvisioningClient::get_status(Deadline deadline) {
    WifiProvRequest req{};
    req.op_code = WifiProvOpCode::GetStatus;
    return transact(req, deadline);
}

Result<WifiProvResponse> BleWifiProvisioningClient::scan_networks(Deadline deadline) {
    WifiProvRequest req{};
    req.op_code = WifiProvOpCode::StartScan;
    return transact(req, deadline);
}

Result<WifiProvResponse> BleWifiProvisioningClient::set_config(std::string_view ssid, std::string_view passphrase,
                                                               uint32_t security_type, Deadline deadline) {
    WifiProvRequest req;
    req.op_code = WifiProvOpCode::SetConfig;
    req.ssid = std::string(ssid);
    req.passphrase = std::string(passphrase);
    req.security_type = security_type;
    return transact(req, deadline);
}

Result<WifiProvResponse> BleWifiProvisioningClient::forget_config(Deadline deadline) {
    WifiProvRequest req{};
    req.op_code = WifiProvOpCode::ForgetConfig;
    return transact(req, deadline);
}

} // namespace pl::proto
