#include "pl/protocols.hpp"
#include "pl/win_compat.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_map>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <iphlpapi.h>
#else
  #include <arpa/inet.h>
  #include <cerrno>
  #include <fcntl.h>
  #include <netinet/in.h>
  #include <poll.h>
  #include <sys/socket.h>
  #include <unistd.h>
#endif

namespace pl::proto {

/* ================= 1. LPD / LPR (RFC 1179) ================= */
LpdServer::LpdServer(std::shared_ptr<ReferenceLabelPrinter> printer) : printer_(std::move(printer)) {}

Result<std::vector<uint8_t>> LpdServer::build_print_job(std::string_view queue_name,
                                                        std::string_view job_name,
                                                        std::span<const uint8_t> data) {
    if (queue_name.empty() || contains_control_chars(queue_name) || contains_control_chars(job_name)) {
        return std::unexpected(Error::make(ErrorCode::Security, "Control chars rejected in LPD header", "lpd", "build"));
    }
    std::vector<uint8_t> out;
    /* 0x02 <queue>\n */
    out.push_back(0x02);
    out.insert(out.end(), queue_name.begin(), queue_name.end());
    out.push_back('\n');

    /* Control file: Hlocalhost\nPuser\nJ<job>\n */
    std::string ctrl = "Hlocalhost\nPtestuser\nJ" + std::string(job_name) + "\n";
    std::string ctrl_hdr = "\x02" + std::to_string(ctrl.size()) + " cfA001localhost\n";
    out.insert(out.end(), ctrl_hdr.begin(), ctrl_hdr.end());
    out.insert(out.end(), ctrl.begin(), ctrl.end());
    out.push_back(0x00);

    /* Data file */
    std::string data_hdr = "\x03" + std::to_string(data.size()) + " dfA001localhost\n";
    out.insert(out.end(), data_hdr.begin(), data_hdr.end());
    out.insert(out.end(), data.begin(), data.end());
    out.push_back(0x00);
    return out;
}

Result<LpdJobResult> LpdServer::process_session(std::span<const uint8_t> wire, std::vector<uint8_t>& out_acks) {
    out_acks.clear();
    if (wire.size() < 3 || wire[0] != 0x02) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Expected RFC 1179 receive-job command 0x02", "lpd", "parse"));
    }
    size_t pos = 1;
    auto find_lf = [&](size_t from) -> size_t {
        for (size_t i = from; i < wire.size(); ++i) if (wire[i] == '\n') return i;
        return std::string::npos;
    };
    size_t nl = find_lf(pos);
    if (nl == std::string::npos) return std::unexpected(Error::make(ErrorCode::Protocol, "Unterminated LPD queue line", "lpd", "parse"));

    LpdJobResult res;
    res.queue_name.assign(reinterpret_cast<const char*>(wire.data() + pos), nl - pos);
    out_acks.push_back(0x00); /* Accept ANY queue name (Section 3.4) */
    pos = nl + 1;

    while (pos < wire.size()) {
        uint8_t sub = wire[pos++];
        size_t hdr_end = find_lf(pos);
        if (hdr_end == std::string::npos) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated LPD subcommand", "lpd", "parse"));
        std::string hdr(reinterpret_cast<const char*>(wire.data() + pos), hdr_end - pos);
        pos = hdr_end + 1;
        out_acks.push_back(0x00);

        auto sp = hdr.find(' ');
        if (sp == std::string::npos) return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid LPD subcommand header", "lpd", "parse"));
        size_t len = static_cast<size_t>(std::strtoull(hdr.substr(0, sp).c_str(), nullptr, 10));
        if (len > 4u * 1024u * 1024u || pos + len + 1 > wire.size()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated or oversized LPD file payload", "lpd", "parse"));
        }
        if (sub == 0x03) { /* Data file */
            if (printer_) {
                (void)printer_->feed_bytes("lpd", wire.subspan(pos, len));
            }
            res.bytes_accepted += len;
        }
        pos += len;
        if (wire[pos++] != 0x00) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Missing LPD NUL trailer", "lpd", "parse"));
        }
        out_acks.push_back(0x00);
    }
    return res;
}

/* ================= 2. FTP (RFC 959, '/' path separator) ================= */
FtpSession::FtpSession(std::shared_ptr<ReferenceLabelPrinter> printer,
                       std::string expected_user,
                       std::string expected_pass)
    : printer_(std::move(printer)),
      expected_user_(std::move(expected_user)),
      expected_pass_(std::move(expected_pass)) {}

std::string FtpSession::handle_command(std::string_view raw_line,
                                       std::span<const uint8_t> data_in,
                                       std::vector<uint8_t>* data_out) {
    while (!raw_line.empty() && (raw_line.back() == '\r' || raw_line.back() == '\n')) raw_line.remove_suffix(1);
    if (contains_control_chars(raw_line)) return "501 Invalid control characters\r\n";

    auto sp = raw_line.find(' ');
    std::string verb(sp == std::string_view::npos ? raw_line : raw_line.substr(0, sp));
    std::string arg(sp == std::string_view::npos ? std::string_view{} : raw_line.substr(sp + 1));
    std::transform(verb.begin(), verb.end(), verb.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });

    if (verb == "USER") { pending_user_ = arg; return "331 Password required\r\n"; }
    if (verb == "PASS") {
        if (pending_user_ == expected_user_ && arg == expected_pass_) {
            authed_ = true;
            return "230 User logged in\r\n";
        }
        return "530 Login incorrect\r\n";
    }
    if (verb == "QUIT") return "221 Goodbye\r\n";
    if (!authed_) return "530 Not logged in\r\n";

    if (verb == "TYPE") return "200 Type set to " + arg + "\r\n";
    if (verb == "PWD")  return "257 \"" + cwd_ + "\" is current directory\r\n";
    if (verb == "CWD") {
        if (arg.empty() || arg.find("..") != std::string::npos) return "550 Invalid path\r\n";
        cwd_ = (arg.front() == '/') ? arg : (cwd_.back() == '/' ? cwd_ + arg : cwd_ + "/" + arg);
        return "250 Directory changed to " + cwd_ + "\r\n";
    }
    if (verb == "PASV") return "227 Entering Passive Mode (192,0,2,10,195,80)\r\n";
    if (verb == "LIST") {
        if (data_out && printer_) {
            std::ostringstream oss;
            for (const auto& o : printer_->list_objects()) {
                oss << "-rw-r--r-- 1 device device " << o.data.size() << " " << o.name << "\r\n";
            }
            std::string listing = oss.str();
            data_out->assign(listing.begin(), listing.end());
        }
        return "226 Transfer complete\r\n";
    }
    if (verb == "STOR") {
        if (arg.empty() || arg.find("..") != std::string::npos) return "553 Invalid filename\r\n";
        std::string full = (arg.front() == '/') ? arg : (cwd_ == "/" ? arg : cwd_.substr(1) + "/" + arg);
        if (printer_ && printer_->put_object(full, data_in).has_value()) {
            return "226 Stored " + full + "\r\n";
        }
        return "550 Failed to store object\r\n";
    }
    if (verb == "RETR") {
        if (!printer_) return "550 Unavailable\r\n";
        if (arg.empty() || arg.find("..") != std::string::npos) return "501 Missing or invalid filename\r\n";
        std::string full = (arg.front() == '/') ? arg : (cwd_ == "/" ? arg : cwd_.substr(1) + "/" + arg);
        auto obj = printer_->get_object(full);
        if (!obj) return "550 File not found\r\n";
        if (data_out) *data_out = obj->data;
        return "226 Transfer complete\r\n";
    }
    if (verb == "DELE") {
        if (arg.empty() || arg.find("..") != std::string::npos) return "501 Missing or invalid filename\r\n";
        if (printer_ && printer_->delete_object(arg).has_value()) return "250 Deleted\r\n";
        return "550 Not found\r\n";
    }
    return "502 Command not implemented\r\n";
}

/* ================= 3. TFTP (RFC 1350) ================= */
Result<std::vector<uint8_t>> tftp_encode(const TftpPacket& pkt) {
    std::vector<uint8_t> out;
    uint16_t op = static_cast<uint16_t>(pkt.op);
    out.push_back(static_cast<uint8_t>(op >> 8));
    out.push_back(static_cast<uint8_t>(op & 0xFF));
    if (pkt.op == TftpOp::RRQ || pkt.op == TftpOp::WRQ) {
        if (pkt.filename.empty() || contains_control_chars(pkt.filename)) {
            return std::unexpected(Error::make(ErrorCode::Security, "Invalid TFTP filename", "tftp", "encode"));
        }
        out.insert(out.end(), pkt.filename.begin(), pkt.filename.end());
        out.push_back(0);
        out.insert(out.end(), pkt.mode.begin(), pkt.mode.end());
        out.push_back(0);
    } else if (pkt.op == TftpOp::DATA) {
        out.push_back(static_cast<uint8_t>(pkt.block_or_err >> 8));
        out.push_back(static_cast<uint8_t>(pkt.block_or_err & 0xFF));
        out.insert(out.end(), pkt.data.begin(), pkt.data.end());
    } else if (pkt.op == TftpOp::ACK) {
        out.push_back(static_cast<uint8_t>(pkt.block_or_err >> 8));
        out.push_back(static_cast<uint8_t>(pkt.block_or_err & 0xFF));
    } else {
        out.push_back(static_cast<uint8_t>(pkt.block_or_err >> 8));
        out.push_back(static_cast<uint8_t>(pkt.block_or_err & 0xFF));
        out.insert(out.end(), pkt.err_msg.begin(), pkt.err_msg.end());
        out.push_back(0);
    }
    return out;
}

Result<TftpPacket> tftp_decode(std::span<const uint8_t> raw) {
    if (raw.size() < 4 || raw.size() > 65536) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid TFTP packet size", "tftp", "decode"));
    }
    uint16_t op = static_cast<uint16_t>((raw[0] << 8) | raw[1]);
    if (op < 1 || op > 5) return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown TFTP opcode", "tftp", "decode"));
    TftpPacket p;
    p.op = static_cast<TftpOp>(op);
    if (p.op == TftpOp::RRQ || p.op == TftpOp::WRQ) {
        size_t z1 = 2;
        while (z1 < raw.size() && raw[z1] != 0) ++z1;
        if (z1 >= raw.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Unterminated TFTP filename", "tftp", "decode"));
        p.filename.assign(reinterpret_cast<const char*>(raw.data() + 2), z1 - 2);
        size_t z2 = z1 + 1;
        while (z2 < raw.size() && raw[z2] != 0) ++z2;
        if (z2 >= raw.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Unterminated TFTP mode", "tftp", "decode"));
        p.mode.assign(reinterpret_cast<const char*>(raw.data() + z1 + 1), z2 - (z1 + 1));
    } else if (p.op == TftpOp::DATA) {
        p.block_or_err = static_cast<uint16_t>((raw[2] << 8) | raw[3]);
        p.data.assign(raw.begin() + 4, raw.end());
    } else if (p.op == TftpOp::ACK) {
        p.block_or_err = static_cast<uint16_t>((raw[2] << 8) | raw[3]);
    } else {
        p.block_or_err = static_cast<uint16_t>((raw[2] << 8) | raw[3]);
        size_t end = 4;
        while (end < raw.size() && raw[end] != 0) ++end;
        p.err_msg.assign(reinterpret_cast<const char*>(raw.data() + 4), end - 4);
    }
    return p;
}

TftpServer::TftpServer(std::shared_ptr<ReferenceLabelPrinter> printer) : printer_(std::move(printer)) {}

Result<std::vector<uint8_t>> TftpServer::handle_packet(std::span<const uint8_t> req_pkt) {
    auto dec = tftp_decode(req_pkt);
    if (!dec) return std::unexpected(dec.error());
    TftpPacket rep;
    if (dec->op == TftpOp::WRQ) {
        active_write_file_ = dec->filename;
        active_write_buf_.clear();
        active_read_ = false;
        rep.op = TftpOp::ACK;
        rep.block_or_err = 0;
        return tftp_encode(rep);
    }
    if (dec->op == TftpOp::DATA) {
        constexpr size_t kMaxTftpWriteBytes = 2u * 1024u * 1024u;
        if (dec->data.size() > kMaxTftpWriteBytes || active_write_buf_.size() > kMaxTftpWriteBytes - dec->data.size()) {
            active_write_buf_.clear();
            active_write_file_.clear();
            rep.op = TftpOp::ERR;
            rep.block_or_err = 3; /* Disk full or allocation exceeded */
            rep.err_msg = "TFTP write size cap exceeded";
            return tftp_encode(rep);
        }
        active_write_buf_.insert(active_write_buf_.end(), dec->data.begin(), dec->data.end());
        if (dec->data.size() < 512 && printer_ && !active_write_file_.empty()) {
            (void)printer_->put_object(active_write_file_, active_write_buf_);
            active_write_file_.clear();
            active_write_buf_.clear();
        }
        rep.op = TftpOp::ACK;
        rep.block_or_err = dec->block_or_err;
        return tftp_encode(rep);
    }
    if (dec->op == TftpOp::RRQ) {
        if (!printer_) { rep.op = TftpOp::ERR; rep.block_or_err = 1; rep.err_msg = "Unavailable"; return tftp_encode(rep); }
        auto obj = printer_->get_object(dec->filename);
        if (!obj) { rep.op = TftpOp::ERR; rep.block_or_err = 1; rep.err_msg = "File not found"; return tftp_encode(rep); }
        active_read_buf_ = obj->data;
        active_read_ = true;
        rep.op = TftpOp::DATA;
        rep.block_or_err = 1;
        size_t n = std::min<size_t>(512, active_read_buf_.size());
        rep.data.assign(active_read_buf_.begin(), active_read_buf_.begin() + n);
        return tftp_encode(rep);
    }
    if (dec->op == TftpOp::ACK && active_read_) {
        size_t next_block = static_cast<size_t>(dec->block_or_err) + 1u;
        size_t offset = static_cast<size_t>(dec->block_or_err) * 512u;
        if (offset <= active_read_buf_.size()) {
            rep.op = TftpOp::DATA;
            rep.block_or_err = static_cast<uint16_t>(next_block);
            size_t n = std::min<size_t>(512u, active_read_buf_.size() - offset);
            rep.data.assign(active_read_buf_.begin() + static_cast<std::ptrdiff_t>(offset),
                            active_read_buf_.begin() + static_cast<std::ptrdiff_t>(offset + n));
            if (n < 512u) active_read_ = false;
            return tftp_encode(rep);
        }
        active_read_ = false;
    }
    rep.op = TftpOp::ACK;
    rep.block_or_err = dec->block_or_err;
    return tftp_encode(rep);
}

/* ================= 4. Telnet (RFC 854 / RFC 855) ================= */
std::vector<uint8_t> telnet_build_option(uint8_t cmd, uint8_t opt) {
    return {0xFFu, cmd, opt};
}

TelnetProcessed telnet_process_stream(std::span<const uint8_t> raw) {
    TelnetProcessed out;
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == 0xFFu && i + 1 < raw.size()) {
            uint8_t cmd = raw[++i];
            if (cmd == 0xFFu) {
                out.app_data.push_back(0xFFu); /* Escaped 0xFF */
            } else if ((cmd == 0xFBu || cmd == 0xFCu || cmd == 0xFDu || cmd == 0xFEu) && i + 1 < raw.size()) {
                uint8_t opt = raw[++i];
                out.negotiated_options.emplace_back(cmd, opt);
                /* Standard RFC 855 negotiation: accept SGA(3) and ECHO(1), refuse unknown options */
                if (cmd == 0xFBu /* WILL */) {
                    out.negotiation_reply.push_back(0xFFu);
                    out.negotiation_reply.push_back((opt == 1 || opt == 3) ? 0xFDu /* DO */ : 0xFEu /* DONT */);
                    out.negotiation_reply.push_back(opt);
                } else if (cmd == 0xFDu /* DO */) {
                    out.negotiation_reply.push_back(0xFFu);
                    out.negotiation_reply.push_back((opt == 3) ? 0xFBu /* WILL */ : 0xFCu /* WONT */);
                    out.negotiation_reply.push_back(opt);
                }
            } else if (cmd == 0xFAu /* SB */) {
                /* Skip subnegotiation until IAC SE (0xFF 0xF0) */
                while (i + 1 < raw.size()) {
                    ++i;
                    if (raw[i] == 0xFFu && i + 1 < raw.size() && raw[i + 1] == 0xF0u) { ++i; break; }
                }
            }
        } else {
            out.app_data.push_back(raw[i]);
        }
    }
    return out;
}

/* ================= 5. HTTP/1.1 Configuration Client & Server ================= */
std::string http_encode_request(const HttpRequest& req) {
    /* Reject CRLF/control/space injection in HTTP method and request-target path */
    auto has_bad_req_token = [](std::string_view s) {
        if (s.empty() || contains_control_chars(s)) return true;
        for (char c : s) {
            if (c == ' ' || c == '\t') return true;
        }
        return false;
    };
    if (has_bad_req_token(req.method) || has_bad_req_token(req.path)) {
        return {};
    }
    std::ostringstream oss;
    oss << req.method << " " << req.path << " HTTP/1.1\r\n";
    oss << "Host: device.test\r\n";
    for (const auto& [k, v] : req.headers) {
        if (!contains_control_chars(k) && !contains_control_chars(v)) {
            oss << k << ": " << v << "\r\n";
        }
    }
    if (!req.body.empty()) {
        oss << "Content-Length: " << req.body.size() << "\r\n";
    }
    oss << "\r\n" << req.body;
    return oss.str();
}

std::string http_encode_response(const ReferenceLabelPrinter::HttpReply& rep) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << rep.status_code << " " << (rep.status_code == 200 ? "OK" : "Not Found") << "\r\n";
    oss << "Content-Type: " << rep.content_type << "\r\n";
    if (rep.truncated) oss << "X-Buffer-Truncated: 1\r\n";
    if (rep.chunked) {
        oss << "Transfer-Encoding: chunked\r\n\r\n";
        size_t off = 0;
        while (off < rep.body.size()) {
            size_t n = std::min<size_t>(128, rep.body.size() - off);
            char hex[32];
            std::snprintf(hex, sizeof(hex), "%zx\r\n", n);
            oss << hex << rep.body.substr(off, n) << "\r\n";
            off += n;
        }
        oss << "0\r\n\r\n";
    } else {
        oss << "Content-Length: " << rep.body.size() << "\r\n\r\n" << rep.body;
    }
    return oss.str();
}

Result<HttpResponse> http_decode_response(std::string_view wire) {
    auto sep = wire.find("\r\n\r\n");
    if (sep == std::string_view::npos) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Incomplete HTTP response headers", "http", "decode"));
    }
    std::string_view hdr_block = wire.substr(0, sep);
    std::string_view body_block = wire.substr(sep + 4);

    HttpResponse resp;
    std::istringstream iss{std::string(hdr_block)};
    std::string status_line;
    if (!std::getline(iss, status_line)) return std::unexpected(Error::make(ErrorCode::Protocol, "Missing HTTP status line", "http", "decode"));
    {
        std::istringstream sl(status_line);
        std::string ver;
        sl >> ver >> resp.status_code;
        std::getline(sl, resp.reason);
        while (!resp.reason.empty() && (resp.reason.front() == ' ' || resp.reason.back() == '\r')) {
            if (resp.reason.front() == ' ') resp.reason.erase(resp.reason.begin());
            if (!resp.reason.empty() && resp.reason.back() == '\r') resp.reason.pop_back();
        }
    }

    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto col = line.find(':');
        if (col != std::string::npos) {
            std::string k = line.substr(0, col);
            std::string v = line.substr(col + 1);
            while (!v.empty() && v.front() == ' ') v.erase(v.begin());
            std::string kl = k;
            std::transform(kl.begin(), kl.end(), kl.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            resp.headers[kl] = v;
        }
    }

    if (auto it = resp.headers.find("x-buffer-truncated"); it != resp.headers.end() && it->second == "1") {
        resp.was_truncated = true;
    }

    if (auto it = resp.headers.find("transfer-encoding"); it != resp.headers.end() && it->second.find("chunked") != std::string::npos) {
        resp.was_chunked = true;
        constexpr size_t kMaxHttpBodyBytes = 4u * 1024u * 1024u;
        size_t pos = 0;
        bool saw_zero_terminator = false;
        while (pos < body_block.size()) {
            auto crlf = body_block.find("\r\n", pos);
            if (crlf == std::string_view::npos) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Unterminated HTTP chunk size line", "http", "decode"));
            }
            std::string_view sz_line = body_block.substr(pos, crlf - pos);
            /* Strip optional chunk extensions (;ext=val) per RFC 9112 */
            if (auto semi = sz_line.find(';'); semi != std::string_view::npos) sz_line = sz_line.substr(0, semi);
            while (!sz_line.empty() && (sz_line.front() == ' ' || sz_line.front() == '\t')) sz_line.remove_prefix(1);
            while (!sz_line.empty() && (sz_line.back() == ' ' || sz_line.back() == '\t')) sz_line.remove_suffix(1);
            if (sz_line.empty() || sz_line.size() > 16) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed HTTP chunk size", "http", "decode"));
            }
            /* Strict hex parsing + subtraction bounds check preventing 64-bit wrap/OOM infinite loop */
            uint64_t chunk_u64 = 0;
            auto [ptr, ec] = std::from_chars(sz_line.data(), sz_line.data() + sz_line.size(), chunk_u64, 16);
            if (ec != std::errc{} || ptr != sz_line.data() + sz_line.size()) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Non-hex or overflowing HTTP chunk size", "http", "decode"));
            }
            pos = crlf + 2;
            if (chunk_u64 == 0) {
                saw_zero_terminator = true;
                break;
            }
            if (chunk_u64 > kMaxHttpBodyBytes || chunk_u64 > (body_block.size() - pos)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated or oversized HTTP chunk", "http", "decode"));
            }
            size_t chunk_sz = static_cast<size_t>(chunk_u64);
            if (body_block.size() - pos - chunk_sz < 2 || body_block.substr(pos + chunk_sz, 2) != "\r\n") {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Missing CRLF after HTTP chunk data", "http", "decode"));
            }
            if (resp.body.size() > kMaxHttpBodyBytes - chunk_sz) {
                return std::unexpected(Error::make(ErrorCode::ResourceLimit, "HTTP chunked body exceeds 4 MiB cap", "http", "decode"));
            }
            resp.body.append(body_block.substr(pos, chunk_sz));
            pos += chunk_sz + 2;
        }
        if (!saw_zero_terminator) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Missing terminal 0-length HTTP chunk", "http", "decode"));
        }
    } else {
        resp.body = std::string(body_block);
    }
    return resp;
}

Result<HttpResponse> http_transact_reference(ReferenceLabelPrinter& printer, const HttpRequest& req, bool auto_retry_chunked) {
    bool want_chunked = req.headers.contains("X-Chunked") || req.headers.contains("TE");
    auto raw_rep = printer.handle_http(req.method, req.path, req.body, want_chunked);
    auto dec = http_decode_response(http_encode_response(raw_rep));
    if (!dec) return dec;
    /* Section 3.4: if embedded server truncated fixed buffer, automatically retry requesting chunked transfer */
    if (dec->was_truncated && !want_chunked && auto_retry_chunked) {
        auto raw_chunked = printer.handle_http(req.method, req.path, req.body, true);
        return http_decode_response(http_encode_response(raw_chunked));
    }
    return dec;
}

/* ================= 6. SNMP v1 / v2c ASN.1 BER Codec ================= */
namespace {

void ber_push_len(std::vector<uint8_t>& out, size_t len) {
    if (len < 0x80u) {
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFFu) {
        out.push_back(0x81u);
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFFFFu) {
        out.push_back(0x82u);
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(len & 0xFFu));
    } else if (len <= 0xFFFFFFu) {
        out.push_back(0x83u);
        out.push_back(static_cast<uint8_t>((len >> 16) & 0xFFu));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(len & 0xFFu));
    } else {
        out.push_back(0x84u);
        out.push_back(static_cast<uint8_t>((len >> 24) & 0xFFu));
        out.push_back(static_cast<uint8_t>((len >> 16) & 0xFFu));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(len & 0xFFu));
    }
}

void ber_wrap_tlv(uint8_t tag, const std::vector<uint8_t>& val, std::vector<uint8_t>& out) {
    out.push_back(tag);
    ber_push_len(out, val.size());
    out.insert(out.end(), val.begin(), val.end());
}

void ber_encode_int(int32_t v, std::vector<uint8_t>& out) {
    std::vector<uint8_t> bytes;
    if (v == 0) {
        bytes.push_back(0);
    } else {
        uint32_t u = static_cast<uint32_t>(v);
        int n = 4;
        while (n > 1) {
            uint8_t hi = static_cast<uint8_t>((u >> ((n - 1) * 8)) & 0xFFu);
            uint8_t nxt = static_cast<uint8_t>((u >> ((n - 2) * 8)) & 0xFFu);
            if ((hi == 0x00u && (nxt & 0x80u) == 0u) || (hi == 0xFFu && (nxt & 0x80u) != 0u)) --n;
            else break;
        }
        for (int i = n - 1; i >= 0; --i) bytes.push_back(static_cast<uint8_t>((u >> (i * 8)) & 0xFFu));
    }
    ber_wrap_tlv(0x02u, bytes, out);
}

Result<std::vector<uint8_t>> ber_encode_oid_val(std::string_view oid_str) {
    std::vector<uint32_t> arcs;
    std::istringstream iss{std::string(oid_str)};
    std::string tok;
    while (std::getline(iss, tok, '.')) {
        if (tok.empty()) continue;
        char* endp = nullptr;
        unsigned long v = std::strtoul(tok.c_str(), &endp, 10);
        if (!endp || *endp != '\0') return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid OID arc", "snmp", "encode_oid"));
        arcs.push_back(static_cast<uint32_t>(v));
    }
    if (arcs.size() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40)) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "OID must have >=2 valid root arcs", "snmp", "encode_oid"));
    }
    if (arcs[0] == 2 && arcs[1] > (UINT32_MAX - 80u)) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "OID second arc overflow", "snmp", "encode_oid"));
    }
    std::vector<uint8_t> out;
    auto push_subid = [&](uint32_t v) {
        uint8_t tmp[5];
        int k = 0;
        tmp[k++] = static_cast<uint8_t>(v & 0x7Fu);
        v >>= 7;
        while (v > 0 && k < 5) {
            tmp[k++] = static_cast<uint8_t>((v & 0x7Fu) | 0x80u);
            v >>= 7;
        }
        for (int j = k - 1; j >= 0; --j) out.push_back(tmp[j]);
    };
    push_subid(arcs[0] * 40u + arcs[1]);
    for (size_t i = 2; i < arcs.size(); ++i) {
        push_subid(arcs[i]);
    }
    return out;
}

bool ber_read_tlv(std::span<const uint8_t> in, size_t& pos, uint8_t& tag, std::span<const uint8_t>& val) {
    if (pos + 2 > in.size()) return false;
    tag = in[pos++];
    uint8_t l0 = in[pos++];
    size_t len = 0;
    if ((l0 & 0x80u) == 0u) {
        len = l0;
    } else {
        size_t nbytes = l0 & 0x7Fu;
        if (nbytes == 0 || nbytes > 3 || pos + nbytes > in.size()) return false;
        for (size_t i = 0; i < nbytes; ++i) len = (len << 8) | in[pos++];
    }
    if (len > in.size() - pos) return false;
    val = in.subspan(pos, len);
    pos += len;
    return true;
}

bool ber_decode_int(std::span<const uint8_t> val, int32_t& out) {
    if (val.empty() || val.size() > 4) return false;
    int32_t r = (val[0] & 0x80u) ? -1 : 0;
    for (uint8_t b : val) r = static_cast<int32_t>((static_cast<uint32_t>(r) << 8) | b);
    out = r;
    return true;
}

Result<std::string> ber_decode_oid(std::span<const uint8_t> val) {
    if (val.empty() || val.size() > 128) return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid BER OID", "snmp", "decode"));
    std::ostringstream oss;
    /* ITU-T X.690: Decode first base-128 VLQ subidentifier; root arc 2 absorbs values >= 80 */
    size_t i = 0;
    uint64_t first_subid = 0;
    bool first_done = false;
    for (; i < val.size(); ++i) {
        if (first_subid > (UINT32_MAX >> 7)) return std::unexpected(Error::make(ErrorCode::Protocol, "OID first subid overflow", "snmp", "decode"));
        first_subid = (first_subid << 7) | (val[i] & 0x7Fu);
        if ((val[i] & 0x80u) == 0u) {
            first_done = true;
            ++i;
            break;
        }
    }
    if (!first_done) return std::unexpected(Error::make(ErrorCode::Protocol, "Unterminated first OID subid", "snmp", "decode"));
    uint32_t a0 = (first_subid >= 80u) ? 2u : static_cast<uint32_t>(first_subid / 40u);
    uint32_t a1 = (first_subid >= 80u) ? static_cast<uint32_t>(first_subid - 80u) : static_cast<uint32_t>(first_subid % 40u);
    oss << a0 << "." << a1;
    uint64_t acc = 0;
    int arcs = 2;
    for (; i < val.size(); ++i) {
        if (acc > (UINT32_MAX >> 7)) return std::unexpected(Error::make(ErrorCode::Protocol, "OID subid overflow", "snmp", "decode"));
        acc = (acc << 7) | (val[i] & 0x7Fu);
        if ((val[i] & 0x80u) == 0u) {
            oss << "." << acc;
            acc = 0;
            if (++arcs > 64) return std::unexpected(Error::make(ErrorCode::ResourceLimit, "OID too many arcs", "snmp", "decode"));
        }
    }
    if (val.size() > 1 && (val.back() & 0x80u) != 0u) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated BER OID subid", "snmp", "decode"));
    }
    return oss.str();
}

} // namespace

Result<std::vector<uint8_t>> snmp_encode(const SnmpMessage& msg) {
    std::vector<uint8_t> vblist_body;
    for (const auto& vb : msg.varbinds) {
        std::vector<uint8_t> vb_body;
        auto oid_v = ber_encode_oid_val(vb.oid);
        if (!oid_v) return std::unexpected(oid_v.error());
        ber_wrap_tlv(0x06u, *oid_v, vb_body);
        if (vb.value_tag == 0x05u) {
            ber_wrap_tlv(0x05u, {}, vb_body);
        } else if (vb.value_tag == 0x02u) {
            ber_encode_int(static_cast<int32_t>(std::strtol(vb.value.c_str(), nullptr, 10)), vb_body);
        } else if (vb.value_tag == 0x06u) {
            auto ov = ber_encode_oid_val(vb.value);
            if (!ov) return std::unexpected(ov.error());
            ber_wrap_tlv(0x06u, *ov, vb_body);
        } else {
            std::vector<uint8_t> oct(vb.value.begin(), vb.value.end());
            ber_wrap_tlv(0x04u, oct, vb_body);
        }
        ber_wrap_tlv(0x30u, vb_body, vblist_body);
    }

    std::vector<uint8_t> pdu_body;
    ber_encode_int(msg.request_id, pdu_body);
    ber_encode_int(msg.error_status, pdu_body);
    ber_encode_int(msg.error_index, pdu_body);
    ber_wrap_tlv(0x30u, vblist_body, pdu_body);

    std::vector<uint8_t> msg_body;
    ber_encode_int(static_cast<int32_t>(msg.version), msg_body);
    std::vector<uint8_t> comm(msg.community.begin(), msg.community.end());
    ber_wrap_tlv(0x04u, comm, msg_body);
    ber_wrap_tlv(static_cast<uint8_t>(msg.pdu_type), pdu_body, msg_body);

    std::vector<uint8_t> packet;
    ber_wrap_tlv(0x30u, msg_body, packet);
    return packet;
}

Result<SnmpMessage> snmp_decode(std::span<const uint8_t> ber) {
    if (ber.size() > 65535u) return std::unexpected(Error::make(ErrorCode::ResourceLimit, "Oversized SNMP packet", "snmp", "decode"));
    size_t pos = 0;
    uint8_t tag = 0;
    std::span<const uint8_t> seq;
    if (!ber_read_tlv(ber, pos, tag, seq) || tag != 0x30u) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Expected SNMP top SEQUENCE", "snmp", "decode"));
    }

    SnmpMessage msg;
    size_t mpos = 0;
    std::span<const uint8_t> v_span, c_span, pdu_span;
    int32_t ver_i = 0;
    if (!ber_read_tlv(seq, mpos, tag, v_span) || tag != 0x02u || !ber_decode_int(v_span, ver_i) || (ver_i != 0 && ver_i != 1)) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid SNMP version", "snmp", "decode"));
    }
    msg.version = static_cast<SnmpVersion>(ver_i);

    if (!ber_read_tlv(seq, mpos, tag, c_span) || tag != 0x04u) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid SNMP community", "snmp", "decode"));
    }
    msg.community.assign(reinterpret_cast<const char*>(c_span.data()), c_span.size());

    if (!ber_read_tlv(seq, mpos, tag, pdu_span) || (tag != 0xA0u && tag != 0xA1u && tag != 0xA2u && tag != 0xA3u)) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Unsupported SNMP PDU tag", "snmp", "decode"));
    }
    msg.pdu_type = static_cast<SnmpPduType>(tag);

    size_t ppos = 0;
    std::span<const uint8_t> req_s, err_s, idx_s, vbl_s;
    if (!ber_read_tlv(pdu_span, ppos, tag, req_s) || tag != 0x02u || !ber_decode_int(req_s, msg.request_id)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad req_id", "snmp", "decode"));
    if (!ber_read_tlv(pdu_span, ppos, tag, err_s) || tag != 0x02u || !ber_decode_int(err_s, msg.error_status)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad err_status", "snmp", "decode"));
    if (!ber_read_tlv(pdu_span, ppos, tag, idx_s) || tag != 0x02u || !ber_decode_int(idx_s, msg.error_index)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad err_index", "snmp", "decode"));
    if (!ber_read_tlv(pdu_span, ppos, tag, vbl_s) || tag != 0x30u) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad varbind list", "snmp", "decode"));

    size_t vpos = 0;
    while (vpos < vbl_s.size() && msg.varbinds.size() < 64) {
        std::span<const uint8_t> vb_s, oid_s, val_s;
        if (!ber_read_tlv(vbl_s, vpos, tag, vb_s) || tag != 0x30u) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad varbind seq", "snmp", "decode"));
        size_t bpos = 0;
        if (!ber_read_tlv(vb_s, bpos, tag, oid_s) || tag != 0x06u) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad varbind OID", "snmp", "decode"));
        auto oid_str = ber_decode_oid(oid_s);
        if (!oid_str) return std::unexpected(oid_str.error());
        uint8_t vtag = 0;
        if (!ber_read_tlv(vb_s, bpos, vtag, val_s)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad varbind value", "snmp", "decode"));
        SnmpVarBind vb;
        vb.oid = *oid_str;
        vb.value_tag = vtag;
        if (vtag == 0x02u) {
            int32_t iv = 0;
            if (!ber_decode_int(val_s, iv)) return std::unexpected(Error::make(ErrorCode::Protocol, "Bad int varbind", "snmp", "decode"));
            vb.value = std::to_string(iv);
        } else if (vtag == 0x06u) {
            auto ov = ber_decode_oid(val_s);
            if (!ov) return std::unexpected(ov.error());
            vb.value = *ov;
        } else if (vtag == 0x04u) {
            vb.value.assign(reinterpret_cast<const char*>(val_s.data()), val_s.size());
        }
        msg.varbinds.push_back(std::move(vb));
    }
    return msg;
}

Result<std::vector<uint8_t>> snmp_agent_handle(ReferenceLabelPrinter& printer,
                                               std::span<const uint8_t> req_ber,
                                               std::string_view configured_write_community) {
    auto req = snmp_decode(req_ber);
    if (!req) return std::unexpected(req.error());

    SnmpMessage resp;
    resp.version = req->version;
    resp.community = req->community;
    resp.pdu_type = SnmpPduType::GetResponse;
    resp.request_id = req->request_id;

    for (size_t i = 0; i < req->varbinds.size(); ++i) {
        const auto& vb = req->varbinds[i];
        SnmpVarBind out_vb;
        out_vb.oid = vb.oid;
        if (req->pdu_type == SnmpPduType::GetRequest) {
            auto v = printer.snmp_get(vb.oid);
            if (!v) { resp.error_status = 2; resp.error_index = static_cast<int32_t>(i + 1); out_vb.value_tag = 0x05; }
            else {
                out_vb.value = *v;
                out_vb.value_tag = (vb.oid == "1.3.6.1.2.1.1.2.0") ? 0x06u : 0x04u;
            }
        } else if (req->pdu_type == SnmpPduType::GetNextRequest) {
            auto nxt = printer.snmp_get_next(vb.oid);
            if (!nxt) { resp.error_status = 2; resp.error_index = static_cast<int32_t>(i + 1); out_vb.value_tag = 0x05; }
            else {
                out_vb.oid = nxt->first;
                out_vb.value = nxt->second;
                out_vb.value_tag = (nxt->first == "1.3.6.1.2.1.1.2.0") ? 0x06u : 0x04u;
            }
        } else if (req->pdu_type == SnmpPduType::SetRequest) {
            if (configured_write_community.empty() || req->community != configured_write_community) {
                resp.error_status = 4; /* readOnly / unauthorized write community */
                resp.error_index = static_cast<int32_t>(i + 1);
            } else {
                auto sr = printer.snmp_set(vb.oid, vb.value);
                if (!sr) { resp.error_status = 4; resp.error_index = static_cast<int32_t>(i + 1); }
            }
            out_vb.value_tag = vb.value_tag;
            out_vb.value = vb.value;
        }
        resp.varbinds.push_back(std::move(out_vb));
    }
    return snmp_encode(resp);
}

/* ================= 7. Network Discovery ================= */
std::vector<NeighborEntry> read_os_neighbor_cache() {
    std::vector<NeighborEntry> out;
#if defined(_WIN32)
    /*
     * Passive read-only Windows neighbor cache (zero packets sent).
     * Dynamically resolves Vista/Win7+ GetIpNetTable2/FreeMibTable from iphlpapi.dll,
     * falling back cleanly to Windows 2000/XP GetIpNetTable when absent.
     */
    HMODULE h_iphlp = LoadLibraryW(L"iphlpapi.dll");
    bool used_v2 = false;
    if (h_iphlp) {
        using GetIpNetTable2Fn = DWORD(NETIOAPI_API_*)(ADDRESS_FAMILY, PMIB_IPNET_TABLE2*);
        using FreeMibTableFn   = VOID(NETIOAPI_API_*)(PVOID);
        auto pGet2 = reinterpret_cast<GetIpNetTable2Fn>(GetProcAddress(h_iphlp, "GetIpNetTable2"));
        auto pFree = reinterpret_cast<FreeMibTableFn>(GetProcAddress(h_iphlp, "FreeMibTable"));
        if (pGet2 && pFree) {
            PMIB_IPNET_TABLE2 tbl = nullptr;
            if (pGet2(AF_INET, &tbl) == NO_ERROR && tbl) {
                for (ULONG i = 0; i < tbl->NumEntries && out.size() < 256; ++i) {
                    const auto& row = tbl->Table[i];
                    if (row.PhysicalAddressLength == 6 && row.State >= NlnsReachable) {
                        std::string ip_str = win_compat::format_ipv4(row.Address.Ipv4.sin_addr.s_addr);
                        char macbuf[24] = {};
                        std::snprintf(macbuf, sizeof(macbuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                                      row.PhysicalAddress[0], row.PhysicalAddress[1], row.PhysicalAddress[2],
                                      row.PhysicalAddress[3], row.PhysicalAddress[4], row.PhysicalAddress[5]);
                        out.push_back({std::move(ip_str), macbuf, std::to_string(row.InterfaceIndex)});
                    }
                }
                pFree(tbl);
                used_v2 = true;
            }
        }
        FreeLibrary(h_iphlp);
    }
    if (!used_v2) {
        ULONG sz = 0;
        if (GetIpNetTable(nullptr, &sz, FALSE) == ERROR_INSUFFICIENT_BUFFER && sz > 0 && sz <= (4u * 1024u * 1024u)) {
            std::vector<uint8_t> buf(sz);
            auto* tbl = reinterpret_cast<PMIB_IPNETTABLE>(buf.data());
            if (GetIpNetTable(tbl, &sz, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < tbl->dwNumEntries && out.size() < 256; ++i) {
                    const auto& row = tbl->table[i];
                    if (row.dwPhysAddrLen == 6 && (row.dwType == MIB_IPNET_TYPE_DYNAMIC || row.dwType == MIB_IPNET_TYPE_STATIC)) {
                        std::string ip_str = win_compat::format_ipv4(row.dwAddr);
                        char macbuf[24] = {};
                        std::snprintf(macbuf, sizeof(macbuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                                      row.bPhysAddr[0], row.bPhysAddr[1], row.bPhysAddr[2],
                                      row.bPhysAddr[3], row.bPhysAddr[4], row.bPhysAddr[5]);
                        out.push_back({std::move(ip_str), macbuf, std::to_string(row.dwIndex)});
                    }
                }
            }
        }
    }
#else
    std::ifstream f("/proc/net/arp");
    std::string line;
    std::getline(f, line); /* skip header */
    while (std::getline(f, line) && out.size() < 256) {
        std::istringstream iss(line);
        std::string ip, hwtype, flags, mac, mask, dev;
        if (iss >> ip >> hwtype >> flags >> mac >> mask >> dev) {
            if (mac != "00:00:00:00:00:00") out.push_back({ip, mac, dev});
        }
    }
#endif
    return out;
}

namespace {

bool is_allowed_private_or_test_ipv4(uint32_t ip_h) noexcept {
    if ((ip_h & 0xFF000000u) == 0x7F000000u) return true; /* 127.0.0.0/8 loopback */
    if ((ip_h & 0xFFFFFF00u) == 0xC0000200u) return true; /* 192.0.2.0/24 RFC 5737 TEST-NET-1 */
    if ((ip_h & 0xFFFFFF00u) == 0xC6336400u) return true; /* 198.51.100.0/24 RFC 5737 TEST-NET-2 */
    if ((ip_h & 0xFFFFFF00u) == 0xCB007100u) return true; /* 203.0.113.0/24 RFC 5737 TEST-NET-3 */
    if ((ip_h & 0xFF000000u) == 0x0A000000u) return true; /* 10.0.0.0/8 RFC 1918 */
    if ((ip_h & 0xFFF00000u) == 0xAC100000u) return true; /* 172.16.0.0/12 RFC 1918 */
    if ((ip_h & 0xFFFF0000u) == 0xC0A80000u) return true; /* 192.168.0.0/16 RFC 1918 */
    return false;
}

uint32_t ipv4_net_to_host(uint32_t net_be) noexcept {
    uint8_t b[4] = {};
    std::memcpy(b, &net_be, 4);
    return (static_cast<uint32_t>(b[0]) << 24) |
           (static_cast<uint32_t>(b[1]) << 16) |
           (static_cast<uint32_t>(b[2]) << 8)  |
           static_cast<uint32_t>(b[3]);
}

uint32_t ipv4_host_to_net(uint32_t ip_h) noexcept {
    uint8_t b[4] = {
        static_cast<uint8_t>((ip_h >> 24) & 0xFFu),
        static_cast<uint8_t>((ip_h >> 16) & 0xFFu),
        static_cast<uint8_t>((ip_h >> 8)  & 0xFFu),
        static_cast<uint8_t>(ip_h & 0xFFu)
    };
    uint32_t net_be = 0;
    std::memcpy(&net_be, b, 4);
    return net_be;
}

bool parse_bounded_probe_cidr(std::string_view cidr,
                              uint32_t max_hosts,
                              std::vector<uint32_t>& out_targets_net,
                              std::string& out_err) {
    out_targets_net.clear();
    auto slash = cidr.find('/');
    if (slash == std::string_view::npos || cidr.find('/', slash + 1) != std::string_view::npos) {
        out_err = "Active probe requires explicit caller-named IPv4 CIDR subnet (e.g. 127.0.0.1/32 or 192.0.2.0/24)";
        return false;
    }
    std::string_view ip_part = cidr.substr(0, slash);
    std::string_view prefix_part = cidr.substr(slash + 1);
    uint32_t ip_be = 0;
    if (!win_compat::parse_ipv4(ip_part, &ip_be)) {
        out_err = "Active probe CIDR contains invalid IPv4 address";
        return false;
    }
    uint32_t prefix = 0;
    auto [ptr, ec] = std::from_chars(prefix_part.data(), prefix_part.data() + prefix_part.size(), prefix);
    if (ec != std::errc{} || ptr != prefix_part.data() + prefix_part.size() || prefix < 24u || prefix > 32u) {
        out_err = "Active probe CIDR prefix must be /24../32 (<= 254 hosts)";
        return false;
    }
    uint32_t ip_h = ipv4_net_to_host(ip_be);
    uint32_t mask = (prefix == 32u) ? 0xFFFFFFFFu : (~0u << (32u - prefix));
    uint32_t net_h = ip_h & mask;
    uint32_t bcast_h = ip_h | ~mask;
    if (!is_allowed_private_or_test_ipv4(net_h) || !is_allowed_private_or_test_ipv4(bcast_h)) {
        out_err = "Active probe refuses public routable CIDRs; confined strictly to loopback, RFC 5737, or RFC 1918 subnets";
        return false;
    }

    if (prefix == 32u) {
        out_targets_net.push_back(ipv4_host_to_net(ip_h));
    } else if (prefix == 31u) {
        out_targets_net.push_back(ipv4_host_to_net(net_h));
        if (max_hosts > 1u) out_targets_net.push_back(ipv4_host_to_net(bcast_h));
    } else {
        for (uint32_t h = net_h + 1u; h < bcast_h && out_targets_net.size() < max_hosts; ++h) {
            out_targets_net.push_back(ipv4_host_to_net(h));
        }
    }
    return !out_targets_net.empty();
}

std::vector<uint32_t> probe_ipv4_tcp_batch(const std::vector<uint32_t>& targets_net,
                                           uint16_t port,
                                           uint32_t timeout_ms) {
    std::vector<uint32_t> reachable;
    if (targets_net.empty() || port == 0u) return reachable;

#if defined(_WIN32)
    WSADATA wsa{};
    const bool wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    if (!wsa_ok) return reachable;
    struct WsaGuard { ~WsaGuard() { WSACleanup(); } } wsa_guard;
    using ProbeSock = SOCKET;
    constexpr ProbeSock kBadSock = INVALID_SOCKET;
    auto close_probe = [](ProbeSock s) { if (s != INVALID_SOCKET) closesocket(s); };
#else
    using ProbeSock = int;
    constexpr ProbeSock kBadSock = -1;
    auto close_probe = [](ProbeSock s) { if (s >= 0) ::close(s); };
#endif

    constexpr size_t kBatchSize = 32u;
    const uint32_t clamped_ms = std::clamp<uint32_t>(timeout_ms, 1u, 2000u);

    for (size_t offset = 0; offset < targets_net.size(); offset += kBatchSize) {
        const size_t count = std::min(kBatchSize, targets_net.size() - offset);
        struct Pending {
            ProbeSock sock{kBadSock};
            uint32_t ip_net{0};
        };
        std::vector<Pending> pending;
        pending.reserve(count);

        for (size_t i = 0; i < count; ++i) {
            uint32_t ip_net = targets_net[offset + i];
            ProbeSock s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == kBadSock) continue;
#if defined(_WIN32)
            u_long nb = 1;
            if (ioctlsocket(s, FIONBIO, &nb) != 0) { close_probe(s); continue; }
#else
            int fl = ::fcntl(s, F_GETFL, 0);
            if (fl < 0 || ::fcntl(s, F_SETFL, fl | O_NONBLOCK) != 0) { close_probe(s); continue; }
#endif
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(port);
            std::memcpy(&sa.sin_addr, &ip_net, 4);

            int rc = ::connect(s, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
            if (rc == 0) {
                reachable.push_back(ip_net);
                close_probe(s);
                continue;
            }
#if defined(_WIN32)
            int err = WSAGetLastError();
            bool in_progress = (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
            int err = errno;
            bool in_progress = (err == EINPROGRESS || err == EWOULDBLOCK || err == EAGAIN);
#endif
            if (in_progress) {
                pending.push_back({s, ip_net});
            } else {
                close_probe(s);
            }
        }

        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(clamped_ms);
        while (!pending.empty()) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            int wait_ms = static_cast<int>(std::max<int64_t>(1, rem_ms));

#if defined(_WIN32)
            fd_set wfds{};
            fd_set efds{};
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            for (const auto& p : pending) {
                FD_SET(p.sock, &wfds);
                FD_SET(p.sock, &efds);
            }
            struct timeval tv{};
            tv.tv_sec = wait_ms / 1000;
            tv.tv_usec = (wait_ms % 1000) * 1000;
            int pr = ::select(0, nullptr, &wfds, &efds, &tv);
            if (pr <= 0) break;

            std::vector<Pending> still_pending;
            still_pending.reserve(pending.size());
            for (const auto& p : pending) {
                if (FD_ISSET(p.sock, &wfds) || FD_ISSET(p.sock, &efds)) {
                    int so_err = 0;
                    int slen = static_cast<int>(sizeof(so_err));
                    if (FD_ISSET(p.sock, &wfds) &&
                        ::getsockopt(p.sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen) == 0 &&
                        so_err == 0) {
                        reachable.push_back(p.ip_net);
                    }
                    close_probe(p.sock);
                } else {
                    still_pending.push_back(p);
                }
            }
            pending = std::move(still_pending);
#else
            std::vector<struct pollfd> pfds(pending.size());
            for (size_t i = 0; i < pending.size(); ++i) {
                pfds[i].fd = pending[i].sock;
                pfds[i].events = POLLOUT;
                pfds[i].revents = 0;
            }
            int pr = ::poll(pfds.data(), pfds.size(), wait_ms);
            if (pr <= 0) break;

            std::vector<Pending> still_pending;
            still_pending.reserve(pending.size());
            for (size_t i = 0; i < pending.size(); ++i) {
                if (pfds[i].revents != 0) {
                    int so_err = 0;
                    socklen_t slen = sizeof(so_err);
                    if ((pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) == 0 &&
                        ::getsockopt(pending[i].sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 &&
                        so_err == 0) {
                        reachable.push_back(pending[i].ip_net);
                    }
                    close_probe(pending[i].sock);
                } else {
                    still_pending.push_back(pending[i]);
                }
            }
            pending = std::move(still_pending);
#endif
        }

        for (const auto& p : pending) {
            close_probe(p.sock);
        }
    }
    return reachable;
}

bool matches_mac_prefixes(std::string_view mac, const std::vector<std::string>& prefixes) {
    if (prefixes.empty()) return true;
    auto to_upper = [](std::string_view s) {
        std::string r(s);
        for (char& c : r) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return r;
    };
    std::string umac = to_upper(mac);
    for (const auto& p : prefixes) {
        std::string up = to_upper(p);
        if (!up.empty() && umac.starts_with(up)) return true;
    }
    return false;
}

} // namespace

Result<std::vector<DeviceIdentity>> discover_network_devices(const DiscoveryOptions& opts,
                                                             ReferenceLabelPrinter* sim_target) {
    /* Active probing MUST be explicit, opt-in, host-capped 1..254, strictly private/test subnet-confined */
    std::vector<uint32_t> probe_targets_net;
    if (opts.opt_in_active_probe) {
        if (opts.max_hosts == 0 || opts.max_hosts > 254) {
            return std::unexpected(Error::make(ErrorCode::Security, "Active probe max_hosts must be 1..254", "discovery", "scan"));
        }
        if (opts.probe_port == 0) {
            return std::unexpected(Error::make(ErrorCode::InvalidArg, "Active probe probe_port must be 1..65535", "discovery", "scan"));
        }
        std::string cidr_err;
        if (!parse_bounded_probe_cidr(opts.subnet_cidr, opts.max_hosts, probe_targets_net, cidr_err)) {
            return std::unexpected(Error::make(ErrorCode::Security, cidr_err, "discovery", "scan"));
        }
    }

    std::vector<DeviceIdentity> results;
    if (sim_target) {
        /* Identify simulated device via SNMP sysObjectID primary, sysDescr fallback */
        SnmpMessage q;
        q.pdu_type = SnmpPduType::GetRequest;
        q.varbinds.push_back({"1.3.6.1.2.1.1.2.0", 0x05, ""});
        q.varbinds.push_back({"1.3.6.1.2.1.1.1.0", 0x05, ""});
        auto enc = snmp_encode(q);
        if (enc) {
            auto rep_ber = snmp_agent_handle(*sim_target, *enc);
            if (rep_ber) {
                auto rep = snmp_decode(*rep_ber);
                if (rep && rep->varbinds.size() >= 2) {
                    DeviceIdentity id;
                    id.logical_device_id = "net-snmp-" + sim_target->serial_number();
                    id.topology_key = "virtual:ref-lp1";
                    id.transport_kind = "ethernet";
                    id.snmp_sys_object_id = rep->varbinds[0].value;
                    id.display_name = rep->varbinds[1].value;
                    id.serial_number = sim_target->serial_number();
                    id.mac_address = "00:00:5E:00:53:01";
                    id.is_virtual = true;
                    id.fidelity = FidelityLevel::V1;
                    id.bindings.push_back({"sim-tcp", "192.0.2.10:9100", "snmp-discovered", {"device", "stream"}, FidelityLevel::V1, true, 30});
                    results.push_back(std::move(id));
                }
            }
        }
    }

    if (opts.opt_in_active_probe && !probe_targets_net.empty()) {
        std::unordered_map<std::string, std::string> arp_macs;
        if (opts.read_neighbor_cache) {
            for (const auto& entry : read_os_neighbor_cache()) {
                arp_macs.emplace(entry.ip, entry.mac);
            }
        }
        auto reachable = probe_ipv4_tcp_batch(probe_targets_net, opts.probe_port, opts.probe_timeout_ms);
        for (uint32_t ip_net : reachable) {
            std::string ip_str = win_compat::format_ipv4(ip_net);
            std::string mac;
            if (auto it = arp_macs.find(ip_str); it != arp_macs.end()) {
                mac = it->second;
            }
            if (!matches_mac_prefixes(mac, opts.mac_prefixes)) {
                continue;
            }
            std::string port_s = std::to_string(opts.probe_port);
            DeviceIdentity id;
            id.logical_device_id = "net-tcp-" + ip_str + "-" + port_s;
            id.topology_key = "tcp-probe:" + ip_str + ":" + port_s;
            id.transport_kind = "ethernet";
            id.display_name = "Discovered TCP Endpoint (" + ip_str + ":" + port_s + ")";
            id.mac_address = mac;
            id.is_virtual = false;
            id.fidelity = FidelityLevel::V2;
            id.bindings.push_back({"tcp", ip_str + ":" + port_s, "active-tcp-probe",
                                   {"device", "stream"}, FidelityLevel::V2, false, 50});
            results.push_back(std::move(id));
        }
    }
    return results;
}

/* ================= 8. Custom Protocol Toolkit (Framed Binary) ================= */
std::vector<uint8_t> framed_binary_encode(const FramedBinaryPacket& pkt) {
    std::vector<uint8_t> out;
    out.reserve(10 + pkt.payload.size());
    out.push_back(0x50u); out.push_back(0x4Cu); /* Magic "PL" */
    out.push_back(static_cast<uint8_t>(pkt.msg_type & 0xFFu));
    out.push_back(static_cast<uint8_t>((pkt.msg_type >> 8) & 0xFFu));
    uint16_t len = static_cast<uint16_t>(std::min<size_t>(pkt.payload.size(), 65535u));
    out.push_back(static_cast<uint8_t>(len & 0xFFu));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
    out.insert(out.end(), pkt.payload.begin(), pkt.payload.begin() + len);
    uint32_t crc = ReferenceLabelPrinter::crc32_ieee(out);
    out.push_back(static_cast<uint8_t>(crc & 0xFFu));
    out.push_back(static_cast<uint8_t>((crc >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((crc >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((crc >> 24) & 0xFFu));
    return out;
}

Result<FramedBinaryPacket> framed_binary_decode(std::span<const uint8_t> wire) {
    if (wire.size() < 10 || wire[0] != 0x50u || wire[1] != 0x4Cu) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid framed binary magic or length", "toolkit", "decode"));
    }
    uint16_t mtype = static_cast<uint16_t>(wire[2] | (wire[3] << 8));
    uint16_t len   = static_cast<uint16_t>(wire[4] | (wire[5] << 8));
    if (wire.size() != static_cast<size_t>(6u + len + 4u)) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Framed binary length mismatch", "toolkit", "decode"));
    }
    uint32_t expected_crc = static_cast<uint32_t>(wire[6u + len])
                          | (static_cast<uint32_t>(wire[7u + len]) << 8)
                          | (static_cast<uint32_t>(wire[8u + len]) << 16)
                          | (static_cast<uint32_t>(wire[9u + len]) << 24);
    uint32_t actual_crc = ReferenceLabelPrinter::crc32_ieee(wire.subspan(0, 6u + len));
    if (expected_crc != actual_crc) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Framed binary CRC-32 mismatch", "toolkit", "decode"));
    }
    FramedBinaryPacket pkt;
    pkt.msg_type = mtype;
    pkt.payload.assign(wire.begin() + 6, wire.begin() + 6 + len);
    return pkt;
}

} // namespace pl::proto
