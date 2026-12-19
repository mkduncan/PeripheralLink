#include "pl/providers.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <wlanapi.h>
#elif defined(__linux__)
  #include <cstdlib>
  #include <errno.h>
  #include <limits.h>
  #include <linux/genetlink.h>
  #include <linux/netlink.h>
  #include <linux/nl80211.h>
  #include <net/if.h>
  #include <poll.h>
  #include <sys/socket.h>
  #include <atomic>
  #include <fcntl.h>
  #include <fstream>
  #include <signal.h>
  #include <sys/stat.h>
  #include <sys/wait.h>
  #include <thread>
  #include <unistd.h>
  #ifndef SOL_NETLINK
    #define SOL_NETLINK 270
  #endif
  #ifndef NETLINK_ADD_MEMBERSHIP
    #define NETLINK_ADD_MEMBERSHIP 1
  #endif
  #ifndef NLA_TYPE_MASK
    #define NLA_TYPE_MASK (~(NLA_F_NESTED | NLA_F_NET_BYTEORDER))
  #endif
#endif

namespace pl {
namespace {

#if defined(__linux__)
bool is_mac80211_hwsim_iface(const std::string& ifname) {
    char resolved[PATH_MAX] = {};
    std::string p = "/sys/class/net/" + ifname + "/device";
    if (::realpath(p.c_str(), resolved)) {
        return std::string_view(resolved).find("mac80211_hwsim") != std::string_view::npos;
    }
    return false;
}
#endif

constexpr const char* kWifiConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["adapter"],
  "properties": {
    "adapter": { "type": "string", "minLength": 1, "maxLength": 128 },
    "virtual": { "type": "boolean" },
    "allow_explicit_associate": { "type": "boolean" }
  },
  "additionalProperties": true
})json";

struct WifiProviderCtx {
    std::shared_ptr<SimulationHub> hub;
};

#if defined(__linux__)
namespace nl80211_native {

struct NlIfaceInfo {
    uint32_t ifindex{0};
    uint32_t wiphy{0};
    uint32_t iftype{0};
    uint32_t freq_mhz{0};
    int32_t tx_power_mbm{0};
    std::string ifname;
    std::string mac;
    std::string ssid;
};

struct NlBssInfo {
    std::string bssid;
    std::string ssid;
    std::string security{"OPEN"};
    uint32_t freq_mhz{0};
    int32_t rssi_dbm{0};
    int32_t channel{0};
    bool associated{false};
};

inline size_t nla_align_sz(size_t n) noexcept {
    return (n + 3u) & ~size_t{3u};
}

std::string fmt_mac6(const uint8_t* p, size_t len) {
    if (!p || len < 6) return {};
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                  p[0], p[1], p[2], p[3], p[4], p[5]);
    return std::string(buf);
}

const char* iftype_name(uint32_t t) noexcept {
    switch (t) {
        case NL80211_IFTYPE_ADHOC: return "ibss";
        case NL80211_IFTYPE_STATION: return "station";
        case NL80211_IFTYPE_AP: return "ap";
        case NL80211_IFTYPE_MONITOR: return "monitor";
        case NL80211_IFTYPE_MESH_POINT: return "mesh";
        case NL80211_IFTYPE_P2P_CLIENT: return "p2p-client";
        case NL80211_IFTYPE_P2P_GO: return "p2p-go";
        default: return "other";
    }
}

int32_t freq_to_channel(uint32_t freq) noexcept {
    if (freq == 2484) return 14;
    if (freq >= 2412 && freq <= 2472) return static_cast<int32_t>((freq - 2407) / 5);
    if (freq >= 5000 && freq <= 5895) return static_cast<int32_t>((freq - 5000) / 5);
    if (freq >= 5955 && freq <= 7115) return static_cast<int32_t>((freq - 5950) / 5);
    return 0;
}

template <typename Fn>
void for_each_nla(const uint8_t* data, size_t len, Fn&& fn) {
    size_t off = 0;
    while (off + sizeof(struct nlattr) <= len) {
        struct nlattr hdr{};
        std::memcpy(&hdr, data + off, sizeof(hdr));
        if (hdr.nla_len < sizeof(struct nlattr)) break;
        if (off + hdr.nla_len > len) break;
        uint16_t type = static_cast<uint16_t>(hdr.nla_type & NLA_TYPE_MASK);
        const uint8_t* payload = data + off + sizeof(struct nlattr);
        size_t plen = static_cast<size_t>(hdr.nla_len) - sizeof(struct nlattr);
        fn(type, payload, plen);
        size_t step = nla_align_sz(hdr.nla_len);
        if (step == 0 || off + step > len) break;
        off += step;
    }
}

class MsgBuf {
public:
    explicit MsgBuf(uint16_t type, uint16_t flags, uint32_t seq, uint8_t cmd, uint8_t ver = 0) {
        buf_.resize(NLMSG_HDRLEN + GENL_HDRLEN, 0);
        struct nlmsghdr nlh{};
        nlh.nlmsg_len = static_cast<uint32_t>(buf_.size());
        nlh.nlmsg_type = type;
        nlh.nlmsg_flags = flags;
        nlh.nlmsg_seq = seq;
        nlh.nlmsg_pid = 0;
        std::memcpy(buf_.data(), &nlh, sizeof(nlh));
        struct genlmsghdr gh{};
        gh.cmd = cmd;
        gh.version = ver;
        std::memcpy(buf_.data() + NLMSG_HDRLEN, &gh, sizeof(gh));
    }

    void put_attr(uint16_t type, const void* data, size_t len) {
        size_t off = buf_.size();
        size_t raw_len = sizeof(struct nlattr) + len;
        buf_.resize(off + nla_align_sz(raw_len), 0);
        struct nlattr hdr{};
        hdr.nla_len = static_cast<uint16_t>(raw_len);
        hdr.nla_type = type;
        std::memcpy(buf_.data() + off, &hdr, sizeof(hdr));
        if (len > 0 && data) {
            std::memcpy(buf_.data() + off + sizeof(hdr), data, len);
        }
        finalize_len();
    }

    void put_u32(uint16_t type, uint32_t v) { put_attr(type, &v, sizeof(v)); }

    void put_strz(uint16_t type, const char* s) {
        put_attr(type, s, std::strlen(s) + 1);
    }

    size_t start_nest(uint16_t type) {
        size_t off = buf_.size();
        buf_.resize(off + sizeof(struct nlattr), 0);
        struct nlattr hdr{};
        hdr.nla_len = sizeof(struct nlattr);
        hdr.nla_type = static_cast<uint16_t>(type | NLA_F_NESTED);
        std::memcpy(buf_.data() + off, &hdr, sizeof(hdr));
        return off;
    }

    void end_nest(size_t off) {
        uint16_t total = static_cast<uint16_t>(buf_.size() - off);
        std::memcpy(buf_.data() + off, &total, sizeof(total));
        buf_.resize(nla_align_sz(buf_.size()), 0);
        finalize_len();
    }

    const uint8_t* data() const noexcept { return buf_.data(); }
    size_t size() const noexcept { return buf_.size(); }

private:
    void finalize_len() noexcept {
        uint32_t n = static_cast<uint32_t>(buf_.size());
        std::memcpy(buf_.data(), &n, sizeof(n));
    }
    std::vector<uint8_t> buf_;
};

class Client {
public:
    Client() = default;
    ~Client() { close(); }
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    void close() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    int32_t open(uint32_t timeout_ms = 1000) {
        fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
        if (fd_ < 0) return (errno == EACCES || errno == EPERM) ? PL_ERR_PERMISSION_DENIED : PL_ERR_UNSUPPORTED;
        int rcvbuf = 256 * 1024;
        (void)::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        struct sockaddr_nl sa{};
        sa.nl_family = AF_NETLINK;
        if (::bind(fd_, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
            close();
            return PL_ERR_IO;
        }
        MsgBuf req(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, ++seq_, CTRL_CMD_GETFAMILY, 1);
        req.put_strz(CTRL_ATTR_FAMILY_NAME, "nl80211");
        if (!send_msg(req)) {
            close();
            return PL_ERR_IO;
        }
        int nl_err = 0;
        bool got_id = false;
        int32_t rc = recv_loop(seq_, timeout_ms, false, [&](const struct nlmsghdr& nlh, const uint8_t* payload, size_t plen) {
            if (nlh.nlmsg_type != GENL_ID_CTRL || plen < GENL_HDRLEN) return true;
            for_each_nla(payload + GENL_HDRLEN, plen - GENL_HDRLEN, [&](uint16_t t, const uint8_t* p, size_t l) {
                if (t == CTRL_ATTR_FAMILY_ID && l == sizeof(uint16_t)) {
                    std::memcpy(&family_id_, p, sizeof(uint16_t));
                    got_id = true;
                } else if (t == CTRL_ATTR_MCAST_GROUPS) {
                    for_each_nla(p, l, [&](uint16_t, const uint8_t* gp, size_t gl) {
                        std::string gname;
                        uint32_t gid = 0;
                        bool has_id = false;
                        for_each_nla(gp, gl, [&](uint16_t gt, const uint8_t* vp, size_t vl) {
                            if (gt == CTRL_ATTR_MCAST_GRP_NAME && vl > 0) {
                                gname.assign(reinterpret_cast<const char*>(vp), strnlen(reinterpret_cast<const char*>(vp), vl));
                            } else if (gt == CTRL_ATTR_MCAST_GRP_ID && vl == sizeof(uint32_t)) {
                                std::memcpy(&gid, vp, sizeof(gid));
                                has_id = true;
                            }
                        });
                        if (has_id && gname == "scan") {
                            scan_mcast_id_ = gid;
                            has_scan_mcast_ = true;
                        }
                    });
                }
            });
            return true;
        }, &nl_err);
        if (rc != PL_OK || !got_id) {
            close();
            if (nl_err == -ENOENT) return PL_ERR_UNSUPPORTED;
            return (rc == PL_OK) ? PL_ERR_UNSUPPORTED : rc;
        }
        return PL_OK;
    }

    int32_t list_interfaces(std::vector<NlIfaceInfo>& out, uint32_t timeout_ms = 1000) {
        out.clear();
        MsgBuf req(family_id_, NLM_F_REQUEST | NLM_F_DUMP, ++seq_, NL80211_CMD_GET_INTERFACE, 0);
        if (!send_msg(req)) return PL_ERR_IO;
        return recv_loop(seq_, timeout_ms, true, [&](const struct nlmsghdr& nlh, const uint8_t* payload, size_t plen) {
            if (nlh.nlmsg_type != family_id_ || plen < GENL_HDRLEN) return true;
            NlIfaceInfo info{};
            for_each_nla(payload + GENL_HDRLEN, plen - GENL_HDRLEN, [&](uint16_t t, const uint8_t* p, size_t l) {
                if (t == NL80211_ATTR_IFINDEX && l == 4) std::memcpy(&info.ifindex, p, 4);
                else if (t == NL80211_ATTR_WIPHY && l == 4) std::memcpy(&info.wiphy, p, 4);
                else if (t == NL80211_ATTR_IFTYPE && l == 4) std::memcpy(&info.iftype, p, 4);
                else if (t == NL80211_ATTR_WIPHY_FREQ && l == 4) std::memcpy(&info.freq_mhz, p, 4);
                else if (t == NL80211_ATTR_WIPHY_TX_POWER_LEVEL && l == 4) std::memcpy(&info.tx_power_mbm, p, 4);
                else if (t == NL80211_ATTR_IFNAME && l > 0) {
                    info.ifname.assign(reinterpret_cast<const char*>(p), strnlen(reinterpret_cast<const char*>(p), l));
                } else if (t == NL80211_ATTR_MAC && l == 6) {
                    info.mac = fmt_mac6(p, l);
                } else if (t == NL80211_ATTR_SSID && l > 0) {
                    info.ssid.assign(reinterpret_cast<const char*>(p), l);
                }
            });
            if (!info.ifname.empty()) out.push_back(std::move(info));
            return true;
        });
    }

    int32_t trigger_scan(uint32_t ifindex, uint32_t timeout_ms) {
        if (has_scan_mcast_) {
            (void)::setsockopt(fd_, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &scan_mcast_id_, sizeof(scan_mcast_id_));
        }
        MsgBuf req(family_id_, NLM_F_REQUEST | NLM_F_ACK, ++seq_, NL80211_CMD_TRIGGER_SCAN, 0);
        req.put_u32(NL80211_ATTR_IFINDEX, ifindex);
        size_t nest = req.start_nest(NL80211_ATTR_SCAN_SSIDS);
        req.put_attr(0, "", 0);
        req.end_nest(nest);
        if (!send_msg(req)) return PL_ERR_IO;
        int nl_err = 0;
        int32_t ack_rc = recv_loop(seq_, std::min<uint32_t>(timeout_ms, 1000u), false,
                                   [](const struct nlmsghdr&, const uint8_t*, size_t) { return true; }, &nl_err);
        if (nl_err == -EPERM || nl_err == -EACCES) return PL_ERR_PERMISSION_DENIED;
        if (nl_err == -EBUSY || nl_err == -EALREADY) return PL_ERR_BUSY;
        if (ack_rc != PL_OK) return ack_rc;
        if (!has_scan_mcast_) return PL_OK;

        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        std::vector<uint8_t> rx(65536);
        while (std::chrono::steady_clock::now() < end) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
            struct pollfd pfd{fd_, POLLIN, 0};
            int prc = ::poll(&pfd, 1, static_cast<int>(std::max<int64_t>(1, std::min<int64_t>(rem, 100))));
            if (prc <= 0) continue;
            ssize_t n = ::recv(fd_, rx.data(), rx.size(), 0);
            if (n <= 0) continue;
            size_t off = 0;
            while (off + NLMSG_HDRLEN <= static_cast<size_t>(n)) {
                struct nlmsghdr nlh{};
                std::memcpy(&nlh, rx.data() + off, sizeof(nlh));
                if (nlh.nlmsg_len < NLMSG_HDRLEN || off + nlh.nlmsg_len > static_cast<size_t>(n)) break;
                const uint8_t* pay = rx.data() + off + NLMSG_HDRLEN;
                size_t plen = nlh.nlmsg_len - NLMSG_HDRLEN;
                if (nlh.nlmsg_type == family_id_ && plen >= GENL_HDRLEN) {
                    struct genlmsghdr gh{};
                    std::memcpy(&gh, pay, sizeof(gh));
                    if (gh.cmd == NL80211_CMD_NEW_SCAN_RESULTS || gh.cmd == NL80211_CMD_SCAN_ABORTED) {
                        uint32_t ev_if = 0;
                        for_each_nla(pay + GENL_HDRLEN, plen - GENL_HDRLEN, [&](uint16_t t, const uint8_t* p, size_t l) {
                            if (t == NL80211_ATTR_IFINDEX && l == 4) std::memcpy(&ev_if, p, 4);
                        });
                        if (ev_if == ifindex) {
                            return (gh.cmd == NL80211_CMD_NEW_SCAN_RESULTS) ? PL_OK : PL_ERR_IO;
                        }
                    }
                }
                off += NLMSG_ALIGN(nlh.nlmsg_len);
            }
        }
        return PL_OK;
    }

    int32_t get_scan(uint32_t ifindex, std::vector<NlBssInfo>& out, uint32_t timeout_ms = 1000) {
        out.clear();
        MsgBuf req(family_id_, NLM_F_REQUEST | NLM_F_DUMP, ++seq_, NL80211_CMD_GET_SCAN, 0);
        req.put_u32(NL80211_ATTR_IFINDEX, ifindex);
        if (!send_msg(req)) return PL_ERR_IO;
        return recv_loop(seq_, timeout_ms, true, [&](const struct nlmsghdr& nlh, const uint8_t* payload, size_t plen) {
            if (nlh.nlmsg_type != family_id_ || plen < GENL_HDRLEN) return true;
            for_each_nla(payload + GENL_HDRLEN, plen - GENL_HDRLEN, [&](uint16_t t, const uint8_t* p, size_t l) {
                if (t != NL80211_ATTR_BSS) return;
                NlBssInfo bss{};
                uint16_t cap = 0;
                bool has_rsn = false;
                bool has_wpa = false;
                for_each_nla(p, l, [&](uint16_t bt, const uint8_t* bp, size_t bl) {
                    if (bt == NL80211_BSS_BSSID && bl == 6) {
                        bss.bssid = fmt_mac6(bp, bl);
                    } else if (bt == NL80211_BSS_FREQUENCY && bl == 4) {
                        std::memcpy(&bss.freq_mhz, bp, 4);
                        bss.channel = freq_to_channel(bss.freq_mhz);
                    } else if (bt == NL80211_BSS_SIGNAL_MBM && bl == 4) {
                        int32_t mbm = 0;
                        std::memcpy(&mbm, bp, 4);
                        bss.rssi_dbm = mbm / 100;
                    } else if (bt == NL80211_BSS_CAPABILITY && bl == 2) {
                        std::memcpy(&cap, bp, 2);
                    } else if (bt == NL80211_BSS_STATUS && bl == 4) {
                        uint32_t st = 0;
                        std::memcpy(&st, bp, 4);
                        bss.associated = (st == NL80211_BSS_STATUS_ASSOCIATED);
                    } else if (bt == NL80211_BSS_INFORMATION_ELEMENTS) {
                        size_t ioff = 0;
                        while (ioff + 2 <= bl) {
                            uint8_t ie_id = bp[ioff];
                            uint8_t ie_len = bp[ioff + 1];
                            if (ioff + 2 + ie_len > bl) break;
                            const uint8_t* ie_p = bp + ioff + 2;
                            if (ie_id == 0 && ie_len <= 32) {
                                bss.ssid.assign(reinterpret_cast<const char*>(ie_p), ie_len);
                            } else if (ie_id == 48) {
                                has_rsn = true;
                            } else if (ie_id == 221 && ie_len >= 4 &&
                                       ie_p[0] == 0x00 && ie_p[1] == 0x50 && ie_p[2] == 0xF2 && ie_p[3] == 0x01) {
                                has_wpa = true;
                            }
                            ioff += 2u + ie_len;
                        }
                    }
                });
                if (has_rsn) bss.security = "WPA2/WPA3-RSN";
                else if (has_wpa) bss.security = "WPA";
                else if (cap & 0x0010u) bss.security = "WEP";
                else bss.security = "OPEN";
                if (!bss.bssid.empty()) out.push_back(std::move(bss));
            });
            return true;
        });
    }

private:
    bool send_msg(const MsgBuf& msg) {
        struct sockaddr_nl dst{};
        dst.nl_family = AF_NETLINK;
        ssize_t sent = ::sendto(fd_, msg.data(), msg.size(), 0,
                                reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
        return sent == static_cast<ssize_t>(msg.size());
    }

    template <typename Fn>
    int32_t recv_loop(uint32_t expect_seq, uint32_t timeout_ms, bool is_dump, Fn&& on_msg, int* out_nl_err = nullptr) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        std::vector<uint8_t> rx(65536);
        while (std::chrono::steady_clock::now() <= end) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
            struct pollfd pfd{fd_, POLLIN, 0};
            int prc = ::poll(&pfd, 1, static_cast<int>(std::max<int64_t>(1, rem)));
            if (prc == 0) return PL_ERR_TIMEOUT;
            if (prc < 0) {
                if (errno == EINTR) continue;
                return PL_ERR_IO;
            }
            ssize_t n = ::recv(fd_, rx.data(), rx.size(), 0);
            if (n <= 0) continue;
            size_t off = 0;
            while (off + NLMSG_HDRLEN <= static_cast<size_t>(n)) {
                struct nlmsghdr nlh{};
                std::memcpy(&nlh, rx.data() + off, sizeof(nlh));
                if (nlh.nlmsg_len < NLMSG_HDRLEN || off + nlh.nlmsg_len > static_cast<size_t>(n)) break;
                if (nlh.nlmsg_seq == expect_seq) {
                    const uint8_t* pay = rx.data() + off + NLMSG_HDRLEN;
                    size_t plen = nlh.nlmsg_len - NLMSG_HDRLEN;
                    if (nlh.nlmsg_type == NLMSG_ERROR && plen >= sizeof(struct nlmsgerr)) {
                        struct nlmsgerr nle{};
                        std::memcpy(&nle, pay, sizeof(nle));
                        if (out_nl_err) *out_nl_err = nle.error;
                        if (nle.error == 0) return PL_OK;
                        if (nle.error == -EPERM || nle.error == -EACCES) return PL_ERR_PERMISSION_DENIED;
                        if (nle.error == -ENOENT || nle.error == -ENODEV) return PL_ERR_NOT_FOUND;
                        if (nle.error == -EBUSY) return PL_ERR_BUSY;
                        return PL_ERR_IO;
                    }
                    if (nlh.nlmsg_type == NLMSG_DONE) return PL_OK;
                    if (!on_msg(nlh, pay, plen)) return PL_OK;
                    if (!is_dump && (nlh.nlmsg_flags & NLM_F_MULTI) == 0) {
                        /* If caller requested ACK, wait for NLMSG_ERROR(0) next iteration */
                    }
                }
                off += NLMSG_ALIGN(nlh.nlmsg_len);
            }
        }
        return PL_ERR_TIMEOUT;
    }

    int fd_{-1};
    uint16_t family_id_{0};
    uint32_t seq_{0};
    uint32_t scan_mcast_id_{0};
    bool has_scan_mcast_{false};
};

} // namespace nl80211_native
#endif

struct WifiInstance {
    WifiProviderCtx* pctx{nullptr};
    std::string adapter;
    bool is_virtual{true};
    bool allow_explicit_associate{false};

    std::mutex mu;
    bool opened{false};
    bool associated{false};
    std::string current_ssid;
    std::string current_bssid;
    int32_t rssi_dbm{-45};
    std::string security_type{"WPA2-PSK"};
#if defined(__linux__)
    pid_t wpa_pid{-1};
    std::string wpa_conf_path;
    std::string wpa_log_path;
#endif
};

#if defined(__linux__)
std::atomic<uint64_t> g_wpa_seq{1};

bool is_safe_ifname(std::string_view s) {
    if (s.empty() || s.size() >= IFNAMSIZ) return false;
    for (unsigned char c : s) {
        if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.')) return false;
    }
    return true;
}

bool is_safe_wpa_quoted(std::string_view s, size_t min_len, size_t max_len) {
    if (s.size() < min_len || s.size() > max_len) return false;
    for (unsigned char c : s) {
        if (c < 0x20u || c == 0x7Fu || c == '"' || c == '\\') return false;
    }
    return true;
}

std::string find_wpa_supplicant_bin() {
    for (const char* cand : {"/sbin/wpa_supplicant", "/usr/sbin/wpa_supplicant", "/bin/wpa_supplicant", "/usr/bin/wpa_supplicant"}) {
        if (::access(cand, X_OK) == 0) return cand;
    }
    return {};
}

void stop_wpa_locked(WifiInstance* inst) {
    if (!inst) return;
    if (inst->wpa_pid > 0) {
        pid_t pid = inst->wpa_pid;
        (void)::kill(pid, SIGTERM);
        int status = 0;
        bool exited = false;
        for (int i = 0; i < 25; ++i) {
            pid_t r = ::waitpid(pid, &status, WNOHANG);
            if (r == pid || (r < 0 && errno == ECHILD)) { exited = true; break; }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (!exited) {
            (void)::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
        inst->wpa_pid = -1;
    }
    if (!inst->wpa_conf_path.empty()) {
        (void)::unlink(inst->wpa_conf_path.c_str());
        inst->wpa_conf_path.clear();
    }
    if (!inst->wpa_log_path.empty()) {
        (void)::unlink(inst->wpa_log_path.c_str());
        inst->wpa_log_path.clear();
    }
}
#endif

int32_t wifi_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
    if (!uri_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view uri(uri_c);
    if (contains_control_chars(uri)) return PL_ERR_INVALID_ARG;
    auto col = uri.find(':');
    if (col == std::string_view::npos) return PL_ERR_INVALID_ARG;
    std::string scheme(uri.substr(0, col));
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::string_view rest = uri.substr(col + 1);
    while (rest.starts_with("//")) rest.remove_prefix(2);
    if (rest.empty()) return PL_ERR_INVALID_ARG;

    JsonValue cfg = JsonValue::object();
    cfg["adapter"] = std::string(rest);
    cfg["virtual"] = (scheme == "sim-wifi" || rest.starts_with("vradio") || rest.starts_with("hwsim"));
    std::string s = cfg.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_validate(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;
    auto* a = j->find("adapter");
    if (!a || !a->is_string() || a->as_string().empty() || contains_control_chars(a->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid Wi-Fi adapter");
        return PL_ERR_INVALID_ARG;
    }
    return PL_OK;
}

int32_t wifi_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!ctx || !j || !out_handle) return PL_ERR_INVALID_ARG;
    auto* a = j->find("adapter");
    if (!a || !a->is_string() || a->as_string().empty()) return PL_ERR_INVALID_ARG;
    auto* inst = new WifiInstance();
    inst->pctx = static_cast<WifiProviderCtx*>(ctx);
    inst->adapter = a->as_string();
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    if (auto* v = j->find("allow_explicit_associate"); v && v->is_bool()) inst->allow_explicit_associate = v->as_bool();
    *out_handle = inst;
    return PL_OK;
}

void wifi_destroy(void*, PlTransportHandle h) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (inst) {
#if defined(__linux__)
        std::lock_guard lk(inst->mu);
        stop_wpa_locked(inst);
#endif
    }
    delete inst;
}

int32_t wifi_open(PlTransportHandle h, uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    inst->opened = true;
    return PL_OK;
}

int32_t wifi_close(PlTransportHandle h) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->opened = false;
#if defined(__linux__)
    stop_wpa_locked(inst);
    inst->associated = false;
    inst->current_ssid.clear();
    inst->current_bssid.clear();
#endif
    return PL_OK;
}

int32_t wifi_reset(PlTransportHandle h, uint32_t, int64_t*) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
#if defined(__linux__)
    stop_wpa_locked(inst);
#endif
    inst->associated = false;
    inst->current_ssid.clear();
    inst->current_bssid.clear();
    return PL_OK;
}

int32_t wifi_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    JsonValue j = JsonValue::object();
    j["display_name"] = "Wi-Fi Adapter " + inst->adapter;
    j["topology_key"] = (inst->is_virtual ? "virtual:wifi:" : "native:wifi:") + inst->adapter;
    j["associated"] = inst->associated;
    j["ssid"] = inst->current_ssid;
    j["rssi_dbm"] = static_cast<int64_t>(inst->rssi_dbm);
    j["security_type"] = inst->security_type;
    if (inst->is_virtual) {
        j["fidelity"] = "V1";
    } else {
#if defined(__linux__)
        j["fidelity"] = is_mac80211_hwsim_iface(inst->adapter) ? "V4" : "unverified";
#else
        j["fidelity"] = "unverified";
#endif
    }
    j["ip_stack_note"] = "IP traffic reuses Ethernet/IP provider without duplication (Section 7.6)";
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_get_state(PlTransportHandle h) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->mu);
    return inst->opened ? 1 : 0;
}

int32_t wifi_mgmt_query(PlTransportHandle h, const char* action_c, const char* args_c,
                        char* out_json, size_t* inout_len, uint32_t deadline_ms) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst || !action_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view act(action_c);
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;

    JsonValue out = JsonValue::object();
    if (!inst->is_virtual) {
        /* Never mutate host saved Wi-Fi credentials or associate without explicit caller opt-in */
        if (act == "associate" || act == "disassociate") {
            if (!inst->allow_explicit_associate) {
                return PL_ERR_PERMISSION_DENIED;
            }
#if !defined(__linux__)
            return PL_ERR_UNSUPPORTED;
#endif
        }
#if defined(__linux__)
        uint32_t ifindex = if_nametoindex(inst->adapter.c_str());
        if (ifindex == 0) {
            return PL_ERR_NOT_FOUND;
        }
        nl80211_native::Client nl;
        int32_t orc = nl.open(std::min<uint32_t>(deadline_ms ? deadline_ms : 1500u, 3000u));
        if (orc != PL_OK) return orc;

        if (act == "scan") {
            bool do_trigger = true;
            if (auto j = parse_json(args_c ? args_c : "{}"); j && j->is_object()) {
                if (auto* v = j->find("trigger"); v && v->is_bool()) do_trigger = v->as_bool();
            }
            bool triggered = false;
            if (do_trigger) {
                int32_t trc = nl.trigger_scan(ifindex, deadline_ms ? deadline_ms : 4000u);
                if (trc == PL_OK) triggered = true;
                else if (trc != PL_ERR_BUSY && trc != PL_ERR_PERMISSION_DENIED) {
                    /* Continue to fetch cached scan dump only on BUSY/PERMISSION_DENIED */
                    return trc;
                }
            }
            std::vector<nl80211_native::NlBssInfo> bss_list;
            int32_t grc = nl.get_scan(ifindex, bss_list, std::min<uint32_t>(deadline_ms ? deadline_ms : 2000u, 3000u));
            if (grc != PL_OK) return grc;
            JsonValue nets = JsonValue::array();
            for (const auto& b : bss_list) {
                JsonValue n = JsonValue::object();
                n["ssid"] = b.ssid;
                n["bssid"] = b.bssid;
                n["security"] = b.security;
                n["rssi_dbm"] = static_cast<int64_t>(b.rssi_dbm);
                n["channel"] = static_cast<int64_t>(b.channel);
                n["frequency_mhz"] = static_cast<int64_t>(b.freq_mhz);
                n["associated"] = b.associated;
                nets.push_back(std::move(n));
            }
            out["adapter"] = inst->adapter;
            out["backend"] = "nl80211";
            out["triggered"] = triggered;
            out["networks"] = std::move(nets);
        } else if (act == "disassociate") {
            stop_wpa_locked(inst);
            inst->associated = false;
            inst->current_ssid.clear();
            inst->current_bssid.clear();
            out["adapter"] = inst->adapter;
            out["backend"] = "nl80211";
            out["associated"] = false;
        } else if (act == "associate") {
            if (!is_safe_ifname(inst->adapter)) return PL_ERR_INVALID_ARG;
            auto j = parse_json(args_c ? args_c : "{}");
            if (!j || !j->is_object()) return PL_ERR_INVALID_ARG;
            std::string ssid = (j->find("ssid") && j->find("ssid")->is_string()) ? j->find("ssid")->as_string() : "";
            std::string pass = (j->find("passphrase") && j->find("passphrase")->is_string()) ? j->find("passphrase")->as_string() : "";
            if (!is_safe_wpa_quoted(ssid, 1u, 32u)) return PL_ERR_INVALID_ARG;
            if (!pass.empty() && !is_safe_wpa_quoted(pass, 8u, 63u)) return PL_ERR_INVALID_ARG;
            std::string wpa_bin = find_wpa_supplicant_bin();
            if (wpa_bin.empty()) return PL_ERR_UNSUPPORTED;

            stop_wpa_locked(inst);
            uint64_t seq = g_wpa_seq.fetch_add(1u, std::memory_order_relaxed);
            std::string conf_p = "/tmp/pl-wpa-" + std::to_string(::getpid()) + "-" + std::to_string(seq) + ".conf";
            std::string log_p = "/tmp/pl-wpa-" + std::to_string(::getpid()) + "-" + std::to_string(seq) + ".log";
            int cfd = ::open(conf_p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (cfd < 0) return PL_ERR_IO;
            std::string cfg = "ap_scan=1\nnetwork={\n  ssid=\"" + ssid + "\"\n  scan_ssid=1\n";
            if (pass.empty()) {
                cfg += "  key_mgmt=NONE\n";
            } else {
                cfg += "  psk=\"" + pass + "\"\n";
            }
            cfg += "}\n";
            size_t off = 0;
            bool wok = true;
            while (off < cfg.size()) {
                ssize_t n = ::write(cfd, cfg.data() + off, cfg.size() - off);
                if (n > 0) off += static_cast<size_t>(n);
                else if (n < 0 && errno == EINTR) continue;
                else { wok = false; break; }
            }
            (void)::close(cfd);
            if (!wok) { (void)::unlink(conf_p.c_str()); return PL_ERR_IO; }
            int lfd_init = ::open(log_p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (lfd_init < 0) { (void)::unlink(conf_p.c_str()); return PL_ERR_IO; }
            (void)::close(lfd_init);

            pid_t pid = ::fork();
            if (pid < 0) { (void)::unlink(conf_p.c_str()); (void)::unlink(log_p.c_str()); return PL_ERR_IO; }
            if (pid == 0) {
                int dfd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
                if (dfd >= 0) { (void)::dup2(dfd, STDIN_FILENO); (void)::dup2(dfd, STDOUT_FILENO); (void)::dup2(dfd, STDERR_FILENO); ::close(dfd); }
                char* const argv[] = {
                    const_cast<char*>(wpa_bin.c_str()),
                    const_cast<char*>("-D"), const_cast<char*>("nl80211"),
                    const_cast<char*>("-i"), const_cast<char*>(inst->adapter.c_str()),
                    const_cast<char*>("-c"), const_cast<char*>(conf_p.c_str()),
                    const_cast<char*>("-f"), const_cast<char*>(log_p.c_str()),
                    nullptr
                };
                ::execv(wpa_bin.c_str(), argv);
                _exit(127);
            }
            inst->wpa_pid = pid;
            inst->wpa_conf_path = conf_p;
            inst->wpa_log_path = log_p;

            uint32_t wait_ms = (deadline_ms > 0u) ? deadline_ms : 10000u;
            auto end_tp = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
            bool linked = false;
            std::string bssid;
            int32_t rssi = 0;
            bool proc_died = false;
            while (std::chrono::steady_clock::now() < end_tp) {
                int st = 0;
                pid_t wr = ::waitpid(pid, &st, WNOHANG);
                if (wr == pid) { inst->wpa_pid = -1; proc_died = true; break; }
                std::ifstream lf(log_p);
                std::string ltxt((std::istreambuf_iterator<char>(lf)), std::istreambuf_iterator<char>());
                bool ctrl_done = (ltxt.find("CTRL-EVENT-CONNECTED") != std::string::npos);
                if (ltxt.find("WRONG_KEY") != std::string::npos || ltxt.find("4-Way Handshake failed") != std::string::npos) {
                    stop_wpa_locked(inst);
                    return PL_ERR_SECURITY;
                }
                bool carrier_up = false;
                {
                    std::ifstream cf("/sys/class/net/" + inst->adapter + "/carrier");
                    std::string cs;
                    if (std::getline(cf, cs) && !cs.empty() && cs[0] == '1') carrier_up = true;
                }
                std::vector<nl80211_native::NlBssInfo> bss_list;
                if (nl.get_scan(ifindex, bss_list, 1000u) == PL_OK) {
                    for (const auto& b : bss_list) {
                        if (b.associated && (b.ssid.empty() || b.ssid == ssid)) {
                            bssid = b.bssid;
                            rssi = b.rssi_dbm;
                            if (pass.empty() || ctrl_done || carrier_up) { linked = true; break; }
                        }
                    }
                }
                if (!linked && (ctrl_done || carrier_up)) { linked = true; }
                if (linked) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
            }
            if (!linked) {
                stop_wpa_locked(inst);
                return proc_died ? PL_ERR_IO : PL_ERR_TIMEOUT;
            }
            inst->associated = true;
            inst->current_ssid = ssid;
            inst->current_bssid = bssid;
            inst->rssi_dbm = rssi;
            out["adapter"] = inst->adapter;
            out["backend"] = "nl80211";
            out["associated"] = true;
            out["ssid"] = ssid;
            out["bssid"] = bssid;
            out["fidelity"] = is_mac80211_hwsim_iface(inst->adapter) ? "V4" : "unverified";
        } else if (act == "status") {
            std::vector<nl80211_native::NlIfaceInfo> ifaces;
            int32_t lrc = nl.list_interfaces(ifaces, 1500u);
            if (lrc != PL_OK) return lrc;
            const nl80211_native::NlIfaceInfo* hit = nullptr;
            for (const auto& fi : ifaces) {
                if (fi.ifindex == ifindex || fi.ifname == inst->adapter) { hit = &fi; break; }
            }
            if (!hit) return PL_ERR_NOT_FOUND;
            bool assoc = false;
            std::string ssid = hit->ssid;
            std::string bssid;
            int32_t rssi = 0;
            std::vector<nl80211_native::NlBssInfo> bss_list;
            if (nl.get_scan(ifindex, bss_list, 1000u) == PL_OK) {
                for (const auto& b : bss_list) {
                    if (b.associated) {
                        assoc = true;
                        if (ssid.empty()) ssid = b.ssid;
                        bssid = b.bssid;
                        rssi = b.rssi_dbm;
                        break;
                    }
                }
            }
            out["adapter"] = hit->ifname;
            out["backend"] = "nl80211";
            out["ifindex"] = static_cast<int64_t>(hit->ifindex);
            out["wiphy"] = static_cast<int64_t>(hit->wiphy);
            out["iftype"] = nl80211_native::iftype_name(hit->iftype);
            out["mac"] = hit->mac;
            out["frequency_mhz"] = static_cast<int64_t>(hit->freq_mhz);
            out["associated"] = assoc;
            out["ssid"] = ssid;
            out["bssid"] = bssid;
            out["rssi_dbm"] = static_cast<int64_t>(rssi);
        } else {
            return PL_ERR_UNSUPPORTED;
        }
        std::string s = out.dump();
        if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
        std::memcpy(out_json, s.data(), s.size() + 1);
        *inout_len = s.size();
        return PL_OK;
#else
        (void)deadline_ms;
        return PL_ERR_UNSUPPORTED;
#endif
    }
    (void)deadline_ms;

    if (act == "scan") {
        JsonValue nets = JsonValue::array();
        auto add_n = [&](std::string ssid, std::string bssid, std::string sec, int rssi, int ch) {
            JsonValue n = JsonValue::object();
            n["ssid"] = std::move(ssid); n["bssid"] = std::move(bssid);
            n["security"] = std::move(sec); n["rssi_dbm"] = rssi; n["channel"] = ch;
            nets.push_back(std::move(n));
        };
        add_n("LabTestNet-5G", "02:50:4C:AA:00:01", "WPA2-PSK", -44, 36);
        add_n("IsolatedBench-2G", "02:50:4C:AA:00:02", "WPA3-SAE", -58, 6);
        out["networks"] = std::move(nets);
    } else if (act == "associate") {
        /* Section 7.6: NEVER alter host saved Wi-Fi credentials or associate host adapter without explicit approval */
        if (!inst->is_virtual && !inst->allow_explicit_associate) {
            return PL_ERR_PERMISSION_DENIED;
        }
        auto j = parse_json(args_c ? args_c : "{}");
        std::string ssid = (j && j->find("ssid")) ? j->find("ssid")->as_string() : "";
        if (ssid.empty() || contains_control_chars(ssid)) return PL_ERR_INVALID_ARG;
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine &&
            inst->pctx->hub->engine->faults().check_and_fire(FaultKind::WifiAssocFailed, inst->adapter, "wifi",
                                                             inst->pctx->hub->engine->now_ns(), nullptr, "auth rejected")) {
            return PL_ERR_SECURITY;
        }
        inst->associated = true;
        inst->current_ssid = ssid;
        inst->current_bssid = "02:50:4C:AA:00:01";
        out["associated"] = true;
        out["ssid"] = ssid;
    } else if (act == "disassociate") {
        if (!inst->is_virtual && !inst->allow_explicit_associate) return PL_ERR_PERMISSION_DENIED;
        inst->associated = false;
        inst->current_ssid.clear();
        out["associated"] = false;
    } else if (act == "status") {
        out["adapter"] = inst->adapter;
        out["associated"] = inst->associated;
        out["ssid"] = inst->current_ssid;
        out["rssi_dbm"] = static_cast<int64_t>(inst->rssi_dbm);
    } else {
        return PL_ERR_UNSUPPORTED;
    }

    std::string s = out.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_discover(void*, const char*, char* out_json, size_t* inout_len) {
    JsonValue arr = JsonValue::array();
    /* Virtual Wi-Fi radio */
    {
        JsonValue d = JsonValue::object();
        d["logical_device_id"] = "sim-wifi-vradio0";
        d["topology_key"] = "virtual:wifi:vradio0";
        d["transport_kind"] = "wifi";
        d["display_name"] = "PeripheralLink Virtual Wi-Fi Radio (vradio0)";
        d["is_virtual"] = true;
        d["fidelity"] = "V1";
        arr.push_back(std::move(d));
    }
#if defined(_WIN32)
    /*
     * Read-only Windows Native Wifi adapter enumeration loaded dynamically from wlanapi.dll
     * (Legacy compatibility: binaries launch cleanly on Windows Server Core, Windows 7
     * without WLAN AutoConfig, and Windows XP without static wlanapi.dll import failures).
     * Never modifies host profiles or associations.
     */
    HMODULE h_wlan = LoadLibraryW(L"wlanapi.dll");
    if (h_wlan) {
        using WlanOpenHandleFn = DWORD(WINAPI*)(DWORD, PVOID, PDWORD, PHANDLE);
        using WlanEnumInterfacesFn = DWORD(WINAPI*)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*);
        using WlanFreeMemoryFn = VOID(WINAPI*)(PVOID);
        using WlanCloseHandleFn = DWORD(WINAPI*)(HANDLE, PVOID);

        auto pOpen  = reinterpret_cast<WlanOpenHandleFn>(GetProcAddress(h_wlan, "WlanOpenHandle"));
        auto pEnum  = reinterpret_cast<WlanEnumInterfacesFn>(GetProcAddress(h_wlan, "WlanEnumInterfaces"));
        auto pFree  = reinterpret_cast<WlanFreeMemoryFn>(GetProcAddress(h_wlan, "WlanFreeMemory"));
        auto pClose = reinterpret_cast<WlanCloseHandleFn>(GetProcAddress(h_wlan, "WlanCloseHandle"));

        if (pOpen && pEnum && pFree && pClose) {
            DWORD neg_ver = 0;
            HANDLE client = nullptr;
            if (pOpen(2, nullptr, &neg_ver, &client) == ERROR_SUCCESS && client) {
                PWLAN_INTERFACE_INFO_LIST list = nullptr;
                if (pEnum(client, nullptr, &list) == ERROR_SUCCESS && list) {
                    for (DWORD i = 0; i < list->dwNumberOfItems; ++i) {
                        const auto& info = list->InterfaceInfo[i];
                        char desc[256] = {};
                        WideCharToMultiByte(CP_UTF8, 0, info.strInterfaceDescription, -1, desc, sizeof(desc), nullptr, nullptr);
                        JsonValue d = JsonValue::object();
                        d["logical_device_id"] = "native-wifi-" + std::to_string(i);
                        d["topology_key"] = "native:wifi:" + std::to_string(i);
                        d["transport_kind"] = "wifi";
                        d["display_name"] = std::string(desc);
                        d["is_virtual"] = false;
                        d["fidelity"] = "unverified";
                        arr.push_back(std::move(d));
                    }
                    pFree(list);
                }
                pClose(client, nullptr);
            }
        }
        FreeLibrary(h_wlan);
    }
#elif defined(__linux__)
    /* Read-only Linux nl80211 wireless interface enumeration via NETLINK_GENERIC (zero libnl dep). */
    nl80211_native::Client nl;
    if (nl.open(500u) == PL_OK) {
        std::vector<nl80211_native::NlIfaceInfo> ifaces;
        if (nl.list_interfaces(ifaces, 500u) == PL_OK) {
            for (const auto& fi : ifaces) {
                JsonValue d = JsonValue::object();
                d["logical_device_id"] = "native-wifi-" + fi.ifname;
                d["topology_key"] = "native:wifi:" + fi.ifname;
                d["transport_kind"] = "wifi";
                d["display_name"] = "Linux Wi-Fi " + fi.ifname + " (" + nl80211_native::iftype_name(fi.iftype) + ")";
                d["adapter"] = fi.ifname;
                d["ifindex"] = static_cast<int64_t>(fi.ifindex);
                d["wiphy"] = static_cast<int64_t>(fi.wiphy);
                d["iftype"] = nl80211_native::iftype_name(fi.iftype);
                d["mac"] = fi.mac;
                d["frequency_mhz"] = static_cast<int64_t>(fi.freq_mhz);
                d["is_virtual"] = false;
                d["fidelity"] = is_mac80211_hwsim_iface(fi.ifname) ? "V4" : "unverified";
                arr.push_back(std::move(d));
            }
        }
    }
#endif
    std::string s = arr.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_shutdown(void* ctx) { delete static_cast<WifiProviderCtx*>(ctx); return PL_OK; }

const char* const kWifiSchemes[] = {"wifi", "sim-wifi", nullptr};
const char* const kWifiCaps[]    = {"device", "management", nullptr};

const PlDeviceVTableV1     kWifiDevVt  = {&wifi_open, &wifi_close, &wifi_reset, &wifi_get_info, &wifi_get_state};
const PlManagementVTableV1 kWifiMgmtVt = {&wifi_mgmt_query};

} // namespace

PlProviderDescriptorV1 make_wifi_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new WifiProviderCtx{std::move(sim_hub)};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.wifi";
    d.transport_kind = "wifi";
    d.display_name = "Wi-Fi Access Management (Native Read-Only / Virtual Radio)";
    d.version = "0.4.0";
    d.uri_schemes = kWifiSchemes;
    d.capabilities = kWifiCaps;
    d.config_schema_json = kWifiConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V4;
    d.provider_ctx = ctx;
    d.parse_uri = &wifi_parse_uri;
    d.validate_config = &wifi_validate;
    d.create_instance = &wifi_create;
    d.destroy_instance = &wifi_destroy;
    d.discover = &wifi_discover;
    d.shutdown = &wifi_shutdown;
    d.device_vtable = &kWifiDevVt;
    d.management_vtable = &kWifiMgmtVt;
    return d;
}

} // namespace pl
