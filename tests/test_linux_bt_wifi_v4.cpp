/*
 * PeripheralLink SDK — Linux V4 Native Bluetooth (AF_BLUETOOTH RFCOMM & L2CAP)
 * and Wi-Fi (nl80211) KVM Guest Verification.
 *
 * Runs strictly inside a disposable Linux KVM guest with:
 *   - hci_vhci + BlueZ btvirt (2 controllers; requests RFC 9542 00:00:5E:00:53:20/21 via MGMT_OP_SET_PUBLIC_ADDRESS and logs exact status if hci_vhci lacks set_bdaddr)
 *   - mac80211_hwsim + hostapd (2 radios, synthetic SSID PL-Hwsim-TestNet, RFC 9542 BSSID 00:00:5E:00:53:30)
 */

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"

#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#ifndef SOL_BLUETOOTH
#define SOL_BLUETOOTH 274
#endif
#ifndef BTPROTO_L2CAP
#define BTPROTO_L2CAP 0
#endif
#ifndef BTPROTO_HCI
#define BTPROTO_HCI 1
#endif
#ifndef BTPROTO_RFCOMM
#define BTPROTO_RFCOMM 3
#endif
#ifndef HCI_DEV_NONE
#define HCI_DEV_NONE 0xffff
#endif
#ifndef HCI_CHANNEL_CONTROL
#define HCI_CHANNEL_CONTROL 3
#endif
#ifndef HCIGETDEVINFO
#define HCIGETDEVINFO _IOR('H', 211, int)
#endif
#ifndef BT_SECURITY
#define BT_SECURITY 4
#endif
#ifndef BT_SECURITY_LOW
#define BT_SECURITY_LOW 1
#endif

namespace {

struct BdAddr { uint8_t b[6]; };
struct SockAddrRc { sa_family_t rc_family; BdAddr rc_bdaddr; uint8_t rc_channel; };
struct SockAddrL2 { sa_family_t l2_family; uint16_t l2_psm; BdAddr l2_bdaddr; uint16_t l2_cid; uint8_t l2_bdaddr_type; };
struct BtSecurity { uint8_t level; uint8_t key_size; };
struct SockAddrHci { sa_family_t hci_family; unsigned short hci_dev; unsigned short hci_channel; };
struct HciDevInfo {
    uint16_t dev_id;
    char name[8];
    BdAddr bdaddr;
    uint32_t flags;
    uint8_t type;
    uint8_t features[8];
    uint32_t pkt_type;
    uint32_t link_policy;
    uint32_t link_mode;
    uint16_t acl_mtu;
    uint16_t acl_pkts;
    uint16_t sco_mtu;
    uint16_t sco_pkts;
    uint32_t stat[10];
};

std::string query_hci_addr(uint16_t idx) {
    int fd = ::socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) return {};
    HciDevInfo di{};
    di.dev_id = idx;
    int rc = ::ioctl(fd, HCIGETDEVINFO, &di);
    ::close(fd);
    if (rc != 0) return {};
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                  di.bdaddr.b[5], di.bdaddr.b[4], di.bdaddr.b[3],
                  di.bdaddr.b[2], di.bdaddr.b[1], di.bdaddr.b[0]);
    return std::string(buf);
}

bool parse_bd(std::string_view s, BdAddr& out) {
    if (s.size() != 17) return false;
    unsigned v[6]{};
    if (std::sscanf(std::string(s).c_str(), "%2x:%2x:%2x:%2x:%2x:%2x",
                    &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; ++i) out.b[5 - i] = static_cast<uint8_t>(v[i]);
    return true;
}

uint16_t htole16_local(uint16_t v) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return static_cast<uint16_t>((v >> 8) | (v << 8));
#else
    return v;
#endif
}

std::string to_upper(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

std::vector<std::byte> to_bytes(std::string_view s) {
    std::vector<std::byte> v(s.size());
    std::memcpy(v.data(), s.data(), s.size());
    return v;
}

std::string from_bytes(const std::byte* p, size_t n) {
    return std::string(reinterpret_cast<const char*>(p), n);
}

bool read_exact_or_line(pl::IStream* st, size_t want, uint32_t timeout_ms, std::string& out) {
    out.clear();
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::byte buf[256];
    while (out.size() < want && std::chrono::steady_clock::now() < end) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
        auto r = st->read(std::span<std::byte>(buf, std::min(sizeof(buf), want - out.size())),
                          pl::Deadline::from_ms(static_cast<uint32_t>(std::max<int64_t>(1, rem))));
        if (r && *r > 0) {
            out += from_bytes(buf, *r);
        } else if (!r && r.error().code != pl::ErrorCode::Timeout) {
            std::cerr << "stream read error: " << r.error().message << "\n";
            return false;
        }
    }
    return out.size() == want;
}

bool write_all(pl::IStream* st, std::string_view data, uint32_t timeout_ms) {
    auto bytes = to_bytes(data);
    size_t sent = 0;
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (sent < bytes.size() && std::chrono::steady_clock::now() < end) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
        auto w = st->write(std::span<const std::byte>(bytes.data() + sent, bytes.size() - sent),
                           pl::Deadline::from_ms(static_cast<uint32_t>(std::max<int64_t>(1, rem))));
        if (w && *w > 0) sent += *w;
        else {
            std::cerr << "stream write error: " << (w ? "0 bytes" : w.error().message) << "\n";
            return false;
        }
    }
    return sent == bytes.size();
}

int run_cmd(const std::string& cmd) {
    int rc = std::system(cmd.c_str());
    return rc;
}

uint16_t read_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
void write_le16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

int open_mgmt_socket() {
    int fd = ::socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, BTPROTO_HCI);
    if (fd < 0) return -1;
    SockAddrHci sa{};
    sa.hci_family = AF_BLUETOOTH;
    sa.hci_dev = HCI_DEV_NONE;
    sa.hci_channel = HCI_CHANNEL_CONTROL;
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

/* Synchronous Linux Bluetooth MGMT (HCI_CHANNEL_CONTROL) transaction.
 * Returns kernel MGMT status byte (0 = success), or -1 on transport/timeout error. */
int mgmt_cmd(int fd, uint16_t opcode, uint16_t index,
             const uint8_t* params, uint16_t param_len,
             std::vector<uint8_t>& out_data, int timeout_ms = 5000) {
    std::vector<uint8_t> req(6 + param_len);
    write_le16(&req[0], opcode);
    write_le16(&req[2], index);
    write_le16(&req[4], param_len);
    if (param_len > 0 && params) std::memcpy(&req[6], params, param_len);
    /* Note: Linux net/bluetooth/hci_sock.c hci_mgmt_cmd() returns 0 (not req.size())
     * after queuing MGMT_EV_CMD_STATUS on early rejections such as INVALID_INDEX
     * during HCI_SETUP; only negative returns indicate a socket write error. */
    errno = 0;
    ssize_t w = ::write(fd, req.data(), req.size());
    if (w < 0) {
        int we = errno;
        std::cerr << "mgmt write opcode=0x" << std::hex << opcode << std::dec
                  << " idx=" << index << " w=" << w << " errno=" << we << "\n";
        return (we == EAGAIN || we == EINTR) ? 0x0a : -1;
    }
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    uint8_t buf[1024];
    while (std::chrono::steady_clock::now() < end) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            end - std::chrono::steady_clock::now()).count();
        struct pollfd pfd{fd, POLLIN, 0};
        int prc = ::poll(&pfd, 1, static_cast<int>(std::max<int64_t>(1, rem)));
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) continue;
            break;
        }
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 6) continue;
        uint16_t ev = read_le16(&buf[0]);
        uint16_t ev_idx = read_le16(&buf[2]);
        uint16_t ev_len = read_le16(&buf[4]);
        if (n < static_cast<ssize_t>(6 + ev_len)) continue;
        if ((ev == 0x0001u || ev == 0x0002u) && ev_idx == index && ev_len >= 3) {
            uint16_t resp_op = read_le16(&buf[6]);
            if (resp_op == opcode) {
                uint8_t status = buf[8];
                out_data.assign(buf + 9, buf + 6 + ev_len);
                return static_cast<int>(status);
            }
        }
    }
    std::cerr << "mgmt timeout opcode=0x" << std::hex << opcode << std::dec
              << " idx=" << index << "\n";
    return -1;
}

int mgmt_cmd_retry(int fd, uint16_t opcode, uint16_t index,
                   const uint8_t* params, uint16_t param_len,
                   std::vector<uint8_t>& out_data) {
    for (int attempt = 0; attempt < 50; ++attempt) {
        int st = mgmt_cmd(fd, opcode, index, params, param_len, out_data);
        if (st == 0) return 0;
        /* Retry BUSY (0x0A), IN_PROGRESS (0x0E), INVALID_INDEX (0x11) during HCI_SETUP */
        if (st != 0x0a && st != 0x0e && st != 0x11) return st;
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }
    return 0x0a;
}

/* Configure an HCI controller directly via kernel MGMT socket (bypassing btmgmt CLI
 * index-selection/output-ordering quirks) so HCI_AUTO_OFF is cleared cleanly and
 * both hci0 and hci1 remain powered & connectable across all test cycles. */
/* Attempt to set the controller public address via MGMT_OP_SET_PUBLIC_ADDRESS (0x0039)
 * while powered off. Returns kernel MGMT status byte (0 = success), or -1 on error. */
const char* mgmt_status_name(int st) {
    switch (st) {
        case 0x00: return "Success";
        case 0x01: return "Unknown Command";
        case 0x02: return "Not Connected";
        case 0x03: return "Failed";
        case 0x0a: return "Busy";
        case 0x0b: return "Rejected";
        case 0x0c: return "Not Supported";
        case 0x0d: return "Invalid Parameters";
        case 0x0f: return "Not Powered";
        case 0x11: return "Invalid Index";
        default:   return "Other";
    }
}

bool configure_hci_mgmt(int mgmt_fd, uint16_t idx, bool discov,
                        const std::string& want_addr, int& out_set_addr_status) {
    constexpr uint16_t kOpReadInfo = 0x0004;
    constexpr uint16_t kOpSetPowered = 0x0005;
    constexpr uint16_t kOpSetDiscoverable = 0x0006;
    constexpr uint16_t kOpSetConnectable = 0x0007;
    constexpr uint16_t kOpSetSsp = 0x000B;
    constexpr uint16_t kOpSetBredr = 0x002A;
    constexpr uint16_t kOpSetPublicAddress = 0x0039;
    constexpr uint32_t kPowered = 1u << 0;
    constexpr uint32_t kConnectable = 1u << 1;
    constexpr uint32_t kDiscoverable = 1u << 3;
    constexpr uint32_t kBredr = 1u << 7;
    out_set_addr_status = -1;

    std::vector<uint8_t> data;
    int st = mgmt_cmd_retry(mgmt_fd, kOpReadInfo, idx, nullptr, 0, data);
    if (st != 0 || data.size() < 17) {
        std::cerr << "configure_hci_mgmt(" << idx << ") READ_INFO failed st=0x"
                  << std::hex << st << std::dec << " len=" << data.size() << "\n";
        return false;
    }
    uint32_t cur = read_le32(&data[13]);

    uint8_t zero = 0, one = 1;
    if (cur & kPowered) {
        st = mgmt_cmd_retry(mgmt_fd, kOpSetPowered, idx, &zero, 1, data);
        if (st != 0) {
            std::cerr << "configure_hci_mgmt(" << idx << ") SET_POWERED(0) st=0x"
                      << std::hex << st << std::dec << "\n";
            return false;
        }
    }
    BdAddr want_bd{};
    if (parse_bd(want_addr, want_bd)) {
        out_set_addr_status = mgmt_cmd_retry(mgmt_fd, kOpSetPublicAddress, idx, want_bd.b, 6, data);
        if (out_set_addr_status == 0) {
            std::cout << "hci" << idx << " MGMT_OP_SET_PUBLIC_ADDRESS(" << want_addr << ") -> Success\n";
        } else {
            std::cout << "hci" << idx << " MGMT_OP_SET_PUBLIC_ADDRESS(" << want_addr
                      << ") -> status=0x" << std::hex << out_set_addr_status << std::dec
                      << " (" << mgmt_status_name(out_set_addr_status)
                      << "; kernel hci_vhci does not implement hdev->set_bdaddr so btvirt's default address remains)\n";
        }
    }
    st = mgmt_cmd_retry(mgmt_fd, kOpSetBredr, idx, &one, 1, data);
    if (st != 0 && st != 0x0d /* rejected if already fixed */) {
        std::cerr << "configure_hci_mgmt(" << idx << ") SET_BREDR(1) st=0x"
                  << std::hex << st << std::dec << "\n";
    }
    st = mgmt_cmd_retry(mgmt_fd, kOpSetSsp, idx, &zero, 1, data);
    if (st != 0) {
        std::cerr << "configure_hci_mgmt(" << idx << ") SET_SSP(0) st=0x"
                  << std::hex << st << std::dec << "\n";
    }
    st = mgmt_cmd_retry(mgmt_fd, kOpSetConnectable, idx, &one, 1, data);
    if (st != 0) {
        std::cerr << "configure_hci_mgmt(" << idx << ") SET_CONNECTABLE(1) st=0x"
                  << std::hex << st << std::dec << "\n";
        return false;
    }
    st = mgmt_cmd_retry(mgmt_fd, kOpSetPowered, idx, &one, 1, data);
    if (st != 0) {
        std::cerr << "configure_hci_mgmt(" << idx << ") SET_POWERED(1) st=0x"
                  << std::hex << st << std::dec << "\n";
        return false;
    }
    if (discov) {
        uint8_t dp[3] = {1u, 0u, 0u}; /* discoverable=1 (general), timeout=0 (indefinite) */
        st = mgmt_cmd_retry(mgmt_fd, kOpSetDiscoverable, idx, dp, 3, data);
        if (st != 0) {
            std::cerr << "configure_hci_mgmt(" << idx << ") SET_DISCOVERABLE(1) st=0x"
                      << std::hex << st << std::dec << "\n";
            return false;
        }
    }
    uint32_t final_settings = (data.size() >= 4) ? read_le32(&data[0]) : 0u;
    uint32_t want = kPowered | kConnectable | kBredr | (discov ? kDiscoverable : 0u);
    std::cout << "hci" << idx << " MGMT configured: settings=0x" << std::hex << final_settings
              << " want_mask=0x" << want << std::dec << std::endl;
    return (final_settings & want) == want;
}

std::string read_file_trim(const std::string& p) {
    std::ifstream f(p);
    std::string s;
    if (!f || !std::getline(f, s)) return {};
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ')) s.pop_back();
    return s;
}

bool wait_for_file(const std::string& p, int timeout_ms) {
    for (int i = 0; i < timeout_ms / 50; ++i) {
        if (access(p.c_str(), F_OK) == 0) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return false;
}

bool wait_hci_acl_idle(int timeout_ms) {
    auto start = std::chrono::steady_clock::now();
    bool saw_conn = false;
    while (true) {
        bool any = false;
        if (DIR* d = ::opendir("/sys/class/bluetooth")) {
            while (struct dirent* e = ::readdir(d)) {
                if (std::strncmp(e->d_name, "hci0:", 5) == 0 ||
                    std::strncmp(e->d_name, "hci1:", 5) == 0) {
                    any = true;
                    break;
                }
            }
            ::closedir(d);
        }
        if (any) saw_conn = true;
        if (!any) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            std::cout << "  wait_hci_acl_idle: idle after " << elapsed
                      << " ms (saw_conn=" << saw_conn << ")" << std::endl;
            return true;
        }
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed >= timeout_ms) {
            std::cerr << "  wait_hci_acl_idle: TIMEOUT after " << elapsed << " ms\n";
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string out_json = "/tmp/bt-wifi-v4-kvm-summary.json";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--out-json") == 0) out_json = argv[++i];
    }

    bool bt_discover_ok = false;
    bool bt_rfcomm_ok = false;
    bool bt_rfcomm_timeout_cancel_ok = false;
    bool bt_l2cap_ok = false;
    bool wifi_discover_ok = false;
    bool wifi_status_ok = false;
    bool wifi_scan_ok = false;
    bool wifi_assoc_denied_ok = false;
    bool wifi_assoc_ok = false;
    bool wifi_udp_ok = false;
    bool wifi_sdk_udp_ok = false;
    bool wifi_udp_bad_iface_rejected_ok = false;
    bool wifi_non_hwsim_unverified_ok = false;
    int hci0_set_addr_status = -1;
    int hci1_set_addr_status = -1;
    std::string wifi_bssid_seen;
    int failures = 0;

    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(4242);
    pl::ProviderRegistry reg(diag);
    if (!reg.register_provider(pl::make_bluetooth_provider_descriptor(hub)) ||
        !reg.register_provider(pl::make_wifi_provider_descriptor(hub)) ||
        !reg.register_provider(pl::make_ethernet_provider_descriptor(hub))) {
        std::cerr << "Failed to register providers\n";
        return 1;
    }

    /* ==================== 1. Bluetooth (hci_vhci + btvirt) ==================== */
    std::cout << "=== [1/2] Bluetooth V3 (AF_BLUETOOTH RFCOMM & L2CAP over hci_vhci + btvirt) ===\n";
    (void)run_cmd("modprobe bluetooth || true");
    (void)run_cmd("modprobe rfcomm");
    (void)run_cmd("modprobe hci_vhci");

    std::string btvirt_bin;
    for (const char* cand : {"/usr/bin/btvirt", "/usr/libexec/bluetooth/btvirt", "/usr/lib/bluetooth/btvirt"}) {
        if (access(cand, X_OK) == 0) { btvirt_bin = cand; break; }
    }
    if (btvirt_bin.empty()) {
        std::cerr << "ERROR: btvirt binary not found\n";
        failures++;
    } else {
        (void)run_cmd("pkill -x btvirt 2>/dev/null || true");
        std::string launch = btvirt_bin + " -l2 >/tmp/pl_btvirt_v4.log 2>&1 & echo $! > /tmp/pl_btvirt_v4.pid";
        (void)run_cmd(launch);

        bool ready = wait_for_file("/sys/class/bluetooth/hci0", 5000) &&
                     wait_for_file("/sys/class/bluetooth/hci1", 5000);
        const std::string srv_addr = "00:00:5E:00:53:20";
        const std::string cli_addr = "00:00:5E:00:53:21";
        int mgmt_fd = -1;
        if (ready) {
            mgmt_fd = open_mgmt_socket();
            bool cfg0 = (mgmt_fd >= 0) && configure_hci_mgmt(mgmt_fd, 0, true, srv_addr, hci0_set_addr_status);
            bool cfg1 = (mgmt_fd >= 0) && configure_hci_mgmt(mgmt_fd, 1, false, cli_addr, hci1_set_addr_status);
            if (!cfg0 || !cfg1) {
                std::cerr << "ERROR: configure_hci_mgmt failed mgmt_fd=" << mgmt_fd
                          << " cfg0=" << cfg0 << " cfg1=" << cfg1 << "\n";
                (void)run_cmd("btmgmt info 2>&1 || true");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(300));

            std::string actual0 = to_upper(query_hci_addr(0));
            std::string actual1 = to_upper(query_hci_addr(1));
            if (actual0.empty()) actual0 = to_upper(read_file_trim("/sys/class/bluetooth/hci0/address"));
            if (actual1.empty()) actual1 = to_upper(read_file_trim("/sys/class/bluetooth/hci1/address"));
            std::cout << "hci0=" << actual0 << " hci1=" << actual1 << "\n";

            auto devs = reg.discover_kind("bluetooth");
            bool found0 = false, found1 = false;
            if (devs) {
                for (const auto& d : *devs) {
                    if (d.logical_device_id == "native-bt-hci0" && d.fidelity == pl::FidelityLevel::V3) found0 = true;
                    if (d.logical_device_id == "native-bt-hci1" && d.fidelity == pl::FidelityLevel::V3) found1 = true;
                }
            }
            bt_discover_ok = found0 && found1;
            std::cout << "bt_discover_ok=" << bt_discover_ok << "\n";

            /* 1a/1b. Run 3 back-to-back RFCOMM -> L2CAP cycles, waiting for kernel
             * HCI_DISCONN_TIMEOUT ACL teardown between sockets so L2CAP connect()
             * does not race an in-flight HCI disconnect (EHOSTUNREACH). */
            BdAddr bd0{};
            const int kBtCycles = 3;
            int rfcomm_passes = 0;
            int l2cap_passes = 0;
            int cancel_passes = 0;
            if (parse_bd(actual0, bd0)) {
                for (int cycle = 1; cycle <= kBtCycles; ++cycle) {
                    bool cyc_rfcomm = false;
                    bool cyc_cancel = false;
                    bool cyc_l2cap = false;

                    /* 1a. RFCOMM server + SDK client round-trip */
                    int lfd = ::socket(AF_BLUETOOTH, SOCK_STREAM | SOCK_CLOEXEC, BTPROTO_RFCOMM);
                    if (lfd >= 0) {
                        BtSecurity sec{BT_SECURITY_LOW, 0};
                        (void)::setsockopt(lfd, SOL_BLUETOOTH, BT_SECURITY, &sec, sizeof(sec));
                        SockAddrRc sa{};
                        sa.rc_family = AF_BLUETOOTH;
                        sa.rc_bdaddr = bd0;
                        sa.rc_channel = 1;
                        if (::bind(lfd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) == 0 &&
                            ::listen(lfd, 1) == 0) {
                            std::thread srv([&]() {
                                struct pollfd pfd{lfd, POLLIN, 0};
                                if (::poll(&pfd, 1, 8000) > 0) {
                                    int cfd = ::accept(lfd, nullptr, nullptr);
                                    if (cfd >= 0) {
                                        char buf[64]{};
                                        size_t got = 0;
                                        while (got < 19) {
                                            ssize_t n = ::recv(cfd, buf + got, 19 - got, 0);
                                            if (n <= 0) break;
                                            got += static_cast<size_t>(n);
                                        }
                                        if (got == 19 && std::memcmp(buf, "PL-RFCOMM-PING-2026", 19) == 0) {
                                            (void)::send(cfd, "PL-RFCOMM-PONG-2026", 19, MSG_NOSIGNAL);
                                        }
                                        /* Stay open briefly so client tests timeout + cancel */
                                        std::this_thread::sleep_for(std::chrono::milliseconds(400));
                                        ::close(cfd);
                                    }
                                }
                            });
                            std::this_thread::sleep_for(std::chrono::milliseconds(150));
                            std::string uri = "bt:" + actual0 + "?mode=classic_spp&channel=1&local=" + actual1 + "&backend=native";
                            auto cdev = reg.create_from_uri(uri);
                            if (cdev) {
                                auto op = (*cdev)->open(pl::Deadline::from_ms(8000));
                                if (op) {
                                    auto* st = (*cdev)->as_stream();
                                    std::string reply;
                                    if (st) {
                                        /* The read waits first, and the write of another thread does not wait for it. */
                                        bool got_reply = false;
                                        std::thread reader([&]() { got_reply = read_exact_or_line(st, 19, 5000, reply); });
                                        std::this_thread::sleep_for(std::chrono::milliseconds(200));
                                        auto t0 = std::chrono::steady_clock::now();
                                        bool wrote = write_all(st, "PL-RFCOMM-PING-2026", 5000);
                                        double write_ms =
                                            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                                        reader.join();
                                        std::cout << "RFCOMM_WRITE_WHILE_READING_MS=" << write_ms << std::endl;
                                        cyc_rfcomm = wrote && write_ms < 50 && got_reply && reply == "PL-RFCOMM-PONG-2026";
                                    }
                                    if (st && cyc_rfcomm) {
                                        std::byte tmp[16]{};
                                        auto tr = st->read(tmp, pl::Deadline::from_ms(120));
                                        std::stop_source ss;
                                        ss.request_stop();
                                        auto cr = st->read(tmp, pl::Deadline::from_ms(2000), ss.get_token());
                                        cyc_cancel =
                                            (!tr && tr.error().code == pl::ErrorCode::Timeout) &&
                                            (!cr && cr.error().code == pl::ErrorCode::Cancelled);
                                    }
                                    (void)(*cdev)->close();
                                } else {
                                    std::cerr << "cycle " << cycle << " RFCOMM open failed: " << op.error().message
                                              << " os=" << op.error().os_error << "\n";
                                    (void)run_cmd("echo '  [diag] btvirt alive?' $(kill -0 $(cat /tmp/pl_btvirt_v4.pid) 2>/dev/null && echo YES || echo NO); ls -1 /sys/class/bluetooth 2>&1; btmgmt info 2>&1 || true");
                                }
                            }
                            srv.join();
                        } else {
                            std::cerr << "cycle " << cycle << " RFCOMM bind/listen failed errno=" << errno << "\n";
                        }
                        ::close(lfd);
                    } else {
                        std::cerr << "cycle " << cycle << " RFCOMM socket failed errno=" << errno << "\n";
                    }

                    (void)wait_hci_acl_idle(10000);

                    /* 1b. L2CAP SOCK_SEQPACKET server + SDK client round-trip */
                    int l2fd = ::socket(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_CLOEXEC, BTPROTO_L2CAP);
                    if (l2fd >= 0) {
                        BtSecurity sec{BT_SECURITY_LOW, 0};
                        (void)::setsockopt(l2fd, SOL_BLUETOOTH, BT_SECURITY, &sec, sizeof(sec));
                        SockAddrL2 sa{};
                        sa.l2_family = AF_BLUETOOTH;
                        sa.l2_psm = htole16_local(0x1001);
                        sa.l2_bdaddr = bd0;
                        if (::bind(l2fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) == 0 &&
                            ::listen(l2fd, 1) == 0) {
                            std::thread srv([&]() {
                                struct pollfd pfd{l2fd, POLLIN, 0};
                                if (::poll(&pfd, 1, 8000) > 0) {
                                    int cfd = ::accept(l2fd, nullptr, nullptr);
                                    if (cfd >= 0) {
                                        char buf[64]{};
                                        ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
                                        if (n == 18 && std::memcmp(buf, "PL-L2CAP-PING-2026", 18) == 0) {
                                            (void)::send(cfd, "PL-L2CAP-PONG-2026", 18, MSG_NOSIGNAL);
                                        }
                                        std::this_thread::sleep_for(std::chrono::milliseconds(150));
                                        ::close(cfd);
                                    }
                                }
                            });
                            std::this_thread::sleep_for(std::chrono::milliseconds(150));
                            std::string uri = "bt:" + actual0 + "?mode=classic_l2cap&psm=0x1001&local=" + actual1 + "&backend=native";
                            auto cdev = reg.create_from_uri(uri);
                            if (cdev) {
                                auto op = (*cdev)->open(pl::Deadline::from_ms(8000));
                                if (op) {
                                    auto* st = (*cdev)->as_stream();
                                    std::string reply;
                                    if (st && write_all(st, "PL-L2CAP-PING-2026", 5000) &&
                                        read_exact_or_line(st, 18, 5000, reply) &&
                                        reply == "PL-L2CAP-PONG-2026") {
                                        cyc_l2cap = true;
                                    }
                                    (void)(*cdev)->close();
                                } else {
                                    std::cerr << "cycle " << cycle << " L2CAP open failed: " << op.error().message
                                              << " os=" << op.error().os_error << "\n";
                                    (void)run_cmd("echo '  [diag] btvirt alive?' $(kill -0 $(cat /tmp/pl_btvirt_v4.pid) 2>/dev/null && echo YES || echo NO); ls -1 /sys/class/bluetooth 2>&1; btmgmt info 2>&1 || true");
                                }
                            }
                            srv.join();
                        } else {
                            std::cerr << "cycle " << cycle << " L2CAP bind/listen failed errno=" << errno << "\n";
                        }
                        ::close(l2fd);
                    } else {
                        std::cerr << "cycle " << cycle << " L2CAP socket failed errno=" << errno << "\n";
                    }

                    if (cyc_rfcomm) rfcomm_passes++;
                    if (cyc_cancel) cancel_passes++;
                    if (cyc_l2cap) l2cap_passes++;
                    std::cout << "BT cycle " << cycle << "/" << kBtCycles
                              << ": rfcomm=" << cyc_rfcomm
                              << " timeout_cancel=" << cyc_cancel
                              << " l2cap=" << cyc_l2cap << std::endl;
                    if (!cyc_rfcomm || !cyc_l2cap) {
                        break;
                    }
                    if (cycle < kBtCycles) {
                        (void)wait_hci_acl_idle(10000);
                    }
                }
                bt_rfcomm_ok = (rfcomm_passes == kBtCycles);
                bt_rfcomm_timeout_cancel_ok = (cancel_passes == kBtCycles);
                bt_l2cap_ok = (l2cap_passes == kBtCycles);
            }
        } else {
            std::cerr << "ERROR: hci0/hci1 did not appear\n";
            (void)run_cmd("ls -la /sys/class/bluetooth /dev/vhci 2>&1 || true");
        }
        if (mgmt_fd >= 0) {
            ::close(mgmt_fd);
            mgmt_fd = -1;
        }
        (void)run_cmd("if [ -f /tmp/pl_btvirt_v4.pid ]; then kill $(cat /tmp/pl_btvirt_v4.pid) 2>/dev/null || true; fi");
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
    if (!bt_discover_ok) failures++;
    if (!bt_rfcomm_ok) failures++;
    if (!bt_rfcomm_timeout_cancel_ok) failures++;
    if (!bt_l2cap_ok) failures++;
    std::cout << "BT results: discover=" << bt_discover_ok << " rfcomm=" << bt_rfcomm_ok
              << " timeout_cancel=" << bt_rfcomm_timeout_cancel_ok << " l2cap=" << bt_l2cap_ok << "\n";

    /* ==================== 2. Wi-Fi (nl80211 + mac80211_hwsim) ==================== */
    std::cout << "=== [2/2] Wi-Fi V4 (nl80211 over mac80211_hwsim + hostapd) ===\n";
    (void)run_cmd("modprobe -r mac80211_hwsim 2>/dev/null || true");
    if (run_cmd("modprobe mac80211_hwsim radios=2") != 0) {
        std::cerr << "ERROR: modprobe mac80211_hwsim failed\n";
        failures++;
    } else {
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        auto wdevs = reg.discover_kind("wifi");
        bool fw0 = false, fw1 = false;
        if (wdevs) {
            for (const auto& d : *wdevs) {
                if (d.logical_device_id == "native-wifi-wlan0" && d.fidelity == pl::FidelityLevel::V4) fw0 = true;
                if (d.logical_device_id == "native-wifi-wlan1" && d.fidelity == pl::FidelityLevel::V4) fw1 = true;
            }
        }
        wifi_discover_ok = fw0 && fw1;

        /* Verify non-mac80211_hwsim interface reports fidelity == "unverified" (V0) */
        {
            auto non_hw = reg.create_from_uri("wifi:lo");
            if (non_hw && (*non_hw)->open(pl::Deadline::from_ms(500))) {
                wifi_non_hwsim_unverified_ok = ((*non_hw)->identity().fidelity == pl::FidelityLevel::V0);
                (void)(*non_hw)->close();
            }
        }

        /* Place AP phy (wlan0) into isolated netns pl-ap so UDP traverses mac80211_hwsim rather than loopback */
        (void)run_cmd("mkdir -p /var/run/netns && ip netns del pl-ap 2>/dev/null || true");
        (void)run_cmd("ip netns add pl-ap");
        std::string ap_phy = read_file_trim("/sys/class/net/wlan0/phy80211/name");
        if (ap_phy.empty()) ap_phy = "phy0";
        (void)run_cmd("iw phy " + ap_phy + " set netns name pl-ap");
        (void)run_cmd("ip netns exec pl-ap ip link set lo up");
        (void)run_cmd("ip netns exec pl-ap ip link set wlan0 down && ip netns exec pl-ap ip link set wlan0 address 00:00:5e:00:53:30 && ip netns exec pl-ap ip addr add 192.0.2.1/24 dev wlan0 && ip netns exec pl-ap ip link set wlan0 up");
        (void)run_cmd("ip link set wlan1 down 2>/dev/null || true");
        (void)run_cmd("ip link set wlan1 address 00:00:5e:00:53:31 2>/dev/null || true");
        (void)run_cmd("ip link set wlan1 up 2>/dev/null || true");
        {
            std::ofstream hc("/tmp/pl_hostapd_v4.conf");
            hc << "interface=wlan0\n"
               << "driver=nl80211\n"
               << "ssid=PL-Hwsim-TestNet\n"
               << "hw_mode=g\n"
               << "channel=6\n"
               << "wpa=2\n"
               << "wpa_passphrase=pl-ephemeral-test-pass\n"
               << "wpa_key_mgmt=WPA-PSK\n"
               << "rsn_pairwise=CCMP\n";
        }
        (void)run_cmd("ip netns exec pl-ap hostapd -B -P /tmp/pl_hostapd_v4.pid /tmp/pl_hostapd_v4.conf >/tmp/pl_hostapd_v4.log 2>&1");
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));

        auto sta = reg.create_from_uri("wifi:wlan1");
        if (sta && (*sta)->open(pl::Deadline::from_ms(2000))) {
            auto* mgmt = (*sta)->as_management();
            if (mgmt) {
                auto st = mgmt->query("status", pl::JsonValue::object(), pl::Deadline::from_ms(2000));
                if (st && st->find("backend") && st->find("backend")->as_string() == "nl80211" &&
                    st->find("adapter") && st->find("adapter")->as_string() == "wlan1") {
                    wifi_status_ok = true;
                } else {
                    std::cerr << "wifi status failed: " << (st ? st->dump() : st.error().message) << "\n";
                }
                for (int attempt = 0; attempt < 3 && !wifi_scan_ok; ++attempt) {
                    auto sc = mgmt->query("scan", pl::JsonValue::object(), pl::Deadline::from_ms(5000));
                    if (sc && sc->find("networks")) {
                        for (const auto& n : sc->find("networks")->as_array()) {
                            auto* ss = n.find("ssid");
                            auto* sec = n.find("security");
                            if (ss && ss->as_string() == "PL-Hwsim-TestNet") {
                                std::cout << "Found AP: " << n.dump() << "\n";
                                if (auto* bs = n.find("bssid"); bs && bs->is_string()) {
                                    wifi_bssid_seen = to_upper(bs->as_string());
                                }
                                if (sec && sec->as_string().find("WPA") != std::string::npos) {
                                    wifi_scan_ok = true;
                                }
                            }
                        }
                    } else {
                        std::cerr << "wifi scan attempt " << attempt << " err: " << (sc ? sc->dump() : sc.error().message) << "\n";
                    }
                    if (!wifi_scan_ok) std::this_thread::sleep_for(std::chrono::milliseconds(500));
                }
                pl::JsonValue aa = pl::JsonValue::object();
                aa["ssid"] = "PL-Hwsim-TestNet";
                auto assoc = mgmt->query("associate", aa, pl::Deadline::from_ms(1000));
                wifi_assoc_denied_ok = (!assoc && assoc.error().code == pl::ErrorCode::PermissionDenied);
            }
            (void)(*sta)->close();
        }

        /* Opt-in explicit association + real UDP round-trip across mac80211_hwsim */
        if (wifi_scan_ok && wifi_assoc_denied_ok) {
            pl::JsonValue ecfg = pl::JsonValue::object();
            ecfg["adapter"] = "wlan1";
            ecfg["virtual"] = false;
            ecfg["allow_explicit_associate"] = true;
            auto esta = reg.create_device("wifi", ecfg);
            if (esta && (*esta)->open(pl::Deadline::from_ms(2000))) {
                auto* emgmt = (*esta)->as_management();
                pl::JsonValue aa = pl::JsonValue::object();
                aa["ssid"] = "PL-Hwsim-TestNet";
                aa["passphrase"] = "pl-ephemeral-test-pass";
                auto ar = emgmt ? emgmt->query("associate", aa, pl::Deadline::from_ms(15000))
                                : pl::Result<pl::JsonValue>(std::unexpected(pl::Error::make(pl::ErrorCode::Unsupported, "no mgmt")));
                if (ar && ar->find("associated") && ar->find("associated")->as_bool() &&
                    ar->find("fidelity") && ar->find("fidelity")->as_string() == "V4") {
                    wifi_assoc_ok = true;
                    std::cout << "WIFI_EXPLICIT_ASSOC_OK: " << ar->dump() << std::endl;

                    (void)run_cmd("ip addr flush dev wlan1 && ip addr add 192.0.2.2/24 dev wlan1 && ip link set wlan1 up");
                    auto read_cnt = [](const char* p) -> uint64_t {
                        std::string s = read_file_trim(p);
                        return s.empty() ? 0ULL : std::strtoull(s.c_str(), nullptr, 10);
                    };
                    (void)run_cmd("rm -f /tmp/pl_wifi_udp_srv.ready /tmp/pl_wifi_udp_srv.log");
                    (void)run_cmd(
                        "ip netns exec pl-ap python3 -c \""
                        "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(8); "
                        "s.bind(('192.0.2.1',19202)); open('/tmp/pl_wifi_udp_srv.ready','w').close(); "
                        "d,a=s.recvfrom(256); "
                        "s.sendto(b'PL-WIFI-UDP-PONG-2026' if d==b'PL-WIFI-UDP-PING-2026' else b'BAD', a); s.close()"
                        "\" >/tmp/pl_wifi_udp_srv.log 2>&1 & echo $! > /tmp/pl_wifi_udp_srv.pid");
                    bool srv_ready = wait_for_file("/tmp/pl_wifi_udp_srv.ready", 5000);
                    if (!srv_ready) {
                        std::cerr << "ERROR: AP UDP server did not signal bind readiness within 5000 ms\n";
                    }
                    /* Negative gate: invalid bind_interface must fail open (never silently ignore). */
                    {
                        pl::JsonValue bad_ucfg = pl::JsonValue::object();
                        bad_ucfg["host"] = "192.0.2.1";
                        bad_ucfg["port"] = static_cast<int64_t>(19202);
                        bad_ucfg["protocol"] = "udp";
                        bad_ucfg["bind_interface"] = "pl_no_such_if99";
                        bad_ucfg["virtual"] = false;
                        auto bad_udp = reg.create_device("ethernet", bad_ucfg);
                        if (bad_udp) {
                            auto bad_open = (*bad_udp)->open(pl::Deadline::from_ms(1000));
                            wifi_udp_bad_iface_rejected_ok = !bad_open.has_value();
                            if (bad_open) (void)(*bad_udp)->close();
                        }
                    }

                    uint64_t rx0 = read_cnt("/sys/class/net/wlan1/statistics/rx_packets");
                    uint64_t tx0 = read_cnt("/sys/class/net/wlan1/statistics/tx_packets");

                    /* Positive test: send & receive UDP through SDK ethernet provider bound to wlan1. */
                    std::string udp_reply;
                    std::string udp_peer;
                    bool sdk_send_ok = false;
                    bool sdk_recv_ok = false;
                    if (srv_ready) {
                        pl::JsonValue ucfg = pl::JsonValue::object();
                        ucfg["host"] = "192.0.2.1";
                        ucfg["port"] = static_cast<int64_t>(19202);
                        ucfg["protocol"] = "udp";
                        ucfg["local_bind"] = "192.0.2.2";
                        ucfg["bind_interface"] = "wlan1";
                        ucfg["virtual"] = false;
                        auto udp_dev = reg.create_device("ethernet", ucfg);
                        if (udp_dev && (*udp_dev)->open(pl::Deadline::from_ms(2000))) {
                            auto* dg = (*udp_dev)->as_datagram();
                            auto* st_null = (*udp_dev)->as_stream();
                            if (dg && !st_null) {
                                const std::string_view ping = "PL-WIFI-UDP-PING-2026";
                                std::span<const std::byte> tx(reinterpret_cast<const std::byte*>(ping.data()), ping.size());
                                auto sr = dg->send_to(tx, "", pl::Deadline::from_ms(2000));
                                sdk_send_ok = sr.has_value();
                                if (sdk_send_ok) {
                                    std::vector<std::byte> rx_buf(256);
                                    auto rr = dg->recv_from(rx_buf, pl::Deadline::from_ms(5000));
                                    if (rr.has_value()) {
                                        sdk_recv_ok = true;
                                        udp_reply.assign(reinterpret_cast<const char*>(rx_buf.data()), rr->first);
                                        udp_peer = rr->second;
                                    } else {
                                        std::cerr << "SDK UDP recv_from failed: code=" << static_cast<int>(rr.error().code)
                                                  << " os_err=" << rr.error().os_error
                                                  << " msg=" << rr.error().message << "\n";
                                    }
                                } else {
                                    std::cerr << "SDK UDP send_to failed: code=" << static_cast<int>(sr.error().code)
                                              << " os_err=" << sr.error().os_error
                                              << " msg=" << sr.error().message << "\n";
                                }
                            } else {
                                std::cerr << "SDK UDP capability mismatch (dg=" << (dg != nullptr)
                                          << " stream=" << (st_null != nullptr) << ")\n";
                            }
                            (void)(*udp_dev)->close();
                        } else {
                            std::cerr << "SDK UDP open failed\n";
                        }
                    }
                    uint64_t rx1 = read_cnt("/sys/class/net/wlan1/statistics/rx_packets");
                    uint64_t tx1 = read_cnt("/sys/class/net/wlan1/statistics/tx_packets");
                    wifi_sdk_udp_ok = (sdk_send_ok && sdk_recv_ok &&
                                       udp_reply == "PL-WIFI-UDP-PONG-2026" &&
                                       udp_peer == "192.0.2.1:19202" &&
                                       rx1 > rx0 && tx1 > tx0);
                    wifi_udp_ok = wifi_sdk_udp_ok && wifi_udp_bad_iface_rejected_ok;
                    if (wifi_udp_ok) {
                        std::cout << "SDK_WIFI_UDP_ROUNDTRIP_OK iface=wlan1 sent=PL-WIFI-UDP-PING-2026 recv="
                                  << udp_reply << " peer=" << udp_peer
                                  << " rx=" << rx0 << "->" << rx1
                                  << " tx=" << tx0 << "->" << tx1
                                  << " bad_iface_rejected=" << wifi_udp_bad_iface_rejected_ok << std::endl;
                    } else {
                        std::cerr << "SDK_WIFI_UDP_ROUNDTRIP_FAIL srv_ready=" << srv_ready
                                  << " send=" << sdk_send_ok
                                  << " recv=" << sdk_recv_ok << " reply=" << udp_reply
                                  << " peer=" << udp_peer << " rx=" << rx0 << "->" << rx1
                                  << " tx=" << tx0 << "->" << tx1
                                  << " bad_iface_rejected=" << wifi_udp_bad_iface_rejected_ok << std::endl;
                        (void)run_cmd("cat /tmp/pl_wifi_udp_srv.log 2>/dev/null || true");
                    }
                    (void)run_cmd("if [ -f /tmp/pl_wifi_udp_srv.pid ]; then kill $(cat /tmp/pl_wifi_udp_srv.pid) 2>/dev/null || true; fi; rm -f /tmp/pl_wifi_udp_srv.ready");
                    (void)run_cmd("ip addr del 192.0.2.2/24 dev wlan1 2>/dev/null || true");

                    auto dr = emgmt->query("disassociate", pl::JsonValue::object(), pl::Deadline::from_ms(3000));
                    if (!dr || !dr->find("associated") || dr->find("associated")->as_bool()) {
                        std::cerr << "wifi disassociate failed\n";
                        wifi_assoc_ok = false;
                    }
                } else {
                    std::cerr << "wifi explicit associate failed: " << (ar ? ar->dump() : ar.error().message) << "\n";
                    (void)run_cmd("cat /tmp/pl-wpa-*.log /tmp/pl_hostapd_v4.log 2>/dev/null | tail -n 40 || true");
                }
                (void)(*esta)->close();
            }
        }

        (void)run_cmd("if [ -f /tmp/pl_hostapd_v4.pid ]; then kill $(cat /tmp/pl_hostapd_v4.pid) 2>/dev/null || true; fi");
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        (void)run_cmd("ip netns del pl-ap 2>/dev/null || true");
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        for (int i = 0; i < 10; ++i) {
            if (run_cmd("modprobe -r mac80211_hwsim 2>/dev/null") == 0) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }
    if (!wifi_discover_ok) failures++;
    if (!wifi_status_ok) failures++;
    if (!wifi_scan_ok) failures++;
    if (!wifi_assoc_denied_ok) failures++;
    if (!wifi_assoc_ok) failures++;
    if (!wifi_udp_ok) failures++;
    if (!wifi_non_hwsim_unverified_ok) failures++;
    std::cout << "Wi-Fi results: discover=" << wifi_discover_ok << " status=" << wifi_status_ok
              << " scan=" << wifi_scan_ok << " assoc_denied=" << wifi_assoc_denied_ok
              << " assoc=" << wifi_assoc_ok << " udp=" << wifi_udp_ok
              << " non_hwsim_unverified=" << wifi_non_hwsim_unverified_ok << "\n";

    std::ofstream jf(out_json);
    jf << "{\n"
       << "  \"status\": \"" << (failures == 0 ? "pass" : "fail") << "\",\n"
       << "  \"failures\": " << failures << ",\n"
       << "  \"bluetooth\": {\n"
       << "    \"discover_ok\": " << (bt_discover_ok ? "true" : "false") << ",\n"
       << "    \"rfcomm_ok\": " << (bt_rfcomm_ok ? "true" : "false") << ",\n"
       << "    \"rfcomm_timeout_cancel_ok\": " << (bt_rfcomm_timeout_cancel_ok ? "true" : "false") << ",\n"
       << "    \"l2cap_ok\": " << (bt_l2cap_ok ? "true" : "false") << ",\n"
       << "    \"hci0_set_public_addr_status\": " << hci0_set_addr_status << ",\n"
       << "    \"hci1_set_public_addr_status\": " << hci1_set_addr_status << "\n"
       << "  },\n"
       << "  \"wifi\": {\n"
       << "    \"discover_ok\": " << (wifi_discover_ok ? "true" : "false") << ",\n"
       << "    \"status_ok\": " << (wifi_status_ok ? "true" : "false") << ",\n"
       << "    \"scan_ok\": " << (wifi_scan_ok ? "true" : "false") << ",\n"
       << "    \"assoc_denied_ok\": " << (wifi_assoc_denied_ok ? "true" : "false") << ",\n"
       << "    \"assoc_ok\": " << (wifi_assoc_ok ? "true" : "false") << ",\n"
       << "    \"udp_ok\": " << (wifi_udp_ok ? "true" : "false") << ",\n"
       << "    \"sdk_udp_ok\": " << (wifi_sdk_udp_ok ? "true" : "false") << ",\n"
       << "    \"sdk_udp_bind_invalid_rejected_ok\": " << (wifi_udp_bad_iface_rejected_ok ? "true" : "false") << ",\n"
       << "    \"non_hwsim_unverified_ok\": " << (wifi_non_hwsim_unverified_ok ? "true" : "false") << ",\n"
       << "    \"ap_bssid\": \"" << wifi_bssid_seen << "\"\n"
       << "  }\n"
       << "}\n";
    jf.close();

    return failures == 0 ? 0 : 1;
}
