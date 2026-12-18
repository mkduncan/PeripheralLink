/*
 * PeripheralLink SDK — Linux V4 Native Bluetooth (AF_BLUETOOTH RFCOMM & L2CAP)
 * and Wi-Fi (nl80211) KVM Guest Verification.
 *
 * Runs strictly inside a disposable Linux KVM guest with:
 *   - hci_vhci + BlueZ btvirt (2 controllers using RFC 9542 00:00:5E:00:53:20/21)
 *   - mac80211_hwsim + hostapd (2 radios, synthetic SSID PL-Hwsim-TestNet)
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

std::string capture_cmd(const std::string& cmd, int* out_rc = nullptr) {
    std::string out;
    FILE* fp = ::popen(cmd.c_str(), "r");
    if (!fp) {
        if (out_rc) *out_rc = -1;
        return out;
    }
    char buf[512];
    while (size_t n = std::fread(buf, 1, sizeof(buf), fp)) {
        out.append(buf, n);
    }
    int rc = ::pclose(fp);
    if (out_rc) *out_rc = rc;
    return out;
}

std::string get_hci_current_settings(int idx) {
    int rc = -1;
    std::string out = capture_cmd("btmgmt --index " + std::to_string(idx) + " info 2>&1", &rc);
    if (rc != 0) return {};
    size_t pos = 0;
    while (pos < out.size()) {
        size_t nl = out.find('\n', pos);
        std::string line = (nl == std::string::npos) ? out.substr(pos) : out.substr(pos, nl - pos);
        auto k = line.find("current settings:");
        if (k != std::string::npos) {
            return line.substr(k + std::strlen("current settings:"));
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return {};
}

bool has_setting(const std::string& settings, const std::string& tok) {
    std::string padded = " " + settings + " ";
    return padded.find(" " + tok + " ") != std::string::npos;
}

/* Wait for kernel HCI_SETUP to finish and power the controller on via MGMT
 * so HCI_AUTO_OFF is cleared (swallowing 'btmgmt power on' during HCI_SETUP
 * leaves the controller in temporary auto-off state, dropping powered/HCI_UP
 * after HCI_AUTO_OFF_TIMEOUT and failing later connects with EHOSTUNREACH). */
bool configure_hci(int idx, const std::string& pub_addr, bool discov) {
    const std::string pfx = "btmgmt --index " + std::to_string(idx) + " ";
    /* 1. Wait until index is visible in MGMT (HCI_SETUP complete) */
    bool visible = false;
    for (int i = 0; i < 100; ++i) {
        int rc = -1;
        std::string info = capture_cmd(pfx + "info 2>&1", &rc);
        if (rc == 0 && info.find("current settings:") != std::string::npos) {
            visible = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (!visible) {
        std::cerr << "configure_hci(" << idx << "): controller never became visible in btmgmt\n";
        return false;
    }

    auto run_mgmt_retry = [&](const std::string& sub) -> bool {
        for (int attempt = 0; attempt < 20; ++attempt) {
            int rc = -1;
            std::string out = capture_cmd(pfx + sub + " 2>&1", &rc);
            if (rc == 0) return true;
            if (out.find("Busy") == std::string::npos &&
                out.find("In Progress") == std::string::npos &&
                out.find("Invalid Index") == std::string::npos) {
                std::cerr << "configure_hci(" << idx << ") '" << sub << "' rc=" << rc
                          << " out=" << out;
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }
        std::cerr << "configure_hci(" << idx << ") '" << sub << "' timed out retrying Busy\n";
        return false;
    };

    /* 2. Power off explicitly and wait for 'powered' to clear */
    (void)run_mgmt_retry("power off");
    for (int i = 0; i < 40; ++i) {
        if (!has_setting(get_hci_current_settings(idx), "powered")) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    /* 3. Optional public-addr (btvirt may not implement set_bdaddr) */
    (void)capture_cmd(pfx + "public-addr " + pub_addr + " 2>&1");

    /* 4. Configure BR/EDR, connectable, optional discoverable, SSP off, power on */
    if (!run_mgmt_retry("bredr on")) return false;
    if (!run_mgmt_retry("connectable on")) return false;
    if (discov && !run_mgmt_retry("discov on")) return false;
    if (!run_mgmt_retry("ssp off")) return false;
    if (!run_mgmt_retry("power on")) return false;

    /* 5. Verify final MGMT current settings */
    for (int i = 0; i < 40; ++i) {
        std::string cur = get_hci_current_settings(idx);
        bool ok = has_setting(cur, "powered") && has_setting(cur, "connectable") &&
                  (!discov || has_setting(cur, "discoverable"));
        if (ok) {
            std::cout << "hci" << idx << " configured: current settings:" << cur << std::endl;
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    std::cerr << "configure_hci(" << idx << "): unexpected settings: "
              << get_hci_current_settings(idx) << "\n";
    return false;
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
    int failures = 0;

    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(4242);
    pl::ProviderRegistry reg(diag);
    if (!reg.register_provider(pl::make_bluetooth_provider_descriptor(hub)) ||
        !reg.register_provider(pl::make_wifi_provider_descriptor(hub))) {
        std::cerr << "Failed to register providers\n";
        return 1;
    }

    /* ==================== 1. Bluetooth (hci_vhci + btvirt) ==================== */
    std::cout << "=== [1/2] Bluetooth V4 (AF_BLUETOOTH RFCOMM & L2CAP over hci_vhci + btvirt) ===\n";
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
        if (ready) {
            bool cfg0 = configure_hci(0, srv_addr, true);
            bool cfg1 = configure_hci(1, cli_addr, false);
            if (!cfg0 || !cfg1) {
                std::cerr << "ERROR: configure_hci failed cfg0=" << cfg0 << " cfg1=" << cfg1 << "\n";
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
                    if (d.logical_device_id == "native-bt-hci0") found0 = true;
                    if (d.logical_device_id == "native-bt-hci1") found1 = true;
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
                                    if (st && write_all(st, "PL-RFCOMM-PING-2026", 5000) &&
                                        read_exact_or_line(st, 19, 5000, reply) &&
                                        reply == "PL-RFCOMM-PONG-2026") {
                                        cyc_rfcomm = true;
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
        (void)run_cmd("ip link set wlan0 down 2>/dev/null || true");
        (void)run_cmd("ip link set wlan0 address 02:50:4c:57:00:01 2>/dev/null || true");
        (void)run_cmd("ip link set wlan0 up 2>/dev/null || true");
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
        (void)run_cmd("hostapd -B -P /tmp/pl_hostapd_v4.pid /tmp/pl_hostapd_v4.conf >/tmp/pl_hostapd_v4.log 2>&1");
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));

        auto wdevs = reg.discover_kind("wifi");
        bool fw0 = false, fw1 = false;
        if (wdevs) {
            for (const auto& d : *wdevs) {
                if (d.logical_device_id == "native-wifi-wlan0") fw0 = true;
                if (d.logical_device_id == "native-wifi-wlan1") fw1 = true;
            }
        }
        wifi_discover_ok = fw0 && fw1;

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
        (void)run_cmd("if [ -f /tmp/pl_hostapd_v4.pid ]; then kill $(cat /tmp/pl_hostapd_v4.pid) 2>/dev/null || true; fi");
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        for (int i = 0; i < 10; ++i) {
            if (run_cmd("modprobe -r mac80211_hwsim 2>/dev/null") == 0) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }
    if (!wifi_discover_ok) failures++;
    if (!wifi_status_ok) failures++;
    if (!wifi_scan_ok) failures++;
    if (!wifi_assoc_denied_ok) failures++;
    std::cout << "Wi-Fi results: discover=" << wifi_discover_ok << " status=" << wifi_status_ok
              << " scan=" << wifi_scan_ok << " assoc_denied=" << wifi_assoc_denied_ok << "\n";

    std::ofstream jf(out_json);
    jf << "{\n"
       << "  \"status\": \"" << (failures == 0 ? "pass" : "fail") << "\",\n"
       << "  \"failures\": " << failures << ",\n"
       << "  \"bluetooth\": {\n"
       << "    \"discover_ok\": " << (bt_discover_ok ? "true" : "false") << ",\n"
       << "    \"rfcomm_ok\": " << (bt_rfcomm_ok ? "true" : "false") << ",\n"
       << "    \"rfcomm_timeout_cancel_ok\": " << (bt_rfcomm_timeout_cancel_ok ? "true" : "false") << ",\n"
       << "    \"l2cap_ok\": " << (bt_l2cap_ok ? "true" : "false") << "\n"
       << "  },\n"
       << "  \"wifi\": {\n"
       << "    \"discover_ok\": " << (wifi_discover_ok ? "true" : "false") << ",\n"
       << "    \"status_ok\": " << (wifi_status_ok ? "true" : "false") << ",\n"
       << "    \"scan_ok\": " << (wifi_scan_ok ? "true" : "false") << ",\n"
       << "    \"assoc_denied_ok\": " << (wifi_assoc_denied_ok ? "true" : "false") << "\n"
       << "  }\n"
       << "}\n";
    jf.close();

    return failures == 0 ? 0 : 1;
}
