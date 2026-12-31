#include "pl/capabilities.hpp"
#include "pl/diagnostics.hpp"
#include "pl/json.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <poll.h>
#include <sstream>
#include <stop_token>
#include <string>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #cond    \
                      << std::endl;                                              \
            ++g_fail;                                                            \
        }                                                                        \
    } while (0)

std::string read_text(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::ostringstream oss;
    oss << f.rdbuf();
    std::string s = oss.str();
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
        s.pop_back();
    }
    return s;
}

bool write_text(const std::string& path, const std::string& content) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd, content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return ::close(fd) == 0;
}

int run_cmd(const std::vector<std::string>& argv, std::string* captured_out = nullptr) {
    int pipefd[2] = {-1, -1};
    if (captured_out) {
        if (::pipe(pipefd) != 0) return -1;
    }
    pid_t pid = ::fork();
    if (pid < 0) {
        if (captured_out) { ::close(pipefd[0]); ::close(pipefd[1]); }
        return -1;
    }
    if (pid == 0) {
        if (captured_out) {
            ::close(pipefd[0]);
            ::dup2(pipefd[1], STDOUT_FILENO);
            ::dup2(pipefd[1], STDERR_FILENO);
            ::close(pipefd[1]);
        }
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& s : argv) cargs.push_back(const_cast<char*>(s.c_str()));
        cargs.push_back(nullptr);
        ::execvp(cargs[0], cargs.data());
        _exit(127);
    }
    if (captured_out) {
        ::close(pipefd[1]);
        captured_out->clear();
        char buf[1024];
        while (true) {
            ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
            if (n > 0) captured_out->append(buf, static_cast<size_t>(n));
            else if (n == 0) break;
            else if (errno != EINTR) break;
        }
        ::close(pipefd[0]);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::string find_sysfs_usb_by_vid_pid(uint16_t want_vid, uint16_t want_pid) {
    char vbuf[8], pbuf[8];
    std::snprintf(vbuf, sizeof(vbuf), "%04x", want_vid);
    std::snprintf(pbuf, sizeof(pbuf), "%04x", want_pid);
    DIR* d = ::opendir("/sys/bus/usb/devices");
    if (!d) return {};
    std::string match;
    while (struct dirent* ent = ::readdir(d)) {
        std::string name(ent->d_name);
        if (name == "." || name == ".." || name.find(':') != std::string::npos || name.starts_with("usb")) {
            continue;
        }
        std::string dir = "/sys/bus/usb/devices/" + name;
        if (read_text(dir + "/idVendor") == vbuf && read_text(dir + "/idProduct") == pbuf) {
            match = dir;
            break;
        }
    }
    ::closedir(d);
    return match;
}

bool ensure_char_node(const std::string& path, const std::string& dev_mm) {
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && S_ISCHR(st.st_mode)) return true;
    auto colon = dev_mm.find(':');
    if (colon == std::string::npos) return false;
    unsigned maj = static_cast<unsigned>(std::strtoul(dev_mm.substr(0, colon).c_str(), nullptr, 10));
    unsigned min = static_cast<unsigned>(std::strtoul(dev_mm.substr(colon + 1).c_str(), nullptr, 10));
    auto slash = path.find_last_of('/');
    if (slash != std::string::npos) {
        std::string parent = path.substr(0, slash);
        (void)run_cmd({"/bin/mkdir", "-p", parent});
    }
    return ::mknod(path.c_str(), S_IFCHR | 0600, ::makedev(maj, min)) == 0 || errno == EEXIST;
}

std::string wait_and_prepare_usbfs(uint16_t vid, uint16_t pid, pl::ProviderRegistry& reg) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::string sys_dir;
    while (std::chrono::steady_clock::now() < deadline) {
        sys_dir = find_sysfs_usb_by_vid_pid(vid, pid);
        if (!sys_dir.empty()) {
            std::string b = read_text(sys_dir + "/busnum");
            std::string dv = read_text(sys_dir + "/devnum");
            std::string mm = read_text(sys_dir + "/dev");
            if (!b.empty() && !dv.empty() && !mm.empty()) {
                char node[64];
                std::snprintf(node, sizeof(node), "/dev/bus/usb/%03lu/%03lu",
                              std::strtoul(b.c_str(), nullptr, 10),
                              std::strtoul(dv.c_str(), nullptr, 10));
                (void)ensure_char_node(node, mm);
                auto devs = reg.discover_kind("usb");
                if (devs) {
                    for (const auto& di : *devs) {
                        if (!di.is_virtual && di.usb_vid == vid && di.usb_pid == pid) {
                            return sys_dir;
                        }
                    }
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return {};
}

bool read_exact_fd(int fd, std::vector<uint8_t>& dst, size_t want, int timeout_ms) {
    dst.clear();
    dst.reserve(want);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (dst.size() < want) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (rem <= 0) return false;
        struct pollfd pfd{fd, POLLIN, 0};
        int slice = static_cast<int>(std::min<long long>(rem, 200));
        int prc = ::poll(&pfd, 1, slice);
        if (prc == 0) continue;
        if (prc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        uint8_t buf[4096];
        size_t chunk = std::min(sizeof(buf), want - dst.size());
        ssize_t n = ::read(fd, buf, chunk);
        if (n > 0) {
            dst.insert(dst.end(), buf, buf + n);
        } else if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

bool write_exact_fd(int fd, const std::vector<uint8_t>& src, int timeout_ms) {
    size_t sent = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (sent < src.size()) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (rem <= 0) return false;
        struct pollfd pfd{fd, POLLOUT, 0};
        int prc = ::poll(&pfd, 1, static_cast<int>(rem));
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) continue;
            return false;
        }
        ssize_t n = ::write(fd, src.data() + sent, src.size() - sent);
        if (n > 0) sent += static_cast<size_t>(n);
        else if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        else return false;
    }
    return true;
}

std::pair<uint8_t, uint8_t> find_iface_eps(const pl::JsonValue& desc, int iface_num, int alt_want, std::string_view ep_type) {
    uint8_t ep_out = 0, ep_in = 0;
    auto* ifaces = desc.find("interfaces");
    if (!ifaces || !ifaces->is_array()) return {0, 0};
    for (const auto& inf : ifaces->as_array()) {
        auto* inum = inf.find("bInterfaceNumber");
        auto* alt = inf.find("bAlternateSetting");
        int a_val = alt ? static_cast<int>(alt->as_int()) : 0;
        if (!inum || inum->as_int() != iface_num || a_val != alt_want) continue;
        auto* eps = inf.find("endpoints");
        if (!eps || !eps->is_array()) continue;
        for (const auto& ep : eps->as_array()) {
            auto* addr = ep.find("addr");
            auto* tp = ep.find("type");
            if (!addr || !tp || tp->as_string() != ep_type) continue;
            uint8_t a = static_cast<uint8_t>(addr->as_int());
            if ((a & 0x80u) != 0u) ep_in = a;
            else ep_out = a;
        }
    }
    return {ep_out, ep_in};
}

bool has_iface_alt(const pl::JsonValue& desc, int iface_num, int alt_want) {
    auto* ifaces = desc.find("interfaces");
    if (!ifaces || !ifaces->is_array()) return false;
    for (const auto& inf : ifaces->as_array()) {
        auto* inum = inf.find("bInterfaceNumber");
        auto* alt = inf.find("bAlternateSetting");
        if (inum && inum->as_int() == iface_num && alt && alt->as_int() == alt_want) return true;
    }
    return false;
}

std::pair<uint8_t, uint8_t> find_iface_bulk_eps(const pl::JsonValue& desc, int iface_num) {
    uint8_t ep_out = 0, ep_in = 0;
    auto* ifaces = desc.find("interfaces");
    if (!ifaces || !ifaces->is_array()) return {0, 0};
    for (const auto& inf : ifaces->as_array()) {
        auto* inum = inf.find("bInterfaceNumber");
        auto* alt = inf.find("bAlternateSetting");
        if (!inum || inum->as_int() != iface_num || (alt && alt->as_int() != 0)) continue;
        auto* eps = inf.find("endpoints");
        if (!eps || !eps->is_array()) continue;
        for (const auto& ep : eps->as_array()) {
            auto* addr = ep.find("addr");
            auto* tp = ep.find("type");
            if (!addr || !tp || tp->as_string() != "bulk") continue;
            uint8_t a = static_cast<uint8_t>(addr->as_int());
            if ((a & 0x80u) != 0u) ep_in = a;
            else ep_out = a;
        }
    }
    return {ep_out, ep_in};
}

uint16_t find_ep_max_packet_size(const pl::JsonValue& desc, int iface_num, uint8_t ep_addr) {
    auto* ifaces = desc.find("interfaces");
    if (!ifaces || !ifaces->is_array()) return 0;
    for (const auto& inf : ifaces->as_array()) {
        auto* inum = inf.find("bInterfaceNumber");
        auto* alt = inf.find("bAlternateSetting");
        if (!inum || inum->as_int() != iface_num || (alt && alt->as_int() != 0)) continue;
        auto* eps = inf.find("endpoints");
        if (!eps || !eps->is_array()) continue;
        for (const auto& ep : eps->as_array()) {
            auto* addr = ep.find("addr");
            auto* mps = ep.find("maxPacketSize");
            if (addr && mps && static_cast<uint8_t>(addr->as_int()) == ep_addr) {
                return static_cast<uint16_t>(mps->as_int());
            }
        }
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    std::string virt_root;
    std::string pl_cli;
    std::string out_json;
    for (int i = 1; i + 1 < argc; ++i) {
        std::string_view k(argv[i]);
        if (k == "--virt-root") virt_root = argv[++i];
        else if (k == "--pl-cli") pl_cli = argv[++i];
        else if (k == "--out-json") out_json = argv[++i];
    }
    if (virt_root.empty() || pl_cli.empty() || out_json.empty()) {
        std::cerr << "Usage: test_linux_usbfs_gadget_v4 --virt-root <path> --pl-cli <bin> --out-json <path>\n";
        return 2;
    }

    std::string usb_script = virt_root + "/linux/usb/pl_usb_virt.sh";
    (void)run_cmd({"/sbin/modprobe", "libcomposite"});
    CHECK(run_cmd({"/bin/sh", usb_script, "preflight"}) == 0);
    if (::access("/sys/kernel/config/usb_gadget", F_OK) == 0) {
        (void)run_cmd({"/bin/sh", usb_script, "gadget-down", "all"});
    }

    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(901);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    bool sslb_pattern0_ok = false;
    bool sslb_pattern1_ok = false;
    bool sslb_loopback_ok = false;
    bool sslb_timeout_ok = false;
    bool sslb_cancel_ok = false;
    bool sslb_unplug_ok = false;
    bool printer_req_usb_007_ok = false;
    bool hid_timeout_ok = false;
    bool hid_interrupt_ok = false;
    bool ecm_alt_setting_ok = false;
    bool ecm_invalid_alt_rejected_ok = false;
    bool ecm_alt1_bulk_ok = false;
    bool printer_ctrl_and_bulk_ok = false;
    bool printer_cli_ok = false;
    bool acm_ctrl_and_bulk_ok = false;

    /* =========================================================================
     * 1. ConfigFS sslb (0x1209:0x0006): Source/Sink + Loopback + EP0 + Timeout + Cancel
     * ========================================================================= */
    std::cout << "=== [1/3] ConfigFS sslb (0x1209:0x0006) via native Linux usbfs ===" << std::endl;
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-up", "sslb"}) == 0);
    std::string sslb_sys = wait_and_prepare_usbfs(0x1209, 0x0006, reg);
    CHECK(!sslb_sys.empty());

    {
        auto devs = reg.discover_kind("usb");
        CHECK(devs.has_value());
        bool found_v4 = false;
        for (const auto& d : *devs) {
            if (!d.is_virtual && d.usb_vid == 0x1209u && d.usb_pid == 0x0006u) {
                found_v4 = (d.fidelity == pl::FidelityLevel::V4 && !d.bindings.empty() &&
                            d.bindings[0].driver_binding == "usbfs");
            }
        }
        CHECK(found_v4);
    }

    {
        auto dev = reg.create_from_uri("usb:1209:0006?config=1");
        CHECK(dev.has_value());
        CHECK((*dev)->open(pl::Deadline::from_ms(2000)).has_value());
        CHECK((*dev)->identity().fidelity == pl::FidelityLevel::V4);
        auto* ep = (*dev)->as_usb();
        CHECK(ep != nullptr);

        auto desc = ep->descriptors();
        CHECK(desc.has_value());
        CHECK((*desc)["idVendor"].as_int() == 0x1209);
        CHECK((*desc)["idProduct"].as_int() == 0x0006);
        CHECK((*desc)["interfaces"].as_array().size() >= 2);

        /* EP0 Control: GET_DESCRIPTOR(DEVICE) & GET_CONFIGURATION */
        std::vector<std::byte> dev_desc(18);
        auto dn = ep->control_transfer({0x80, 0x06, 0x0100, 0, 18}, dev_desc, pl::Deadline::from_ms(1000));
        CHECK(dn.has_value() && *dn == 18);
        if (dn && *dn == 18) {
            uint16_t got_vid = static_cast<uint8_t>(dev_desc[8]) | (static_cast<uint16_t>(static_cast<uint8_t>(dev_desc[9])) << 8);
            uint16_t got_pid = static_cast<uint8_t>(dev_desc[10]) | (static_cast<uint16_t>(static_cast<uint8_t>(dev_desc[11])) << 8);
            CHECK(got_vid == 0x1209u && got_pid == 0x0006u);
        }
        std::vector<std::byte> cfg_val(1);
        auto cn = ep->control_transfer({0x80, 0x08, 0, 0, 1}, cfg_val, pl::Deadline::from_ms(1000));
        CHECK(cn.has_value() && *cn == 1 && static_cast<uint8_t>(cfg_val[0]) == 1u);

        auto [ss_out, ss_in] = find_iface_bulk_eps(*desc, 0);
        CHECK(ss_out != 0 && ss_in != 0);
        CHECK(ep->claim_interface(0, 0).has_value());

        /* SourceSink pattern=0: 512B all-zero IN read + 512B all-zero OUT write */
        std::vector<std::byte> ss_rx(512, std::byte{0xFF});
        auto r0 = ep->bulk_transfer(ss_in, ss_rx, pl::Deadline::from_ms(2000));
        CHECK(r0.has_value() && *r0 == 512);
        bool all_zero = std::all_of(ss_rx.begin(), ss_rx.end(), [](std::byte b) { return b == std::byte{0}; });
        CHECK(all_zero);

        std::vector<std::byte> ss_tx(512, std::byte{0});
        auto w0 = ep->bulk_transfer(ss_out, ss_tx, pl::Deadline::from_ms(2000));
        CHECK(w0.has_value() && *w0 == 512);
        sslb_pattern0_ok = r0 && *r0 == 512 && all_zero && w0 && *w0 == 512;

        CHECK(ep->release_interface(0).has_value());
        CHECK((*dev)->close().has_value());
    }

    /* Switch SourceSink pattern=1 (i % 63 byte-for-byte source & sink verification) */
    {
        std::string gdir = "/sys/kernel/config/usb_gadget/pl_vusb_sslb";
        std::string udc = read_text(gdir + "/UDC");
        CHECK(!udc.empty());
        CHECK(write_text(gdir + "/UDC", "\n"));
        auto wait_gone = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!find_sysfs_usb_by_vid_pid(0x1209, 0x0006).empty() &&
               std::chrono::steady_clock::now() < wait_gone) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        CHECK(find_sysfs_usb_by_vid_pid(0x1209, 0x0006).empty());
        /* Unlink functions so f_sourcesink opts->refcnt drops to 0 before setting pattern=1 */
        CHECK(::unlink((gdir + "/configs/c.1/SourceSink.usb0").c_str()) == 0);
        CHECK(::unlink((gdir + "/configs/c.1/Loopback.usb0").c_str()) == 0);
        CHECK(write_text(gdir + "/functions/SourceSink.usb0/pattern", "1\n"));
        CHECK(read_text(gdir + "/functions/SourceSink.usb0/pattern") == "1");
        CHECK(::symlink((gdir + "/functions/SourceSink.usb0").c_str(),
                        (gdir + "/configs/c.1/SourceSink.usb0").c_str()) == 0);
        CHECK(::symlink((gdir + "/functions/Loopback.usb0").c_str(),
                        (gdir + "/configs/c.1/Loopback.usb0").c_str()) == 0);
        CHECK(write_text(gdir + "/UDC", udc + "\n"));
        CHECK(!wait_and_prepare_usbfs(0x1209, 0x0006, reg).empty());

        auto dev = reg.create_from_uri("usb:1209:0006?config=1");
        CHECK(dev.has_value() && (*dev)->open(pl::Deadline::from_ms(2000)).has_value());
        auto* ep = (*dev)->as_usb();
        auto desc = ep->descriptors();
        CHECK(desc.has_value());

        auto [ss_out, ss_in] = find_iface_bulk_eps(*desc, 0);
        auto [lb_out, lb_in] = find_iface_bulk_eps(*desc, 1);
        CHECK(ss_out != 0 && ss_in != 0 && lb_out != 0 && lb_in != 0);
        CHECK(ep->claim_interface(0, 0).has_value());

        uint16_t ss_in_mps = find_ep_max_packet_size(*desc, 0, ss_in);
        uint16_t ss_out_mps = find_ep_max_packet_size(*desc, 0, ss_out);
        CHECK(ss_in_mps > 0 && ss_out_mps > 0);
        size_t in_mod = ss_in_mps > 0 ? static_cast<size_t>(ss_in_mps) : 512u;
        size_t out_mod = ss_out_mps > 0 ? static_cast<size_t>(ss_out_mps) : 512u;

        /* Linux f_sourcesink.c (reinit_write_data / check_read_data) generates
         * pattern=1 ("mod63") per packet: (u8)((i % wMaxPacketSize) % 63). */
        std::vector<std::byte> p1_rx(4096);
        auto r1 = ep->bulk_transfer(ss_in, p1_rx, pl::Deadline::from_ms(2000));
        CHECK(r1.has_value() && *r1 == 4096);
        bool p1_match = true;
        if (r1) {
            for (size_t i = 0; i < *r1; ++i) {
                uint8_t exp = static_cast<uint8_t>((i % in_mod) % 63u);
                if (static_cast<uint8_t>(p1_rx[i]) != exp) {
                    p1_match = false;
                    std::cerr << "pattern1 mismatch at offset " << i
                              << " (mps=" << in_mod << "): got="
                              << static_cast<unsigned>(static_cast<uint8_t>(p1_rx[i]))
                              << " exp=" << static_cast<unsigned>(exp) << std::endl;
                    break;
                }
            }
        } else {
            p1_match = false;
        }
        CHECK(p1_match);

        std::vector<std::byte> p1_tx(4096);
        for (size_t i = 0; i < p1_tx.size(); ++i) {
            p1_tx[i] = static_cast<std::byte>((i % out_mod) % 63u);
        }
        auto w1 = ep->bulk_transfer(ss_out, p1_tx, pl::Deadline::from_ms(2000));
        CHECK(w1.has_value() && *w1 == 4096);
        sslb_pattern1_ok = r1 && *r1 == 4096 && p1_match && w1 && *w1 == 4096;

        CHECK(ep->release_interface(0).has_value());

        /* Loopback Interface 1: Timeout + Cancel + Byte-for-Byte Multi-Size Round-Trips */
        CHECK(ep->claim_interface(1, 0).has_value());

        /* Timeout on idle IN pipe */
        {
            std::vector<std::byte> tmp(64);
            auto t0 = std::chrono::steady_clock::now();
            auto tr = ep->bulk_transfer(lb_in, tmp, pl::Deadline::from_ms(120));
            auto dt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            CHECK(!tr.has_value() && tr.error().code == pl::ErrorCode::Timeout && dt < 1500);
            sslb_timeout_ok = (!tr.has_value() && tr.error().code == pl::ErrorCode::Timeout && dt < 1500);
        }

        /* Active mid-transfer URB cancellation on both IUsbEndpoint::bulk_transfer and IStream::read */
        {
            std::stop_source ss1;
            std::thread canceler1([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(60));
                ss1.request_stop();
            });
            std::vector<std::byte> tmp(64);
            auto t0 = std::chrono::steady_clock::now();
            auto cr1 = ep->bulk_transfer(lb_in, tmp, pl::Deadline::from_ms(5000), ss1.get_token());
            auto dt1 = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            canceler1.join();
            CHECK(!cr1.has_value() && cr1.error().code == pl::ErrorCode::Cancelled && dt1 < 1000);

            auto* strm = (*dev)->as_stream();
            CHECK(strm != nullptr);
            std::stop_source ss2;
            std::thread canceler2([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(60));
                ss2.request_stop();
            });
            auto t1 = std::chrono::steady_clock::now();
            auto cr2 = strm ? strm->read(tmp, pl::Deadline::from_ms(5000), ss2.get_token())
                            : pl::Result<size_t>(std::unexpected(pl::Error::make(pl::ErrorCode::Unsupported, "no stream")));
            auto dt2 = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t1).count();
            canceler2.join();
            CHECK(!cr2.has_value() && cr2.error().code == pl::ErrorCode::Cancelled && dt2 < 1000);

            sslb_cancel_ok = (!cr1.has_value() && cr1.error().code == pl::ErrorCode::Cancelled && dt1 < 1000 &&
                              !cr2.has_value() && cr2.error().code == pl::ErrorCode::Cancelled && dt2 < 1000);
        }

        /* Byte-for-byte Loopback across sizes (1, 63, 64, 256 all-byte 0x00..0xFF, 512+ZLP, 513, 4096) + IStream */
        bool all_lb_ok = true;
        for (size_t sz : {size_t{1}, size_t{63}, size_t{64}, size_t{256}, size_t{512}, size_t{513}, size_t{4096}}) {
            std::vector<std::byte> tx(sz);
            for (size_t i = 0; i < sz; ++i) {
                tx[i] = static_cast<std::byte>(sz == 256 ? i : ((i * 29u + sz) & 0xFFu));
            }
            auto w = ep->bulk_transfer(lb_out, tx, pl::Deadline::from_ms(2000));
            CHECK(w.has_value() && *w == sz);
            /* High-speed wMaxPacketSize=512 with f_loopback buflen=4096 needs explicit ZLP after exact 512B boundary */
            if (sz > 0 && sz < 4096 && (sz % 512u) == 0u) {
                auto zlp = ep->bulk_transfer(lb_out, {}, pl::Deadline::from_ms(1000));
                CHECK(zlp.has_value() && *zlp == 0);
            }
            std::vector<std::byte> rx(sz, std::byte{0});
            size_t got = 0;
            auto rdeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (got < sz && std::chrono::steady_clock::now() < rdeadline) {
                auto r = ep->bulk_transfer(lb_in, std::span<std::byte>(rx.data() + got, sz - got), pl::Deadline::from_ms(1000));
                if (!r) {
                    std::cerr << "loopback read err size=" << sz << " msg=" << r.error().message << std::endl;
                    all_lb_ok = false;
                    break;
                }
                got += *r;
            }
            if (got != sz || rx != tx) {
                std::cerr << "loopback mismatch size=" << sz << " got=" << got << std::endl;
                all_lb_ok = false;
            }
            CHECK(got == sz && rx == tx);
        }
        /* Also test IStream::write / IStream::read on Interface 1 Loopback */
        if (auto* strm = (*dev)->as_stream()) {
            std::vector<std::byte> stx(256);
            for (size_t i = 0; i < 256; ++i) stx[i] = static_cast<std::byte>(255u - i);
            auto sw = strm->write(stx, pl::Deadline::from_ms(2000));
            std::vector<std::byte> srx(256);
            auto sr = strm->read(srx, pl::Deadline::from_ms(2000));
            CHECK(sw.has_value() && *sw == 256 && sr.has_value() && *sr == 256 && srx == stx);
            if (!sw || *sw != 256 || !sr || *sr != 256 || srx != stx) all_lb_ok = false;

            /* A write does not wait for the read of another thread. */
            double slowest_write_ms = 0;
            for (int round = 0; round < 5; ++round) {
                std::fill(srx.begin(), srx.end(), std::byte{0});
                pl::Result<size_t> waited = size_t{0};
                std::thread reader([&]() { waited = strm->read(srx, pl::Deadline::from_ms(5000)); });
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                auto t0 = std::chrono::steady_clock::now();
                auto w = strm->write(stx, pl::Deadline::from_ms(5000));
                slowest_write_ms = std::max(slowest_write_ms,
                                            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
                reader.join();
                CHECK(w.has_value() && *w == 256 && waited.has_value() && *waited == 256 && srx == stx);
            }
            std::cout << "USB_WRITE_WHILE_READING_MS=" << slowest_write_ms << std::endl;
            CHECK(slowest_write_ms < 50);

            /* A reply that ends with a full packet comes at once, although the transfer that waits has room for more. */
            std::vector<std::byte> full(4096), back(8192);
            for (size_t i = 0; i < full.size(); ++i) full[i] = static_cast<std::byte>(i * 7u);
            CHECK(strm->write(full, pl::Deadline::from_ms(2000)).value_or(0) == full.size());
            size_t came = 0;
            auto t0 = std::chrono::steady_clock::now();
            while (came < full.size()) {
                auto r = strm->read(std::span(back).subspan(came), pl::Deadline::from_ms(5000));
                CHECK(r.has_value());
                if (!r) break;
                came += *r;
            }
            const auto full_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            back.resize(came);
            std::cout << "USB_FULL_PACKET_REPLY_MS=" << full_ms << std::endl;
            CHECK(back == full && full_ms < 1000);
        } else {
            all_lb_ok = false;
        }
        sslb_loopback_ok = all_lb_ok;

        /* Mid-transfer unplug: unbind UDC while bulk IN URB is blocked on idle loopback pipe */
        {
            std::thread unplugger([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                (void)write_text(gdir + "/UDC", "\n");
            });
            std::vector<std::byte> tmp(64);
            auto t0 = std::chrono::steady_clock::now();
            auto ur = ep->bulk_transfer(lb_in, tmp, pl::Deadline::from_ms(5000));
            auto dt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            unplugger.join();
            std::cout << "Mid-transfer unplug: has_val=" << ur.has_value()
                      << " code=" << (ur ? 0 : static_cast<int>(ur.error().code))
                      << " os_err=" << (ur ? 0 : ur.error().os_error)
                      << " dt_ms=" << dt << std::endl;
            CHECK(!ur.has_value() && ur.error().code == pl::ErrorCode::DeviceRemoved && dt < 3000);
            auto ur2 = ep->bulk_transfer(lb_in, tmp, pl::Deadline::from_ms(500));
            bool post_err_ok = (!ur2.has_value() &&
                                (ur2.error().code == pl::ErrorCode::DeviceRemoved ||
                                 ur2.error().code == pl::ErrorCode::Disconnected ||
                                 ur2.error().code == pl::ErrorCode::Io));
            CHECK(post_err_ok);
            sslb_unplug_ok = (!ur.has_value() && ur.error().code == pl::ErrorCode::DeviceRemoved && dt < 3000 && post_err_ok);
            std::cout << "USB_MID_TRANSFER_UNPLUG_OK=" << sslb_unplug_ok << std::endl;
        }

        (void)ep->release_interface(1);
        CHECK((*dev)->close().has_value());
    }
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-down", "sslb"}) == 0);

    /* =========================================================================
     * 2. ConfigFS printer (0x1209:0x0001): REQ-USB-007 + EP0 Class + Bulk + pl-cli
     * ========================================================================= */
    std::cout << "=== [2/3] ConfigFS printer (0x1209:0x0001) via native Linux usbfs ===" << std::endl;
    (void)run_cmd({"/sbin/modprobe", "usblp"});
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-up", "printer"}) == 0);
    std::string prn_sys = wait_and_prepare_usbfs(0x1209, 0x0001, reg);
    CHECK(!prn_sys.empty());

    /* Wait for usblp driver to bind to interface 0 AND /dev/g_printer0 to appear */
    {
        auto dline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (std::chrono::steady_clock::now() < dline) {
            struct stat st1{}, st2{};
            std::string gmm = read_text("/sys/class/usb_printer_gadget/g_printer0/dev");
            if (!gmm.empty()) (void)ensure_char_node("/dev/g_printer0", gmm);
            if (::lstat((prn_sys + ":1.0/driver").c_str(), &st1) == 0 && ::stat("/dev/g_printer0", &st2) == 0) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    /* REQ-USB-007: without ?detach=1, claim_interface(0) must fail Busy and leave usblp bound */
    {
        auto dev = reg.create_from_uri("usb:1209:0001");
        CHECK(dev.has_value() && (*dev)->open(pl::Deadline::from_ms(2000)).has_value());
        auto cr = (*dev)->as_usb()->claim_interface(0, 0);
        CHECK(!cr.has_value() && cr.error().code == pl::ErrorCode::Busy);
        struct stat st{};
        bool usblp_still_bound = (::lstat((prn_sys + ":1.0/driver").c_str(), &st) == 0);
        CHECK(usblp_still_bound);
        printer_req_usb_007_ok = (!cr.has_value() && cr.error().code == pl::ErrorCode::Busy && usblp_still_bound);
        CHECK((*dev)->close().has_value());
    }

    /* Opt-in ?detach=1: EP0 GET_DEVICE_ID, GET_PORT_STATUS, and byte-for-byte Bulk OUT/IN vs /dev/g_printer0 */
    {
        int gfd = ::open("/dev/g_printer0", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(gfd >= 0);

        auto dev = reg.create_from_uri("usb:1209:0001?detach=1");
        CHECK(dev.has_value() && (*dev)->open(pl::Deadline::from_ms(2000)).has_value());
        auto* ep = (*dev)->as_usb();
        CHECK(ep->claim_interface(0, 0).has_value());

        std::vector<std::byte> id_buf(256);
        auto id_n = ep->control_transfer({0xA1, 0x00, 0, 0, 256}, id_buf, pl::Deadline::from_ms(1000));
        CHECK(id_n.has_value() && *id_n > 10);
        bool dev_id_ok = false;
        if (id_n && *id_n > 10) {
            uint16_t be_len = (static_cast<uint16_t>(static_cast<uint8_t>(id_buf[0])) << 8) |
                              static_cast<uint8_t>(id_buf[1]);
            std::string pnp(reinterpret_cast<const char*>(id_buf.data() + 2), *id_n - 2);
            CHECK(be_len == *id_n && pnp.find("MDL:PL-REF-LP1") != std::string::npos);
            dev_id_ok = (be_len == *id_n && pnp.find("MDL:PL-REF-LP1") != std::string::npos);
        }

        std::vector<std::byte> st_buf(1);
        auto st_n = ep->control_transfer({0xA1, 0x01, 0, 0, 1}, st_buf, pl::Deadline::from_ms(1000));
        CHECK(st_n.has_value() && *st_n == 1 && (static_cast<uint8_t>(st_buf[0]) & 0x18u) == 0x18u);

        auto desc = ep->descriptors();
        CHECK(desc.has_value());
        auto [prn_out, prn_in] = find_iface_bulk_eps(*desc, 0);
        CHECK(prn_out != 0 && prn_in != 0);

        std::vector<std::byte> tx_out(256);
        std::vector<uint8_t> exp_out(256);
        for (size_t i = 0; i < 256; ++i) {
            tx_out[i] = static_cast<std::byte>(i);
            exp_out[i] = static_cast<uint8_t>(i);
        }
        std::vector<uint8_t> got_g;
        bool g_recv_ok = false;
        std::thread g_reader([&]() {
            if (gfd >= 0) {
                g_recv_ok = read_exact_fd(gfd, got_g, 256, 3000) && got_g == exp_out;
            }
        });
        auto pw = ep->bulk_transfer(prn_out, tx_out, pl::Deadline::from_ms(3000));
        g_reader.join();
        CHECK(pw.has_value() && *pw == 256);
        CHECK(g_recv_ok);

        std::vector<uint8_t> tx_in(256);
        for (size_t i = 0; i < 256; ++i) tx_in[i] = static_cast<uint8_t>(255u - i);
        bool g_send_ok = (gfd >= 0) && write_exact_fd(gfd, tx_in, 3000);
        CHECK(g_send_ok);

        std::vector<std::byte> got_h(256);
        size_t hr_got = 0;
        auto hdead = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (hr_got < 256 && std::chrono::steady_clock::now() < hdead) {
            auto hr = ep->bulk_transfer(prn_in, std::span<std::byte>(got_h.data() + hr_got, 256 - hr_got), pl::Deadline::from_ms(1000));
            if (!hr) break;
            hr_got += *hr;
        }
        CHECK(hr_got == 256);
        bool h_recv_ok = (hr_got == 256);
        for (size_t i = 0; i < 256 && h_recv_ok; ++i) {
            if (static_cast<uint8_t>(got_h[i]) != tx_in[i]) h_recv_ok = false;
        }
        CHECK(h_recv_ok);

        printer_ctrl_and_bulk_ok = dev_id_ok && st_n && *st_n == 1 && pw && *pw == 256 && g_recv_ok && g_send_ok && h_recv_ok;

        CHECK((*dev)->close().has_value());

        /* End-to-end pl-cli --json send against /dev/g_printer0 over native Linux usbfs */
        std::atomic<bool> responder_ok{false};
        std::thread gadget_srv([&]() {
            if (gfd < 0) return;
            std::vector<uint8_t> cmd;
            auto dline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (std::chrono::steady_clock::now() < dline) {
                struct pollfd pfd{gfd, POLLIN, 0};
                if (::poll(&pfd, 1, 200) > 0) {
                    uint8_t b[128];
                    ssize_t n = ::read(gfd, b, sizeof(b));
                    if (n > 0) cmd.insert(cmd.end(), b, b + n);
                    if (cmd.size() >= 6) break;
                }
            }
            if (std::string(cmd.begin(), cmd.end()).find("@ID?") != std::string::npos) {
                std::string rep = "PL-REF-LP1 FW=1.0 SN=PL-VUSB-0001\r\n";
                std::vector<uint8_t> rb(rep.begin(), rep.end());
                if (write_exact_fd(gfd, rb, 2000)) {
                    responder_ok.store(true);
                }
            }
        });
        std::string cli_out;
        int cli_rc = run_cmd({pl_cli, "--json", "--timeout", "3000", "send", "usb:1209:0001?detach=1", "@ID?"}, &cli_out);
        gadget_srv.join();
        if (gfd >= 0) ::close(gfd);
        CHECK(cli_rc == 0 && responder_ok.load() && cli_out.find("PL-REF-LP1") != std::string::npos);
        printer_cli_ok = (cli_rc == 0 && responder_ok.load() && cli_out.find("PL-REF-LP1") != std::string::npos);
    }
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-down", "printer"}) == 0);

    /* =========================================================================
     * 3. ConfigFS acm (0x1209:0x0002): CDC Control + Bulk OUT/IN vs /dev/ttyGS0
     * ========================================================================= */
    std::cout << "=== [3/3] ConfigFS acm (0x1209:0x0002) via native Linux usbfs ===" << std::endl;
    (void)run_cmd({"/sbin/modprobe", "cdc_acm"});
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-up", "acm"}) == 0);
    std::string acm_sys = wait_and_prepare_usbfs(0x1209, 0x0002, reg);
    CHECK(!acm_sys.empty());

    {
        auto dline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (std::chrono::steady_clock::now() < dline) {
            std::string gmm = read_text("/sys/class/tty/ttyGS0/dev");
            if (!gmm.empty()) (void)ensure_char_node("/dev/ttyGS0", gmm);
            struct stat st{};
            if (::stat("/dev/ttyGS0", &st) == 0) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    {
        auto dev = reg.create_from_uri("usb:1209:0002?detach=1");
        CHECK(dev.has_value() && (*dev)->open(pl::Deadline::from_ms(2000)).has_value());
        auto* ep = (*dev)->as_usb();
        auto desc = ep->descriptors();
        CHECK(desc.has_value() && (*desc)["interfaces"].as_array().size() >= 2);
        CHECK(ep->claim_interface(0, 0).has_value());
        CHECK(ep->claim_interface(1, 0).has_value());

        /* CDC SET_LINE_CODING (115200 8N1) + GET_LINE_CODING + SET_CONTROL_LINE_STATE (DTR|RTS) */
        std::array<std::byte, 7> lc_set = {
            std::byte{0x00}, std::byte{0xC2}, std::byte{0x01}, std::byte{0x00},
            std::byte{0x00}, std::byte{0x00}, std::byte{0x08}
        };
        auto sw_lc = ep->control_transfer({0x21, 0x20, 0, 0, 7}, lc_set, pl::Deadline::from_ms(1000));
        std::array<std::byte, 7> lc_get{};
        auto sr_lc = ep->control_transfer({0xA1, 0x21, 0, 0, 7}, lc_get, pl::Deadline::from_ms(1000));
        auto sc_ls = ep->control_transfer({0x21, 0x22, 0x0003, 0, 0}, {}, pl::Deadline::from_ms(1000));
        bool cdc_ctrl_ok = (sw_lc && *sw_lc == 7 && sr_lc && *sr_lc == 7 && lc_get == lc_set && sc_ls.has_value());
        CHECK(cdc_ctrl_ok);

        /* Open /dev/ttyGS0 after detach+claim+DTR so cdc_acm disconnect vhangup cannot hang up our gadget fd */
        int tfd = ::open("/dev/ttyGS0", O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
        CHECK(tfd >= 0);
        if (tfd >= 0) {
            struct termios tio{};
            if (::tcgetattr(tfd, &tio) == 0) {
                ::cfmakeraw(&tio);
                tio.c_cflag |= (CLOCAL | CREAD | CS8);
                tio.c_cflag &= ~static_cast<tcflag_t>(CRTSCTS);
                (void)::tcsetattr(tfd, TCSANOW, &tio);
            }
            (void)::tcflush(tfd, TCIOFLUSH);
        }

        auto [acm_out, acm_in] = find_iface_bulk_eps(*desc, 1);
        CHECK(acm_out != 0 && acm_in != 0);

        std::vector<std::byte> a_tx(256);
        std::vector<uint8_t> a_exp(256);
        for (size_t i = 0; i < 256; ++i) {
            a_tx[i] = static_cast<std::byte>(i);
            a_exp[i] = static_cast<uint8_t>(i);
        }
        auto aw = ep->bulk_transfer(acm_out, a_tx, pl::Deadline::from_ms(2000));
        CHECK(aw.has_value() && *aw == 256);
        std::vector<uint8_t> a_got;
        bool acm_h2g_ok = (tfd >= 0) && read_exact_fd(tfd, a_got, 256, 3000) && a_got == a_exp;
        CHECK(acm_h2g_ok);

        std::vector<uint8_t> g_tx(256);
        for (size_t i = 0; i < 256; ++i) g_tx[i] = static_cast<uint8_t>((i * 37u + 0x5Au) & 0xFFu);
        bool acm_g2h_wr_ok = (tfd >= 0) && write_exact_fd(tfd, g_tx, 3000);
        CHECK(acm_g2h_wr_ok);

        std::vector<std::byte> h_rx(256);
        size_t h_got = 0;
        auto hdead = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (h_got < 256 && std::chrono::steady_clock::now() < hdead) {
            auto r = ep->bulk_transfer(acm_in, std::span<std::byte>(h_rx.data() + h_got, 256 - h_got), pl::Deadline::from_ms(1000));
            if (!r) break;
            h_got += *r;
        }
        CHECK(h_got == 256);
        bool acm_g2h_ok = (h_got == 256);
        for (size_t i = 0; i < 256 && acm_g2h_ok; ++i) {
            if (static_cast<uint8_t>(h_rx[i]) != g_tx[i]) acm_g2h_ok = false;
        }
        CHECK(acm_g2h_ok);

        acm_ctrl_and_bulk_ok = cdc_ctrl_ok && aw && *aw == 256 && acm_h2g_ok && acm_g2h_wr_ok && acm_g2h_ok;

        CHECK(ep->release_interface(1).has_value());
        CHECK(ep->release_interface(0).has_value());
        CHECK((*dev)->close().has_value());
        if (tfd >= 0) ::close(tfd);
    }
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-down", "acm"}) == 0);

    /* =========================================================================
     * 4. ConfigFS hid (0x1209:0x0003): Interrupt OUT/IN & Timeout vs /dev/hidg0
     * ========================================================================= */
    std::cout << "=== [4/4] ConfigFS hid (0x1209:0x0003) interrupt transfers via native Linux usbfs ===" << std::endl;
    (void)run_cmd({"/sbin/modprobe", "usbhid"});
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-up", "hid"}) == 0);
    std::string hid_sys = wait_and_prepare_usbfs(0x1209, 0x0003, reg);
    CHECK(!hid_sys.empty());
    {
        auto dline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (std::chrono::steady_clock::now() < dline) {
            std::string hmm = read_text("/sys/class/hidg/hidg0/dev");
            if (!hmm.empty()) (void)ensure_char_node("/dev/hidg0", hmm);
            struct stat st{};
            if (::stat("/dev/hidg0", &st) == 0) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    {
        int hfd = ::open("/dev/hidg0", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(hfd >= 0);
        auto dev = reg.create_from_uri("usb:1209:0003?detach=1");
        CHECK(dev.has_value() && (*dev)->open(pl::Deadline::from_ms(2000)).has_value());
        auto* ep = (*dev)->as_usb();
        CHECK(ep != nullptr);
        auto desc = ep->descriptors();
        CHECK(desc.has_value());
        CHECK(ep->claim_interface(0, 0).has_value());
        auto [int_out, int_in] = find_iface_eps(*desc, 0, 0, "interrupt");
        std::cout << "HID interrupt eps: out=0x" << std::hex << int(int_out) << " in=0x" << int(int_in) << std::dec << std::endl;
        CHECK(int_out != 0 && int_in != 0);

        /* Interrupt IN timeout on idle pipe */
        {
            std::array<std::byte, 9> tmp{};
            auto tr = ep->interrupt_transfer(int_in, tmp, pl::Deadline::from_ms(120));
            hid_timeout_ok = (!tr.has_value() && tr.error().code == pl::ErrorCode::Timeout);
            CHECK(hid_timeout_ok);
        }

        /* Interrupt OUT (host -> /dev/hidg0, 9-byte Report ID 1) */
        const std::vector<uint8_t> out_bytes = {0x01, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18};
        std::vector<std::byte> out_buf(out_bytes.size());
        std::memcpy(out_buf.data(), out_bytes.data(), out_bytes.size());
        std::vector<uint8_t> got_g;
        bool out_recv_ok = false;
        std::thread hr_thr([&]() {
            if (hfd >= 0) out_recv_ok = read_exact_fd(hfd, got_g, out_bytes.size(), 3000) && got_g == out_bytes;
        });
        auto iw = ep->interrupt_transfer(int_out, out_buf, pl::Deadline::from_ms(3000));
        hr_thr.join();
        CHECK(iw.has_value() && *iw == out_bytes.size());
        CHECK(out_recv_ok);

        /* Interrupt IN (/dev/hidg0 -> host, 9-byte Report ID 1) */
        const std::vector<uint8_t> in_bytes = {0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        bool in_send_ok = (hfd >= 0) && write_exact_fd(hfd, in_bytes, 3000);
        CHECK(in_send_ok);
        std::vector<std::byte> in_buf(in_bytes.size(), std::byte{0});
        auto ir = ep->interrupt_transfer(int_in, in_buf, pl::Deadline::from_ms(3000));
        bool in_match = ir.has_value() && *ir == in_bytes.size() &&
                        std::memcmp(in_buf.data(), in_bytes.data(), in_bytes.size()) == 0;
        CHECK(in_match);
        hid_interrupt_ok = (iw && *iw == out_bytes.size() && out_recv_ok && in_send_ok && in_match);
        std::cout << "USB_INTERRUPT_HID_OK=" << hid_interrupt_ok << std::endl;

        CHECK(ep->release_interface(0).has_value());
        CHECK((*dev)->close().has_value());
        if (hfd >= 0) ::close(hfd);
    }
    CHECK(run_cmd({"/bin/sh", usb_script, "gadget-down", "hid"}) == 0);

    /* =========================================================================
     * 5. ConfigFS CDC ECM (0x1209:0x0007): Alternate settings 0 -> 1 -> 0,
     *    invalid alt rejection, and bidirectional bulk Ethernet frame on alt 1
     *    (dummy_hcd omits isoc endpoints so f_sourcesink exposes alt 0 only;
     *     CDC ECM data interface 1 uses bulk-only alt 0 = 0 eps, alt 1 = 2 eps).
     * ========================================================================= */
    std::cout << "=== [5/5] ConfigFS ecm (0x1209:0x0007) alternate settings via native Linux usbfs ===" << std::endl;
    (void)run_cmd({"/sbin/modprobe", "usb_f_ecm"});
    {
        const std::string eg = "/sys/kernel/config/usb_gadget/pl_vusb_ecm";
        const char* up_cmd =
            "set -e; G=/sys/kernel/config/usb_gadget/pl_vusb_ecm; "
            "rm -rf \"$G/configs/c.1/ecm.usb0\" 2>/dev/null || true; "
            "if [ -f \"$G/UDC\" ]; then printf '\\n' > \"$G/UDC\" 2>/dev/null || true; fi; "
            "rmdir \"$G/configs/c.1/strings/0x409\" \"$G/configs/c.1\" \"$G/functions/ecm.usb0\" \"$G/strings/0x409\" \"$G\" 2>/dev/null || true; "
            "UDC=$(basename $(ls -d /sys/class/udc/dummy_udc* | head -n1)); "
            "mkdir -p \"$G/strings/0x409\" \"$G/configs/c.1/strings/0x409\" \"$G/functions/ecm.usb0\"; "
            "echo 0x1209 > \"$G/idVendor\"; echo 0x0007 > \"$G/idProduct\"; echo 0x0200 > \"$G/bcdUSB\"; "
            "echo 0x02 > \"$G/bDeviceClass\"; echo 64 > \"$G/bMaxPacketSize0\"; "
            "echo 'PeripheralLink Lab' > \"$G/strings/0x409/manufacturer\"; "
            "echo 'PL-VECM-01' > \"$G/strings/0x409/product\"; "
            "echo 'PL-VECM-0001' > \"$G/strings/0x409/serialnumber\"; "
            "echo 'ECM Config 1' > \"$G/configs/c.1/strings/0x409/configuration\"; "
            "echo '00:00:5e:00:53:50' > \"$G/functions/ecm.usb0/dev_addr\"; "
            "echo '00:00:5e:00:53:51' > \"$G/functions/ecm.usb0/host_addr\"; "
            "ln -s \"$G/functions/ecm.usb0\" \"$G/configs/c.1/ecm.usb0\"; "
            "echo \"$UDC\" > \"$G/UDC\"";
        CHECK(run_cmd({"/bin/sh", "-c", up_cmd}) == 0);
        std::string ecm_sys = wait_and_prepare_usbfs(0x1209, 0x0007, reg);
        CHECK(!ecm_sys.empty());
        if (!ecm_sys.empty()) {
            std::string g_ifname = read_text(eg + "/functions/ecm.usb0/ifname");
            if (g_ifname.empty()) g_ifname = "usb0";
            auto dev = reg.create_from_uri("usb:1209:0007?config=1&detach=1");
            CHECK(dev.has_value() && (*dev)->open(pl::Deadline::from_ms(2000)).has_value());
            if (dev) {
                auto* ep = (*dev)->as_usb();
                auto desc = ep ? ep->descriptors() : pl::Result<pl::JsonValue>(std::unexpected(pl::Error::make(pl::ErrorCode::Unsupported, "no ep")));
                CHECK(desc.has_value());
                if (desc) {
                    bool has_a0 = has_iface_alt(*desc, 1, 0);
                    bool has_a1 = has_iface_alt(*desc, 1, 1);
                    auto [a0_out, a0_in] = find_iface_eps(*desc, 1, 0, "bulk");
                    auto [a1_out, a1_in] = find_iface_eps(*desc, 1, 1, "bulk");
                    std::cout << "ECM iface 1: has_a0=" << has_a0 << " has_a1=" << has_a1
                              << " a0=(0x" << std::hex << int(a0_out) << ",0x" << int(a0_in)
                              << ") a1=(0x" << int(a1_out) << ",0x" << int(a1_in) << ")" << std::dec << std::endl;
                    CHECK(has_a0 && has_a1 && a0_out == 0 && a0_in == 0 && a1_out != 0 && a1_in != 0);

                    auto c0 = ep->claim_interface(1, 0);
                    std::vector<std::byte> gi(1, std::byte{0xFF});
                    auto g0 = ep->control_transfer({0x81, 0x0A, 0, 1, 1}, gi, pl::Deadline::from_ms(1000));
                    bool init_a0_ok = (c0.has_value() && g0 && *g0 == 1 && static_cast<uint8_t>(gi[0]) == 0u);
                    CHECK(init_a0_ok);

                    auto cbad = ep->claim_interface(1, 9);
                    ecm_invalid_alt_rejected_ok = !cbad.has_value();
                    CHECK(ecm_invalid_alt_rejected_ok);

                    auto c1 = ep->claim_interface(1, 1);
                    gi[0] = std::byte{0xFF};
                    auto g1 = ep->control_transfer({0x81, 0x0A, 0, 1, 1}, gi, pl::Deadline::from_ms(1000));
                    bool sw_a1_ok = (c1.has_value() && g1 && *g1 == 1 && static_cast<uint8_t>(gi[0]) == 1u);
                    CHECK(sw_a1_ok);

                    if (sw_a1_ok && a1_out != 0 && a1_in != 0) {
                        (void)run_cmd({"/sbin/ip", "link", "set", g_ifname, "up"});
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                        int psock = ::socket(AF_PACKET, SOCK_RAW, htons(0x88B5));
                        unsigned ifidx = if_nametoindex(g_ifname.c_str());
                        CHECK(psock >= 0 && ifidx != 0);
                        if (psock >= 0 && ifidx != 0) {
                            struct sockaddr_ll sll{};
                            sll.sll_family = AF_PACKET;
                            sll.sll_protocol = htons(0x88B5);
                            sll.sll_ifindex = static_cast<int>(ifidx);
                            CHECK(::bind(psock, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) == 0);

                            /* Host -> Gadget (60-byte IEEE 802.1 local-experimental EtherType 0x88B5) */
                            std::array<uint8_t, 60> h2g{};
                            const uint8_t mac_dev[6]  = {0x00, 0x00, 0x5E, 0x00, 0x53, 0x50};
                            const uint8_t mac_host[6] = {0x00, 0x00, 0x5E, 0x00, 0x53, 0x51};
                            std::memcpy(h2g.data(), mac_dev, 6);
                            std::memcpy(h2g.data() + 6, mac_host, 6);
                            h2g[12] = 0x88; h2g[13] = 0xB5;
                            for (size_t i = 14; i < h2g.size(); ++i) h2g[i] = static_cast<uint8_t>((i * 7u + 3u) & 0xFFu);

                            bool got_h2g = false;
                            std::thread rx_thr([&]() {
                                struct pollfd pfd{psock, POLLIN, 0};
                                if (::poll(&pfd, 1, 2000) > 0 && (pfd.revents & POLLIN)) {
                                    uint8_t buf[128]{};
                                    ssize_t n = ::recv(psock, buf, sizeof(buf), 0);
                                    if (n == static_cast<ssize_t>(h2g.size()) && std::memcmp(buf, h2g.data(), h2g.size()) == 0) {
                                        got_h2g = true;
                                    }
                                }
                            });
                            std::vector<std::byte> tx_b(h2g.size());
                            std::memcpy(tx_b.data(), h2g.data(), h2g.size());
                            auto bw = ep->bulk_transfer(a1_out, tx_b, pl::Deadline::from_ms(2000));
                            rx_thr.join();
                            CHECK(bw.has_value() && *bw == h2g.size() && got_h2g);

                            /* Gadget -> Host */
                            std::array<uint8_t, 60> g2h{};
                            std::memcpy(g2h.data(), mac_host, 6);
                            std::memcpy(g2h.data() + 6, mac_dev, 6);
                            g2h[12] = 0x88; g2h[13] = 0xB5;
                            for (size_t i = 14; i < g2h.size(); ++i) g2h[i] = static_cast<uint8_t>((i * 11u + 9u) & 0xFFu);
                            bool got_g2h = false;
                            std::thread tx_thr([&]() {
                                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                                (void)::send(psock, g2h.data(), g2h.size(), 0);
                            });
                            auto rd_end = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                            while (!got_g2h && std::chrono::steady_clock::now() < rd_end) {
                                std::vector<std::byte> rx_b(1600, std::byte{0});
                                auto br = ep->bulk_transfer(a1_in, rx_b, pl::Deadline::from_ms(1000));
                                if (!br) break;
                                if (*br == g2h.size() && std::memcmp(rx_b.data(), g2h.data(), g2h.size()) == 0) {
                                    got_g2h = true;
                                }
                            }
                            tx_thr.join();
                            CHECK(got_g2h);
                            ecm_alt1_bulk_ok = (bw && *bw == h2g.size() && got_h2g && got_g2h);
                            ::close(psock);
                        } else if (psock >= 0) {
                            ::close(psock);
                        }
                    }

                    auto c0b = ep->claim_interface(1, 0);
                    gi[0] = std::byte{0xFF};
                    auto g0b = ep->control_transfer({0x81, 0x0A, 0, 1, 1}, gi, pl::Deadline::from_ms(1000));
                    bool back_a0_ok = (c0b.has_value() && g0b && *g0b == 1 && static_cast<uint8_t>(gi[0]) == 0u);
                    CHECK(back_a0_ok);
                    ecm_alt_setting_ok = (has_a0 && has_a1 && init_a0_ok && sw_a1_ok && back_a0_ok);
                    std::cout << "USB_ECM_ALT_SETTING_OK=" << ecm_alt_setting_ok
                              << " invalid_rejected=" << ecm_invalid_alt_rejected_ok
                              << " alt1_bulk_ok=" << ecm_alt1_bulk_ok << std::endl;
                    CHECK(ep->release_interface(1).has_value());
                }
                CHECK((*dev)->close().has_value());
            }
        }
        const char* dn_cmd =
            "G=/sys/kernel/config/usb_gadget/pl_vusb_ecm; "
            "if [ -f \"$G/UDC\" ]; then printf '\\n' > \"$G/UDC\" 2>/dev/null || true; fi; "
            "rm -f \"$G/configs/c.1/ecm.usb0\" 2>/dev/null || true; "
            "rmdir \"$G/configs/c.1/strings/0x409\" \"$G/configs/c.1\" \"$G/functions/ecm.usb0\" \"$G/strings/0x409\" \"$G\" 2>/dev/null || true";
        (void)run_cmd({"/bin/sh", "-c", dn_cmd});
    }

    pl::JsonValue report = pl::JsonValue::object();
    report["status"] = (g_fail == 0) ? "pass" : "fail";
    report["failures"] = static_cast<int64_t>(g_fail);
    report["kernel"] = read_text("/proc/sys/kernel/osrelease");
    pl::JsonValue gadgets = pl::JsonValue::object();
    pl::JsonValue j_sslb = pl::JsonValue::object();
    j_sslb["pattern0_ok"] = sslb_pattern0_ok;
    j_sslb["pattern1_ok"] = sslb_pattern1_ok;
    j_sslb["loopback_ok"] = sslb_loopback_ok;
    j_sslb["timeout_ok"] = sslb_timeout_ok;
    j_sslb["cancel_ok"] = sslb_cancel_ok;
    j_sslb["unplug_ok"] = sslb_unplug_ok;
    gadgets["sslb_0x1209_0x0006"] = std::move(j_sslb);
    pl::JsonValue j_prn = pl::JsonValue::object();
    j_prn["req_usb_007_no_detach_busy_ok"] = printer_req_usb_007_ok;
    j_prn["control_and_bulk_ok"] = printer_ctrl_and_bulk_ok;
    j_prn["pl_cli_send_ok"] = printer_cli_ok;
    gadgets["printer_0x1209_0x0001"] = std::move(j_prn);
    pl::JsonValue j_acm = pl::JsonValue::object();
    j_acm["control_and_bulk_ok"] = acm_ctrl_and_bulk_ok;
    gadgets["acm_0x1209_0x0002"] = std::move(j_acm);
    pl::JsonValue j_hid = pl::JsonValue::object();
    j_hid["timeout_ok"] = hid_timeout_ok;
    j_hid["interrupt_ok"] = hid_interrupt_ok;
    gadgets["hid_0x1209_0x0003"] = std::move(j_hid);
    pl::JsonValue j_ecm = pl::JsonValue::object();
    j_ecm["alt_setting_ok"] = ecm_alt_setting_ok;
    j_ecm["invalid_alt_rejected_ok"] = ecm_invalid_alt_rejected_ok;
    j_ecm["alt1_bulk_ok"] = ecm_alt1_bulk_ok;
    gadgets["ecm_0x1209_0x0007"] = std::move(j_ecm);
    report["gadgets"] = std::move(gadgets);

    CHECK(write_text(out_json, report.dump(2) + "\n"));
    if (g_fail > 0) {
        std::cerr << "test_linux_usbfs_gadget_v4 FAILED with " << g_fail << " error(s)\n";
        return 1;
    }
    std::cout << "ALL_LINUX_USBFS_V4_GADGET_TESTS_PASS\n";
    return 0;
}
