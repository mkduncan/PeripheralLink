#include "../../core/io_locks.hpp"
#include "pl/providers.hpp"
#include "pl/win_compat.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <setupapi.h>
  #include <cfgmgr32.h>
  #include <winspool.h>
  #include <winioctl.h>
  /* USBPRINT device interface GUID {28D78FAD-5A12-11D1-AE5B-0000F803A8C2} (documented WDK usbprint.h) */
  [[maybe_unused]] static const GUID kGuidDevInterfaceUsbPrint = {
      0x28D78FAD, 0x5A12, 0x11D1, {0xAE, 0x5B, 0x00, 0x00, 0xF8, 0x03, 0xA8, 0xC2}
  };
  /* Standard USB device interface GUID {A5DCBF10-6530-11D2-901F-00C04FB951ED} (GUID_DEVINTERFACE_USB_DEVICE) */
  static const GUID kGuidDevInterfaceUsbDevice = {
      0xA5DCBF10, 0x6530, 0x11D2, {0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED}
  };
  /* Documented USBPRINT IOCTLs (FILE_DEVICE_UNKNOWN = 0x22, method buffered) */
  #ifndef IOCTL_USBPRINT_GET_LPT_STATUS
    #define IOCTL_USBPRINT_GET_LPT_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 12, METHOD_BUFFERED, FILE_ANY_ACCESS)
    #define IOCTL_USBPRINT_GET_1284_ID    CTL_CODE(FILE_DEVICE_UNKNOWN, 13, METHOD_BUFFERED, FILE_ANY_ACCESS)
    #define IOCTL_USBPRINT_SOFT_RESET     CTL_CODE(FILE_DEVICE_UNKNOWN, 16, METHOD_BUFFERED, FILE_ANY_ACCESS)
  #endif
  /* Dynamic winusb.dll ABI structs (matching MSDN winusbio.h/usbspec.h; zero static winusb.lib import) */
  #pragma pack(push, 1)
  struct PlWinUsbSetupPacket {
      UCHAR  RequestType;
      UCHAR  Request;
      USHORT Value;
      USHORT Index;
      USHORT Length;
  };
  struct PlUsbInterfaceDescriptor {
      UCHAR bLength;
      UCHAR bDescriptorType;
      UCHAR bInterfaceNumber;
      UCHAR bAlternateSetting;
      UCHAR bNumEndpoints;
      UCHAR bInterfaceClass;
      UCHAR bInterfaceSubClass;
      UCHAR bInterfaceProtocol;
      UCHAR iInterface;
  };
  #pragma pack(pop)
  struct PlWinUsbPipeInfo {
      UINT   PipeType; /* 0=Control, 1=Iso, 2=Bulk, 3=Interrupt */
      UCHAR  PipeId;
      USHORT MaximumPacketSize;
      UCHAR  Interval;
  };
  using PfnWinUsbInit = BOOL(WINAPI*)(HANDLE, PVOID*);
  using PfnWinUsbFree = BOOL(WINAPI*)(PVOID);
  using PfnWinUsbGetDesc = BOOL(WINAPI*)(PVOID, UCHAR, UCHAR, USHORT, PUCHAR, ULONG, PULONG);
  using PfnWinUsbQueryIface = BOOL(WINAPI*)(PVOID, UCHAR, PlUsbInterfaceDescriptor*);
  using PfnWinUsbQueryPipe = BOOL(WINAPI*)(PVOID, UCHAR, UCHAR, PlWinUsbPipeInfo*);
  using PfnWinUsbSetAlt = BOOL(WINAPI*)(PVOID, UCHAR);
  using PfnWinUsbCtrlXfer = BOOL(WINAPI*)(PVOID, PlWinUsbSetupPacket, PUCHAR, ULONG, PULONG, LPOVERLAPPED);
  using PfnWinUsbReadPipe = BOOL(WINAPI*)(PVOID, UCHAR, PUCHAR, ULONG, PULONG, LPOVERLAPPED);
  using PfnWinUsbWritePipe = BOOL(WINAPI*)(PVOID, UCHAR, PUCHAR, ULONG, PULONG, LPOVERLAPPED);
  using PfnWinUsbAbortPipe = BOOL(WINAPI*)(PVOID, UCHAR);
  using PfnWinUsbResetPipe = BOOL(WINAPI*)(PVOID, UCHAR);
  using PfnWinUsbGetOvRes = BOOL(WINAPI*)(PVOID, LPOVERLAPPED, LPDWORD, BOOL);
  struct WinUsbApi {
      HMODULE mod{nullptr};
      PfnWinUsbInit init{nullptr};
      PfnWinUsbFree free_fn{nullptr};
      PfnWinUsbGetDesc get_desc{nullptr};
      PfnWinUsbQueryIface query_iface{nullptr};
      PfnWinUsbQueryPipe query_pipe{nullptr};
      PfnWinUsbSetAlt set_alt{nullptr};
      PfnWinUsbCtrlXfer ctrl_xfer{nullptr};
      PfnWinUsbReadPipe read_pipe{nullptr};
      PfnWinUsbWritePipe write_pipe{nullptr};
      PfnWinUsbAbortPipe abort_pipe{nullptr};
      PfnWinUsbResetPipe reset_pipe{nullptr};
      PfnWinUsbGetOvRes get_ov_res{nullptr};
      bool load() {
          mod = LoadLibraryW(L"winusb.dll");
          if (!mod) return false;
          init = reinterpret_cast<PfnWinUsbInit>(GetProcAddress(mod, "WinUsb_Initialize"));
          free_fn = reinterpret_cast<PfnWinUsbFree>(GetProcAddress(mod, "WinUsb_Free"));
          get_desc = reinterpret_cast<PfnWinUsbGetDesc>(GetProcAddress(mod, "WinUsb_GetDescriptor"));
          query_iface = reinterpret_cast<PfnWinUsbQueryIface>(GetProcAddress(mod, "WinUsb_QueryInterfaceSettings"));
          query_pipe = reinterpret_cast<PfnWinUsbQueryPipe>(GetProcAddress(mod, "WinUsb_QueryPipe"));
          set_alt = reinterpret_cast<PfnWinUsbSetAlt>(GetProcAddress(mod, "WinUsb_SetCurrentAlternateSetting"));
          ctrl_xfer = reinterpret_cast<PfnWinUsbCtrlXfer>(GetProcAddress(mod, "WinUsb_ControlTransfer"));
          read_pipe = reinterpret_cast<PfnWinUsbReadPipe>(GetProcAddress(mod, "WinUsb_ReadPipe"));
          write_pipe = reinterpret_cast<PfnWinUsbWritePipe>(GetProcAddress(mod, "WinUsb_WritePipe"));
          abort_pipe = reinterpret_cast<PfnWinUsbAbortPipe>(GetProcAddress(mod, "WinUsb_AbortPipe"));
          reset_pipe = reinterpret_cast<PfnWinUsbResetPipe>(GetProcAddress(mod, "WinUsb_ResetPipe"));
          get_ov_res = reinterpret_cast<PfnWinUsbGetOvRes>(GetProcAddress(mod, "WinUsb_GetOverlappedResult"));
          if (!init || !free_fn || !ctrl_xfer || !read_pipe || !write_pipe || !abort_pipe || !get_ov_res) {
              unload();
              return false;
          }
          return true;
      }
      void unload() {
          if (mod) { FreeLibrary(mod); mod = nullptr; }
          *this = WinUsbApi{};
      }
  };
#elif defined(__linux__)
  #include <cstdlib>
  #include <dirent.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <limits.h>
  #include <poll.h>
  #include <sys/ioctl.h>
  #include <sys/stat.h>
  #include <unistd.h>
  #include <linux/usbdevice_fs.h>
  #include <linux/usb/ch9.h>
#endif

namespace pl {
namespace {

constexpr const char* kUsbConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["selector"],
  "properties": {
    "selector": { "type": "string", "minLength": 1, "maxLength": 256 },
    "access_path": { "type": "string", "enum": ["auto", "usbprint", "winusb", "printqueue", "usbfs", "sim"] },
    "usb_class": { "type": "string", "enum": ["printer", "cdc_acm", "hid", "vendor_bulk", "composite", "usbtmc", "msc_fixture"] },
    "vid": { "type": "integer", "minimum": 0, "maximum": 65535 },
    "pid": { "type": "integer", "minimum": 0, "maximum": 65535 },
    "configuration": { "type": "integer", "minimum": 0, "maximum": 255 },
    "interface": { "type": "integer", "minimum": 0, "maximum": 15 },
    "alt_setting": { "type": "integer", "minimum": 0, "maximum": 15 },
    "detach_kernel_driver": { "type": "boolean" },
    "serial_number": { "type": "string", "maxLength": 128 },
    "interface_guid": { "type": "string", "maxLength": 64 },
    "virtual": { "type": "boolean" }
  },
  "additionalProperties": true
})json";

struct ParsedUsbEndpoint {
    uint8_t addr{0};
    uint8_t attributes{0};
    uint16_t max_packet_size{0};
    uint8_t interval{0};
};

struct ParsedUsbInterfaceAlt {
    uint8_t config_value{1};
    uint8_t iface_num{0};
    uint8_t alt_setting{0};
    uint8_t iface_class{0};
    uint8_t iface_subclass{0};
    uint8_t iface_protocol{0};
    std::vector<ParsedUsbEndpoint> endpoints;
};

struct ParsedUsbDescriptors {
    bool valid{false};
    uint16_t bcd_usb{0};
    uint8_t dev_class{0};
    uint8_t dev_subclass{0};
    uint8_t dev_protocol{0};
    uint8_t max_packet_size0{0};
    uint16_t vid{0};
    uint16_t pid{0};
    uint16_t bcd_device{0};
    uint8_t num_configs{0};
    uint8_t active_config_value{1};
    std::vector<ParsedUsbInterfaceAlt> interfaces;
};

uint16_t read_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

bool parse_usb_binary_descriptors(const uint8_t* data, size_t len, ParsedUsbDescriptors& out) {
    out = ParsedUsbDescriptors{};
    if (!data || len < 18u || data[0] < 18u || data[1] != 0x01u || data[0] > len) {
        return false;
    }

    out.valid = true;
    out.bcd_usb = read_le16(data + 2);
    out.dev_class = data[4];
    out.dev_subclass = data[5];
    out.dev_protocol = data[6];
    out.max_packet_size0 = data[7];
    out.vid = read_le16(data + 8);
    out.pid = read_le16(data + 10);
    out.bcd_device = read_le16(data + 12);
    out.num_configs = data[17];

    size_t offset = data[0];
    uint8_t current_cfg = 1;
    bool have_cfg = false;
    int current_iface_idx = -1;

    while (offset + 2u <= len) {
        uint8_t dlen = data[offset];
        uint8_t dtype = data[offset + 1u];
        if (dlen < 2u || offset + dlen > len) {
            out.valid = false;
            return false;
        }
        if (dtype == 0x02u && dlen >= 9u) {
            current_cfg = data[offset + 5u];
            if (!have_cfg) {
                out.active_config_value = current_cfg;
                have_cfg = true;
            }
            current_iface_idx = -1;
        } else if (dtype == 0x04u && dlen >= 9u) {
            ParsedUsbInterfaceAlt inf;
            inf.config_value = current_cfg;
            inf.iface_num = data[offset + 2u];
            inf.alt_setting = data[offset + 3u];
            inf.iface_class = data[offset + 5u];
            inf.iface_subclass = data[offset + 6u];
            inf.iface_protocol = data[offset + 7u];
            out.interfaces.push_back(std::move(inf));
            current_iface_idx = static_cast<int>(out.interfaces.size() - 1u);
        } else if (dtype == 0x05u && dlen >= 7u && current_iface_idx >= 0) {
            ParsedUsbEndpoint ep;
            ep.addr = data[offset + 2u];
            ep.attributes = data[offset + 3u];
            ep.max_packet_size = static_cast<uint16_t>(read_le16(data + offset + 4u) & 0x07FFu);
            ep.interval = data[offset + 6u];
            out.interfaces[static_cast<size_t>(current_iface_idx)].endpoints.push_back(ep);
        }
        offset += dlen;
    }
    return true;
}

std::string classify_parsed_usb_class(const ParsedUsbDescriptors& d) {
    bool has_printer = false;
    bool has_cdc = false;
    bool has_hid = false;
    bool has_msc = false;
    bool has_tmc = false;
    for (const auto& inf : d.interfaces) {
        if (inf.iface_class == 0x07u) has_printer = true;
        else if (inf.iface_class == 0x02u || inf.iface_class == 0x0Au) has_cdc = true;
        else if (inf.iface_class == 0x03u) has_hid = true;
        else if (inf.iface_class == 0x08u) has_msc = true;
        else if (inf.iface_class == 0xFEu && inf.iface_subclass == 0x03u) has_tmc = true;
    }
    if (has_printer && has_cdc) return "composite";
    if (has_printer) return "printer";
    if (has_cdc) return "cdc_acm";
    if (has_hid) return "hid";
    if (has_msc) return "msc_fixture";
    if (has_tmc) return "usbtmc";
    if (d.dev_class == 0x02u) return "cdc_acm";
    return "vendor_bulk";
}

bool descriptors_have_bulk_endpoints(const ParsedUsbDescriptors& d) noexcept {
    for (const auto& inf : d.interfaces) {
        for (const auto& ep : inf.endpoints) {
            if ((ep.attributes & 0x03u) == 2u) return true;
        }
    }
    return false;
}

std::string endpoint_type_name(uint8_t attributes) {
    switch (attributes & 0x03u) {
        case 0: return "control";
        case 1: return "isochronous";
        case 2: return "bulk";
        case 3: return "interrupt";
    }
    return "unknown";
}

std::string format_bcd_hex4(uint16_t bcd) {
    char buf[8] = {};
    std::snprintf(buf, sizeof(buf), "%04x", static_cast<unsigned>(bcd));
    return std::string(buf);
}

bool parse_hex_u16(std::string_view sv, uint16_t& out) noexcept {
    if (sv.empty()) return false;
    if (sv.starts_with("0x") || sv.starts_with("0X")) sv.remove_prefix(2);
    if (sv.empty() || sv.size() > 4u) return false;
    uint32_t val = 0;
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val, 16);
    if (ec != std::errc{} || ptr != sv.data() + sv.size() || val > 0xFFFFu) return false;
    out = static_cast<uint16_t>(val);
    return true;
}

bool parse_dec_u8(std::string_view sv, uint8_t max_val, uint8_t& out) noexcept {
    if (sv.empty()) return false;
    uint32_t val = 0;
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val, 10);
    if (ec != std::errc{} || ptr != sv.data() + sv.size() || val > max_val) return false;
    out = static_cast<uint8_t>(val);
    return true;
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool has_dotdot_segment(std::string_view sv) noexcept {
    return sv.find("/../") != std::string_view::npos ||
           sv.ends_with("/..") ||
           sv.starts_with("../") ||
           sv == "..";
}

struct UsbProviderCtx {
    std::shared_ptr<SimulationHub> hub;
};

struct UsbInstance {
    UsbProviderCtx* pctx{nullptr};
    std::string selector;
    std::string access_path{"auto"}; /* auto, usbprint, winusb, printqueue, usbfs, sim */
    std::string usb_class{"printer"};
    std::string requested_serial;
    std::string requested_guid;
    uint16_t vid{0x1209u}; /* pid.codes private test VID (0x1209:0x0001..0x000F): for private testing only, not unique, never for physical hardware redistribution */
    uint16_t pid{0x0001u};
    uint8_t requested_config{1};
    bool has_explicit_config{false};
    uint8_t claimed_iface{0};
    uint8_t alt_setting{0};
    bool has_explicit_iface{false};
    bool detach_kernel_driver{false};
    bool is_virtual{true};
    bool is_write_only_queue{false};

    /* A transfer holds the one of its direction, so that a read which waits holds up no write. `mu` is taken after them and
     * for a moment only. */
    std::mutex in_mu;
    std::mutex out_mu; /* also for transfers on the control endpoint */
    std::mutex mu;
    [[nodiscard]] std::mutex& direction(uint8_t endpoint) { return (endpoint & 0x80u) != 0u ? in_mu : out_mu; }
    std::atomic<bool> closing{false};
    bool opened{false};
    std::chrono::steady_clock::time_point enum_time;
    std::deque<uint8_t> bulk_in_buf;
    std::deque<uint8_t> intr_in_buf;
    bool ep_out_stalled{false};
    bool ep_in_stalled{false};
    std::vector<uint8_t> hid_feature_report{0x01, 0x50, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00};
    std::vector<uint8_t> msc_sector_zero = std::vector<uint8_t>(512, 0x00);

    std::string speed_str;
    ParsedUsbDescriptors parsed_desc;
    uint8_t bulk_iface{0};
    uint8_t default_bulk_out{0};
    uint8_t default_bulk_in{0};
    uint8_t default_intr_out{0};
    uint8_t default_intr_in{0};

#if defined(_WIN32)
    HANDLE win_dev{INVALID_HANDLE_VALUE};
    HANDLE spool_printer{nullptr};
    WinUsbApi winusb{};
    PVOID winusb_iface{nullptr};
    bool is_winusb{false};
    bool is_pl_vusb{false};
    std::string resolved_dev_path;
#elif defined(__linux__)
    int usbfs_fd{-1};
    uint32_t usbfs_caps{0};
    std::string resolved_dev_path;
    std::string sysfs_dev_dir;
    bool is_dummy_hcd{false};
    std::string mfg_str;
    std::string prod_str;
    std::string serial_str;
    std::set<uint8_t> claimed_ifaces;
    std::set<uint8_t> detached_ifaces;
    std::mutex urbs_mu;
    std::map<const void*, bool> urbs; /* the transfers that the system has been given, and whether they have come back */
#endif
};

bool is_valid_guid_syntax(std::string_view s) noexcept {
    if (s.size() >= 2 && s.front() == '{' && s.back() == '}') {
        s.remove_prefix(1);
        s.remove_suffix(1);
    }
    if (s.size() != 36) return false;
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else {
            char c = s[i];
            bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
    }
    return true;
}

#if defined(_WIN32)
bool parse_win_guid(std::string_view s, GUID& out) noexcept {
    if (!is_valid_guid_syntax(s)) return false;
    if (s.size() >= 2 && s.front() == '{' && s.back() == '}') {
        s.remove_prefix(1);
        s.remove_suffix(1);
    }
    unsigned long d1 = 0;
    unsigned int d2 = 0, d3 = 0;
    unsigned int d4[8] = {};
    char buf[40] = {};
    std::memcpy(buf, s.data(), 36);
    int n = std::sscanf(buf, "%8lx-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
                        &d1, &d2, &d3,
                        &d4[0], &d4[1], &d4[2], &d4[3], &d4[4], &d4[5], &d4[6], &d4[7]);
    if (n != 11) return false;
    out.Data1 = static_cast<DWORD>(d1);
    out.Data2 = static_cast<WORD>(d2);
    out.Data3 = static_cast<WORD>(d3);
    for (int i = 0; i < 8; ++i) out.Data4[i] = static_cast<BYTE>(d4[i]);
    return true;
}

void parse_vid_pid_from_id(std::string_view id, uint16_t& vid, uint16_t& pid) noexcept {
    std::string up(id);
    for (char& c : up) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    auto vp = up.find("VID_");
    if (vp != std::string::npos && vp + 8 <= up.size()) {
        (void)parse_hex_u16(std::string_view(up).substr(vp + 4, 4), vid);
    }
    auto pp = up.find("PID_");
    if (pp != std::string::npos && pp + 8 <= up.size()) {
        (void)parse_hex_u16(std::string_view(up).substr(pp + 4, 4), pid);
    }
}

struct WinUsbDiscoveredDevice {
    std::string device_path;
    std::string instance_id;
    std::string description;
    std::string manufacturer;
    std::string service;
    uint16_t vid{0};
    uint16_t pid{0};
    bool is_pl_vusb{false};
};

std::string get_dev_reg_prop_str(HDEVINFO set, SP_DEVINFO_DATA* did, DWORD prop) {
    DWORD type = 0, need = 0;
    SetupDiGetDeviceRegistryPropertyA(set, did, prop, &type, nullptr, 0, &need);
    if (need == 0 || need > 4096) return {};
    std::string buf(need, '\0');
    if (!SetupDiGetDeviceRegistryPropertyA(set, did, prop, &type,
                                           reinterpret_cast<PBYTE>(buf.data()), need, nullptr)) {
        return {};
    }
    while (!buf.empty() && buf.back() == '\0') buf.pop_back();
    return buf;
}

void collect_iface_guid_devices(const GUID& guid, bool require_winusb_service,
                                std::vector<WinUsbDiscoveredDevice>& out,
                                std::set<std::string>& seen_paths,
                                std::vector<std::string>* out_extra_guids) {
    HDEVINFO set = SetupDiGetClassDevsA(&guid, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) return;
    SP_DEVICE_INTERFACE_DATA ifData{};
    ifData.cbSize = sizeof(ifData);
    for (DWORD idx = 0; SetupDiEnumDeviceInterfaces(set, nullptr, &guid, idx, &ifData); ++idx) {
        DWORD need = 0;
        SetupDiGetDeviceInterfaceDetailA(set, &ifData, nullptr, 0, &need, nullptr);
        if (need == 0 || need > 8192) continue;
        std::vector<uint8_t> raw(need, 0u);
        auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_A*>(raw.data());
        detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_A);
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        if (!SetupDiGetDeviceInterfaceDetailA(set, &ifData, detail, need, nullptr, &did)) continue;
        std::string svc = to_lower_ascii(get_dev_reg_prop_str(set, &did, SPDRP_SERVICE));
        if (require_winusb_service && svc != "winusb") continue;
        if (out_extra_guids && svc == "winusb") {
            HKEY hk = SetupDiOpenDevRegKey(set, &did, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
            if (hk != INVALID_HANDLE_VALUE) {
                DWORD rtype = 0, rlen = 0;
                if (RegQueryValueExA(hk, "DeviceInterfaceGUIDs", nullptr, &rtype, nullptr, &rlen) == ERROR_SUCCESS &&
                    rlen > 0 && rlen <= 4096 && (rtype == REG_MULTI_SZ || rtype == REG_SZ)) {
                    std::string rbuf(rlen, '\0');
                    if (RegQueryValueExA(hk, "DeviceInterfaceGUIDs", nullptr, &rtype,
                                         reinterpret_cast<LPBYTE>(rbuf.data()), &rlen) == ERROR_SUCCESS) {
                        size_t pos = 0;
                        while (pos < rbuf.size()) {
                            size_t z = rbuf.find('\0', pos);
                            std::string tok = rbuf.substr(pos, (z == std::string::npos) ? (rbuf.size() - pos) : (z - pos));
                            if (!tok.empty()) out_extra_guids->push_back(tok);
                            if (z == std::string::npos) break;
                            pos = z + 1;
                        }
                    }
                }
                rlen = 0;
                if (RegQueryValueExA(hk, "DeviceInterfaceGUID", nullptr, &rtype, nullptr, &rlen) == ERROR_SUCCESS &&
                    rlen > 0 && rlen <= 256 && rtype == REG_SZ) {
                    std::string rbuf(rlen, '\0');
                    if (RegQueryValueExA(hk, "DeviceInterfaceGUID", nullptr, &rtype,
                                         reinterpret_cast<LPBYTE>(rbuf.data()), &rlen) == ERROR_SUCCESS) {
                        while (!rbuf.empty() && rbuf.back() == '\0') rbuf.pop_back();
                        if (!rbuf.empty()) out_extra_guids->push_back(rbuf);
                    }
                }
                RegCloseKey(hk);
            }
        }
        std::string path(detail->DevicePath);
        std::string key = to_lower_ascii(path);
        if (!seen_paths.insert(key).second) continue;
        WinUsbDiscoveredDevice entry;
        entry.device_path = path;
        char instBuf[512] = {};
        if (SetupDiGetDeviceInstanceIdA(set, &did, instBuf, static_cast<DWORD>(sizeof(instBuf)), nullptr)) {
            entry.instance_id = instBuf;
        }
        entry.description = get_dev_reg_prop_str(set, &did, SPDRP_DEVICEDESC);
        entry.manufacturer = get_dev_reg_prop_str(set, &did, SPDRP_MFG);
        entry.service = svc;
        parse_vid_pid_from_id(entry.instance_id.empty() ? entry.device_path : entry.instance_id, entry.vid, entry.pid);
        std::vector<std::string> ancestors;
        ancestors.reserve(4);
        DEVINST cur = did.DevInst;
        for (int depth = 0; depth < 4; ++depth) {
            DEVINST parent = 0;
            if (CM_Get_Parent(&parent, cur, 0) != CR_SUCCESS) break;
            char pbuf[512] = {};
            if (CM_Get_Device_IDA(parent, pbuf, static_cast<ULONG>(sizeof(pbuf)), 0) == CR_SUCCESS) {
                ancestors.emplace_back(pbuf);
            }
            cur = parent;
        }
        entry.is_pl_vusb = (classify_winusb_fidelity(entry.vid, entry.pid, entry.service, ancestors) == FidelityLevel::V4);
        out.push_back(std::move(entry));
    }
    SetupDiDestroyDeviceInfoList(set);
}

std::vector<WinUsbDiscoveredDevice> discover_winusb_devices(const std::string& filter_guid) {
    std::vector<WinUsbDiscoveredDevice> out;
    std::set<std::string> seen;
    if (!filter_guid.empty()) {
        GUID g{};
        if (parse_win_guid(filter_guid, g)) {
            collect_iface_guid_devices(g, false, out, seen, nullptr);
        }
        return out;
    }
    std::vector<std::string> extra_guids;
    std::vector<WinUsbDiscoveredDevice> base_usb;
    std::set<std::string> base_seen;
    collect_iface_guid_devices(kGuidDevInterfaceUsbDevice, true, base_usb, base_seen, &extra_guids);
    for (const auto& gs : extra_guids) {
        GUID g{};
        if (parse_win_guid(gs, g)) {
            collect_iface_guid_devices(g, false, out, seen, nullptr);
        }
    }
    std::set<std::string> covered_insts;
    for (const auto& d : out) {
        if (!d.instance_id.empty()) covered_insts.insert(to_lower_ascii(d.instance_id));
    }
    for (auto& d : base_usb) {
        std::string ik = to_lower_ascii(d.instance_id);
        if (ik.empty() || !covered_insts.contains(ik)) {
            if (seen.insert(to_lower_ascii(d.device_path)).second) {
                out.push_back(std::move(d));
            }
        }
    }
    return out;
}

int32_t map_winusb_error(DWORD err) noexcept {
    switch (err) {
        case ERROR_SUCCESS: return PL_OK;
        case ERROR_SEM_TIMEOUT:
        case WAIT_TIMEOUT: return PL_ERR_TIMEOUT;
        case ERROR_OPERATION_ABORTED:
        case ERROR_CANCELLED: return PL_ERR_CANCELLED;
        case ERROR_GEN_FAILURE: return PL_ERR_STALLED;
        case ERROR_DEVICE_NOT_CONNECTED:
        case ERROR_NO_SUCH_DEVICE:
        case ERROR_DEV_NOT_EXIST:
        case ERROR_BAD_COMMAND: return PL_ERR_DEVICE_REMOVED;
        case ERROR_ACCESS_DENIED:
        case ERROR_SHARING_VIOLATION: return PL_ERR_BUSY;
        case ERROR_INVALID_PARAMETER: return PL_ERR_INVALID_ARG;
        default: return PL_ERR_IO;
    }
}

int32_t winusb_wait_overlapped(const WinUsbApi& api, HANDLE dev_h, PVOID iface_h,
                               uint8_t pipe_id, bool is_ctrl, OVERLAPPED& ov,
                               BOOL started, DWORD start_err, DWORD sync_done,
                               uint32_t deadline_ms, std::atomic<bool>& closing,
                               PlCancelCheckFn cancel_fn, void* cancel_ctx,
                               size_t* out_actual, int64_t* out_os_err) {
    if (started) {
        if (out_actual) *out_actual = sync_done;
        return PL_OK;
    }
    if (start_err != ERROR_IO_PENDING) {
        if (out_os_err) *out_os_err = static_cast<int64_t>(start_err);
        return map_winusb_error(start_err);
    }
    uint32_t budget = (deadline_ms == 0u) ? 1000u : deadline_ms;
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(budget);
    bool cancelled = false;
    bool timed_out = false;
    for (;;) {
        if (closing.load(std::memory_order_acquire) || (cancel_fn && cancel_fn(cancel_ctx))) {
            cancelled = true;
            break;
        }
        auto now = std::chrono::steady_clock::now();
        if (now >= end) {
            timed_out = true;
            break;
        }
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - now).count();
        DWORD slice = static_cast<DWORD>(std::min<int64_t>(std::max<int64_t>(1, rem_ms), 20));
        DWORD wr = WaitForSingleObject(ov.hEvent, slice);
        if (wr == WAIT_OBJECT_0) break;
        if (wr != WAIT_TIMEOUT) {
            DWORD we = GetLastError();
            if (out_os_err) *out_os_err = static_cast<int64_t>(we);
            return PL_ERR_IO;
        }
    }
    if (cancelled || timed_out) {
        const bool say = (pipe_id & 0x80u) == 0u;
        const auto t0 = std::chrono::steady_clock::now();
        const auto note = [&](const char* what, long long value) {
            if (!say) return;
            std::fprintf(stderr, "PROOF pipe=%02X %s=%lld err=%lu at_ms=%lld\n", static_cast<unsigned>(pipe_id), what, value, static_cast<unsigned long>(GetLastError()),
                         static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count()));
            std::fflush(stderr);
        };
        note("over", cancelled ? 1 : 0);
        if (!is_ctrl) {
            const BOOL aborted = api.abort_pipe(iface_h, pipe_id);
            note("abort_pipe", aborted);
            const BOOL dropped = win_compat::cancel_io_ex(dev_h, &ov);
            note("cancel_io_ex", dropped);
        } else {
            (void)win_compat::cancel_io_ex(dev_h, &ov);
        }
        for (int n = 0; say && n < 50 && WaitForSingleObject(ov.hEvent, 100) == WAIT_TIMEOUT; ++n) if (n % 10 == 9) note("still_waits", n);
        DWORD drained = 0;
        const BOOL got = api.get_ov_res(iface_h, &ov, &drained, TRUE);
        note("get_overlapped_result", got);
        note("drained", drained);
        if (out_actual) *out_actual = drained;
        /* What has come belongs to the caller, even if the transfer was to bring more. */
        if (!is_ctrl && (pipe_id & 0x80u) != 0u && drained > 0) return PL_OK;
        return cancelled ? PL_ERR_CANCELLED : PL_ERR_TIMEOUT;
    }
    DWORD done = 0;
    if (!api.get_ov_res(iface_h, &ov, &done, FALSE)) {
        DWORD ge = GetLastError();
        if (out_os_err) *out_os_err = static_cast<int64_t>(ge);
        return map_winusb_error(ge);
    }
    if (out_actual) *out_actual = done;
    return PL_OK;
}

int32_t winusb_pipe_xfer(UsbInstance* inst, uint8_t endpoint, uint8_t* data, size_t len,
                         size_t* out_actual, uint32_t deadline_ms,
                         PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    std::lock_guard xlk(inst->direction(endpoint));
    WinUsbApi api{};
    HANDLE dev_h = INVALID_HANDLE_VALUE;
    PVOID iface_h = nullptr;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened || !inst->is_winusb || !inst->winusb_iface) return PL_ERR_NOT_OPEN;
        api = inst->winusb;
        dev_h = inst->win_dev;
        iface_h = inst->winusb_iface;
    }
    if (len > 0xFFFFFFFFu) return PL_ERR_INVALID_ARG;
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return PL_ERR_IO;
    uint8_t dummy = 0;
    PUCHAR ptr = (len > 0 && data) ? data : &dummy;
    ULONG sync_done = 0;
    BOOL ok = ((endpoint & 0x80u) != 0u)
                  ? api.read_pipe(iface_h, endpoint, ptr, static_cast<ULONG>(len), &sync_done, &ov)
                  : api.write_pipe(iface_h, endpoint, ptr, static_cast<ULONG>(len), &sync_done, &ov);
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    int32_t rc = winusb_wait_overlapped(api, dev_h, iface_h, endpoint, false, ov, ok, err, sync_done,
                                        deadline_ms, inst->closing, cancel_fn, cancel_ctx,
                                        out_actual, out_os_err);
    CloseHandle(ov.hEvent);
    return rc;
}

int32_t winusb_ctrl_xfer(UsbInstance* inst, uint8_t bm_req_type, uint8_t b_req,
                         uint16_t w_value, uint16_t w_index,
                         uint8_t* data, uint16_t w_length, size_t* out_actual,
                         uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx,
                         int64_t* out_os_err) {
    std::lock_guard xlk(inst->out_mu);
    WinUsbApi api{};
    HANDLE dev_h = INVALID_HANDLE_VALUE;
    PVOID iface_h = nullptr;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened || !inst->is_winusb || !inst->winusb_iface) return PL_ERR_NOT_OPEN;
        api = inst->winusb;
        dev_h = inst->win_dev;
        iface_h = inst->winusb_iface;
    }
    PlWinUsbSetupPacket pkt{};
    pkt.RequestType = bm_req_type;
    pkt.Request = b_req;
    pkt.Value = w_value;
    pkt.Index = w_index;
    pkt.Length = w_length;
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return PL_ERR_IO;
    uint8_t dummy = 0;
    PUCHAR ptr = (w_length > 0 && data) ? data : &dummy;
    ULONG sync_done = 0;
    BOOL ok = api.ctrl_xfer(iface_h, pkt, ptr, static_cast<ULONG>(w_length), &sync_done, &ov);
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    int32_t rc = winusb_wait_overlapped(api, dev_h, iface_h, 0u, true, ov, ok, err, sync_done,
                                        deadline_ms, inst->closing, cancel_fn, cancel_ctx,
                                        out_actual, out_os_err);
    CloseHandle(ov.hEvent);
    return rc;
}

/* A read or a write on the handle of a driver that has no other interface. */
int32_t win_file_xfer(UsbInstance* inst, uint8_t* in, const uint8_t* out, size_t len, size_t* out_actual, uint32_t deadline_ms,
                      PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    std::lock_guard xlk(in ? inst->in_mu : inst->out_mu);
    HANDLE dev_h = INVALID_HANDLE_VALUE;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        dev_h = inst->win_dev;
    }
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return PL_ERR_IO;
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline_ms == 0u ? 1000u : deadline_ms);
    DWORD moved = 0;
    int32_t rc = PL_OK;
    const BOOL ok = in ? ReadFile(dev_h, in, static_cast<DWORD>(len), &moved, &ov)
                       : WriteFile(dev_h, out, static_cast<DWORD>(len), &moved, &ov);
    if (const DWORD err = ok ? ERROR_SUCCESS : GetLastError(); err == ERROR_IO_PENDING) {
        while (WaitForSingleObject(ov.hEvent, 20) == WAIT_TIMEOUT && rc == PL_OK) {
            if (inst->closing.load(std::memory_order_acquire) || (cancel_fn && cancel_fn(cancel_ctx))) rc = PL_ERR_CANCELLED;
            else if (std::chrono::steady_clock::now() >= end) rc = PL_ERR_TIMEOUT;
        }
        if (rc != PL_OK) (void)win_compat::cancel_io_ex(dev_h, &ov);
        const BOOL done = GetOverlappedResult(dev_h, &ov, &moved, TRUE);
        if (rc != PL_OK && moved > 0) rc = PL_OK;
        if (rc == PL_OK && !done && moved == 0) {
            if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
            rc = PL_ERR_IO;
        }
    } else if (err != ERROR_SUCCESS) {
        if (out_os_err) *out_os_err = static_cast<int64_t>(err);
        rc = PL_ERR_IO;
    }
    CloseHandle(ov.hEvent);
    *out_actual = moved;
    return rc == PL_OK && in && moved == 0 ? PL_ERR_TIMEOUT : rc;
}

void winusb_refresh_pipes_locked(UsbInstance* inst) {
    inst->default_bulk_out = 0;
    inst->default_bulk_in = 0;
    inst->default_intr_out = 0;
    inst->default_intr_in = 0;
    if (!inst->winusb_iface || !inst->winusb.query_iface || !inst->winusb.query_pipe) return;
    PlUsbInterfaceDescriptor idesc{};
    if (!inst->winusb.query_iface(inst->winusb_iface, inst->alt_setting, &idesc)) return;
    for (UCHAR i = 0; i < idesc.bNumEndpoints; ++i) {
        PlWinUsbPipeInfo pi{};
        if (!inst->winusb.query_pipe(inst->winusb_iface, inst->alt_setting, i, &pi)) continue;
        bool is_in = (pi.PipeId & 0x80u) != 0u;
        if (pi.PipeType == 2u) {
            if (is_in && inst->default_bulk_in == 0u) inst->default_bulk_in = pi.PipeId;
            else if (!is_in && inst->default_bulk_out == 0u) inst->default_bulk_out = pi.PipeId;
        } else if (pi.PipeType == 3u) {
            if (is_in && inst->default_intr_in == 0u) inst->default_intr_in = pi.PipeId;
            else if (!is_in && inst->default_intr_out == 0u) inst->default_intr_out = pi.PipeId;
        }
    }
}
#endif

#if defined(__linux__)
std::string read_sysfs_line(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return {};
    char buf[512] = {};
    size_t n = std::fread(buf, 1, sizeof(buf) - 1u, f);
    std::fclose(f);
    while (n > 0 && (buf[n - 1u] == '\n' || buf[n - 1u] == '\r' || buf[n - 1u] == ' ' || buf[n - 1u] == '\t')) {
        --n;
    }
    return std::string(buf, n);
}

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out, size_t max_bytes = 65536u) {
    out.clear();
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t buf[4096];
    while (out.size() < max_bytes) {
        size_t chunk = std::min(sizeof(buf), max_bytes - out.size());
        ssize_t n = ::read(fd, buf, chunk);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out.insert(out.end(), buf, buf + n);
    }
    ::close(fd);
    return !out.empty();
}

bool read_fd_descriptors(int fd, std::vector<uint8_t>& out, size_t max_bytes = 65536u) {
    out.clear();
    uint8_t buf[4096];
    off_t off = 0;
    while (out.size() < max_bytes) {
        size_t chunk = std::min(sizeof(buf), max_bytes - out.size());
        ssize_t n = ::pread(fd, buf, chunk, off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) break;
        out.insert(out.end(), buf, buf + n);
        off += n;
    }
    return !out.empty();
}

int32_t map_linux_errno(int err, bool disconnected_on_noent = false) noexcept {
    switch (err) {
        case 0: return PL_OK;
        case EACCES:
        case EPERM: return PL_ERR_PERMISSION_DENIED;
        case EBUSY: return PL_ERR_BUSY;
        case ENODEV:
        case ESHUTDOWN: return PL_ERR_DEVICE_REMOVED;
        case ENOENT: return disconnected_on_noent ? PL_ERR_CANCELLED : PL_ERR_NOT_FOUND;
        case EPIPE: return PL_ERR_STALLED;
        case ETIMEDOUT:
        case ETIME: return PL_ERR_TIMEOUT;
        case ECONNRESET:
        case ECANCELED: return PL_ERR_CANCELLED;
        case EINVAL: return PL_ERR_INVALID_ARG;
        default: return PL_ERR_IO;
    }
}

struct SysfsUsbEntry {
    std::string dir_name;
    std::string sysfs_path;
    std::string dev_node;
    uint16_t vid{0};
    uint16_t pid{0};
    uint8_t dev_class{0};
    uint8_t active_config{0};
    std::string manufacturer;
    std::string product;
    std::string serial;
    std::string speed;
    bool is_dummy_hcd{false};
    ParsedUsbDescriptors descriptors;
};

bool is_dummy_hcd_sysfs_device(const std::string& sysfs_dev_dir, const std::string& sysfs_root, uint32_t bus_num) {
    char resolved[PATH_MAX] = {};
    if (::realpath(sysfs_dev_dir.c_str(), resolved)) {
        std::string_view rv(resolved);
        if (rv.find("/dummy_hcd.") != std::string_view::npos || rv.find("/dummy_hcd/") != std::string_view::npos) {
            return true;
        }
    }
    std::string drv_link = sysfs_root + "/usb" + std::to_string(bus_num) + "/../driver";
    ssize_t n = ::readlink(drv_link.c_str(), resolved, sizeof(resolved) - 1);
    if (n > 0) {
        resolved[n] = '\0';
        std::string_view dv(resolved);
        if (dv == "dummy_hcd" || dv.ends_with("/dummy_hcd")) return true;
    }
    return false;
}

std::vector<SysfsUsbEntry> scan_sysfs_usb_devices(const std::string& sysfs_root, const std::string& usbfs_root) {
    std::vector<SysfsUsbEntry> out;
    DIR* dir = ::opendir(sysfs_root.c_str());
    if (!dir) return out;

    std::vector<std::string> names;
    while (struct dirent* ent = ::readdir(dir)) {
        std::string_view name(ent->d_name);
        if (name == "." || name == "..") continue;
        if (name.find(':') != std::string_view::npos) continue;
        if (name.starts_with("usb")) continue;
        names.emplace_back(name);
    }
    ::closedir(dir);
    std::sort(names.begin(), names.end());

    for (const auto& name : names) {
        std::string dpath = sysfs_root + "/" + name;
        std::string bus_s = read_sysfs_line(dpath + "/busnum");
        std::string dev_s = read_sysfs_line(dpath + "/devnum");
        std::string vid_s = read_sysfs_line(dpath + "/idVendor");
        std::string pid_s = read_sysfs_line(dpath + "/idProduct");
        if (bus_s.empty() || dev_s.empty() || vid_s.empty() || pid_s.empty()) continue;

        uint32_t bus_num = 0, dev_num = 0;
        auto [bp, bec] = std::from_chars(bus_s.data(), bus_s.data() + bus_s.size(), bus_num, 10);
        auto [dp, dec] = std::from_chars(dev_s.data(), dev_s.data() + dev_s.size(), dev_num, 10);
        if (bec != std::errc{} || dec != std::errc{} || bus_num == 0 || bus_num > 999u || dev_num == 0 || dev_num > 999u) continue;

        uint16_t vid = 0, pid = 0;
        if (!parse_hex_u16(vid_s, vid) || !parse_hex_u16(pid_s, pid)) continue;

        uint16_t dev_cls = 0;
        std::string cls_s = read_sysfs_line(dpath + "/bDeviceClass");
        (void)parse_hex_u16(cls_s, dev_cls);
        if (dev_cls == 0x09u || vid == 0x1d6bu) continue;

        SysfsUsbEntry e;
        e.dir_name = name;
        e.sysfs_path = dpath;
        char node_buf[64] = {};
        std::snprintf(node_buf, sizeof(node_buf), "%03u/%03u", static_cast<unsigned>(bus_num), static_cast<unsigned>(dev_num));
        e.dev_node = usbfs_root + "/" + node_buf;
        e.vid = vid;
        e.pid = pid;
        e.dev_class = static_cast<uint8_t>(dev_cls & 0xFFu);
        std::string cfg_s = read_sysfs_line(dpath + "/bConfigurationValue");
        if (!cfg_s.empty()) {
            uint8_t cv = 0;
            if (parse_dec_u8(cfg_s, 255u, cv)) e.active_config = cv;
        }
        e.manufacturer = read_sysfs_line(dpath + "/manufacturer");
        e.product = read_sysfs_line(dpath + "/product");
        e.serial = read_sysfs_line(dpath + "/serial");
        e.speed = read_sysfs_line(dpath + "/speed");
        e.is_dummy_hcd = is_dummy_hcd_sysfs_device(dpath, sysfs_root, bus_num);

        std::vector<uint8_t> raw;
        if (read_file_bytes(dpath + "/descriptors", raw)) {
            (void)parse_usb_binary_descriptors(raw.data(), raw.size(), e.descriptors);
        }
        out.push_back(std::move(e));
    }
    return out;
}

void update_default_endpoints_locked(UsbInstance* inst, uint8_t preferred_iface, uint8_t preferred_alt) {
    if (!inst->parsed_desc.valid) return;

    auto scan_iface = [&](const ParsedUsbInterfaceAlt& inf, bool only_if_missing) {
        for (const auto& ep : inf.endpoints) {
            uint8_t xtype = ep.attributes & 0x03u;
            bool is_in = (ep.addr & 0x80u) != 0u;
            if (xtype == 2u) {
                if (is_in && (!only_if_missing || inst->default_bulk_in == 0u)) {
                    inst->default_bulk_in = ep.addr;
                    inst->bulk_iface = inf.iface_num;
                } else if (!is_in && (!only_if_missing || inst->default_bulk_out == 0u)) {
                    inst->default_bulk_out = ep.addr;
                    inst->bulk_iface = inf.iface_num;
                }
            } else if (xtype == 3u) {
                if (is_in && (!only_if_missing || inst->default_intr_in == 0u)) inst->default_intr_in = ep.addr;
                else if (!is_in && (!only_if_missing || inst->default_intr_out == 0u)) inst->default_intr_out = ep.addr;
            }
        }
    };

    uint8_t cfg = inst->has_explicit_config ? inst->requested_config : inst->parsed_desc.active_config_value;
    inst->default_bulk_out = 0;
    inst->default_bulk_in = 0;
    inst->default_intr_out = 0;
    inst->default_intr_in = 0;

    for (const auto& inf : inst->parsed_desc.interfaces) {
        if (inf.config_value == cfg && inf.iface_num == preferred_iface && inf.alt_setting == preferred_alt) {
            scan_iface(inf, false);
        }
    }
    if (inst->default_bulk_out == 0u || inst->default_bulk_in == 0u) {
        for (const auto& inf : inst->parsed_desc.interfaces) {
            if (inf.config_value == cfg && inf.alt_setting == 0u) {
                scan_iface(inf, true);
            }
        }
    }
}

int usbfs_ioctl_retry(int fd, unsigned long req, void* arg) {
    int rc = 0;
    do {
        rc = ::ioctl(fd, req, arg);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

int32_t usbfs_claim_locked(UsbInstance* inst, uint8_t iface_num, uint8_t alt_setting, int64_t* out_os_err) {
    if (inst->usbfs_fd < 0) return PL_ERR_NOT_OPEN;
    unsigned int ifn = iface_num;

    if (inst->claimed_ifaces.count(iface_num) == 0u) {
        if (!inst->detach_kernel_driver) {
            /* REQ-USB-007: never detach an attached kernel driver unless explicitly requested */
            if (usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_CLAIMINTERFACE, &ifn) < 0) {
                int err = errno;
                if (out_os_err) *out_os_err = err;
                return map_linux_errno(err);
            }
        } else {
            struct usbdevfs_getdriver gd{};
            gd.interface = ifn;
            bool had_drv = (usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_GETDRIVER, &gd) == 0);

            struct usbdevfs_disconnect_claim dc{};
            dc.interface = ifn;
            dc.flags = 0;
            if (usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_DISCONNECT_CLAIM, &dc) < 0) {
                int dc_err = errno;
                if (dc_err == ENOTTY || dc_err == EINVAL) {
                    if (had_drv) {
                        struct usbdevfs_ioctl cmd{};
                        cmd.ifno = static_cast<int>(ifn);
                        cmd.ioctl_code = USBDEVFS_DISCONNECT;
                        cmd.data = nullptr;
                        (void)usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_IOCTL, &cmd);
                    }
                    if (usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_CLAIMINTERFACE, &ifn) < 0) {
                        int err = errno;
                        if (out_os_err) *out_os_err = err;
                        return map_linux_errno(err);
                    }
                } else {
                    if (out_os_err) *out_os_err = dc_err;
                    return map_linux_errno(dc_err);
                }
            }
            if (had_drv) inst->detached_ifaces.insert(iface_num);
        }

        inst->claimed_ifaces.insert(iface_num);
    }

    struct usbdevfs_setinterface si{};
    si.interface = iface_num;
    si.altsetting = alt_setting;
    if (usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_SETINTERFACE, &si) < 0) {
        int err = errno;
        if (!(alt_setting == 0 && (err == EINVAL || err == EPIPE))) {
            if (out_os_err) *out_os_err = err;
            return map_linux_errno(err);
        }
    }

    inst->claimed_iface = iface_num;
    inst->alt_setting = alt_setting;
    update_default_endpoints_locked(inst, iface_num, alt_setting);
    return PL_OK;
}

/*
 * Whether this transfer has come back. The system hands finished ones to whoever asks next, so each direction can be
 * given the other's. Returns 0 if it has, EAGAIN if not yet, or why it never will.
 */
int usbfs_take_back(UsbInstance* inst, int fd, const void* mine) {
    std::lock_guard lk(inst->urbs_mu);
    while (!inst->urbs[mine]) {
        void* finished = nullptr;
        if (usbfs_ioctl_retry(fd, USBDEVFS_REAPURBNDELAY, &finished) != 0) return errno;
        if (const auto it = inst->urbs.find(finished); it != inst->urbs.end()) it->second = true;
    }
    return 0;
}

int32_t usbfs_submit_and_wait(UsbInstance* inst, uint8_t urb_type, uint8_t endpoint,
                              uint8_t* buffer, size_t buffer_len, size_t* out_actual,
                              uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx,
                              int64_t* out_os_err) {
    if (out_actual) *out_actual = 0;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    if (inst->closing.load(std::memory_order_acquire)) return PL_ERR_DISCONNECTED;

    std::lock_guard xlk(inst->direction(endpoint));
    int fd = -1;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened || inst->usbfs_fd < 0) return PL_ERR_NOT_OPEN;
        fd = inst->usbfs_fd;
    }

    struct usbdevfs_urb urb{};
    urb.type = urb_type;
    urb.endpoint = endpoint;
    urb.buffer = buffer;
    urb.buffer_length = static_cast<int>(buffer_len);

    struct Listed {
        UsbInstance* inst;
        const void* urb;
        Listed(UsbInstance* i, const void* u) : inst(i), urb(u) {
            std::lock_guard lk(inst->urbs_mu);
            inst->urbs[urb] = false;
        }
        ~Listed() {
            std::lock_guard lk(inst->urbs_mu);
            inst->urbs.erase(urb);
        }
        Listed(const Listed&) = delete;
        Listed& operator=(const Listed&) = delete;
    } const listed(inst, &urb);

    if (usbfs_ioctl_retry(fd, USBDEVFS_SUBMITURB, &urb) < 0) {
        int err = errno;
        if (out_os_err) *out_os_err = err;
        return map_linux_errno(err);
    }

    auto effective_ms = deadline_ms == 0u ? 1000u : deadline_ms;
    auto deadline_tp = std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_ms);

    int32_t abort_rc = PL_OK;
    while (true) {
        const int not_back = usbfs_take_back(inst, fd, &urb);
        if (not_back == 0) break;
        if (not_back == ENODEV) {
            if (out_os_err) *out_os_err = ENODEV;
            return PL_ERR_DEVICE_REMOVED;
        }

        if (cancel_fn && cancel_fn(cancel_ctx)) {
            abort_rc = PL_ERR_CANCELLED;
        } else if (inst->closing.load(std::memory_order_acquire)) {
            abort_rc = PL_ERR_DISCONNECTED;
        } else if (std::chrono::steady_clock::now() >= deadline_tp) {
            abort_rc = PL_ERR_TIMEOUT;
        }

        if (abort_rc != PL_OK) {
            /* The system ends it before the call returns. */
            (void)usbfs_ioctl_retry(fd, USBDEVFS_DISCARDURB, &urb);
            int back = 0;
            while ((back = usbfs_take_back(inst, fd, &urb)) == EAGAIN) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            if (back == 0 && urb.status == 0) break; /* it was over in the meantime */
            /* What has come belongs to the caller, even if the transfer was to bring more. */
            if (urb_type != USBDEVFS_URB_TYPE_CONTROL && (endpoint & 0x80u) != 0u && urb.actual_length > 0) {
                if (out_actual) *out_actual = static_cast<size_t>(urb.actual_length);
                return PL_OK;
            }
            return abort_rc;
        }

        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline_tp - std::chrono::steady_clock::now()).count();
        int slice_ms = static_cast<int>(std::clamp<long long>(rem, 1, 10));
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT | POLLERR | POLLHUP;
        int prc = ::poll(&pfd, 1, slice_ms);
        if (prc < 0 && errno != EINTR) {
            int perr = errno;
            if (out_os_err) *out_os_err = perr;
            (void)usbfs_ioctl_retry(fd, USBDEVFS_DISCARDURB, &urb);
            while (usbfs_take_back(inst, fd, &urb) == EAGAIN) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            return map_linux_errno(perr);
        }
    }

    if (urb.status != 0) {
        int err = (urb.status < 0) ? -urb.status : urb.status;
        if (err == ECONNRESET || err == ENOENT || err == EPROTO || err == EILSEQ || err == ETIME) {
            /* dummy_hcd and real HCDs may complete an in-flight URB with -EPROTO/-EILSEQ
             * milliseconds before hub_event sets USB_STATE_NOTATTACHED (ENODEV/POLLHUP). */
            for (int attempt = 0; attempt < 25; ++attempt) {
                uint32_t probe_caps = 0;
                if (usbfs_ioctl_retry(fd, USBDEVFS_GET_CAPABILITIES, &probe_caps) < 0 &&
                    (errno == ENODEV || errno == ESHUTDOWN)) {
                    if (out_os_err) *out_os_err = ENODEV;
                    return PL_ERR_DEVICE_REMOVED;
                }
                if (attempt + 1 < 25) {
                    struct pollfd hpfd{};
                    hpfd.fd = fd;
                    hpfd.events = POLLERR | POLLHUP;
                    (void)::poll(&hpfd, 1, 10);
                    if ((hpfd.revents & (POLLERR | POLLHUP)) != 0) {
                        if (out_os_err) *out_os_err = ENODEV;
                        return PL_ERR_DEVICE_REMOVED;
                    }
                }
            }
        }
        if (out_os_err) *out_os_err = err;
        return map_linux_errno(err, true);
    }
    if (out_actual && urb.actual_length > 0) {
        *out_actual = static_cast<size_t>(urb.actual_length);
    }
    return PL_OK;
}

int32_t usbfs_bulk_transfer_impl(UsbInstance* inst, uint8_t endpoint, uint8_t* data, size_t len,
                                 size_t* out_actual, uint32_t deadline_ms,
                                 PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    if (out_actual) *out_actual = 0;
    if (len > 0 && !data) return PL_ERR_INVALID_ARG;

    uint32_t caps = 0;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened || inst->usbfs_fd < 0) return PL_ERR_NOT_OPEN;
        caps = inst->usbfs_caps;
    }

    const size_t max_urb = (caps & USBDEVFS_CAP_NO_PACKET_SIZE_LIM) ? 65536u : 16384u;
    if ((endpoint & 0x80u) != 0u) {
        size_t req_len = std::min(len, max_urb);
        return usbfs_submit_and_wait(inst, USBDEVFS_URB_TYPE_BULK, endpoint, data, req_len,
                                     out_actual, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }

    if (len == 0) {
        return usbfs_submit_and_wait(inst, USBDEVFS_URB_TYPE_BULK, endpoint, data, 0,
                                     out_actual, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }

    auto effective_ms = deadline_ms == 0u ? 1000u : deadline_ms;
    auto end_tp = std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_ms);
    size_t sent = 0;
    while (sent < len) {
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end_tp - std::chrono::steady_clock::now()).count();
        if (rem_ms <= 0) return PL_ERR_TIMEOUT;
        size_t chunk = std::min(len - sent, max_urb);
        size_t actual = 0;
        int32_t rc = usbfs_submit_and_wait(inst, USBDEVFS_URB_TYPE_BULK, endpoint, data + sent, chunk,
                                           &actual, static_cast<uint32_t>(rem_ms), cancel_fn, cancel_ctx, out_os_err);
        if (rc != PL_OK) {
            if (out_actual) *out_actual = sent;
            return rc;
        }
        sent += actual;
        if (actual == 0) break;
    }
    if (out_actual) *out_actual = sent;
    return PL_OK;
}
#endif

int32_t usb_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
    if (!uri_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view uri(uri_c);
    if (contains_control_chars(uri)) return PL_ERR_INVALID_ARG;

    auto colon = uri.find(':');
    if (colon == std::string_view::npos) return PL_ERR_INVALID_ARG;
    std::string scheme = to_lower_ascii(uri.substr(0, colon));
    std::string_view rest = uri.substr(colon + 1);
    while (rest.starts_with("//")) rest.remove_prefix(2);
    if (rest.empty()) return PL_ERR_INVALID_ARG;

    JsonValue cfg = JsonValue::object();
    cfg["selector"] = std::string(rest);

    if (scheme == "printqueue") {
        cfg["access_path"] = "printqueue";
        cfg["usb_class"] = "printer";
        cfg["virtual"] = rest.starts_with("sim:") || rest.starts_with("PL-REF");
    } else if (scheme == "sim-usb") {
        cfg["access_path"] = "sim";
        cfg["virtual"] = true;
        if (rest.find("cdc") != std::string_view::npos) { cfg["usb_class"] = "cdc_acm"; cfg["pid"] = 2; }
        else if (rest.find("hid") != std::string_view::npos) { cfg["usb_class"] = "hid"; cfg["pid"] = 3; }
        else if (rest.find("vendor") != std::string_view::npos) { cfg["usb_class"] = "vendor_bulk"; cfg["pid"] = 4; }
        else if (rest.find("composite") != std::string_view::npos) { cfg["usb_class"] = "composite"; cfg["pid"] = 5; }
        else if (rest.find("usbtmc") != std::string_view::npos) { cfg["usb_class"] = "usbtmc"; cfg["pid"] = 9; }
        else if (rest.find("msc") != std::string_view::npos) { cfg["usb_class"] = "msc_fixture"; cfg["pid"] = 7; }
        else if (rest.find("winusb") != std::string_view::npos) { cfg["access_path"] = "winusb"; cfg["usb_class"] = "printer"; cfg["pid"] = 1; }
        else if (rest.find("usbprint") != std::string_view::npos) { cfg["access_path"] = "usbprint"; cfg["usb_class"] = "printer"; cfg["pid"] = 1; }
        else { cfg["usb_class"] = "printer"; cfg["pid"] = 1; }
        cfg["vid"] = 0x1209;
    } else if (rest.starts_with("sim:")) {
        cfg["virtual"] = true;
        cfg["access_path"] = "sim";
        cfg["vid"] = 0x1209;
        cfg["pid"] = 1;
    } else {
        cfg["virtual"] = false;
        cfg["access_path"] = "auto";

        auto qpos = rest.find('?');
        std::string_view sel_part = (qpos == std::string_view::npos) ? rest : rest.substr(0, qpos);
        std::string_view query_part = (qpos == std::string_view::npos) ? std::string_view{} : rest.substr(qpos + 1);
        if (sel_part.empty() || has_dotdot_segment(sel_part)) return PL_ERR_INVALID_ARG;

        if (!query_part.empty()) {
            size_t pos = 0;
            while (pos < query_part.size()) {
                auto amp = query_part.find('&', pos);
                std::string_view kv = (amp == std::string_view::npos) ? query_part.substr(pos) : query_part.substr(pos, amp - pos);
                pos = (amp == std::string_view::npos) ? query_part.size() : amp + 1;
                if (kv.empty()) continue;
                auto eq = kv.find('=');
                if (eq == std::string_view::npos) return PL_ERR_INVALID_ARG;
                std::string k = to_lower_ascii(kv.substr(0, eq));
                std::string_view v = kv.substr(eq + 1);
                if (k == "backend") {
                    std::string vl = to_lower_ascii(v);
                    if (vl != "auto" && vl != "usbprint" && vl != "winusb" && vl != "printqueue" && vl != "usbfs") {
                        return PL_ERR_INVALID_ARG;
                    }
                    cfg["access_path"] = vl;
                } else if (k == "iface") {
                    uint8_t n = 0;
                    if (!parse_dec_u8(v, 15u, n)) return PL_ERR_INVALID_ARG;
                    cfg["interface"] = static_cast<int64_t>(n);
                } else if (k == "alt") {
                    uint8_t n = 0;
                    if (!parse_dec_u8(v, 15u, n)) return PL_ERR_INVALID_ARG;
                    cfg["alt_setting"] = static_cast<int64_t>(n);
                } else if (k == "config") {
                    uint8_t n = 0;
                    if (!parse_dec_u8(v, 255u, n)) return PL_ERR_INVALID_ARG;
                    cfg["configuration"] = static_cast<int64_t>(n);
                } else if (k == "detach") {
                    std::string vl = to_lower_ascii(v);
                    if (vl == "1" || vl == "true") cfg["detach_kernel_driver"] = true;
                    else if (vl == "0" || vl == "false") cfg["detach_kernel_driver"] = false;
                    else return PL_ERR_INVALID_ARG;
                } else if (k == "guid") {
                    if (!is_valid_guid_syntax(v)) return PL_ERR_INVALID_ARG;
                    cfg["interface_guid"] = std::string(v);
                }
            }
        }

        if (sel_part.starts_with("usbfs:")) {
            if (!cfg.find("access_path") || cfg["access_path"].as_string() == "auto") {
                cfg["access_path"] = "usbfs";
            }
            sel_part.remove_prefix(6);
        } else if (sel_part.starts_with("winusb:")) {
            if (!cfg.find("access_path") || cfg["access_path"].as_string() == "auto") {
                cfg["access_path"] = "winusb";
            }
            sel_part.remove_prefix(7);
        }
        if (sel_part.starts_with("path=")) {
            sel_part.remove_prefix(5);
        }
        if (sel_part.empty() || has_dotdot_segment(sel_part)) return PL_ERR_INVALID_ARG;
        cfg["selector"] = std::string(sel_part);

        if (sel_part.starts_with("/dev/bus/usb/")) {
            if (!cfg.find("access_path") || cfg["access_path"].as_string() == "auto") {
                cfg["access_path"] = "usbfs";
            }
        } else if (sel_part.find(',') != std::string_view::npos || sel_part.find('=') != std::string_view::npos) {
            size_t pos = 0;
            while (pos < sel_part.size()) {
                auto comma = sel_part.find(',', pos);
                std::string_view tok = (comma == std::string_view::npos) ? sel_part.substr(pos) : sel_part.substr(pos, comma - pos);
                pos = (comma == std::string_view::npos) ? sel_part.size() : comma + 1;
                auto eq = tok.find('=');
                if (eq == std::string_view::npos) continue;
                std::string k = to_lower_ascii(tok.substr(0, eq));
                std::string_view v = tok.substr(eq + 1);
                if (k == "vid") {
                    uint16_t vid = 0;
                    if (!parse_hex_u16(v, vid)) return PL_ERR_INVALID_ARG;
                    cfg["vid"] = static_cast<int64_t>(vid);
                } else if (k == "pid") {
                    uint16_t pid = 0;
                    if (!parse_hex_u16(v, pid)) return PL_ERR_INVALID_ARG;
                    cfg["pid"] = static_cast<int64_t>(pid);
                } else if (k == "sn" || k == "serial") {
                    cfg["serial_number"] = std::string(v);
                }
            }
        } else if (auto c2 = sel_part.find(':'); c2 != std::string_view::npos) {
            uint16_t vid = 0, pid = 0;
            if (parse_hex_u16(sel_part.substr(0, c2), vid) && parse_hex_u16(sel_part.substr(c2 + 1), pid)) {
                cfg["vid"] = static_cast<int64_t>(vid);
                cfg["pid"] = static_cast<int64_t>(pid);
            }
        }
    }

    std::string s = cfg.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_validate_config(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid JSON");
        return PL_ERR_SCHEMA_INVALID;
    }
    auto* sel = j->find("selector");
    if (!sel || !sel->is_string() || sel->as_string().empty() ||
        contains_control_chars(sel->as_string()) || has_dotdot_segment(sel->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Missing or invalid USB selector");
        return PL_ERR_INVALID_ARG;
    }
    return PL_OK;
}

int32_t usb_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    if (!ctx || !json_cfg || !out_handle) return PL_ERR_INVALID_ARG;
    auto j = parse_json(json_cfg);
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;

    auto* inst = new UsbInstance();
    inst->pctx = static_cast<UsbProviderCtx*>(ctx);
    inst->selector = j->find("selector")->as_string();
    if (auto* v = j->find("access_path"); v && v->is_string()) inst->access_path = v->as_string();
    if (auto* v = j->find("usb_class"); v && v->is_string()) inst->usb_class = v->as_string();
    if (auto* v = j->find("vid"); v && v->is_int()) inst->vid = static_cast<uint16_t>(v->as_int());
    if (auto* v = j->find("pid"); v && v->is_int()) inst->pid = static_cast<uint16_t>(v->as_int());
    if (auto* v = j->find("configuration"); v && v->is_int()) {
        inst->requested_config = static_cast<uint8_t>(v->as_int());
        inst->has_explicit_config = true;
    }
    if (auto* v = j->find("interface"); v && v->is_int()) {
        inst->claimed_iface = static_cast<uint8_t>(v->as_int());
        inst->has_explicit_iface = true;
    }
    if (auto* v = j->find("alt_setting"); v && v->is_int()) inst->alt_setting = static_cast<uint8_t>(v->as_int());
    if (auto* v = j->find("detach_kernel_driver"); v && v->is_bool()) inst->detach_kernel_driver = v->as_bool();
    if (auto* v = j->find("serial_number"); v && v->is_string()) inst->requested_serial = v->as_string();
    if (auto* v = j->find("interface_guid"); v && v->is_string()) inst->requested_guid = v->as_string();
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    inst->is_write_only_queue = (inst->access_path == "printqueue");
    inst->enum_time = std::chrono::steady_clock::now();
    *out_handle = inst;
    return PL_OK;
}

int32_t usb_close(PlTransportHandle h) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    inst->closing.store(true, std::memory_order_release);
    std::lock_guard in(inst->in_mu);
    std::lock_guard out(inst->out_mu);
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_OK;
#if defined(_WIN32)
    if (inst->winusb_iface) {
        if (inst->winusb.free_fn) inst->winusb.free_fn(inst->winusb_iface);
        inst->winusb_iface = nullptr;
    }
    inst->winusb.unload();
    inst->is_winusb = false;
    inst->is_pl_vusb = false;
    inst->resolved_dev_path.clear();
    inst->parsed_desc = ParsedUsbDescriptors{};
    if (inst->win_dev != INVALID_HANDLE_VALUE) { CloseHandle(inst->win_dev); inst->win_dev = INVALID_HANDLE_VALUE; }
    if (inst->spool_printer) { ClosePrinter(inst->spool_printer); inst->spool_printer = nullptr; }
#elif defined(__linux__)
    if (inst->usbfs_fd >= 0) {
        for (uint8_t ifn : inst->claimed_ifaces) {
            unsigned int arg = ifn;
            (void)usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_RELEASEINTERFACE, &arg);
        }
        for (uint8_t ifn : inst->detached_ifaces) {
            struct usbdevfs_ioctl cmd{};
            cmd.ifno = static_cast<int>(ifn);
            cmd.ioctl_code = USBDEVFS_CONNECT;
            cmd.data = nullptr;
            (void)usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_IOCTL, &cmd);
        }
        ::close(inst->usbfs_fd);
        inst->usbfs_fd = -1;
    }
    inst->claimed_ifaces.clear();
    inst->detached_ifaces.clear();
    inst->resolved_dev_path.clear();
    inst->is_dummy_hcd = false;
#endif
    inst->opened = false;
    return PL_OK;
}

void usb_destroy(void*, PlTransportHandle h) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (inst) {
        (void)usb_close(inst);
        delete inst;
    }
}

int32_t usb_open(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    std::lock_guard lk(inst->mu);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;

    if (inst->is_virtual) {
        /* Section 3.1 trait: post-enumeration silence — bounded wait-and-retry, never uninstall/fail prematurely */
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            uint32_t silence_ms = inst->pctx->hub->reference_printer->traits().usb_post_enum_silence_ms;
            if (silence_ms > 0) {
                if (silence_ms > deadline_ms) return PL_ERR_TIMEOUT;
                std::this_thread::sleep_for(std::chrono::milliseconds(silence_ms));
            }
        }
        inst->bulk_in_buf.clear();
        inst->ep_out_stalled = false;
        inst->ep_in_stalled = false;
        inst->closing.store(false, std::memory_order_release);
        inst->opened = true;
        return PL_OK;
    }

#if defined(_WIN32)
    if (inst->access_path == "usbfs") return PL_ERR_UNSUPPORTED;
    if (inst->access_path == "printqueue") {
        std::string qname = inst->selector;
        HANDLE hp = nullptr;
        if (!OpenPrinterA(qname.data(), &hp, nullptr)) {
            if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
            return PL_ERR_NOT_FOUND;
        }
        inst->spool_printer = hp;
        inst->closing.store(false, std::memory_order_release);
        inst->opened = true;
        return PL_OK;
    }
    std::string target_path;
    bool matched_pl_vusb = false;
    bool want_winusb = (inst->access_path == "winusb" || !inst->requested_guid.empty());
    bool is_dev_path = inst->selector.starts_with("\\\\?\\") || inst->selector.starts_with("\\\\.\\");
    if (is_dev_path) {
        target_path = inst->selector;
        auto devs = discover_winusb_devices(inst->requested_guid);
        std::string target_lc = to_lower_ascii(target_path);
        for (const auto& d : devs) {
            if (to_lower_ascii(d.device_path) == target_lc) {
                matched_pl_vusb = d.is_pl_vusb;
                break;
            }
        }
    } else if (inst->access_path == "winusb" || inst->access_path == "auto") {
        auto devs = discover_winusb_devices(inst->requested_guid);
        for (const auto& d : devs) {
            if (d.vid == inst->vid && d.pid == inst->pid) {
                target_path = d.device_path;
                matched_pl_vusb = d.is_pl_vusb;
                want_winusb = true;
                break;
            }
        }
        if (target_path.empty()) return PL_ERR_NOT_FOUND;
    } else {
        target_path = inst->selector;
    }

    HANDLE fh = CreateFileA(target_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (fh == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (out_os_err) *out_os_err = static_cast<int64_t>(err);
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) return PL_ERR_BUSY;
        return PL_ERR_NOT_FOUND;
    }
    if (want_winusb || inst->access_path == "auto") {
        WinUsbApi api{};
        if (api.load()) {
            PVOID wh = nullptr;
            if (api.init(fh, &wh) && wh) {
                inst->winusb = api;
                inst->winusb_iface = wh;
                inst->is_winusb = true;
                inst->is_pl_vusb = matched_pl_vusb;
                inst->resolved_dev_path = target_path;
                inst->win_dev = fh;
                if (api.get_desc) {
                    uint8_t dev_buf[18] = {};
                    ULONG got = 0;
                    if (api.get_desc(wh, 0x01u, 0u, 0u, dev_buf, sizeof(dev_buf), &got) && got >= 18u) {
                        std::vector<uint8_t> raw(dev_buf, dev_buf + 18u);
                        uint8_t cfg_hdr[9] = {};
                        ULONG cgot = 0;
                        if (api.get_desc(wh, 0x02u, 0u, 0u, cfg_hdr, sizeof(cfg_hdr), &cgot) && cgot >= 9u) {
                            uint16_t tot = read_le16(cfg_hdr + 2u);
                            if (tot >= 9u && tot <= 4096u) {
                                std::vector<uint8_t> cbuf(tot, 0u);
                                ULONG tgot = 0;
                                if (api.get_desc(wh, 0x02u, 0u, 0u, cbuf.data(), tot, &tgot) && tgot >= 9u) {
                                    raw.insert(raw.end(), cbuf.begin(), cbuf.begin() + static_cast<std::ptrdiff_t>(tgot));
                                }
                            }
                        }
                        (void)parse_usb_binary_descriptors(raw.data(), raw.size(), inst->parsed_desc);
                    }
                }
                winusb_refresh_pipes_locked(inst);
                inst->closing.store(false, std::memory_order_release);
                inst->opened = true;
                return PL_OK;
            }
            DWORD we = GetLastError();
            api.unload();
            if (want_winusb) {
                CloseHandle(fh);
                if (out_os_err) *out_os_err = static_cast<int64_t>(we);
                return map_winusb_error(we);
            }
        } else if (want_winusb) {
            CloseHandle(fh);
            return PL_ERR_UNSUPPORTED;
        }
    }
    inst->win_dev = fh;
    inst->resolved_dev_path = target_path;
    inst->closing.store(false, std::memory_order_release);
    inst->opened = true;
    return PL_OK;
#elif defined(__linux__)
    (void)deadline_ms;
    if (inst->access_path == "printqueue" || inst->access_path == "usbprint" || inst->access_path == "winusb") {
        return PL_ERR_UNSUPPORTED;
    }

    auto entries = scan_sysfs_usb_devices("/sys/bus/usb/devices", "/dev/bus/usb");
    std::string dev_path;
    const SysfsUsbEntry* matched = nullptr;
    if (inst->selector.starts_with("/dev/bus/usb/")) {
        if (has_dotdot_segment(inst->selector)) return PL_ERR_INVALID_ARG;
        struct stat st{};
        if (::stat(inst->selector.c_str(), &st) < 0 || !S_ISCHR(st.st_mode)) {
            if (out_os_err) *out_os_err = errno;
            return PL_ERR_NOT_FOUND;
        }
        dev_path = inst->selector;
        for (const auto& e : entries) {
            if (e.dev_node == dev_path) { matched = &e; break; }
        }
    } else {
        for (const auto& e : entries) {
            if (e.vid != inst->vid || e.pid != inst->pid) continue;
            if (!inst->requested_serial.empty() && e.serial != inst->requested_serial) continue;
            matched = &e;
            dev_path = e.dev_node;
            break;
        }
        if (dev_path.empty()) return PL_ERR_NOT_FOUND;
    }

    int fd = ::open(dev_path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        if (out_os_err) *out_os_err = err;
        return map_linux_errno(err);
    }

    inst->usbfs_fd = fd;
    inst->resolved_dev_path = dev_path;
    inst->claimed_ifaces.clear();
    inst->detached_ifaces.clear();

    if (matched) {
        inst->sysfs_dev_dir = matched->sysfs_path;
        inst->is_dummy_hcd = matched->is_dummy_hcd;
        inst->mfg_str = matched->manufacturer;
        inst->prod_str = matched->product;
        inst->serial_str = matched->serial;
        inst->speed_str = matched->speed;
        inst->parsed_desc = matched->descriptors;
    } else {
        inst->is_dummy_hcd = false;
    }

    std::vector<uint8_t> raw_desc;
    if (read_fd_descriptors(fd, raw_desc)) {
        ParsedUsbDescriptors fd_parsed;
        if (parse_usb_binary_descriptors(raw_desc.data(), raw_desc.size(), fd_parsed)) {
            inst->parsed_desc = std::move(fd_parsed);
        }
    }
    if (inst->parsed_desc.valid) {
        inst->vid = inst->parsed_desc.vid;
        inst->pid = inst->parsed_desc.pid;
        inst->usb_class = classify_parsed_usb_class(inst->parsed_desc);
    } else if (matched) {
        inst->vid = matched->vid;
        inst->pid = matched->pid;
    }

    uint32_t caps = 0;
    if (usbfs_ioctl_retry(fd, USBDEVFS_GET_CAPABILITIES, &caps) == 0) {
        inst->usbfs_caps = caps;
    } else {
        inst->usbfs_caps = 0;
    }

    uint8_t current_cfg = matched ? matched->active_config : 0u;
    uint8_t target_cfg = inst->has_explicit_config
        ? inst->requested_config
        : (inst->parsed_desc.valid ? inst->parsed_desc.active_config_value : 1u);
    if (current_cfg == 0u || (inst->has_explicit_config && current_cfg != target_cfg)) {
        int cfg = static_cast<int>(target_cfg);
        if (usbfs_ioctl_retry(fd, USBDEVFS_SETCONFIGURATION, &cfg) < 0) {
            int err = errno;
            if (out_os_err) *out_os_err = err;
            ::close(fd);
            inst->usbfs_fd = -1;
            return map_linux_errno(err);
        }
        inst->parsed_desc.active_config_value = target_cfg;
    } else {
        inst->parsed_desc.active_config_value = current_cfg;
    }

    update_default_endpoints_locked(inst, inst->claimed_iface, inst->alt_setting);

    if (inst->has_explicit_iface) {
        int32_t crc = usbfs_claim_locked(inst, inst->claimed_iface, inst->alt_setting, out_os_err);
        if (crc != PL_OK) {
            ::close(fd);
            inst->usbfs_fd = -1;
            inst->claimed_ifaces.clear();
            inst->detached_ifaces.clear();
            return crc;
        }
    }

    inst->closing.store(false, std::memory_order_release);
    inst->opened = true;
    return PL_OK;
#else
    (void)deadline_ms; (void)out_os_err;
    return PL_ERR_NOT_FOUND;
#endif
}

int32_t usb_reset(PlTransportHandle h, uint32_t deadline_ms, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;

#if defined(__linux__)
    bool do_printer_soft_reset = false;
    uint16_t target_iface = 0;
    int fd = -1;
    {
        std::lock_guard lk(inst->mu);
        if (inst->is_virtual) {
            inst->bulk_in_buf.clear();
            inst->ep_out_stalled = false;
            inst->ep_in_stalled = false;
            if (inst->usb_class == "printer" && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
                auto sr = inst->pctx->hub->reference_printer->usb_soft_reset();
                if (!sr && sr.error().code == ErrorCode::Stalled) return PL_OK;
            }
            return PL_OK;
        }
        if (!inst->opened || inst->usbfs_fd < 0) return PL_ERR_NOT_OPEN;
        fd = inst->usbfs_fd;
        if (inst->usb_class == "printer" && !inst->claimed_ifaces.empty()) {
            do_printer_soft_reset = true;
            target_iface = inst->claimed_iface;
        }
    }

    if (do_printer_soft_reset) {
        uint8_t ctrl_buf[8] = {
            0x21u, 0x02u, 0x00u, 0x00u,
            static_cast<uint8_t>(target_iface & 0xFFu),
            static_cast<uint8_t>((target_iface >> 8) & 0xFFu),
            0x00u, 0x00u
        };
        size_t actual = 0;
        int32_t rc = usbfs_submit_and_wait(inst, USBDEVFS_URB_TYPE_CONTROL, 0u, ctrl_buf, sizeof(ctrl_buf),
                                           &actual, deadline_ms, nullptr, nullptr, out_os_err);
        if (rc == PL_ERR_STALLED) return PL_OK; /* REQ-USB-002 */
        return rc;
    }

    if (usbfs_ioctl_retry(fd, USBDEVFS_RESET, nullptr) < 0) {
        int err = errno;
        if (out_os_err) *out_os_err = err;
        return map_linux_errno(err);
    }
    return PL_OK;
#else
    (void)deadline_ms; (void)out_os_err;
    std::lock_guard lk(inst->mu);
    inst->bulk_in_buf.clear();
    inst->ep_out_stalled = false;
    inst->ep_in_stalled = false;
    /* Section 3.1: SOFT_RESET stall is normal, NOT a failure! */
    if (inst->is_virtual && inst->usb_class == "printer" && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        auto sr = inst->pctx->hub->reference_printer->usb_soft_reset();
        if (!sr && sr.error().code == ErrorCode::Stalled) {
            return PL_OK; /* Stall on SOFT_RESET treated as normal per Section 3.1 */
        }
    }
    return PL_OK;
#endif
}

int32_t usb_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    JsonValue j = JsonValue::object();

#if defined(__linux__)
    std::string disp = inst->is_virtual
        ? ("USB[" + inst->usb_class + ":" + inst->access_path + "] " + inst->selector)
        : (inst->prod_str.empty() ? ("USB[" + inst->usb_class + ":usbfs] " + (inst->resolved_dev_path.empty() ? inst->selector : inst->resolved_dev_path))
                                  : (inst->prod_str + " (" + (inst->resolved_dev_path.empty() ? inst->selector : inst->resolved_dev_path) + ")"));
    j["display_name"] = disp;
    j["topology_key"] = inst->is_virtual ? "virtual:ref-lp1"
                                         : ("native:usb:" + (inst->resolved_dev_path.empty() ? inst->selector : inst->resolved_dev_path));
    if (!inst->is_virtual) {
        j["fidelity"] = inst->is_dummy_hcd ? "V4" : "unverified";
        if (!inst->mfg_str.empty()) j["manufacturer"] = inst->mfg_str;
        if (!inst->prod_str.empty()) j["model"] = inst->prod_str;
        if (!inst->serial_str.empty()) j["serial_number"] = inst->serial_str;
    }
#else
    j["display_name"] = "USB[" + inst->usb_class + ":" + inst->access_path + "] " + inst->selector;
    j["topology_key"] = inst->is_virtual ? "virtual:ref-lp1" : ("native:usb:" + inst->selector);
    if (!inst->is_virtual) {
#if defined(_WIN32)
        j["fidelity"] = (inst->is_winusb && inst->is_pl_vusb) ? "V4" : "unverified";
#else
        j["fidelity"] = "unverified";
#endif
    }
#endif

    j["usb_vid"] = static_cast<int64_t>(inst->vid);
    j["usb_pid"] = static_cast<int64_t>(inst->pid);
#if defined(__linux__)
    j["access_path"] = (!inst->is_virtual && inst->access_path == "auto") ? "usbfs" : inst->access_path;
#elif defined(_WIN32)
    j["access_path"] = (!inst->is_virtual && inst->is_winusb) ? "winusb" : inst->access_path;
#else
    j["access_path"] = inst->access_path;
#endif
    j["usb_class"] = inst->usb_class;
    j["is_virtual"] = inst->is_virtual;

    /* Instance-level capability separation (printqueue is strictly write_only_sink, interrupt-only omits stream) */
    JsonValue caps = JsonValue::array();
    caps.push_back("device");
    if (inst->is_write_only_queue) {
        caps.push_back("write_only_sink");
    } else {
        bool allow_stream = true;
#if defined(__linux__)
        if (!inst->is_virtual && inst->parsed_desc.valid) {
            allow_stream = descriptors_have_bulk_endpoints(inst->parsed_desc);
        }
#endif
        if (allow_stream) caps.push_back("stream");
        caps.push_back("usb_endpoint");
    }
    j["capabilities"] = std::move(caps);
    if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        j["serial_number"] = inst->pctx->hub->reference_printer->serial_number();
        j["ieee1284_id"] = inst->pctx->hub->reference_printer->ieee1284_device_id();
    }
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_get_state(PlTransportHandle h) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->mu);
    return inst->opened ? 1 : 0;
}

int32_t usb_feed_out_locked(UsbInstance* inst, const uint8_t* data, size_t len) {
    if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine &&
        inst->pctx->hub->engine->faults().check_and_fire(FaultKind::UsbStall, inst->selector, "usb",
                                                         inst->pctx->hub->engine->now_ns(), nullptr, "EP OUT stall")) {
        inst->ep_out_stalled = true;
        return PL_ERR_STALLED;
    }
    if (inst->ep_out_stalled) return PL_ERR_STALLED;
    /* Full-speed 64-byte bulk packet segmentation semantics preserved */
    if (inst->usb_class == "printer" || inst->usb_class == "cdc_acm" || inst->usb_class == "composite") {
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            auto resp = inst->pctx->hub->reference_printer->feed_bytes(
                inst->is_write_only_queue ? "parallel" : "usb", std::span<const uint8_t>(data, len));
            if (!inst->is_write_only_queue) {
                inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), resp.bytes.begin(), resp.bytes.end());
            }
        }
    } else if (inst->usb_class == "vendor_bulk" || inst->usb_class == "usbtmc") {
        /* Echo framed response for generic vendor bulk / USBTMC test model */
        inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), data, data + len);
    } else if (inst->usb_class == "hid") {
        /* HID output report -> mirrored into interrupt IN report */
        inst->intr_in_buf.insert(inst->intr_in_buf.end(), data, data + std::min<size_t>(len, 64u));
        inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), data, data + std::min<size_t>(len, 64u));
    } else if (inst->usb_class == "msc_fixture") {
        /* Minimal Mass Storage CBW (31 bytes, signature USBC 0x43425355) -> CSW (13 bytes USBS) */
        if (len >= 31 && data[0] == 'U' && data[1] == 'S' && data[2] == 'B' && data[3] == 'C') {
            uint8_t csw[13] = {'U','S','B','S', data[4], data[5], data[6], data[7], 0, 0, 0, 0, 0};
            inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), csw, csw + sizeof(csw));
        }
    }
    return PL_OK;
}

int32_t usb_stream_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                         uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_written || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    *out_written = 0;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

#if defined(__linux__)
    uint8_t ep_out = 0;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        if (inst->is_write_only_queue) return PL_ERR_UNSUPPORTED;
        if (inst->is_virtual) {
            int32_t rc = usb_feed_out_locked(inst, data, len);
            if (rc != PL_OK) return rc;
            *out_written = len;
            return PL_OK;
        }
        update_default_endpoints_locked(inst, inst->claimed_iface, inst->alt_setting);
        ep_out = inst->default_bulk_out;
        if (ep_out == 0u) return PL_ERR_UNSUPPORTED;
        if (!inst->claimed_ifaces.contains(inst->bulk_iface)) {
            int32_t crc = usbfs_claim_locked(inst, inst->bulk_iface, 0u, out_os_err);
            if (crc != PL_OK) return crc;
        }
    }
    return usbfs_bulk_transfer_impl(inst, ep_out, const_cast<uint8_t*>(data), len, out_written,
                                    deadline_ms, cancel_fn, cancel_ctx, out_os_err);
#else
    std::unique_lock lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->is_write_only_queue) return PL_ERR_UNSUPPORTED; /* Use IWriteOnlySink for printqueue! */

    if (inst->is_virtual) {
        int32_t rc = usb_feed_out_locked(inst, data, len);
        if (rc != PL_OK) return rc;
        *out_written = len;
        return PL_OK;
    }
#if defined(_WIN32)
    if (inst->is_winusb) {
        uint8_t ep_out = inst->default_bulk_out;
        lk.unlock();
        if (ep_out == 0u) return PL_ERR_UNSUPPORTED;
        return winusb_pipe_xfer(inst, ep_out, const_cast<uint8_t*>(data), len, out_written,
                                deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }
    lk.unlock();
    return win_file_xfer(inst, nullptr, data, len, out_written, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
#else
    (void)deadline_ms; (void)out_os_err;
    return PL_ERR_UNSUPPORTED;
#endif
#endif
}

/*
 * A transfer from a device ends with a packet that is not full, or when its time is over. So a long wait is made of
 * short ones: a reply whose last packet is full must not be held back until the end of the caller's time.
 */
template <typename Transfer>
int32_t read_in_slices(uint32_t deadline_ms, Transfer transfer) {
    const IoWait wait(deadline_ms == 0u ? 1000u : deadline_ms);
    while (true) {
        const int32_t rc = transfer(static_cast<uint32_t>(std::max(1, wait.slice_ms())));
        if (rc != PL_ERR_TIMEOUT || wait.over()) return rc;
    }
}

int32_t usb_stream_read(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_read,
                        uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_read || (cap > 0 && !buf)) return PL_ERR_INVALID_ARG;
    *out_read = 0;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

#if defined(__linux__)
    uint8_t ep_in = 0;
    {
        std::unique_lock lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        if (inst->is_write_only_queue) return PL_ERR_UNSUPPORTED;
        if (inst->ep_in_stalled) return PL_ERR_STALLED;
        if (inst->is_virtual) {
            if (inst->bulk_in_buf.empty()) {
                lk.unlock();
                if (deadline_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(std::min(deadline_ms, 5u)));
                return PL_ERR_TIMEOUT;
            }
            size_t n = std::min(cap, inst->bulk_in_buf.size());
            for (size_t i = 0; i < n; ++i) { buf[i] = inst->bulk_in_buf.front(); inst->bulk_in_buf.pop_front(); }
            *out_read = n;
            return PL_OK;
        }
        update_default_endpoints_locked(inst, inst->claimed_iface, inst->alt_setting);
        ep_in = inst->default_bulk_in;
        if (ep_in == 0u) return PL_ERR_UNSUPPORTED;
        if (!inst->claimed_ifaces.contains(inst->bulk_iface)) {
            int32_t crc = usbfs_claim_locked(inst, inst->bulk_iface, 0u, out_os_err);
            if (crc != PL_OK) return crc;
        }
    }
    return read_in_slices(deadline_ms, [&](uint32_t slice_ms) {
        return usbfs_bulk_transfer_impl(inst, ep_in, buf, cap, out_read, slice_ms, cancel_fn, cancel_ctx, out_os_err);
    });
#else
    std::unique_lock lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->is_write_only_queue) return PL_ERR_UNSUPPORTED;
    if (inst->ep_in_stalled) return PL_ERR_STALLED;

    if (inst->is_virtual) {
        if (inst->bulk_in_buf.empty()) {
            lk.unlock();
            if (deadline_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(std::min(deadline_ms, 5u)));
            return PL_ERR_TIMEOUT;
        }
        size_t n = std::min(cap, inst->bulk_in_buf.size());
        for (size_t i = 0; i < n; ++i) { buf[i] = inst->bulk_in_buf.front(); inst->bulk_in_buf.pop_front(); }
        *out_read = n;
        return PL_OK;
    }
#if defined(_WIN32)
    if (inst->is_winusb) {
        uint8_t ep_in = inst->default_bulk_in;
        lk.unlock();
        if (ep_in == 0u) return PL_ERR_UNSUPPORTED;
        return read_in_slices(deadline_ms, [&](uint32_t slice_ms) {
            return winusb_pipe_xfer(inst, ep_in, buf, cap, out_read, slice_ms, cancel_fn, cancel_ctx, out_os_err);
        });
    }
    lk.unlock();
    return win_file_xfer(inst, buf, nullptr, cap, out_read, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
#else
    (void)out_os_err;
    return PL_ERR_TIMEOUT;
#endif
#endif
}

int32_t usb_stream_drain(PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) { return PL_OK; }
int32_t usb_stream_flush(PlTransportHandle h, int64_t*) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->bulk_in_buf.clear();
    return PL_OK;
}
int32_t usb_stream_avail(PlTransportHandle h, size_t* out_bytes) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_bytes) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    *out_bytes = inst->bulk_in_buf.size();
    return PL_OK;
}

/* Write-only sink path for OS Print Queue RAW jobs (Section 3.1 & 9.1) */
int32_t usb_sink_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                       uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_written) return PL_ERR_INVALID_ARG;
    *out_written = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            (void)inst->pctx->hub->reference_printer->feed_bytes("parallel", std::span<const uint8_t>(data, len));
        }
        *out_written = len;
        return PL_OK;
    }
#if defined(_WIN32)
    if (inst->spool_printer) {
        DOC_INFO_1A di{};
        char doc_name[] = "PeripheralLink RAW Job";
        char data_type[] = "RAW";
        di.pDocName = doc_name;
        di.pDatatype = data_type;
        if (StartDocPrinterA(inst->spool_printer, 1, reinterpret_cast<LPBYTE>(&di)) == 0) {
            if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
            return PL_ERR_IO;
        }
        StartPagePrinter(inst->spool_printer);
        DWORD written = 0;
        BOOL ok = WritePrinter(inst->spool_printer, const_cast<uint8_t*>(data), static_cast<DWORD>(len), &written);
        EndPagePrinter(inst->spool_printer);
        EndDocPrinter(inst->spool_printer);
        if (!ok) { if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError()); return PL_ERR_IO; }
        *out_written = written;
        return PL_OK;
    }
#endif
    (void)out_os_err;
    return PL_ERR_UNSUPPORTED;
}

int32_t usb_sink_drain(PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) { return PL_OK; }

/* USB Endpoint vtable: descriptors, class requests, bulk, interrupt, clear_halt */
int32_t usb_get_descriptors(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);

    JsonValue j = JsonValue::object();

#if defined(__linux__) || defined(_WIN32)
    if (!inst->is_virtual && inst->parsed_desc.valid) {
        const auto& pd = inst->parsed_desc;
        j["bcdUSB"] = format_bcd_hex4(pd.bcd_usb);
        j["bMaxPacketSize0"] = static_cast<int64_t>(pd.max_packet_size0);
        j["bDeviceClass"] = static_cast<int64_t>(pd.dev_class);
        j["bDeviceSubClass"] = static_cast<int64_t>(pd.dev_subclass);
        j["bDeviceProtocol"] = static_cast<int64_t>(pd.dev_protocol);
        j["idVendor"] = static_cast<int64_t>(pd.vid);
        j["idProduct"] = static_cast<int64_t>(pd.pid);
        j["bConfigurationValue"] = static_cast<int64_t>(pd.active_config_value);
        j["speed"] = inst->speed_str.empty() ? "unknown" : inst->speed_str;
        j["usb_class"] = inst->usb_class;

        JsonValue ifaces = JsonValue::array();
        for (const auto& src : pd.interfaces) {
            if (src.config_value != pd.active_config_value) continue;
            JsonValue inf = JsonValue::object();
            inf["bInterfaceNumber"] = static_cast<int64_t>(src.iface_num);
            inf["bAlternateSetting"] = static_cast<int64_t>(src.alt_setting);
            inf["bInterfaceClass"] = static_cast<int64_t>(src.iface_class);
            inf["bInterfaceSubClass"] = static_cast<int64_t>(src.iface_subclass);
            inf["bInterfaceProtocol"] = static_cast<int64_t>(src.iface_protocol);
            JsonValue eps = JsonValue::array();
            for (const auto& se : src.endpoints) {
                JsonValue e = JsonValue::object();
                e["addr"] = static_cast<int64_t>(se.addr);
                e["type"] = endpoint_type_name(se.attributes);
                e["maxPacketSize"] = static_cast<int64_t>(se.max_packet_size);
                e["interval"] = static_cast<int64_t>(se.interval);
                eps.push_back(std::move(e));
            }
            inf["endpoints"] = std::move(eps);
            ifaces.push_back(std::move(inf));
        }
        j["interfaces"] = std::move(ifaces);

        std::string s = j.dump();
        if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
        std::memcpy(out_json, s.data(), s.size() + 1);
        *inout_len = s.size();
        return PL_OK;
    }
#endif

    j["bcdUSB"] = "0200";
    j["bMaxPacketSize0"] = 8; /* Section 3.1: 8-byte EP0 full-speed control endpoint */
    j["idVendor"] = static_cast<int64_t>(inst->vid);
    j["idProduct"] = static_cast<int64_t>(inst->pid);
    j["speed"] = "full_speed_12mbps";
    j["usb_class"] = inst->usb_class;

    JsonValue ifaces = JsonValue::array();
    auto add_iface = [&](int num, int cls, int sub, int proto, int ep_out, int ep_in) {
        JsonValue inf = JsonValue::object();
        inf["bInterfaceNumber"] = num;
        inf["bAlternateSetting"] = 0;
        inf["bInterfaceClass"] = cls;
        inf["bInterfaceSubClass"] = sub;
        inf["bInterfaceProtocol"] = proto;
        JsonValue eps = JsonValue::array();
        if (ep_out) { JsonValue e = JsonValue::object(); e["addr"] = ep_out; e["type"] = "bulk"; e["maxPacketSize"] = 64; eps.push_back(std::move(e)); }
        if (ep_in)  { JsonValue e = JsonValue::object(); e["addr"] = ep_in;  e["type"] = (cls == 3 ? "interrupt" : "bulk"); e["maxPacketSize"] = 64; eps.push_back(std::move(e)); }
        inf["endpoints"] = std::move(eps);
        ifaces.push_back(std::move(inf));
    };

    if (inst->usb_class == "printer") add_iface(0, 0x07, 0x01, 0x02, 0x01, 0x81);
    else if (inst->usb_class == "cdc_acm") { add_iface(0, 0x02, 0x02, 0x01, 0, 0x82); add_iface(1, 0x0A, 0x00, 0x00, 0x01, 0x81); }
    else if (inst->usb_class == "hid") add_iface(0, 0x03, 0x00, 0x00, 0x01, 0x81);
    else if (inst->usb_class == "vendor_bulk") add_iface(0, 0xFF, 0x00, 0x00, 0x01, 0x81);
    else if (inst->usb_class == "composite") {
        add_iface(0, 0x07, 0x01, 0x02, 0x01, 0x81);
        add_iface(1, 0x02, 0x02, 0x01, 0, 0x83);
        add_iface(2, 0x0A, 0x00, 0x00, 0x02, 0x82);
    } else if (inst->usb_class == "usbtmc") add_iface(0, 0xFE, 0x03, 0x01, 0x01, 0x81);
    else if (inst->usb_class == "msc_fixture") add_iface(0, 0x08, 0x06, 0x50, 0x01, 0x81);

    j["interfaces"] = std::move(ifaces);
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_claim_iface(PlTransportHandle h, uint8_t iface_num, uint8_t alt_setting) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
#if defined(__linux__)
    if (!inst->is_virtual) {
        if (!inst->opened || inst->usbfs_fd < 0) return PL_ERR_NOT_OPEN;
        int64_t os_err = 0;
        return usbfs_claim_locked(inst, iface_num, alt_setting, &os_err);
    }
#elif defined(_WIN32)
    if (!inst->is_virtual && inst->is_winusb) {
        if (!inst->opened || !inst->winusb_iface) return PL_ERR_NOT_OPEN;
        if (iface_num != 0u) return PL_ERR_UNSUPPORTED;
        if (inst->winusb.set_alt && !inst->winusb.set_alt(inst->winusb_iface, alt_setting)) {
            return map_winusb_error(GetLastError());
        }
        inst->claimed_iface = iface_num;
        inst->alt_setting = alt_setting;
        winusb_refresh_pipes_locked(inst);
        return PL_OK;
    }
#endif
    inst->claimed_iface = iface_num;
    inst->alt_setting = alt_setting;
    return PL_OK;
}

int32_t usb_release_iface(PlTransportHandle h, uint8_t iface_num) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
#if defined(__linux__)
    std::lock_guard lk(inst->mu);
    if (!inst->is_virtual && inst->opened && inst->usbfs_fd >= 0) {
        unsigned int ifn = iface_num;
        if (usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_RELEASEINTERFACE, &ifn) < 0) {
            return map_linux_errno(errno);
        }
        inst->claimed_ifaces.erase(iface_num);
        if (inst->detached_ifaces.erase(iface_num) > 0) {
            struct usbdevfs_ioctl cmd{};
            cmd.ifno = static_cast<int>(ifn);
            cmd.ioctl_code = USBDEVFS_CONNECT;
            cmd.data = nullptr;
            (void)usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_IOCTL, &cmd);
        }
    }
#else
    (void)iface_num;
#endif
    return PL_OK;
}

int32_t usb_control_xfer(PlTransportHandle h, uint8_t bm_req_type, uint8_t b_req,
                         uint16_t w_value, uint16_t w_index,
                         uint8_t* data, uint16_t w_length, size_t* out_actual,
                         uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx,
                         int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_actual || (w_length > 0 && !data)) return PL_ERR_INVALID_ARG;
    *out_actual = 0;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

#if defined(__linux__)
    bool is_virt = false;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        is_virt = inst->is_virtual;
    }
    if (!is_virt) {
        std::vector<uint8_t> ctrl_buf(8u + static_cast<size_t>(w_length), 0u);
        ctrl_buf[0] = bm_req_type;
        ctrl_buf[1] = b_req;
        ctrl_buf[2] = static_cast<uint8_t>(w_value & 0xFFu);
        ctrl_buf[3] = static_cast<uint8_t>((w_value >> 8) & 0xFFu);
        ctrl_buf[4] = static_cast<uint8_t>(w_index & 0xFFu);
        ctrl_buf[5] = static_cast<uint8_t>((w_index >> 8) & 0xFFu);
        ctrl_buf[6] = static_cast<uint8_t>(w_length & 0xFFu);
        ctrl_buf[7] = static_cast<uint8_t>((w_length >> 8) & 0xFFu);
        if ((bm_req_type & 0x80u) == 0u && w_length > 0 && data) {
            std::memcpy(ctrl_buf.data() + 8u, data, w_length);
        }
        size_t actual = 0;
        int32_t rc = usbfs_submit_and_wait(inst, USBDEVFS_URB_TYPE_CONTROL, 0u,
                                           ctrl_buf.data(), ctrl_buf.size(), &actual,
                                           deadline_ms, cancel_fn, cancel_ctx, out_os_err);
        if (rc != PL_OK) return rc;
        size_t clamped = std::min<size_t>(actual, w_length);
        if ((bm_req_type & 0x80u) != 0u && clamped > 0 && data) {
            std::memcpy(data, ctrl_buf.data() + 8u, clamped);
        }
        *out_actual = clamped;
        return PL_OK;
    }
#elif defined(_WIN32)
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        if (!inst->is_virtual && !inst->is_winusb) return PL_ERR_UNSUPPORTED;
    }
    if (!inst->is_virtual) {
        return winusb_ctrl_xfer(inst, bm_req_type, b_req, w_value, w_index,
                                data, w_length, out_actual, deadline_ms,
                                cancel_fn, cancel_ctx, out_os_err);
    }
    std::lock_guard lk(inst->mu);
#else
    (void)w_value; (void)w_index; (void)deadline_ms; (void)out_os_err;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
#endif

    if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        auto& printer = *inst->pctx->hub->reference_printer;
        bool is_printer = (inst->usb_class == "printer" || inst->usb_class == "composite");
        /* USB Printer Class 1.1: GET_DEVICE_ID (0xA1, 0x00) */
        if (is_printer && bm_req_type == 0xA1u && b_req == 0x00u) {
            auto id_bytes = printer.usb_get_device_id();
            if (!id_bytes) return PL_ERR_IO;
            size_t n = std::min<size_t>(w_length, id_bytes->size());
            if (n > 0 && data) std::memcpy(data, id_bytes->data(), n);
            *out_actual = n;
            return PL_OK;
        }
        /* USB Printer Class 1.1: GET_PORT_STATUS (0xA1, 0x01) */
        if (is_printer && bm_req_type == 0xA1u && b_req == 0x01u) {
            auto st = printer.usb_get_port_status();
            if (!st) return PL_ERR_IO;
            if (w_length >= 1 && data) { data[0] = *st; *out_actual = 1; }
            return PL_OK;
        }
        /* USB Printer Class 1.1: SOFT_RESET (0x21, 0x02) — may stall; caller handles stall cleanly */
        if (is_printer && bm_req_type == 0x21u && b_req == 0x02u) {
            auto sr = printer.usb_soft_reset();
            if (!sr) return static_cast<int32_t>(sr.error().code);
            return PL_OK;
        }
        /* HID GET_REPORT (0xA1, 0x01) / SET_REPORT (0x21, 0x09) (not shadowed by Printer class) */
        if (inst->usb_class == "hid" && bm_req_type == 0xA1u && b_req == 0x01u && data && w_length > 0) {
            size_t n = std::min<size_t>(w_length, inst->hid_feature_report.size());
            if (n > 0) std::memcpy(data, inst->hid_feature_report.data(), n);
            *out_actual = n;
            return PL_OK;
        }
        if (inst->usb_class == "hid" && bm_req_type == 0x21u && b_req == 0x09u && data && w_length > 0) {
            inst->hid_feature_report.assign(data, data + std::min<size_t>(w_length, 64u));
            *out_actual = inst->hid_feature_report.size();
            return PL_OK;
        }
    }
    return PL_ERR_UNSUPPORTED;
}

int32_t usb_bulk_xfer(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                      size_t* out_actual, uint32_t deadline_ms,
                      PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_actual || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    *out_actual = 0;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

#if defined(__linux__)
    bool is_virt = false;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        is_virt = inst->is_virtual;
    }
    if (!is_virt) {
        return usbfs_bulk_transfer_impl(inst, endpoint, data, len, out_actual,
                                        deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }
#elif defined(_WIN32)
    bool is_winusb_native = false;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        is_winusb_native = (!inst->is_virtual && inst->is_winusb);
    }
    if (is_winusb_native) {
        return winusb_pipe_xfer(inst, endpoint, data, len, out_actual,
                                deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }
#endif

    if ((endpoint & 0x80u) != 0u) {
        return usb_stream_read(h, data, len, out_actual, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }
    return usb_stream_write(h, data, len, out_actual, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
}

int32_t usb_intr_xfer(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                      size_t* out_actual, uint32_t deadline_ms,
                      PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_actual || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    *out_actual = 0;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

#if defined(__linux__)
    bool is_virt = false;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        is_virt = inst->is_virtual;
    }
    if (!is_virt) {
        return usbfs_submit_and_wait(inst, USBDEVFS_URB_TYPE_INTERRUPT, endpoint, data, len,
                                     out_actual, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }
#elif defined(_WIN32)
    bool is_winusb_native = false;
    {
        std::lock_guard lk(inst->mu);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        is_winusb_native = (!inst->is_virtual && inst->is_winusb);
    }
    if (is_winusb_native) {
        return winusb_pipe_xfer(inst, endpoint, data, len, out_actual,
                                deadline_ms, cancel_fn, cancel_ctx, out_os_err);
    }
#else
    (void)deadline_ms; (void)out_os_err;
#endif

    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if ((endpoint & 0x80u) != 0u) {
        if (inst->intr_in_buf.empty()) return PL_ERR_TIMEOUT;
        size_t n = std::min(len, inst->intr_in_buf.size());
        for (size_t i = 0; i < n; ++i) { data[i] = inst->intr_in_buf.front(); inst->intr_in_buf.pop_front(); }
        *out_actual = n;
        return PL_OK;
    }
    inst->intr_in_buf.insert(inst->intr_in_buf.end(), data, data + std::min<size_t>(len, 64u));
    *out_actual = std::min<size_t>(len, 64u);
    return PL_OK;
}

int32_t usb_clear_halt(PlTransportHandle h, uint8_t endpoint, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
#if defined(__linux__)
    if (!inst->is_virtual) {
        if (!inst->opened || inst->usbfs_fd < 0) return PL_ERR_NOT_OPEN;
        unsigned int ep = endpoint;
        if (usbfs_ioctl_retry(inst->usbfs_fd, USBDEVFS_CLEAR_HALT, &ep) < 0) {
            int err = errno;
            if (out_os_err) *out_os_err = err;
            return map_linux_errno(err);
        }
        return PL_OK;
    }
#elif defined(_WIN32)
    if (!inst->is_virtual && inst->is_winusb) {
        if (!inst->opened || !inst->winusb_iface) return PL_ERR_NOT_OPEN;
        if (!inst->winusb.reset_pipe) return PL_ERR_UNSUPPORTED;
        if (!inst->winusb.reset_pipe(inst->winusb_iface, endpoint)) {
            DWORD err = GetLastError();
            if (out_os_err) *out_os_err = static_cast<int64_t>(err);
            return map_winusb_error(err);
        }
        return PL_OK;
    }
    (void)out_os_err;
#else
    (void)out_os_err;
#endif
    if ((endpoint & 0x80u) != 0u) inst->ep_in_stalled = false;
    else inst->ep_out_stalled = false;
    return PL_OK;
}

int32_t usb_discover(void* ctx, const char* filter_json, char* out_json, size_t* inout_len) {
    if (!out_json || !inout_len) return PL_ERR_INVALID_ARG;
    auto* pctx = static_cast<UsbProviderCtx*>(ctx);

    bool include_virtual = true;
    bool include_native = true;
    bool has_vid_filter = false;
    bool has_pid_filter = false;
    uint16_t filter_vid = 0;
    uint16_t filter_pid = 0;
    std::string sysfs_root = "/sys/bus/usb/devices";
    std::string usbfs_root = "/dev/bus/usb";
    std::string interface_guid;

    if (filter_json && filter_json[0] != '\0') {
        if (auto fj = parse_json(filter_json); fj && fj->is_object()) {
            if (auto* v = fj->find("include_virtual"); v && v->is_bool()) include_virtual = v->as_bool();
            if (auto* v = fj->find("include_native"); v && v->is_bool()) include_native = v->as_bool();
            if (auto* v = fj->find("vid"); v && v->is_int()) {
                has_vid_filter = true;
                filter_vid = static_cast<uint16_t>(v->as_int());
            }
            if (auto* v = fj->find("pid"); v && v->is_int()) {
                has_pid_filter = true;
                filter_pid = static_cast<uint16_t>(v->as_int());
            }
            if (auto* v = fj->find("sysfs_root"); v && v->is_string() && !v->as_string().empty()) {
                sysfs_root = v->as_string();
            }
            if (auto* v = fj->find("usbfs_root"); v && v->is_string() && !v->as_string().empty()) {
                usbfs_root = v->as_string();
            }
            if (auto* v = fj->find("interface_guid"); v && v->is_string() && !v->as_string().empty()) {
                interface_guid = v->as_string();
            }
        }
    }

    JsonValue arr = JsonValue::array();

    if (include_virtual && pctx && pctx->hub && pctx->hub->reference_printer) {
        auto& pr = *pctx->hub->reference_printer;
        bool match_vid = !has_vid_filter || filter_vid == 0x1209u;
        bool match_pid = !has_pid_filter || filter_pid == 0x0001u;
        if (match_vid && match_pid) {
            /* Section 3.1: simulate one logical unit exposed under USBPRINT, WinUSB, and PrintQueue simultaneously -> deduplicated to ONE! */
            auto make_binding_entry = [&](std::string id, std::string scheme, std::string loc, std::string drv, int prio, bool write_only) {
                JsonValue d = JsonValue::object();
                d["logical_device_id"] = id;
                d["topology_key"] = "virtual:ref-lp1";
                d["transport_kind"] = "usb";
                d["display_name"] = "PL-REF-LP1 (USB Printer Class 0x07/0x01/0x02)";
                d["manufacturer"] = "PeripheralLink Reference Lab";
                d["model"] = "PL-REF-LP1";
                d["serial_number"] = pr.serial_number();
                d["usb_vid"] = 0x1209;
                d["usb_pid"] = 0x0001;
                d["ieee1284_id"] = pr.ieee1284_device_id();
                d["is_virtual"] = true;
                d["fidelity"] = "V1";
                JsonValue bs = JsonValue::array();
                JsonValue b = JsonValue::object();
                b["scheme"] = scheme; b["locator"] = loc; b["driver_binding"] = drv;
                b["is_virtual"] = true; b["fidelity"] = "V1"; b["priority"] = prio;
                JsonValue caps = JsonValue::array();
                caps.push_back("device");
                if (write_only) { caps.push_back("write_only_sink"); }
                else { caps.push_back("stream"); caps.push_back("usb_endpoint"); }
                b["capabilities"] = std::move(caps);
                bs.push_back(std::move(b));
                d["bindings"] = std::move(bs);
                arr.push_back(std::move(d));
            };
            make_binding_entry("sim-usb-usbprint", "sim-usb", "usbprint:ref-lp1", "usbprint", 10, false);
            if (pr.traits().usb_multi_binding_sim) {
                make_binding_entry("sim-usb-winusb", "sim-usb", "winusb:ref-lp1", "winusb", 20, false);
                make_binding_entry("sim-usb-spool", "printqueue", "sim:PL-REF-LP1", "spooler-raw", 50, true);
            }
        }
    }

    (void)interface_guid;
#if defined(_WIN32)
    (void)sysfs_root; (void)usbfs_root;
    if (include_native) {
        auto wdevs = discover_winusb_devices(interface_guid);
        for (const auto& wd : wdevs) {
            if (has_vid_filter && wd.vid != filter_vid) continue;
            if (has_pid_filter && wd.pid != filter_pid) continue;
            char vp[16] = {};
            std::snprintf(vp, sizeof(vp), "%04x:%04x", static_cast<unsigned>(wd.vid), static_cast<unsigned>(wd.pid));
            JsonValue d = JsonValue::object();
            d["logical_device_id"] = "winusb:" + (wd.instance_id.empty() ? wd.device_path : wd.instance_id);
            d["topology_key"] = "native:usb:" + (wd.instance_id.empty() ? wd.device_path : wd.instance_id);
            d["transport_kind"] = "usb";
            d["display_name"] = wd.description.empty()
                ? ("WinUSB " + std::string(vp))
                : (wd.description + " (" + std::string(vp) + ")");
            if (!wd.manufacturer.empty()) d["manufacturer"] = wd.manufacturer;
            if (!wd.description.empty()) d["model"] = wd.description;
            d["usb_vid"] = static_cast<int64_t>(wd.vid);
            d["usb_pid"] = static_cast<int64_t>(wd.pid);
            d["is_virtual"] = false;
            /* Report V4 strictly for PeripheralLink's verified pl_vusb WinUSB devnode; never for physical devices. */
            const char* fid = wd.is_pl_vusb ? "V4" : "unverified";
            d["fidelity"] = fid;

            JsonValue bs = JsonValue::array();
            JsonValue b = JsonValue::object();
            b["scheme"] = "usb";
            b["locator"] = "winusb:" + wd.device_path;
            b["driver_binding"] = "winusb";
            b["is_virtual"] = false;
            b["fidelity"] = fid;
            b["priority"] = 20;
            JsonValue caps = JsonValue::array();
            caps.push_back("device");
            caps.push_back("stream");
            caps.push_back("usb_endpoint");
            b["capabilities"] = std::move(caps);
            bs.push_back(std::move(b));
            d["bindings"] = std::move(bs);
            arr.push_back(std::move(d));
        }
    }
#elif defined(__linux__)
    (void)interface_guid;
    if (include_native) {
        auto native_devs = scan_sysfs_usb_devices(sysfs_root, usbfs_root);
        for (const auto& e : native_devs) {
            if (has_vid_filter && e.vid != filter_vid) continue;
            if (has_pid_filter && e.pid != filter_pid) continue;

            std::string bbb_ddd = e.dir_name;
            auto slash = e.dev_node.find_last_of('/');
            if (slash != std::string::npos && slash >= 3u) {
                auto prev_slash = e.dev_node.find_last_of('/', slash - 1u);
                if (prev_slash != std::string::npos) {
                    bbb_ddd = e.dev_node.substr(prev_slash + 1u);
                }
            }

            std::string cls_name = e.descriptors.valid ? classify_parsed_usb_class(e.descriptors) : "vendor_bulk";
            bool has_bulk = e.descriptors.valid && descriptors_have_bulk_endpoints(e.descriptors);

            char vp[16] = {};
            std::snprintf(vp, sizeof(vp), "%04x:%04x", static_cast<unsigned>(e.vid), static_cast<unsigned>(e.pid));
            std::string disp = e.product.empty()
                ? ("USB " + std::string(vp) + " (" + e.dev_node + ")")
                : (e.product + " (" + std::string(vp) + ", " + e.dev_node + ")");

            JsonValue d = JsonValue::object();
            d["logical_device_id"] = "usbfs:" + bbb_ddd;
            d["topology_key"] = "native:usb:" + e.dir_name;
            d["transport_kind"] = "usb";
            d["display_name"] = disp;
            if (!e.manufacturer.empty()) d["manufacturer"] = e.manufacturer;
            if (!e.product.empty()) d["model"] = e.product;
            if (!e.serial.empty()) d["serial_number"] = e.serial;
            d["usb_vid"] = static_cast<int64_t>(e.vid);
            d["usb_pid"] = static_cast<int64_t>(e.pid);
            d["usb_class"] = cls_name;
            const char* native_fid = e.is_dummy_hcd ? "V4" : "unverified";
            d["is_virtual"] = false;
            d["fidelity"] = native_fid;

            JsonValue bs = JsonValue::array();
            JsonValue b = JsonValue::object();
            b["scheme"] = "usb";
            b["locator"] = "usbfs:" + e.dev_node;
            b["driver_binding"] = "usbfs";
            b["is_virtual"] = false;
            b["fidelity"] = native_fid;
            b["priority"] = 10;
            JsonValue caps = JsonValue::array();
            caps.push_back("device");
            if (has_bulk) caps.push_back("stream");
            caps.push_back("usb_endpoint");
            b["capabilities"] = std::move(caps);
            bs.push_back(std::move(b));
            d["bindings"] = std::move(bs);
            arr.push_back(std::move(d));
        }
    }
#endif

    std::string s = arr.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_shutdown(void* ctx) {
    delete static_cast<UsbProviderCtx*>(ctx);
    return PL_OK;
}

const char* const kUsbSchemes[] = {"usb", "sim-usb", "printqueue", nullptr};
const char* const kUsbCaps[]    = {"device", "stream", "write_only_sink", "usb_endpoint", nullptr};

int32_t usb_control_xfer_v1(PlTransportHandle h, uint8_t bm_req_type, uint8_t b_req,
                            uint16_t w_value, uint16_t w_index,
                            uint8_t* data, uint16_t w_length, size_t* out_actual,
                            uint32_t deadline_ms, int64_t* out_os_err) {
    return usb_control_xfer(h, bm_req_type, b_req, w_value, w_index, data, w_length,
                            out_actual, deadline_ms, nullptr, nullptr, out_os_err);
}

int32_t usb_bulk_xfer_v1(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                         size_t* out_actual, uint32_t deadline_ms, int64_t* out_os_err) {
    return usb_bulk_xfer(h, endpoint, data, len, out_actual, deadline_ms, nullptr, nullptr, out_os_err);
}

int32_t usb_intr_xfer_v1(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                         size_t* out_actual, uint32_t deadline_ms, int64_t* out_os_err) {
    return usb_intr_xfer(h, endpoint, data, len, out_actual, deadline_ms, nullptr, nullptr, out_os_err);
}

const PlDeviceVTableV1       kUsbDevVt  = {&usb_open, &usb_close, &usb_reset, &usb_get_info, &usb_get_state};
const PlStreamVTableV1       kUsbStrVt  = {&usb_stream_write, &usb_stream_read, &usb_stream_drain, &usb_stream_flush, &usb_stream_avail};
const PlWriteOnlySinkVTableV1 kUsbSnkVt = {&usb_sink_write, &usb_sink_drain};
const PlUsbEndpointVTableV1  kUsbEpVt   = {&usb_get_descriptors, &usb_claim_iface, &usb_release_iface, &usb_control_xfer_v1, &usb_bulk_xfer_v1, &usb_intr_xfer_v1, &usb_clear_halt};
const PlUsbEndpointVTableV2  kUsbEpVtV2 = {sizeof(PlUsbEndpointVTableV2), 0u, &usb_get_descriptors, &usb_claim_iface, &usb_release_iface, &usb_control_xfer, &usb_bulk_xfer, &usb_intr_xfer, &usb_clear_halt};

} // namespace

FidelityLevel classify_winusb_fidelity(uint16_t vid, uint16_t pid,
                                       std::string_view service,
                                       std::span<const std::string> ancestor_instance_ids) noexcept {
    if (vid != 0x1209u || pid != 0x0004u) return FidelityLevel::V0;
    if (service.size() != 6u) return FidelityLevel::V0;
    constexpr char kWinUsb[] = "winusb";
    for (size_t i = 0; i < 6u; ++i) {
        unsigned char c = static_cast<unsigned char>(service[i]);
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        if (static_cast<char>(c) != kWinUsb[i]) return FidelityLevel::V0;
    }
    constexpr std::string_view kPrefix = "ROOT\\PERIPHERALLINK_VUSBCONTROLLER\\";
    const size_t max_depth = std::min<size_t>(ancestor_instance_ids.size(), 4u);
    for (size_t depth = 0; depth < max_depth; ++depth) {
        const std::string& anc = ancestor_instance_ids[depth];
        if (anc.size() < kPrefix.size()) continue;
        bool match = true;
        for (size_t i = 0; i < kPrefix.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(anc[i]);
            if (c >= 'a' && c <= 'z') c = static_cast<unsigned char>(c - 'a' + 'A');
            if (static_cast<char>(c) != kPrefix[i]) { match = false; break; }
        }
        if (match) return FidelityLevel::V4;
    }
    return FidelityLevel::V0;
}

PlProviderDescriptorV1 make_usb_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new UsbProviderCtx{std::move(sim_hub)};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.usb";
    d.transport_kind = "usb";
    d.display_name = "USB (Printer Class, WinUSB, USBPRINT, PrintQueue, Linux usbfs, CDC, HID, Vendor, Composite)";
    d.version = "0.15.0";
    d.uri_schemes = kUsbSchemes;
    d.capabilities = kUsbCaps;
    d.config_schema_json = kUsbConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V3 | PL_FIDELITY_V4;
    d.provider_ctx = ctx;
    d.parse_uri = &usb_parse_uri;
    d.validate_config = &usb_validate_config;
    d.create_instance = &usb_create;
    d.destroy_instance = &usb_destroy;
    d.discover = &usb_discover;
    d.shutdown = &usb_shutdown;
    d.device_vtable = &kUsbDevVt;
    d.stream_vtable = &kUsbStrVt;
    d.sink_vtable = &kUsbSnkVt;
    d.usb_vtable = &kUsbEpVt;
    d.usb_vtable_v2 = &kUsbEpVtV2;
    return d;
}

} // namespace pl
