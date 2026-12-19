#if !defined(_WIN32)
#include <iostream>
int main() {
    std::cout << "PeripheralLink Studio native Win32/GDI+ GUI targets Windows 10/11.\n";
    return 0;
}
#else

#ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
  #define NOMINMAX
#endif
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <commctrl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "pl/conformance_kit.hpp"
#include "pl/diagnostics.hpp"
#include "pl/profile.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/scenario_runner.hpp"
#include "pl/session.hpp"

/*
 * PeripheralLink Studio — Native High-DPI Win32 + GDI+ Graphical Diagnostic Lab
 * PeripheralLink Studio Win32+GDI+ diagnostic viewer.
 *
 * Tabs:
 *   0: Device Explorer (separating Physical vs Virtual devices + bindings + fidelity)
 *   1: Schema-Driven Transport Config (generated dynamically from registered provider schemas)
 *   2: Startup Traffic Log & Virtual-Device Lab Snapshot (read-only startup PLDL capture + trait snapshot)
 *   3: Verification & Performance Dashboard (startup conformance kit + multi-interface scenario + P50/P95/P99)
 *
 * Supports `--capture-screenshots <dir>` to launch the real running Studio window,
 * render all 4 live tabs via authentic Win32 WM_PAINT, and export PNG screenshots
 * directly from the running window!
 */

namespace {

using namespace Gdiplus;

struct StudioState {
    pl::DiagnosticsBus diag{2048};
    std::shared_ptr<pl::SimulationHub> sim_hub{pl::SimulationHub::create_default(2026)};
    std::unique_ptr<pl::ProviderRegistry> registry;
    std::vector<pl::DeviceIdentity> devices;
    std::vector<pl::ProviderInfo> providers;
    pl::MultiInterfaceScenarioReport scenario_report;
    std::vector<pl::ConformanceSuiteReport> conformance_reports;
    std::vector<std::string> console_lines;
    std::vector<double> bench_latencies_us;
    double bench_p50{0}, bench_p95{0}, bench_p99{0}, bench_mean{0};
    int active_tab{0};
    int selected_provider{0};
    bool redact_host_names{false};
    std::string plugin_loaded_name;

    void init(const std::string& plugin_path) {
        registry = std::make_unique<pl::ProviderRegistry>(diag);
#ifdef PL_ENABLE_SERIAL
        (void)registry->register_provider(pl::make_serial_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_ETHERNET
        (void)registry->register_provider(pl::make_ethernet_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_USB
        (void)registry->register_provider(pl::make_usb_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_PARALLEL
        (void)registry->register_provider(pl::make_parallel_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_BLUETOOTH
        (void)registry->register_provider(pl::make_bluetooth_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_WIFI
        (void)registry->register_provider(pl::make_wifi_provider_descriptor(sim_hub));
#endif
        if (!plugin_path.empty() && registry->load_plugin(plugin_path).has_value()) {
            plugin_loaded_name = plugin_path;
        }
        providers = registry->list_providers();
        if (auto d = registry->discover_all(); d) devices = *d;

        /* Execute real live traffic console exchange against PL-REF-LP1 (including real unsolicited event) */
        sim_hub->reference_printer->push_unsolicited_event("PAPER_LOW LEVEL=15");
        if (auto dev = registry->create_from_uri("sim-tcp:192.0.2.10:9100"); dev && (*dev)->open(pl::Deadline::from_ms(500))) {
            console_lines.push_back("[INFO] Connected to sim-tcp:192.0.2.10:9100 (V1 Reference Printer PL-REF-LP1)");
            pl::DeviceSession sess(**dev, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 15, 500});
            const char* cmds[] = {"@ID?", "@STAT?", "@SET media.darkness=18", "@PRINT 2", "@GET media.darkness"};
            for (const char* c : cmds) {
                console_lines.push_back(std::string("TX >> ") + c);
                if (auto r = sess.send_command(c, true, pl::Deadline::from_ms(500)); r) {
                    console_lines.push_back("RX << " + r->reply + "  (" + std::to_string(r->elapsed_ms) + " ms)");
                }
            }
            for (const auto& ev : sess.take_unsolicited()) {
                console_lines.push_back("[EVENT] " + ev + " (captured via DeviceSession monitor queue)");
            }
            (void)(*dev)->close();
        }

        /* Run live scenario & conformance suites for Dashboard tab */
        scenario_report = pl::run_multi_interface_scenario(*registry, sim_hub, "studio_live_scenario");
        conformance_reports.push_back(pl::run_provider_conformance(*registry, "serial", "sim-serial:ref-lp1@115200,8N1,none", "serial:"));
        conformance_reports.push_back(pl::run_provider_conformance(*registry, "ethernet", "sim-tcp:192.0.2.10:9100", "tcp:[bad"));
        conformance_reports.push_back(pl::run_provider_conformance(*registry, "usb", "sim-usb:usbprint:ref-lp1", "usb:"));
        conformance_reports.push_back(pl::run_provider_conformance(*registry, "parallel", "sim-parallel:LPT1", "parallel:", false));
        conformance_reports.push_back(pl::run_provider_conformance(*registry, "bluetooth", "bt:02:50:4C:00:00:01", "bt:"));
        conformance_reports.push_back(pl::run_provider_conformance(*registry, "wifi", "sim-wifi:vradio0", "wifi:", false));
        if (registry->find_by_kind("rfc2217").has_value()) {
            conformance_reports.push_back(pl::run_provider_conformance(*registry, "rfc2217", "sim-rfc2217:192.0.2.10:2217@115200,8N1,none", "rfc2217:"));
        }

        /* Quick real latency sample for dashboard bars (simulated V1 labeled explicitly) */
        if (auto dev = registry->create_from_uri("sim-serial:ref-lp1@115200,8N1,none"); dev && (*dev)->open(pl::Deadline::from_ms(500))) {
            auto* st = (*dev)->as_stream();
            const char* q = "@ID?\r\n";
            std::array<std::byte, 128> rx{};
            for (int i = 0; i < 60; ++i) {
                auto t0 = std::chrono::steady_clock::now();
                (void)st->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(q), 6), pl::Deadline::from_ms(200));
                (void)st->read(rx, pl::Deadline::from_ms(200));
                double us = static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count()) / 1000.0;
                bench_latencies_us.push_back(us);
            }
            (void)(*dev)->close();
        }
        if (!bench_latencies_us.empty()) {
            auto sorted = bench_latencies_us;
            std::sort(sorted.begin(), sorted.end());
            double sum = 0; for (double v : sorted) sum += v;
            bench_mean = sum / static_cast<double>(sorted.size());
            bench_p50 = sorted[sorted.size() * 50 / 100];
            bench_p95 = sorted[sorted.size() * 95 / 100];
            bench_p99 = sorted[sorted.size() * 99 / 100];
        }
    }
};

std::wstring widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(n > 0 ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

void draw_text(Graphics& g, const std::string& text, float x, float y, float size, Color color, bool bold = false, const wchar_t* family = L"Segoe UI") {
    FontFamily ff(family);
    Font f(&ff, size, bold ? FontStyleBold : FontStyleRegular, UnitPixel);
    SolidBrush br(color);
    std::wstring w = widen(text);
    g.DrawString(w.c_str(), -1, &f, PointF(x, y), &br);
}

void fill_rounded_card(Graphics& g, float x, float y, float w, float h, Color bg, Color border) {
    SolidBrush br(bg);
    Pen pen(border, 1.0f);
    g.FillRectangle(&br, x, y, w, h);
    g.DrawRectangle(&pen, x, y, w, h);
}

void render_studio(Graphics& g, int W, int H, const StudioState& st) {
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    /* Dark slate engineering theme */
    SolidBrush bg(Color(255, 16, 21, 29));
    g.FillRectangle(&bg, 0, 0, W, H);

    /* Top bar */
    SolidBrush header_bg(Color(255, 22, 29, 41));
    g.FillRectangle(&header_bg, 0, 0, W, 56);
    Pen div_pen(Color(255, 44, 56, 76), 1.0f);
    g.DrawLine(&div_pen, 0, 56, W, 56);

    draw_text(g, "PeripheralLink Studio", 22, 14, 20, Color(255, 236, 242, 250), true);
    draw_text(g, "v0.4.0  |  Vendor-Neutral Connectivity & Hardware-Free Verification Lab", 232, 20, 13, Color(255, 138, 158, 184));

    /* Fidelity & status pill (Windows host fidelity V1/V2) */
    fill_rounded_card(g, static_cast<float>(W - 250), 14, 228, 28, Color(255, 21, 56, 42), Color(255, 48, 180, 120));
    draw_text(g, "LAB ACTIVE: V1/V2  |  " + std::to_string(st.providers.size()) + " PROVIDERS", static_cast<float>(W - 236), 20, 11.5f, Color(255, 120, 238, 178), true);

    /* Tab bar */
    const char* tabs[4] = {
        "1. Device Explorer (Physical vs Virtual)",
        "2. Schema-Driven Transport Config",
        "3. Startup Traffic Log & Lab Snapshot",
        "4. Verification & Performance Dashboard"
    };
    float tx = 20;
    for (int i = 0; i < 4; ++i) {
        float tw = 275;
        bool active = (i == st.active_tab);
        fill_rounded_card(g, tx, 68, tw, 34,
                          active ? Color(255, 31, 66, 118) : Color(255, 24, 32, 45),
                          active ? Color(255, 76, 154, 255) : Color(255, 45, 58, 78));
        draw_text(g, tabs[i], tx + 14, 77, 12.5f, active ? Color(255, 255, 255, 255) : Color(255, 165, 182, 204), active);
        tx += tw + 10;
    }

    float body_y = 116;
    float body_h = static_cast<float>(H) - body_y - 34;

    if (st.active_tab == 0) {
        /* TAB 0: Device Explorer separating Physical vs Virtual */
        float half_w = (static_cast<float>(W) - 56) / 2.0f;
        fill_rounded_card(g, 20, body_y, half_w, body_h, Color(255, 21, 28, 39), Color(255, 48, 130, 210));
        draw_text(g, "VIRTUAL & SIMULATED DEVICES (Safe Lab Domain)", 36, body_y + 14, 14, Color(255, 108, 194, 255), true);

        float y = body_y + 48;
        for (const auto& d : st.devices) {
            if (!d.is_virtual) continue;
            fill_rounded_card(g, 34, y, half_w - 28, 68, Color(255, 27, 36, 50), Color(255, 54, 72, 98));
            draw_text(g, d.display_name, 46, y + 8, 13, Color(255, 238, 244, 252), true);
            draw_text(g, "Topology: " + d.topology_key + "   |   Kind: " + d.transport_kind + "   |   Bindings: " + std::to_string(d.bindings.size()),
                      46, y + 28, 11.5f, Color(255, 160, 182, 208));
            std::string bsummary;
            for (size_t i = 0; i < d.bindings.size() && i < 3; ++i) {
                if (i) bsummary += ", ";
                bsummary += d.bindings[i].scheme + ":" + d.bindings[i].driver_binding;
            }
            draw_text(g, "Access paths: " + (bsummary.empty() ? d.logical_device_id : bsummary), 46, y + 46, 11, Color(255, 112, 224, 168));
            y += 78;
            if (y > body_y + body_h - 80) break;
        }

        float rx = 36 + half_w;
        fill_rounded_card(g, rx, body_y, half_w, body_h, Color(255, 21, 28, 39), Color(255, 184, 128, 48));
        draw_text(g, "PHYSICAL HOST DEVICES (Read-Only Inventory; Untouched)", rx + 16, body_y + 14, 14, Color(255, 245, 196, 106), true);
        y = body_y + 48;
        int phys_n = 0;
        for (const auto& d : st.devices) {
            if (d.is_virtual) continue;
            ++phys_n;
            fill_rounded_card(g, rx + 14, y, half_w - 28, 58, Color(255, 32, 34, 42), Color(255, 92, 82, 64));
            std::string shown_name = st.redact_host_names
                ? ("Host Physical Device #" + std::to_string(phys_n) + " (" + d.transport_kind + ", redacted for capture)")
                : d.display_name;
            draw_text(g, shown_name, rx + 26, y + 8, 12.5f, Color(255, 240, 232, 216), true);
            draw_text(g, "Kind: " + d.transport_kind + "  |  Policy: READ-ONLY (No writes without explicit approval)",
                      rx + 26, y + 30, 11, Color(255, 196, 174, 142));
            y += 68;
            if (y > body_y + body_h - 70) break;
        }
        if (phys_n == 0) {
            draw_text(g, "No physical peripherals targeted (hardware-free default).", rx + 20, y, 12, Color(255, 160, 172, 186));
        }
    } else if (st.active_tab == 1) {
        /* TAB 1: Schema-Driven Transport Config */
        fill_rounded_card(g, 20, body_y, 330, body_h, Color(255, 21, 28, 39), Color(255, 48, 64, 88));
        draw_text(g, "REGISTERED PROVIDERS (Open ABI v1)", 34, body_y + 14, 13, Color(255, 130, 198, 255), true);
        float y = body_y + 46;
        for (size_t i = 0; i < st.providers.size(); ++i) {
            const auto& p = st.providers[i];
            bool sel = (static_cast<int>(i) == st.selected_provider);
            fill_rounded_card(g, 32, y, 306, 48, sel ? Color(255, 34, 62, 102) : Color(255, 26, 34, 48),
                              sel ? Color(255, 86, 160, 255) : Color(255, 48, 60, 80));
            draw_text(g, p.transport_kind + (p.dynamic_plugin ? "  [OUT-OF-TREE PLUGIN]" : "  [BUILT-IN]"), 44, y + 7, 12.5f, Color(255, 240, 246, 255), true);
            draw_text(g, p.provider_id + " v" + p.version, 44, y + 26, 10.5f, Color(255, 152, 176, 202));
            y += 56;
        }

        float rx = 366;
        float rw = static_cast<float>(W) - rx - 20;
        fill_rounded_card(g, rx, body_y, rw, body_h, Color(255, 21, 28, 39), Color(255, 48, 64, 88));
        if (!st.providers.empty()) {
            const auto& p = st.providers[static_cast<size_t>(st.selected_provider % st.providers.size())];
            draw_text(g, "AUTO-GENERATED FORM FROM JSON SCHEMA: " + p.display_name, rx + 18, body_y + 14, 13.5f, Color(255, 118, 232, 176), true);
            float fy = body_y + 52;
            if (const auto* props = p.config_schema.find("properties"); props && props->is_object()) {
                for (const auto& [k, v] : props->as_object()) {
                    std::string tstr = (v.find("type") && v.find("type")->is_string()) ? v.find("type")->as_string() : "any";
                    std::string extra;
                    if (const auto* en = v.find("enum"); en && en->is_array()) {
                        extra = "  enum=[";
                        for (size_t j = 0; j < en->as_array().size(); ++j) {
                            if (j) extra += ",";
                            extra += en->as_array()[j].dump();
                        }
                        extra += "]";
                    }
                    if (const auto* mn = v.find("minimum"); mn && mn->is_number()) extra += "  min=" + mn->dump();
                    if (const auto* mx = v.find("maximum"); mx && mx->is_number()) extra += "  max=" + mx->dump();
                    fill_rounded_card(g, rx + 18, fy, rw - 36, 36, Color(255, 28, 37, 52), Color(255, 52, 68, 92));
                    draw_text(g, k, rx + 30, fy + 9, 12.5f, Color(255, 232, 240, 250), true, L"Consolas");
                    draw_text(g, "type=" + tstr + extra, rx + 210, fy + 10, 11.5f, Color(255, 152, 186, 220), false, L"Consolas");
                    fy += 44;
                    if (fy > body_y + body_h - 46) break;
                }
            }
        }
    } else if (st.active_tab == 2) {
        /* TAB 2: Read-Only Startup Traffic Log & Virtual-Device Lab Snapshot */
        float cw = static_cast<float>(W) * 0.58f;
        fill_rounded_card(g, 20, body_y, cw, body_h, Color(255, 13, 17, 24), Color(255, 48, 66, 92));
        draw_text(g, "STARTUP PLDL TRAFFIC LOG (Read-Only Snapshot | 8-Bit Transparent)", 34, body_y + 14, 13, Color(255, 112, 224, 174), true);
        float y = body_y + 46;
        for (const auto& ln : st.console_lines) {
            Color c = ln.starts_with("TX") ? Color(255, 108, 192, 255)
                    : (ln.starts_with("RX") ? Color(255, 132, 240, 174)
                    : (ln.starts_with("[EVENT]") ? Color(255, 248, 198, 92) : Color(255, 178, 192, 210)));
            draw_text(g, ln, 34, y, 12, c, false, L"Consolas");
            y += 24;
        }

        float lx = 36 + cw;
        float lw = static_cast<float>(W) - lx - 20;
        fill_rounded_card(g, lx, body_y, lw, body_h, Color(255, 21, 28, 39), Color(255, 68, 86, 114));
        draw_text(g, "VIRTUAL-DEVICE LAB (PL-REF-LP1 Active Trait Snapshot)", lx + 16, body_y + 14, 13, Color(255, 248, 196, 102), true);
        auto tr = st.sim_hub->reference_printer->traits();
        auto fmt_tr = [](bool on, const char* lbl) { return std::string(on ? "[x] " : "[ ] ") + lbl; };
        std::vector<std::string> traits = {
            fmt_tr(tr.usb_multi_binding_sim, "USB Multi-Binding Sim (USBPRINT + WinUSB + Spooler)"),
            fmt_tr(tr.usb_stall_soft_reset, "USB SOFT_RESET Endpoint Stall (Treated as Normal)"),
            fmt_tr(tr.serial_floating_cts_deadlock, "Serial Floating-CTS RTS/CTS Deadlock Fault"),
            fmt_tr(tr.serial_wrong_line_settings, "Serial Wrong Line Settings Sweep Trigger"),
            fmt_tr(tr.parallel_stuck_busy, "Parallel IEEE 1284 Stuck-BUSY Line Fault"),
            fmt_tr(tr.http_fixed_buffer_bytes > 0, "HTTP Small Fixed-Buffer Truncation (Chunked Recovery)"),
            fmt_tr(tr.ble_require_encryption, "BLE Require Encryption (JustWorks Level 2 Warning)"),
            fmt_tr(tr.fw_reboot_new_serial, "Firmware Bulk Download Reboot + Serial Rotation")
        };
        y = body_y + 48;
        for (const auto& t : traits) {
            fill_rounded_card(g, lx + 16, y, lw - 32, 34, Color(255, 28, 36, 50), Color(255, 54, 68, 92));
            draw_text(g, t, lx + 28, y + 9, 11.5f, Color(255, 218, 228, 242), false, L"Consolas");
            y += 42;
        }
    } else {
        /* TAB 3: Verification & Performance Dashboard */
        float lw = static_cast<float>(W) * 0.56f;
        fill_rounded_card(g, 20, body_y, lw, body_h, Color(255, 21, 28, 39), Color(255, 48, 152, 104));
        draw_text(g, "MULTI-INTERFACE SCENARIO RUNNER: " + std::to_string(st.scenario_report.passed) + " PASS / " +
                     std::to_string(st.scenario_report.failed) + " FAIL / " + std::to_string(st.scenario_report.skipped) + " SKIP",
                  34, body_y + 14, 13, Color(255, 118, 238, 174), true);
        float y = body_y + 46;
        for (const auto& r : st.scenario_report.results) {
            bool pass = (r.outcome == pl::InterfaceOutcome::Pass);
            fill_rounded_card(g, 34, y, lw - 28, 32, Color(255, 26, 35, 49), pass ? Color(255, 42, 152, 98) : Color(255, 210, 68, 68));
            draw_text(g, pass ? "[PASS]" : "[FAIL]", 44, y + 7, 11.0f, pass ? Color(255, 106, 238, 162) : Color(255, 255, 112, 112), true, L"Consolas");
            draw_text(g, r.interface_name + " (" + std::string(pl::fidelity_name(r.fidelity)) + ")", 108, y + 7, 11.0f, Color(255, 234, 242, 252), true, L"Consolas");
            draw_text(g, r.detail, 310, y + 8, 9.8f, Color(255, 158, 180, 206));
            y += 38;
            if (y > body_y + body_h - 42) break;
        }

        float rx = 36 + lw;
        float rw = static_cast<float>(W) - rx - 20;
        fill_rounded_card(g, rx, body_y, rw, body_h * 0.52f, Color(255, 21, 28, 39), Color(255, 62, 130, 212));
        draw_text(g, "PROVIDER CONFORMANCE KIT", rx + 16, body_y + 14, 13, Color(255, 122, 196, 255), true);
        y = body_y + 44;
        for (const auto& cr : st.conformance_reports) {
            draw_text(g, cr.transport_kind + " (" + cr.provider_id + "): " + std::to_string(cr.passed_count) + " passed, " +
                         std::to_string(cr.failed_count) + " failed",
                      rx + 14, y, 9.8f, cr.all_passed() ? Color(255, 132, 236, 178) : Color(255, 255, 112, 112), false, L"Consolas");
            y += 24;
        }

        float py = body_y + body_h * 0.55f;
        float ph = body_h * 0.45f;
        fill_rounded_card(g, rx, py, rw, ph, Color(255, 21, 28, 39), Color(255, 160, 110, 230));
        draw_text(g, "PERFORMANCE (Simulated V1 — Not Physical Throughput)", rx + 16, py + 12, 12.5f, Color(255, 204, 162, 255), true);
        char stat_line[160];
        std::snprintf(stat_line, sizeof(stat_line), "Mean: %.1f us   P50: %.1f us   P95: %.1f us   P99: %.1f us",
                      st.bench_mean, st.bench_p50, st.bench_p95, st.bench_p99);
        draw_text(g, stat_line, rx + 16, py + 38, 11.5f, Color(255, 228, 234, 246), false, L"Consolas");

        /* Draw simple latency bars */
        float bx = rx + 16, by = py + ph - 20;
        double max_v = st.bench_p99 > 1.0 ? st.bench_p99 * 1.3 : 100.0;
        SolidBrush bar_br(Color(255, 96, 174, 255));
        for (size_t i = 0; i < st.bench_latencies_us.size() && i < 48; ++i) {
            float bh = static_cast<float>(std::min(1.0, st.bench_latencies_us[i] / max_v) * (ph - 85.0f));
            if (bh < 2.0f) bh = 2.0f;
            g.FillRectangle(&bar_br, bx + static_cast<float>(i) * 8.0f, by - bh, 6.0f, bh);
        }
    }

    /* Status bar */
    SolidBrush foot_bg(Color(255, 22, 29, 41));
    g.FillRectangle(&foot_bg, 0, H - 26, W, 26);
    std::string host_arch = (sizeof(void*) == 8) ? "Windows x64" : "Windows x86";
    draw_text(g, "Contract: PLK1 v0.1.1  |  Extension ABI: v1  |  Host: " + host_arch + "  |  Read-only startup snapshot viewer (click tabs 1-4)",
              16, static_cast<float>(H - 20), 11, Color(255, 136, 154, 178));
}

int get_png_encoder_clsid(CLSID* pClsid) {
    UINT num = 0, size = 0;
    GetImageEncodersSize(&num, &size);
    if (size == 0) return -1;
    std::vector<uint8_t> buf(size);
    auto* info = reinterpret_cast<ImageCodecInfo*>(buf.data());
    GetImageEncoders(num, size, info);
    for (UINT i = 0; i < num; ++i) {
        if (wcscmp(info[i].MimeType, L"image/png") == 0) {
            *pClsid = info[i].Clsid;
            return static_cast<int>(i);
        }
    }
    return -1;
}

bool save_window_png(HWND hwnd, const std::wstring& path) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return false;

    HDC hdc = GetDC(hwnd);
    HDC memdc = CreateCompatibleDC(hdc);
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP hbm = CreateDIBSection(memdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!memdc || !hbm) {
        if (hbm) DeleteObject(hbm);
        if (memdc) DeleteDC(memdc);
        if (hdc) ReleaseDC(hwnd, hdc);
        return false;
    }
    HGDIOBJ old = SelectObject(memdc, hbm);

    /* Render via authentic WM_PRINTCLIENT into a 32bpp DIB so headless CI runners capture full RGB */
    SendMessageW(hwnd, WM_PRINTCLIENT, reinterpret_cast<WPARAM>(memdc), PRF_CLIENT | PRF_CHILDREN);

    CLSID png_clsid{};
    bool ok = false;
    if (get_png_encoder_clsid(&png_clsid) >= 0) {
        Bitmap bmp(hbm, nullptr);
        if (bmp.GetLastStatus() == Ok) {
            ok = (bmp.Save(path.c_str(), &png_clsid, nullptr) == Ok);
        }
    }

    SelectObject(memdc, old);
    DeleteObject(hbm);
    DeleteDC(memdc);
    if (hdc) ReleaseDC(hwnd, hdc);
    return ok;
}

StudioState* g_state = nullptr;

LRESULT CALLBACK studio_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            Graphics g(hdc);
            if (g_state) render_studio(g, rc.right - rc.left, rc.bottom - rc.top, *g_state);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_PRINTCLIENT: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            Graphics g(hdc);
            if (g_state) render_studio(g, rc.right - rc.left, rc.bottom - rc.top, *g_state);
            return 0;
        }
        case WM_LBUTTONDOWN: {
            int x = LOWORD(lp), y = HIWORD(lp);
            if (g_state && y >= 68 && y <= 102 && x >= 20) {
                int idx = (x - 20) / 285;
                if (idx >= 0 && idx < 4) { g_state->active_tab = idx; InvalidateRect(hwnd, nullptr, FALSE); }
            } else if (g_state && g_state->active_tab == 1 && x >= 32 && x <= 338 && y >= 162) {
                int p = (y - 162) / 56;
                if (p >= 0 && p < static_cast<int>(g_state->providers.size())) {
                    g_state->selected_provider = p;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int main(int argc, char** argv) {
    std::string capture_dir;
    std::string plugin_path;
    for (int i = 1; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "--capture-screenshots" && i + 1 < argc) capture_dir = argv[++i];
        else if (a == "--plugin" && i + 1 < argc) plugin_path = argv[++i];
    }

    GdiplusStartupInput gsi;
    ULONG_PTR gdiplus_token = 0;
    GdiplusStartup(&gdiplus_token, &gsi, nullptr);

    StudioState st;
    st.redact_host_names = !capture_dir.empty();
    st.init(plugin_path);
    g_state = &st;

    WNDCLASSW wc{};
    wc.lpfnWndProc = studio_wndproc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"PeripheralLinkStudioWnd";
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"PeripheralLink Studio v0.4.0",
                                WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1200, 740,
                                nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) {
        GdiplusShutdown(gdiplus_token);
        return 1;
    }

    if (!capture_dir.empty()) {
        std::filesystem::create_directories(capture_dir);
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        UpdateWindow(hwnd);

        const char* names[4] = {
            "studio-01-device-explorer.png",
            "studio-02-schema-config.png",
            "studio-03-traffic-console-lab.png",
            "studio-04-verification-dashboard.png"
        };
        for (int t = 0; t < 4; ++t) {
            st.active_tab = t;
            if (t == 1 && !st.providers.empty()) {
                /* Highlight out-of-tree RFC2217 plugin schema if loaded, else serial */
                st.selected_provider = static_cast<int>(st.providers.size() - 1);
            }
            InvalidateRect(hwnd, nullptr, TRUE);
            UpdateWindow(hwnd);
            std::filesystem::path p = std::filesystem::path(capture_dir) / names[t];
            if (!save_window_png(hwnd, p.wstring())) {
                DestroyWindow(hwnd);
                GdiplusShutdown(gdiplus_token);
                return 2;
            }
        }
        DestroyWindow(hwnd);
        GdiplusShutdown(gdiplus_token);
        std::printf("Captured 4 live Studio screenshots to %s\n", capture_dir.c_str());
        return 0;
    }

    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    GdiplusShutdown(gdiplus_token);
    return 0;
}
#endif
