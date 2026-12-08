#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <numeric>
#include <string>
#include <vector>

#include "pl_contract/pl_contract_wire.h"
#include "pl/diagnostics.hpp"
#include "pl/json.hpp"
#include "pl/providers.hpp"
#include "pl/recorder.hpp"
#include "pl/registry.hpp"
#include "pl/simulator.hpp"
#include "pl/tcp_server.hpp"

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
#else
  #include <arpa/inet.h>
  #include <sys/socket.h>
  #include <unistd.h>
#endif

/*
 * PeripheralLink Reproducible Benchmark Suite.
 * Publishes raw sample statistics (min, max, mean, median, stddev, P95, P99)
 * with explicit fidelity labels (V1 simulated vs V2 OS loopback TCP vs raw OS socket baseline).
 * Explicitly states that simulated throughput does NOT measure physical hardware throughput.
 */

namespace {

struct BenchStats {
    std::string name;
    std::string fidelity_label;
    std::string unit;
    size_t samples{0};
    double min_v{0}, max_v{0}, mean_v{0}, median_v{0}, stddev_v{0}, p95_v{0}, p99_v{0};
    double throughput_ops_per_sec{0};

    pl::JsonValue to_json() const {
        pl::JsonValue j = pl::JsonValue::object();
        j["benchmark"] = name;
        j["fidelity_label"] = fidelity_label;
        j["unit"] = unit;
        j["samples"] = static_cast<int64_t>(samples);
        j["min"] = min_v;
        j["max"] = max_v;
        j["mean"] = mean_v;
        j["median"] = median_v;
        j["stddev"] = stddev_v;
        j["p95"] = p95_v;
        j["p99"] = p99_v;
        j["throughput_ops_per_sec"] = throughput_ops_per_sec;
        return j;
    }
};

BenchStats compute_stats(std::string name, std::string label, std::string unit, std::vector<double> vals, double total_sec) {
    BenchStats s;
    s.name = std::move(name);
    s.fidelity_label = std::move(label);
    s.unit = std::move(unit);
    s.samples = vals.size();
    if (vals.empty()) return s;
    std::sort(vals.begin(), vals.end());
    s.min_v = vals.front();
    s.max_v = vals.back();
    double sum = std::accumulate(vals.begin(), vals.end(), 0.0);
    s.mean_v = sum / static_cast<double>(vals.size());
    s.median_v = vals[vals.size() / 2];
    s.p95_v = vals[std::min(vals.size() - 1, (vals.size() * 95) / 100)];
    s.p99_v = vals[std::min(vals.size() - 1, (vals.size() * 99) / 100)];
    double sq = 0.0;
    for (double v : vals) { double d = v - s.mean_v; sq += d * d; }
    s.stddev_v = std::sqrt(sq / static_cast<double>(vals.size()));
    s.throughput_ops_per_sec = total_sec > 0.0 ? static_cast<double>(vals.size()) / total_sec : 0.0;
    return s;
}

double now_us(std::chrono::steady_clock::time_point t0) {
    return static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now() - t0).count()) / 1000.0;
}

} // namespace

int main(int argc, char** argv) {
    std::string out_json_path = (argc >= 2) ? argv[1] : "";
    pl::DiagnosticsBus diag(256);
    auto hub = pl::SimulationHub::create_default(15151);
    pl::ProviderRegistry reg(diag);
    (void)reg.register_provider(pl::make_serial_provider_descriptor(hub));
    (void)reg.register_provider(pl::make_ethernet_provider_descriptor(hub));
    (void)reg.register_provider(pl::make_usb_provider_descriptor(hub));

    std::vector<BenchStats> all;

    /* 1. V1 Simulated Serial Request/Response Latency (1000 samples) */
    {
        auto dev = *reg.create_from_uri("sim-serial:ref-lp1@115200,8N1,none");
        (void)dev->open(pl::Deadline::from_ms(1000));
        auto* st = dev->as_stream();
        const char* cmd = "@ID?\r\n";
        std::vector<std::byte> rx(128);
        std::vector<double> samples; samples.reserve(1000);
        auto t_all = std::chrono::steady_clock::now();
        for (int i = 0; i < 1000; ++i) {
            auto t0 = std::chrono::steady_clock::now();
            (void)st->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(cmd), 6), pl::Deadline::from_ms(200));
            (void)st->read(rx, pl::Deadline::from_ms(200));
            samples.push_back(now_us(t0));
        }
        double total_s = now_us(t_all) / 1e6;
        (void)dev->close();
        all.push_back(compute_stats("serial_v1_req_resp_latency", "V1_SIMULATED_NOT_PHYSICAL", "us", std::move(samples), total_s));
    }

    /* 2. V2 Real OS Loopback TCP via PeripheralLink SDK vs Direct Native OS Socket Baseline (300 samples each) */
    {
        pl::ReferenceTcpServer srv(hub->reference_printer);
        auto port = *srv.start(0, "127.0.0.1");

        /* 2a. PeripheralLink SDK native TCP client */
        {
            auto dev = *reg.create_from_uri("tcp:127.0.0.1:" + std::to_string(port));
            (void)dev->open(pl::Deadline::from_ms(1000));
            auto* st = dev->as_stream();
            const char* cmd = "@ID?\r\n";
            std::vector<std::byte> rx(128);
            std::vector<double> samples; samples.reserve(300);
            auto t_all = std::chrono::steady_clock::now();
            for (int i = 0; i < 300; ++i) {
                auto t0 = std::chrono::steady_clock::now();
                (void)st->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(cmd), 6), pl::Deadline::from_ms(500));
                (void)st->read(rx, pl::Deadline::from_ms(500));
                samples.push_back(now_us(t0));
            }
            double total_s = now_us(t_all) / 1e6;
            (void)dev->close();
            all.push_back(compute_stats("tcp_v2_sdk_loopback_latency", "V2_OS_LOOPBACK_NOT_PHYSICAL", "us", std::move(samples), total_s));
        }

        /* 2b. Direct Native OS Socket Baseline (equal conditions!) */
        {
#if defined(_WIN32)
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#else
            int s = socket(AF_INET, SOCK_STREAM, 0);
#endif
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(port);
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
                const char* cmd = "@ID?\r\n";
                char rx[128];
                std::vector<double> samples; samples.reserve(300);
                auto t_all = std::chrono::steady_clock::now();
                for (int i = 0; i < 300; ++i) {
                    auto t0 = std::chrono::steady_clock::now();
                    ::send(s, cmd, 6, 0);
                    ::recv(s, rx, sizeof(rx), 0);
                    samples.push_back(now_us(t0));
                }
                double total_s = now_us(t_all) / 1e6;
                all.push_back(compute_stats("tcp_v2_direct_os_socket_baseline", "V2_OS_LOOPBACK_BASELINE", "us", std::move(samples), total_s));
            }
#if defined(_WIN32)
            closesocket(s);
#else
            ::close(s);
#endif
        }
        srv.stop();
    }

    /* 3. Discrete-Event Simulator Throughput (100 batches x 500 = 50,000 events with real per-batch variance) */
    {
        pl::SimulationEngine eng(12345, pl::SimTimeMode::Virtual);
        uint64_t sink = 0;
        /* Warmup 2,000 events */
        for (int w = 0; w < 2000; ++w) eng.schedule_at(w * 10, 1, "warm", [&]() { ++sink; });
        eng.run_until_idle(3000);

        constexpr int kBatches = 100;
        constexpr int kPerBatch = 500;
        std::vector<double> per_ev_samples;
        per_ev_samples.reserve(kBatches);
        auto t_all = std::chrono::steady_clock::now();
        for (int b = 0; b < kBatches; ++b) {
            auto tb0 = std::chrono::steady_clock::now();
            int64_t base = static_cast<int64_t>(b + 1) * 100000;
            for (int i = 0; i < kPerBatch; ++i) {
                eng.schedule_at(base + i * 100, 1, "ev", [&]() { ++sink; });
            }
            eng.run_until_idle(kPerBatch + 64);
            per_ev_samples.push_back(now_us(tb0) / static_cast<double>(kPerBatch));
        }
        double total_s = now_us(t_all) / 1e6;
        auto st = compute_stats("sim_discrete_event_throughput", "V1_SIMULATED_VIRTUAL_CLOCK", "us_per_event", std::move(per_ev_samples), total_s);
        st.throughput_ops_per_sec = static_cast<double>(kBatches * kPerBatch) / total_s;
        all.push_back(std::move(st));
    }

    /* 4. Shared Contract PLK1 Frame Encode + CRC-32 + Validate Overhead (10,000 frames) */
    {
        PlContractHeader hdr;
        pl_contract_header_init(&hdr, PL_FAMILY_SERIAL, PL_SERIAL_OP_TX_DATA, 1, 1, 1);
        uint8_t payload[64] = {0x55};
        uint8_t wire[256];
        PlContractHeader dec;
        const uint8_t* p = nullptr;
        size_t w = 0, plen = 0;
        std::vector<double> samples; samples.reserve(10000);
        auto t_all = std::chrono::steady_clock::now();
        for (int i = 0; i < 10000; ++i) {
            auto t0 = std::chrono::steady_clock::now();
            (void)pl_contract_encode_frame(&hdr, payload, sizeof(payload), wire, sizeof(wire), &w);
            (void)pl_contract_validate_frame(wire, w, &dec, &p, &plen);
            samples.push_back(now_us(t0));
        }
        double total_s = now_us(t_all) / 1e6;
        all.push_back(compute_stats("contract_plk1_encode_validate_64b", "CONTRACT_ABI_OVERHEAD", "us", std::move(samples), total_s));
    }

    /* 5. Discovery & Virtual Connection Create/Open/Close Latency (200 samples) */
    {
        std::vector<double> samples; samples.reserve(200);
        auto t_all = std::chrono::steady_clock::now();
        for (int i = 0; i < 200; ++i) {
            auto t0 = std::chrono::steady_clock::now();
            auto d = *reg.create_from_uri("sim-usb:usbprint:ref-lp1");
            (void)d->open(pl::Deadline::from_ms(500));
            (void)d->close();
            samples.push_back(now_us(t0));
        }
        double total_s = now_us(t_all) / 1e6;
        all.push_back(compute_stats("virtual_device_create_open_close", "V1_SIMULATED_LIFECYCLE", "us", std::move(samples), total_s));
    }

    /* 6. Traffic Recorder Capture Overhead (5,000 redacted records) */
    {
        pl::TrafficRecorder rec(10000);
        uint8_t buf[64] = {'@','I','D','?','\r','\n'};
        std::vector<double> samples; samples.reserve(5000);
        auto t_all = std::chrono::steady_clock::now();
        for (int i = 0; i < 5000; ++i) {
            auto t0 = std::chrono::steady_clock::now();
            rec.record("bench", "dev1", "tcp", pl::RecordDirection::Tx, "send @ID?", std::span<const uint8_t>(buf, 64));
            samples.push_back(now_us(t0));
        }
        double total_s = now_us(t_all) / 1e6;
        all.push_back(compute_stats("recorder_capture_overhead_64b", "V1_CAPTURE_OVERHEAD", "us", std::move(samples), total_s));
    }

    pl::JsonValue report = pl::JsonValue::object();
    report["disclaimer"] = "Simulated and OS-loopback figures measure software SDK/protocol/IPC overhead only on the recorded host machine and do NOT represent physical hardware link throughput or latency.";
    std::string plat =
#if defined(_WIN32)
        (sizeof(void*) == 8 ? "Windows x64" : "Windows x86");
#elif defined(__linux__)
        (sizeof(void*) == 8 ? "Linux x86_64" : "Linux 32-bit");
#elif defined(__APPLE__)
        "macOS";
#else
        "POSIX";
#endif
#if defined(__clang__)
    plat += " (Clang)";
#elif defined(_MSC_VER)
    plat += " (MSVC)";
#elif defined(__GNUC__)
    plat += " (GCC)";
#endif
    report["platform"] = plat;
    pl::JsonValue arr = pl::JsonValue::array();
    for (const auto& s : all) arr.push_back(s.to_json());
    report["benchmarks"] = std::move(arr);

    std::string dumped = report.dump(2);
    if (!out_json_path.empty()) {
        std::ofstream f(out_json_path);
        f << dumped << "\n";
    }
    std::cout << dumped << "\n";
    return 0;
}
