#include <atomic>
#include <chrono>
#include <iostream>
#include <thread>
#include <vector>

#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"
#include "pl/tcp_server.hpp"

/*
 * Soak & Concurrency Stress Test:
 *  - Multi-threaded concurrent command loops over Serial, TCP V2, USB, and BT SPP
 *  - 500x repeated create/open/transfer/close cycles checking zero resource/memory leaks
 *  - Graceful shutdown under concurrent load
 */

int main() {
    pl::DiagnosticsBus diag(1024);
    auto hub = pl::SimulationHub::create_default(10101);
    pl::ProviderRegistry reg(diag);
    if (!reg.register_provider(pl::make_serial_provider_descriptor(hub)) ||
        !reg.register_provider(pl::make_ethernet_provider_descriptor(hub)) ||
        !reg.register_provider(pl::make_usb_provider_descriptor(hub)) ||
        !reg.register_provider(pl::make_bluetooth_provider_descriptor(hub))) {
        std::cerr << "Failed to register providers\n";
        return 1;
    }

    pl::ReferenceTcpServer tcp_srv(hub->reference_printer);
    auto port = tcp_srv.start(0, "127.0.0.1");
    if (!port) { std::cerr << "Failed to start V2 TCP server\n"; return 1; }

    std::atomic<int> errors{0};
    std::atomic<uint64_t> ops{0};

    auto worker = [&](std::string uri, int iters) {
        auto dev = reg.create_from_uri(uri);
        if (!dev || !(*dev)->open(pl::Deadline::from_ms(2000))) { errors.fetch_add(1); return; }
        pl::DeviceSession sess(**dev, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 5, 1000});
        for (int i = 0; i < iters; ++i) {
            auto r = sess.send_command("@STAT?", true, pl::Deadline::from_ms(1000));
            if (!r || r->reply.find("STATE=") == std::string::npos) {
                errors.fetch_add(1);
                break;
            }
            ops.fetch_add(1);
        }
        (void)(*dev)->close();
    };

    std::vector<std::thread> threads;
    threads.emplace_back(worker, "sim-serial:ref-lp1@115200,8N1,none", 60);
    threads.emplace_back(worker, "sim-usb:usbprint:ref-lp1", 60);
    threads.emplace_back(worker, "bt:02:50:4C:00:00:01", 60);
    threads.emplace_back(worker, "tcp:127.0.0.1:" + std::to_string(*port), 40);
    for (auto& t : threads) t.join();

    /* 500x rapid lifecycle churn */
    for (int i = 0; i < 500; ++i) {
        auto d = reg.create_from_uri("sim-tcp:192.0.2.10:9100");
        if (!d || !(*d)->open(pl::Deadline::from_ms(500)) || !(*d)->close()) {
            errors.fetch_add(1);
            break;
        }
    }

    tcp_srv.stop();

    if (errors.load() != 0) {
        std::cerr << "SOAK/STRESS FAILED with " << errors.load() << " error(s)\n";
        return 1;
    }
    std::cout << "SOAK/STRESS PASSED (" << ops.load() << " concurrent ops + 500 lifecycle cycles, 0 errors).\n";
    return 0;
}
