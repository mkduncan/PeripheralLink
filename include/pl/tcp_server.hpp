#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "pl/error.hpp"
#include "pl/reference_printer.hpp"

namespace pl {

/*
 * Real OS loopback TCP server hosting a ReferenceLabelPrinter instance (V2 fidelity).
 * Accepts real OS TCP connections from PeripheralLink native TCP clients AND from
 * independent third-party clients (Python sockets, netcat, etc.).
 */
class ReferenceTcpServer {
public:
    explicit ReferenceTcpServer(std::shared_ptr<ReferenceLabelPrinter> printer);
    ~ReferenceTcpServer();

    ReferenceTcpServer(const ReferenceTcpServer&) = delete;
    ReferenceTcpServer& operator=(const ReferenceTcpServer&) = delete;

    /* Bind to 127.0.0.1:<port> (port=0 picks an ephemeral OS port) */
    Result<uint16_t> start(uint16_t port = 0, std::string bind_host = "127.0.0.1");
    void stop();
    [[nodiscard]] uint16_t bound_port() const noexcept { return bound_port_.load(); }
    [[nodiscard]] bool running() const noexcept { return running_.load(); }

private:
    void accept_loop();
    void handle_client(intptr_t client_sock);

    std::shared_ptr<ReferenceLabelPrinter> printer_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::atomic<int> active_clients_{0};
    std::atomic<intptr_t> listen_sock_{-1};
    std::thread accept_thread_;
    std::mutex clients_mu_;
    std::vector<intptr_t> client_socks_;
    std::vector<std::thread> client_threads_;
};

} // namespace pl
