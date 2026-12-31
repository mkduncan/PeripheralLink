#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  using UdpSock = SOCKET;
  static constexpr UdpSock kBadSock = INVALID_SOCKET;
  static void close_udp_sock(UdpSock s) { closesocket(s); }
  static constexpr const char* kOsName = "windows";
#else
  #include <arpa/inet.h>
  #include <netinet/in.h>
  #include <sys/select.h>
  #include <sys/socket.h>
  #include <unistd.h>
  using UdpSock = int;
  static constexpr UdpSock kBadSock = -1;
  static void close_udp_sock(UdpSock s) { close(s); }
  #if defined(__APPLE__)
    static constexpr const char* kOsName = "macos";
  #else
    static constexpr const char* kOsName = "linux";
  #endif
#endif

static bool init_sockets() {
#if defined(_WIN32)
    WSADATA wsa{};
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
#else
    return true;
#endif
}

int main() {
    if (!init_sockets()) {
        std::cerr << "FAIL: socket subsystem init failed\n";
        return 1;
    }

    UdpSock srv = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (srv == kBadSock) {
        std::cerr << "FAIL: unable to create loopback UDP responder socket\n";
        return 1;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(srv, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_udp_sock(srv);
        std::cerr << "FAIL: unable to bind loopback UDP responder socket\n";
        return 1;
    }
#if defined(_WIN32)
    int alen = sizeof(addr);
#else
    socklen_t alen = sizeof(addr);
#endif
    if (::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
        close_udp_sock(srv);
        std::cerr << "FAIL: getsockname failed\n";
        return 1;
    }
    const uint16_t port = ntohs(addr.sin_port);
    const std::string peer_str = "127.0.0.1:" + std::to_string(port);

    std::atomic<bool> stop{false};
    std::atomic<int> echoed{0};
    std::mutex cli_mu;
    sockaddr_in last_cli{};
    bool has_cli = false;
    std::thread responder([&]() {
        uint8_t buf[2048];
        while (!stop.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(srv, &rfds);
            timeval tv{0, 50000};
            int sr = ::select(static_cast<int>(srv + 1), &rfds, nullptr, nullptr, &tv);
            if (sr <= 0) continue;
            sockaddr_in cli{};
#if defined(_WIN32)
            int clen = sizeof(cli);
            int got = ::recvfrom(srv, reinterpret_cast<char*>(buf), static_cast<int>(sizeof(buf)), 0,
                                 reinterpret_cast<sockaddr*>(&cli), &clen);
            if (got > 0) {
                {
                    std::lock_guard<std::mutex> lk(cli_mu);
                    last_cli = cli;
                    has_cli = true;
                }
                (void)::sendto(srv, reinterpret_cast<const char*>(buf), got, 0,
                               reinterpret_cast<const sockaddr*>(&cli), clen);
                echoed.fetch_add(1);
            }
#else
            socklen_t clen = sizeof(cli);
            ssize_t got = ::recvfrom(srv, buf, sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&cli), &clen);
            if (got > 0) {
                {
                    std::lock_guard<std::mutex> lk(cli_mu);
                    last_cli = cli;
                    has_cli = true;
                }
                (void)::sendto(srv, buf, static_cast<size_t>(got), 0,
                               reinterpret_cast<const sockaddr*>(&cli), clen);
                echoed.fetch_add(1);
            }
#endif
        }
    });

    /* Third UDP socket simulating an unexpected/rogue sender. Kept open until
     * both SDK UDP devices close so Windows never sends ICMP Port Unreachable. */
    UdpSock rogue = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (rogue == kBadSock) {
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: unable to create rogue UDP socket\n";
        return 1;
    }
    sockaddr_in raddr{};
    raddr.sin_family = AF_INET;
    raddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    raddr.sin_port = 0;
    if (::bind(rogue, reinterpret_cast<const sockaddr*>(&raddr), sizeof(raddr)) != 0) {
        close_udp_sock(rogue);
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: unable to bind rogue UDP socket\n";
        return 1;
    }
#if defined(_WIN32)
    int rlen = sizeof(raddr);
#else
    socklen_t rlen = sizeof(raddr);
#endif
    if (::getsockname(rogue, reinterpret_cast<sockaddr*>(&raddr), &rlen) != 0) {
        close_udp_sock(rogue);
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: getsockname(rogue) failed\n";
        return 1;
    }
    const uint16_t rogue_port = ntohs(raddr.sin_port);
    const std::string rogue_peer = "127.0.0.1:" + std::to_string(rogue_port);
    if (rogue_port == port) {
        close_udp_sock(rogue);
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: rogue socket unexpectedly got responder port\n";
        return 1;
    }

    auto cleanup_all = [&]() {
        close_udp_sock(rogue);
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
    };

    pl::DiagnosticsBus diag(256);
    auto hub = pl::SimulationHub::create_default(42);
    pl::ProviderRegistry reg(diag);
    if (!reg.register_provider(pl::make_ethernet_provider_descriptor(hub))) {
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: failed to register ethernet provider\n";
        return 1;
    }

    const std::string uri = "udp:" + peer_str;
    auto dev = reg.create_from_uri(uri);
    if (!dev) {
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: create_from_uri(" << uri << "): " << dev.error().message << "\n";
        return 1;
    }
    auto op = (*dev)->open(pl::Deadline::from_ms(2000));
    if (!op) {
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: open(" << uri << "): " << op.error().message << "\n";
        return 1;
    }
    auto* dg = (*dev)->as_datagram();
    if (!dg) {
        (void)(*dev)->close();
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: UDP device missing IDatagram interface\n";
        return 1;
    }

    std::vector<std::vector<uint8_t>> payloads;
    payloads.push_back({'P', 'L', '-', 'U', 'D', 'P', '-', 'L', 'O', 'O', 'P', 'B', 'A', 'C', 'K'});
    std::vector<uint8_t> bin256(256);
    for (size_t i = 0; i < 256; ++i) bin256[i] = static_cast<uint8_t>(i);
    payloads.push_back(std::move(bin256));
    std::vector<uint8_t> large1024(1024);
    for (size_t i = 0; i < 1024; ++i) large1024[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);
    payloads.push_back(std::move(large1024));

    size_t total_bytes = 0;
    for (size_t i = 0; i < payloads.size(); ++i) {
        const auto& p = payloads[i];
        std::span<const std::byte> tx(reinterpret_cast<const std::byte*>(p.data()), p.size());
        const std::string target_peer = (i == 0) ? std::string{} : peer_str;
        auto sr = dg->send_to(tx, target_peer, pl::Deadline::from_ms(2000));
        if (!sr) {
            (void)(*dev)->close();
            cleanup_all();
            std::cerr << "FAIL: send_to failed (len=" << p.size() << "): " << sr.error().message << "\n";
            return 1;
        }
        std::vector<uint8_t> rxbuf(2048);
        std::span<std::byte> rx_span(reinterpret_cast<std::byte*>(rxbuf.data()), rxbuf.size());
        auto rr = dg->recv_from(rx_span, pl::Deadline::from_ms(2000));
        if (!rr) {
            (void)(*dev)->close();
            cleanup_all();
            std::cerr << "FAIL: recv_from failed (len=" << p.size() << "): " << rr.error().message << "\n";
            return 1;
        }
        if (rr->first != p.size() || std::memcmp(rxbuf.data(), p.data(), p.size()) != 0) {
            (void)(*dev)->close();
            cleanup_all();
            std::cerr << "FAIL: loopback byte mismatch (exp=" << p.size() << " got=" << rr->first << ")\n";
            return 1;
        }
        if (rr->second != peer_str) {
            (void)(*dev)->close();
            cleanup_all();
            std::cerr << "FAIL: expected peer " << peer_str << ", got " << rr->second << "\n";
            return 1;
        }
        total_bytes += rr->first;

        if (i == 0) {
            sockaddr_in target_cli{};
            bool got_cli = false;
            {
                std::lock_guard<std::mutex> lk(cli_mu);
                target_cli = last_cli;
                got_cli = has_cli;
            }
            if (!got_cli) {
                (void)(*dev)->close();
                cleanup_all();
                std::cerr << "FAIL: responder did not capture default client address\n";
                return 1;
            }
            const char drop_msg[] = "ROGUE-THIRD-PEER-DROP";
            const size_t drop_len = sizeof(drop_msg) - 1;
#if defined(_WIN32)
            int sent_r = ::sendto(rogue, drop_msg, static_cast<int>(drop_len), 0,
                                  reinterpret_cast<const sockaddr*>(&target_cli), sizeof(target_cli));
#else
            ssize_t sent_r = ::sendto(rogue, drop_msg, drop_len, 0,
                                      reinterpret_cast<const sockaddr*>(&target_cli), sizeof(target_cli));
#endif
            if (sent_r != static_cast<decltype(sent_r)>(drop_len)) {
                (void)(*dev)->close();
                cleanup_all();
                std::cerr << "FAIL: rogue sendto failed\n";
                return 1;
            }
            std::vector<uint8_t> drop_buf(256);
            auto dr = dg->recv_from(
                std::span<std::byte>(reinterpret_cast<std::byte*>(drop_buf.data()), drop_buf.size()),
                pl::Deadline::from_ms(250));
            if (dr) {
                (void)(*dev)->close();
                cleanup_all();
                std::cerr << "FAIL: default peer-filtered UDP accepted third-socket datagram len=" << dr->first
                          << " from=" << dr->second << "\n";
                return 1;
            }
            if (dr.error().code != pl::ErrorCode::Timeout) {
                (void)(*dev)->close();
                cleanup_all();
                std::cerr << "FAIL: expected Timeout waiting for dropped datagram, got code="
                          << static_cast<int>(dr.error().code) << " msg=" << dr.error().message << "\n";
                return 1;
            }
            auto bad_send = dg->send_to(
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(drop_msg), drop_len),
                rogue_peer, pl::Deadline::from_ms(500));
            if (bad_send || bad_send.error().code != pl::ErrorCode::InvalidArg) {
                (void)(*dev)->close();
                cleanup_all();
                std::cerr << "FAIL: expected InvalidArg sending to non-connected peer on default UDP\n";
                return 1;
            }
            const std::string& bmsg = bad_send.error().message;
            if (bmsg.find(rogue_peer) == std::string::npos ||
                bmsg.find(peer_str) == std::string::npos ||
                bmsg.find("accept_any_peer") == std::string::npos) {
                (void)(*dev)->close();
                cleanup_all();
                std::cerr << "FAIL: non-peer UDP refusal message missing address/peer/option: " << bmsg << "\n";
                return 1;
            }
            std::cout << "NATIVE_UDP_NON_PEER_REFUSAL_MSG_OK os=" << kOsName
                      << " msg=\"" << bmsg << "\"\n";
            std::cout << "NATIVE_UDP_PEER_FILTER_DEFAULT_DROP_OK os=" << kOsName
                      << " peer=" << peer_str << " rogue_port=" << rogue_port << "\n";
        }
    }

    (void)(*dev)->close();

    /* Explicit opt-in: ?accept_any_peer=1 allows datagrams from a third socket
     * and sending to arbitrary peers. */
    {
        std::lock_guard<std::mutex> lk(cli_mu);
        has_cli = false;
    }
    const std::string any_uri = "udp:" + peer_str + "?accept_any_peer=1";
    auto dev2 = reg.create_from_uri(any_uri);
    if (!dev2) {
        cleanup_all();
        std::cerr << "FAIL: create_from_uri(" << any_uri << "): " << dev2.error().message << "\n";
        return 1;
    }
    auto op2 = (*dev2)->open(pl::Deadline::from_ms(2000));
    if (!op2) {
        cleanup_all();
        std::cerr << "FAIL: open(" << any_uri << "): " << op2.error().message << "\n";
        return 1;
    }
    auto* dg2 = (*dev2)->as_datagram();
    if (!dg2) {
        (void)(*dev2)->close();
        cleanup_all();
        std::cerr << "FAIL: accept_any_peer device missing IDatagram interface\n";
        return 1;
    }
    const char probe_msg[] = "PROBE-ANY-PEER";
    const size_t probe_len = sizeof(probe_msg) - 1;
    auto ps = dg2->send_to(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(probe_msg), probe_len),
        "", pl::Deadline::from_ms(2000));
    std::vector<uint8_t> rx2(256);
    auto pr = dg2->recv_from(
        std::span<std::byte>(reinterpret_cast<std::byte*>(rx2.data()), rx2.size()),
        pl::Deadline::from_ms(2000));
    if (!ps || !pr || pr->first != probe_len || std::memcmp(rx2.data(), probe_msg, probe_len) != 0) {
        (void)(*dev2)->close();
        cleanup_all();
        std::cerr << "FAIL: accept_any_peer probe round trip failed\n";
        return 1;
    }
    sockaddr_in cli2{};
    bool got_cli2 = false;
    {
        std::lock_guard<std::mutex> lk(cli_mu);
        cli2 = last_cli;
        got_cli2 = has_cli;
    }
    if (!got_cli2) {
        (void)(*dev2)->close();
        cleanup_all();
        std::cerr << "FAIL: responder did not capture accept_any_peer client address\n";
        return 1;
    }
    const char deliv_msg[] = "ROGUE-THIRD-PEER-DELIVER";
    const size_t deliv_len = sizeof(deliv_msg) - 1;
#if defined(_WIN32)
    int sent_d = ::sendto(rogue, deliv_msg, static_cast<int>(deliv_len), 0,
                          reinterpret_cast<const sockaddr*>(&cli2), sizeof(cli2));
#else
    ssize_t sent_d = ::sendto(rogue, deliv_msg, deliv_len, 0,
                              reinterpret_cast<const sockaddr*>(&cli2), sizeof(cli2));
#endif
    if (sent_d != static_cast<decltype(sent_d)>(deliv_len)) {
        (void)(*dev2)->close();
        cleanup_all();
        std::cerr << "FAIL: rogue deliver sendto failed\n";
        return 1;
    }
    auto dr2 = dg2->recv_from(
        std::span<std::byte>(reinterpret_cast<std::byte*>(rx2.data()), rx2.size()),
        pl::Deadline::from_ms(2000));
    if (!dr2 || dr2->first != deliv_len || std::memcmp(rx2.data(), deliv_msg, deliv_len) != 0 || dr2->second != rogue_peer) {
        (void)(*dev2)->close();
        cleanup_all();
        std::cerr << "FAIL: accept_any_peer did not deliver third-socket datagram as expected\n";
        return 1;
    }
    const char to_rogue[] = "TO-ROGUE";
    const size_t to_rogue_len = sizeof(to_rogue) - 1;
    auto sr2 = dg2->send_to(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(to_rogue), to_rogue_len),
        rogue_peer, pl::Deadline::from_ms(2000));
    if (!sr2) {
        (void)(*dev2)->close();
        cleanup_all();
        std::cerr << "FAIL: accept_any_peer send_to rogue failed: " << sr2.error().message << "\n";
        return 1;
    }
    fd_set rrfds;
    FD_ZERO(&rrfds);
    FD_SET(rogue, &rrfds);
    timeval rtv{2, 0};
    int rsel = ::select(static_cast<int>(rogue + 1), &rrfds, nullptr, nullptr, &rtv);
    char rbuf[64]{};
    sockaddr_in from_cli{};
#if defined(_WIN32)
    int fclen = sizeof(from_cli);
    int rgot = (rsel > 0) ? ::recvfrom(rogue, rbuf, static_cast<int>(sizeof(rbuf)), 0,
                                       reinterpret_cast<sockaddr*>(&from_cli), &fclen) : -1;
#else
    socklen_t fclen = sizeof(from_cli);
    ssize_t rgot = (rsel > 0) ? ::recvfrom(rogue, rbuf, sizeof(rbuf), 0,
                                           reinterpret_cast<sockaddr*>(&from_cli), &fclen) : -1;
#endif
    (void)(*dev2)->close();
    if (rgot != static_cast<decltype(rgot)>(to_rogue_len) || std::memcmp(rbuf, to_rogue, to_rogue_len) != 0) {
        cleanup_all();
        std::cerr << "FAIL: rogue socket did not receive TO-ROGUE from accept_any_peer socket\n";
        return 1;
    }
    std::cout << "NATIVE_UDP_ACCEPT_ANY_PEER_DELIVER_OK os=" << kOsName
              << " peer=" << peer_str << " rogue_peer=" << rogue_peer << "\n";

    cleanup_all();

    if (echoed.load() < static_cast<int>(payloads.size() + 1)) {
        std::cerr << "FAIL: responder echoed " << echoed.load() << " packets, expected " << (payloads.size() + 1) << "\n";
        return 1;
    }
    std::cout << "NATIVE_UDP_LOOPBACK_ROUNDTRIP_OK os=" << kOsName
              << " packets=" << payloads.size()
              << " bytes=" << total_bytes
              << " peer=" << peer_str << "\n";

#if !defined(__linux__)
    const std::string bad_uri = "udp:" + peer_str + "?bind_interface=lo0";
    auto refused = reg.create_from_uri(bad_uri);
    if (refused) {
        std::cerr << "FAIL: expected bind_interface refusal on " << kOsName << " for " << bad_uri << "\n";
        return 1;
    }
    if (refused.error().code != pl::ErrorCode::Unsupported) {
        std::cerr << "FAIL: expected ErrorCode::Unsupported on " << kOsName
                  << ", got code=" << static_cast<int>(refused.error().code)
                  << " msg=" << refused.error().message << "\n";
        return 1;
    }
    if (refused.error().message.find("Linux") == std::string::npos &&
        refused.error().message.find("bind_interface") == std::string::npos) {
        std::cerr << "FAIL: refusal message lacks clear reason: " << refused.error().message << "\n";
        return 1;
    }
    std::cout << "NATIVE_UDP_BIND_INTERFACE_REFUSED_OK os=" << kOsName
              << " msg=\"" << refused.error().message << "\"\n";
#endif

    /* Optional local_port binding test (also used for deterministic UDP reception). */
    UdpSock probe_lp = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (probe_lp == kBadSock) {
        std::cerr << "FAIL: unable to allocate probe socket for local_port\n";
        return 1;
    }
    sockaddr_in lp_addr{};
    lp_addr.sin_family = AF_INET;
    lp_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lp_addr.sin_port = 0;
    if (::bind(probe_lp, reinterpret_cast<const sockaddr*>(&lp_addr), sizeof(lp_addr)) != 0) {
        close_udp_sock(probe_lp);
        std::cerr << "FAIL: unable to bind probe socket for local_port\n";
        return 1;
    }
#if defined(_WIN32)
    int lplen = sizeof(lp_addr);
#else
    socklen_t lplen = sizeof(lp_addr);
#endif
    if (::getsockname(probe_lp, reinterpret_cast<sockaddr*>(&lp_addr), &lplen) != 0) {
        close_udp_sock(probe_lp);
        std::cerr << "FAIL: getsockname(probe_lp) failed\n";
        return 1;
    }
    const uint16_t rx_port = ntohs(lp_addr.sin_port);
    close_udp_sock(probe_lp);

    const std::string rx_uri = "udp:127.0.0.1:" + std::to_string(port) +
                               "?local_bind=127.0.0.1&local_port=" + std::to_string(rx_port) +
                               "&accept_any_peer=1";
    const std::string tx_uri = "udp:127.0.0.1:" + std::to_string(rx_port) + "?local_bind=127.0.0.1";
    auto rx_dev = reg.create_from_uri(rx_uri);
    auto tx_dev = reg.create_from_uri(tx_uri);
    if (!rx_dev || !tx_dev ||
        !(*rx_dev)->open(pl::Deadline::from_ms(2000)) ||
        !(*tx_dev)->open(pl::Deadline::from_ms(2000))) {
        std::cerr << "FAIL: unable to open local_port UDP pair on rx_port=" << rx_port << "\n";
        return 1;
    }
    const char lp_msg[] = "LOCAL-PORT-OK";
    const size_t lp_len = sizeof(lp_msg) - 1;
    auto lp_sr = (*tx_dev)->as_datagram()->send_to(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(lp_msg), lp_len),
        "", pl::Deadline::from_ms(2000));
    std::vector<uint8_t> lp_buf(128);
    auto lp_rr = (*rx_dev)->as_datagram()->recv_from(
        std::span<std::byte>(reinterpret_cast<std::byte*>(lp_buf.data()), lp_buf.size()),
        pl::Deadline::from_ms(2000));
    if (!lp_sr || !lp_rr || lp_rr->first != lp_len || std::memcmp(lp_buf.data(), lp_msg, lp_len) != 0) {
        std::cerr << "FAIL: local_port UDP delivery failed on rx_port=" << rx_port << "\n";
        return 1;
    }

    /* While one thread waits for a datagram, another one sends, and closing the device ends the wait. */
    {
        auto* asks = (*tx_dev)->as_datagram();
        auto* answers = (*rx_dev)->as_datagram();
        const std::span<const std::byte> question(reinterpret_cast<const std::byte*>(lp_msg), lp_len);
        std::vector<std::byte> waits_for(128), heard(128);
        const auto ms_since = [](std::chrono::steady_clock::time_point t0) {
            return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        };
        decltype(lp_rr) answer = std::unexpected(pl::Error::make(pl::ErrorCode::Internal, "not received", "test", "test"));
        std::thread receiver([&]() { answer = asks->recv_from(waits_for, pl::Deadline::from_ms(5000)); });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto t0 = std::chrono::steady_clock::now();
        const auto sent = asks->send_to(question, "", pl::Deadline::from_ms(5000));
        const double send_ms = ms_since(t0);
        const auto got = answers->recv_from(heard, pl::Deadline::from_ms(5000));
        if (got) (void)answers->send_to(std::span<const std::byte>(heard).first(got->first), got->second, pl::Deadline::from_ms(5000));
        receiver.join();
        if (!sent || !got || !answer || answer->first != lp_len || std::memcmp(waits_for.data(), lp_msg, lp_len) != 0 || send_ms >= 1000) {
            std::cerr << "FAIL: sending while another thread receives: send_ms=" << send_ms << "\n";
            return 1;
        }
        std::thread waits([&]() { answer = asks->recv_from(waits_for, pl::Deadline::from_ms(5000)); });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        t0 = std::chrono::steady_clock::now();
        (void)(*tx_dev)->close();
        const double close_ms = ms_since(t0);
        waits.join();
        if (answer || answer.error().code != pl::ErrorCode::Cancelled || close_ms >= 1000) {
            std::cerr << "FAIL: closing a device in which a thread waits: close_ms=" << close_ms << "\n";
            return 1;
        }
        std::cout << "NATIVE_UDP_TWO_THREADS_OK os=" << kOsName << " send_ms=" << send_ms << " close_ms=" << close_ms << "\n";
    }
    (void)(*rx_dev)->close();
    if (reg.create_from_uri("udp:127.0.0.1:9100?local_port=0") ||
        reg.create_from_uri("udp:127.0.0.1:9100?local_port=70000")) {
        std::cerr << "FAIL: expected out-of-range local_port to be rejected\n";
        return 1;
    }
    std::cout << "NATIVE_UDP_LOCAL_PORT_OK os=" << kOsName << " rx_port=" << rx_port << "\n";

    return 0;
}
