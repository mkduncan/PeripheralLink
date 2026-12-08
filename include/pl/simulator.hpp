#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <queue>
#include <string>
#include <string_view>
#include <vector>

#include "pl/error.hpp"
#include "pl/json.hpp"

namespace pl {

/*
 * First-party deterministic discrete-event simulation engine & fault injector
 * (Deterministic discrete-event simulation & fault injection).
 *
 * Determinism guarantees:
 *  - Events ordered strictly by (timestamp_ns, priority, stable_event_id)
 *  - Independent of OS thread scheduling in Virtual time mode
 *  - Deterministic SplitMix64 + Xoshiro256** seeded PRNG
 *  - Snapshot & restore serialization for reproducible replay
 */

enum class SimTimeMode : uint8_t {
    Virtual     = 0,
    Real        = 1,
    Accelerated = 2
};

class DeterministicRng {
public:
    explicit DeterministicRng(uint64_t seed = 0x504C4B312026ULL);
    void reseed(uint64_t seed);
    [[nodiscard]] uint64_t next_u64() noexcept;
    [[nodiscard]] uint32_t next_u32_bound(uint32_t bound) noexcept;
    [[nodiscard]] bool chance_ppm(uint32_t ppm) noexcept; /* 0..1,000,000 */
    [[nodiscard]] uint64_t seed() const noexcept { return seed_; }
    [[nodiscard]] JsonValue snapshot() const;
    void restore(const JsonValue& j);

private:
    uint64_t seed_{0};
    uint64_t s_[4]{0, 0, 0, 0};
    uint64_t draws_{0};
};

enum class FaultCategory : uint8_t {
    Lifecycle,
    Transfer,
    SerialParallel,
    Network,
    BluetoothWifi,
    System
};

enum class FaultKind : uint32_t {
    None                      = 0,
    /* Lifecycle */
    DeviceAbsent              = 100,
    SurpriseRemoval           = 101,
    PostEnumSilence           = 102,
    PortHeldByOtherProcess    = 103,
    PermissionDenied          = 104,
    DriverUnavailable         = 105,
    ReenumNewIdentity         = 106,
    /* Transfer */
    PartialRead               = 200,
    PartialWrite              = 201,
    Timeout                   = 202,
    DelayedCompletion         = 203,
    UsbStall                  = 204,
    ByteCorruption            = 205,
    TruncatedReply            = 206,
    AcceptNeverReply          = 207,
    MalformedFrame            = 208,
    /* Serial & Parallel */
    WrongLineSettings         = 300,
    FloatingCtsDeadlock       = 301,
    FramingError              = 302,
    ParityError               = 303,
    ParallelStuckBusy         = 304,
    /* Network */
    PacketLoss                = 400, /* Beneath TCP -> retransmit delay, NEVER missing app bytes */
    PacketDuplicate           = 401,
    PacketReorder             = 402,
    ConnectionRefused         = 403,
    SingleConnectionBusy      = 404,
    AddressChanged            = 405,
    /* Bluetooth & Wi-Fi */
    PairingRejected           = 500,
    StaleBond                 = 501,
    SignalVariation           = 502,
    WifiAssocFailed           = 503,
    ProvisioningTimeout       = 504,
    /* System */
    ResourceExhaustion        = 600,
    SimulatorCrash            = 601,
    ServiceRestart            = 602
};

struct FaultRule {
    std::string rule_id;
    std::string target_device;     /* "*" or logical device ID */
    std::string target_transport;  /* "*" or "serial"/"tcp"/"usb"/etc. */
    FaultKind kind{FaultKind::None};
    uint32_t probability_ppm{1000000}; /* 1000000 = deterministic always-fire */
    uint32_t delay_ms{0};
    uint32_t limit_bytes{0};
    uint64_t max_activations{0};   /* 0 = unlimited */
    int64_t start_time_ns{0};
    int64_t end_time_ns{0};        /* 0 = forever */
    bool enabled{true};

    [[nodiscard]] JsonValue to_json() const;
    static Result<FaultRule> from_json(const JsonValue& j);
};

struct FaultActivation {
    uint64_t seq{0};
    int64_t sim_time_ns{0};
    std::string rule_id;
    FaultKind kind{FaultKind::None};
    std::string target_device;
    std::string target_transport;
    std::string effect_detail;

    [[nodiscard]] JsonValue to_json() const;
};

class FaultInjector {
public:
    explicit FaultInjector(uint64_t seed = 0xFA017001ULL);

    void reseed(uint64_t seed);
    void add_rule(FaultRule rule);
    bool remove_rule(std::string_view rule_id);
    void clear_rules();
    [[nodiscard]] std::vector<FaultRule> rules() const;

    /* Evaluate whether a specific fault fires at sim_time_ns; records activation if fired */
    bool check_and_fire(FaultKind kind,
                        std::string_view device_id,
                        std::string_view transport,
                        int64_t sim_time_ns,
                        FaultRule* out_matched = nullptr,
                        std::string_view detail = {});

    [[nodiscard]] std::vector<FaultActivation> activations() const;
    void clear_activations();

    [[nodiscard]] JsonValue snapshot() const;
    void restore(const JsonValue& j);

private:
    mutable std::mutex mu_;
    DeterministicRng rng_;
    std::vector<FaultRule> rules_;
    std::map<std::string, uint64_t> counts_;
    std::vector<FaultActivation> log_;
    uint64_t next_seq_{1};
};

struct SimEvent {
    int64_t timestamp_ns{0};
    uint32_t priority{100};
    uint64_t stable_id{0};
    std::string tag;
    std::function<void()> callback;

    bool operator>(const SimEvent& other) const noexcept {
        if (timestamp_ns != other.timestamp_ns) return timestamp_ns > other.timestamp_ns;
        if (priority != other.priority) return priority > other.priority;
        return stable_id > other.stable_id;
    }
};

class SimulationEngine {
public:
    explicit SimulationEngine(uint64_t seed = 0x504C4B31ULL, SimTimeMode mode = SimTimeMode::Virtual);

    void set_time_mode(SimTimeMode mode, double acceleration = 1.0);
    [[nodiscard]] SimTimeMode time_mode() const noexcept { return mode_; }
    [[nodiscard]] int64_t now_ns() const noexcept { return now_ns_.load(); }
    [[nodiscard]] uint64_t events_executed() const noexcept { return executed_.load(); }
    [[nodiscard]] size_t pending_events() const;

    uint64_t schedule_at(int64_t timestamp_ns, uint32_t priority, std::string tag, std::function<void()> fn);
    uint64_t schedule_after(int64_t delay_ns, uint32_t priority, std::string tag, std::function<void()> fn);

    /* Advance deterministic virtual clock by delta_ns and execute all due events in strict order */
    size_t advance_by_ns(int64_t delta_ns);
    size_t advance_by_ms(int64_t delta_ms) { return advance_by_ns(delta_ms * 1000000LL); }
    size_t run_until_idle(size_t max_events = 100000);

    void reset(uint64_t new_seed);

    DeterministicRng& rng() noexcept { return rng_; }
    FaultInjector& faults() noexcept { return faults_; }
    const FaultInjector& faults() const noexcept { return faults_; }

    /* Constrained deterministic script evaluator (zero FS/net/exec, fuel-capped) */
    Result<std::string> eval_sandbox_script(std::string_view script,
                                            const std::map<std::string, std::string>& env,
                                            size_t max_steps = 256) const;

    [[nodiscard]] JsonValue snapshot() const;
    VoidResult restore(const JsonValue& snap);

private:
    mutable std::mutex mu_;
    SimTimeMode mode_{SimTimeMode::Virtual};
    double acceleration_{1.0};
    std::atomic<int64_t> now_ns_{0};
    std::atomic<uint64_t> next_id_{1};
    std::atomic<uint64_t> executed_{0};
    DeterministicRng rng_;
    FaultInjector faults_;
    std::priority_queue<SimEvent, std::vector<SimEvent>, std::greater<SimEvent>> pq_;
};

} // namespace pl
