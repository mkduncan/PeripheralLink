#include "pl/simulator.hpp"

#include <algorithm>
#include <sstream>
#include <thread>

namespace pl {
namespace {

uint64_t splitmix64(uint64_t& x) noexcept {
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

uint64_t rotl64(uint64_t x, int k) noexcept {
    return (x << k) | (x >> (64 - k));
}

bool wildcard_match(std::string_view pattern, std::string_view value) noexcept {
    return pattern.empty() || pattern == "*" || pattern == value;
}

} // namespace

DeterministicRng::DeterministicRng(uint64_t seed) {
    reseed(seed);
}

void DeterministicRng::reseed(uint64_t seed) {
    seed_ = seed;
    uint64_t x = seed;
    for (int i = 0; i < 4; ++i) s_[i] = splitmix64(x);
    draws_ = 0;
}

uint64_t DeterministicRng::next_u64() noexcept {
    const uint64_t result = rotl64(s_[1] * 5ULL, 7) * 9ULL;
    const uint64_t t = s_[1] << 17;
    s_[2] ^= s_[0];
    s_[3] ^= s_[1];
    s_[1] ^= s_[2];
    s_[0] ^= s_[3];
    s_[2] ^= t;
    s_[3] = rotl64(s_[3], 45);
    ++draws_;
    return result;
}

uint32_t DeterministicRng::next_u32_bound(uint32_t bound) noexcept {
    if (bound <= 1u) return 0u;
    return static_cast<uint32_t>(next_u64() % bound);
}

bool DeterministicRng::chance_ppm(uint32_t ppm) noexcept {
    if (ppm == 0u) return false;
    if (ppm >= 1000000u) return true;
    return next_u32_bound(1000000u) < ppm;
}

JsonValue DeterministicRng::snapshot() const {
    JsonValue j = JsonValue::object();
    j["seed"] = static_cast<int64_t>(seed_);
    j["draws"] = static_cast<int64_t>(draws_);
    JsonValue st = JsonValue::array();
    for (int i = 0; i < 4; ++i) st.push_back(std::to_string(s_[i]));
    j["state"] = std::move(st);
    return j;
}

void DeterministicRng::restore(const JsonValue& j) {
    if (!j.is_object()) return;
    if (auto* v = j.find("seed"); v && v->is_int()) seed_ = static_cast<uint64_t>(v->as_int());
    if (auto* v = j.find("draws"); v && v->is_int()) draws_ = static_cast<uint64_t>(v->as_int());
    if (auto* st = j.find("state"); st && st->is_array() && st->as_array().size() == 4) {
        for (size_t i = 0; i < 4; ++i) {
            if (st->as_array()[i].is_string()) {
                s_[i] = std::strtoull(st->as_array()[i].as_string().c_str(), nullptr, 10);
            }
        }
    }
}

JsonValue FaultRule::to_json() const {
    JsonValue j = JsonValue::object();
    j["rule_id"] = rule_id;
    j["target_device"] = target_device;
    j["target_transport"] = target_transport;
    j["kind"] = static_cast<int64_t>(kind);
    j["probability_ppm"] = static_cast<int64_t>(probability_ppm);
    j["delay_ms"] = static_cast<int64_t>(delay_ms);
    j["limit_bytes"] = static_cast<int64_t>(limit_bytes);
    j["max_activations"] = static_cast<int64_t>(max_activations);
    j["start_time_ns"] = start_time_ns;
    j["end_time_ns"] = end_time_ns;
    j["enabled"] = enabled;
    return j;
}

Result<FaultRule> FaultRule::from_json(const JsonValue& j) {
    if (!j.is_object()) return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "FaultRule must be object", "fault", "parse"));
    FaultRule r;
    if (auto* v = j.find("rule_id"); v && v->is_string()) r.rule_id = v->as_string();
    if (auto* v = j.find("target_device"); v && v->is_string()) r.target_device = v->as_string();
    else r.target_device = "*";
    if (auto* v = j.find("target_transport"); v && v->is_string()) r.target_transport = v->as_string();
    else r.target_transport = "*";
    if (auto* v = j.find("kind"); v && v->is_int()) r.kind = static_cast<FaultKind>(v->as_int());
    if (auto* v = j.find("probability_ppm"); v && v->is_int()) r.probability_ppm = static_cast<uint32_t>(std::clamp<int64_t>(v->as_int(), 0, 1000000));
    if (auto* v = j.find("delay_ms"); v && v->is_int()) r.delay_ms = static_cast<uint32_t>(std::max<int64_t>(0, v->as_int()));
    if (auto* v = j.find("limit_bytes"); v && v->is_int()) r.limit_bytes = static_cast<uint32_t>(std::max<int64_t>(0, v->as_int()));
    if (auto* v = j.find("max_activations"); v && v->is_int()) r.max_activations = static_cast<uint64_t>(std::max<int64_t>(0, v->as_int()));
    if (auto* v = j.find("start_time_ns"); v && v->is_int()) r.start_time_ns = v->as_int();
    if (auto* v = j.find("end_time_ns"); v && v->is_int()) r.end_time_ns = v->as_int();
    if (auto* v = j.find("enabled"); v && v->is_bool()) r.enabled = v->as_bool();
    return r;
}

JsonValue FaultActivation::to_json() const {
    JsonValue j = JsonValue::object();
    j["seq"] = static_cast<int64_t>(seq);
    j["sim_time_ns"] = sim_time_ns;
    j["rule_id"] = rule_id;
    j["kind"] = static_cast<int64_t>(kind);
    j["target_device"] = target_device;
    j["target_transport"] = target_transport;
    j["effect_detail"] = effect_detail;
    return j;
}

static bool fault_activation_from_json(const JsonValue& j, FaultActivation& out) {
    if (!j.is_object()) return false;
    if (auto* v = j.find("seq"); v && v->is_int()) out.seq = static_cast<uint64_t>(std::max<int64_t>(0, v->as_int()));
    if (auto* v = j.find("sim_time_ns"); v && v->is_int()) out.sim_time_ns = v->as_int();
    if (auto* v = j.find("rule_id"); v && v->is_string()) out.rule_id = v->as_string();
    if (auto* v = j.find("kind"); v && v->is_int()) out.kind = static_cast<FaultKind>(v->as_int());
    if (auto* v = j.find("target_device"); v && v->is_string()) out.target_device = v->as_string();
    if (auto* v = j.find("target_transport"); v && v->is_string()) out.target_transport = v->as_string();
    if (auto* v = j.find("effect_detail"); v && v->is_string()) out.effect_detail = v->as_string();
    return true;
}

FaultInjector::FaultInjector(uint64_t seed) : rng_(seed) {}

void FaultInjector::reseed(uint64_t seed) {
    std::lock_guard lk(mu_);
    rng_.reseed(seed);
}

void FaultInjector::add_rule(FaultRule rule) {
    std::lock_guard lk(mu_);
    if (rule.rule_id.empty()) rule.rule_id = "fault-" + std::to_string(rules_.size() + 1);
    rules_.push_back(std::move(rule));
}

bool FaultInjector::remove_rule(std::string_view rule_id) {
    std::lock_guard lk(mu_);
    auto n = std::erase_if(rules_, [&](const FaultRule& r) { return r.rule_id == rule_id; });
    return n > 0;
}

void FaultInjector::clear_rules() {
    std::lock_guard lk(mu_);
    rules_.clear();
    counts_.clear();
}

std::vector<FaultRule> FaultInjector::rules() const {
    std::lock_guard lk(mu_);
    return rules_;
}

bool FaultInjector::check_and_fire(FaultKind kind,
                                   std::string_view device_id,
                                   std::string_view transport,
                                   int64_t sim_time_ns,
                                   FaultRule* out_matched,
                                   std::string_view detail) {
    std::lock_guard lk(mu_);
    for (const auto& r : rules_) {
        if (!r.enabled || r.kind != kind) continue;
        if (!wildcard_match(r.target_device, device_id)) continue;
        if (!wildcard_match(r.target_transport, transport)) continue;
        if (r.start_time_ns > 0 && sim_time_ns < r.start_time_ns) continue;
        if (r.end_time_ns > 0 && sim_time_ns > r.end_time_ns) continue;
        if (r.max_activations > 0 && counts_[r.rule_id] >= r.max_activations) continue;

        if (rng_.chance_ppm(r.probability_ppm)) {
            counts_[r.rule_id]++;
            if (out_matched) *out_matched = r;
            if (log_.size() < 16384) {
                log_.push_back(FaultActivation{
                    next_seq_++, sim_time_ns, r.rule_id, kind,
                    std::string(device_id), std::string(transport), std::string(detail)
                });
            }
            return true;
        }
    }
    return false;
}

std::vector<FaultActivation> FaultInjector::activations() const {
    std::lock_guard lk(mu_);
    return log_;
}

void FaultInjector::clear_activations() {
    std::lock_guard lk(mu_);
    log_.clear();
}

JsonValue FaultInjector::snapshot() const {
    std::lock_guard lk(mu_);
    JsonValue j = JsonValue::object();
    j["rng"] = rng_.snapshot();
    JsonValue arr = JsonValue::array();
    for (const auto& r : rules_) arr.push_back(r.to_json());
    j["rules"] = std::move(arr);
    JsonValue counts_obj = JsonValue::object();
    for (const auto& [k, v] : counts_) counts_obj[k] = static_cast<int64_t>(v);
    j["counts"] = std::move(counts_obj);
    j["next_seq"] = static_cast<int64_t>(next_seq_);
    JsonValue acts = JsonValue::array();
    for (const auto& a : log_) acts.push_back(a.to_json());
    j["activations"] = std::move(acts);
    return j;
}

void FaultInjector::restore(const JsonValue& j) {
    std::lock_guard lk(mu_);
    if (!j.is_object()) return;
    if (auto* r = j.find("rng")) rng_.restore(*r);
    rules_.clear();
    counts_.clear();
    log_.clear();
    next_seq_ = 1;
    if (auto* arr = j.find("rules"); arr && arr->is_array()) {
        for (const auto& it : arr->as_array()) {
            if (auto parsed = FaultRule::from_json(it); parsed) rules_.push_back(std::move(*parsed));
        }
    }
    if (auto* counts_obj = j.find("counts"); counts_obj && counts_obj->is_object()) {
        for (const auto& [k, v] : counts_obj->as_object()) {
            if (v.is_int() && v.as_int() >= 0) counts_[k] = static_cast<uint64_t>(v.as_int());
        }
    }
    if (auto* ns = j.find("next_seq"); ns && ns->is_int() && ns->as_int() >= 1) {
        next_seq_ = static_cast<uint64_t>(ns->as_int());
    }
    if (auto* acts = j.find("activations"); acts && acts->is_array()) {
        for (const auto& it : acts->as_array()) {
            FaultActivation a;
            if (fault_activation_from_json(it, a) && log_.size() < 16384) {
                log_.push_back(std::move(a));
            }
        }
    }
}

SimulationEngine::SimulationEngine(uint64_t seed, SimTimeMode mode)
    : mode_(mode), rng_(seed), faults_(seed ^ 0xA5A5A5A5ULL) {}

void SimulationEngine::set_time_mode(SimTimeMode mode, double acceleration) {
    std::lock_guard lk(mu_);
    mode_ = mode;
    acceleration_ = acceleration > 0.0 ? acceleration : 1.0;
}

size_t SimulationEngine::pending_events() const {
    std::lock_guard lk(mu_);
    return pq_.size();
}

uint64_t SimulationEngine::schedule_at(int64_t timestamp_ns, uint32_t priority, std::string tag, std::function<void()> fn) {
    std::lock_guard lk(mu_);
    int64_t cur = now_ns_.load();
    if (timestamp_ns < cur) timestamp_ns = cur;
    uint64_t id = next_id_.fetch_add(1);
    pq_.push(SimEvent{timestamp_ns, priority, id, std::move(tag), std::move(fn)});
    return id;
}

uint64_t SimulationEngine::schedule_after(int64_t delay_ns, uint32_t priority, std::string tag, std::function<void()> fn) {
    if (delay_ns < 0) delay_ns = 0;
    return schedule_at(now_ns_.load() + delay_ns, priority, std::move(tag), std::move(fn));
}

size_t SimulationEngine::advance_by_ns(int64_t delta_ns) {
    if (delta_ns < 0) delta_ns = 0;
    int64_t target = now_ns_.load() + delta_ns;
    size_t count = 0;
    while (true) {
        SimEvent ev;
        {
            std::lock_guard lk(mu_);
            if (pq_.empty() || pq_.top().timestamp_ns > target) {
                now_ns_.store(target);
                break;
            }
            ev = pq_.top();
            pq_.pop();
        }
        int64_t prev = now_ns_.exchange(ev.timestamp_ns);
        SimTimeMode cur_mode;
        double cur_accel;
        {
            std::lock_guard lk(mu_);
            cur_mode = mode_;
            cur_accel = acceleration_;
        }
        if (cur_mode == SimTimeMode::Real && ev.timestamp_ns > prev) {
            std::this_thread::sleep_for(std::chrono::nanoseconds(ev.timestamp_ns - prev));
        } else if (cur_mode == SimTimeMode::Accelerated && ev.timestamp_ns > prev && cur_accel > 0.0) {
            auto scaled = static_cast<int64_t>(static_cast<double>(ev.timestamp_ns - prev) / cur_accel);
            if (scaled > 0) std::this_thread::sleep_for(std::chrono::nanoseconds(scaled));
        }
        if (ev.callback) ev.callback();
        executed_.fetch_add(1);
        ++count;
    }
    return count;
}

size_t SimulationEngine::run_until_idle(size_t max_events) {
    size_t count = 0;
    while (count < max_events) {
        SimEvent ev;
        {
            std::lock_guard lk(mu_);
            if (pq_.empty()) break;
            ev = pq_.top();
            pq_.pop();
        }
        now_ns_.store(ev.timestamp_ns);
        if (ev.callback) ev.callback();
        executed_.fetch_add(1);
        ++count;
    }
    return count;
}

void SimulationEngine::reset(uint64_t new_seed) {
    std::lock_guard lk(mu_);
    while (!pq_.empty()) pq_.pop();
    now_ns_.store(0);
    next_id_.store(1);
    executed_.store(0);
    rng_.reseed(new_seed);
    faults_.reseed(new_seed ^ 0xA5A5A5A5ULL);
    faults_.clear_activations();
}

Result<std::string> SimulationEngine::eval_sandbox_script(std::string_view script,
                                                          const std::map<std::string, std::string>& env,
                                                          size_t max_steps) const {
    /*
     * Constrained, deterministic device-definition script evaluator.
     * Filesystem, subprocess, and network primitives do NOT exist in this runtime; any attempt
     * to invoke forbidden tokens fails immediately with ErrorCode::Security.
     */
    static const char* kForbidden[] = {"os.", "io.", "system(", "popen(", "exec(", "socket(", "http://", "file://", "require("};
    for (const char* bad : kForbidden) {
        if (script.find(bad) != std::string_view::npos) {
            return std::unexpected(Error::make(ErrorCode::Security,
                std::string("Sandbox blocked forbidden capability in device script: ") + bad, "sim", "script"));
        }
    }

    constexpr size_t kMaxScriptMemoryBytes = 256u * 1024u;
    if (script.size() > kMaxScriptMemoryBytes) {
        return std::unexpected(Error::make(ErrorCode::ResourceLimit, "Sandbox script source exceeds 256 KiB memory cap", "sim", "script"));
    }

    std::istringstream iss{std::string(script)};
    std::string line;
    size_t steps = 0;
    std::map<std::string, std::string> locals = env;
    size_t total_var_bytes = 0;
    for (const auto& [k, v] : locals) {
        total_var_bytes += k.size() + v.size();
        if (total_var_bytes > kMaxScriptMemoryBytes) {
            return std::unexpected(Error::make(ErrorCode::ResourceLimit, "Sandbox script initial environment exceeds 256 KiB memory cap", "sim", "script"));
        }
    }
    std::string result;

    while (std::getline(iss, line)) {
        if (++steps > max_steps) {
            return std::unexpected(Error::make(ErrorCode::ResourceLimit, "Sandbox script exceeded max_steps fuel cap", "sim", "script"));
        }
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        size_t start = line.find_first_not_of(" \t");
        if (start == std::string::npos || line[start] == '#') continue;
        line = line.substr(start);

        auto expand = [&](std::string_view text) -> Result<std::string> {
            std::string out;
            for (size_t i = 0; i < text.size(); ++i) {
                if (text[i] == '$' && i + 1 < text.size() && text[i + 1] == '{') {
                    auto end = text.find('}', i + 2);
                    if (end != std::string_view::npos) {
                        std::string k(text.substr(i + 2, end - (i + 2)));
                        if (auto it = locals.find(k); it != locals.end()) {
                            if (it->second.size() > kMaxScriptMemoryBytes || out.size() + it->second.size() > kMaxScriptMemoryBytes) {
                                return std::unexpected(Error::make(ErrorCode::ResourceLimit,
                                    "Sandbox script expansion exceeded 256 KiB memory cap", "sim", "script"));
                            }
                            out += it->second;
                        }
                        i = end;
                        continue;
                    }
                }
                if (out.size() + 1 > kMaxScriptMemoryBytes) {
                    return std::unexpected(Error::make(ErrorCode::ResourceLimit,
                        "Sandbox script expansion exceeded 256 KiB memory cap", "sim", "script"));
                }
                out.push_back(text[i]);
            }
            return out;
        };

        if (line.starts_with("set ")) {
            auto eq = line.find('=', 4);
            if (eq != std::string::npos) {
                std::string key = line.substr(4, eq - 4);
                auto val = expand(line.substr(eq + 1));
                if (!val) return std::unexpected(val.error());
                size_t old_bytes = 0;
                if (auto it = locals.find(key); it != locals.end()) {
                    old_bytes = it->first.size() + it->second.size();
                }
                size_t new_bytes = key.size() + val->size();
                if (new_bytes > kMaxScriptMemoryBytes ||
                    (total_var_bytes - old_bytes) + new_bytes > kMaxScriptMemoryBytes) {
                    return std::unexpected(Error::make(ErrorCode::ResourceLimit,
                        "Sandbox script variable store exceeded 256 KiB memory cap", "sim", "script"));
                }
                total_var_bytes = (total_var_bytes - old_bytes) + new_bytes;
                locals[std::move(key)] = std::move(*val);
            }
        } else if (line.starts_with("if ")) {
            /* syntax: if <var>==<val> return <expr> */
            auto eq = line.find("==");
            auto ret = line.find(" return ");
            if (eq != std::string::npos && ret != std::string::npos && eq < ret) {
                std::string k = line.substr(3, eq - 3);
                auto expected = expand(line.substr(eq + 2, ret - (eq + 2)));
                if (!expected) return std::unexpected(expected.error());
                auto it = locals.find(k);
                if (it != locals.end() && it->second == *expected) {
                    return expand(line.substr(ret + 8));
                }
            }
        } else if (line.starts_with("return ")) {
            return expand(line.substr(7));
        }
    }
    return result;
}

JsonValue SimulationEngine::snapshot() const {
    std::lock_guard lk(mu_);
    JsonValue j = JsonValue::object();
    j["now_ns"] = now_ns_.load();
    j["next_id"] = static_cast<int64_t>(next_id_.load());
    j["executed"] = static_cast<int64_t>(executed_.load());
    j["rng"] = rng_.snapshot();
    j["faults"] = faults_.snapshot();
    return j;
}

VoidResult SimulationEngine::restore(const JsonValue& snap) {
    if (!snap.is_object()) return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "Invalid snapshot JSON", "sim", "restore"));
    std::lock_guard lk(mu_);
    if (auto* v = snap.find("now_ns"); v && v->is_int()) now_ns_.store(v->as_int());
    if (auto* v = snap.find("next_id"); v && v->is_int()) next_id_.store(static_cast<uint64_t>(v->as_int()));
    if (auto* v = snap.find("executed"); v && v->is_int()) executed_.store(static_cast<uint64_t>(v->as_int()));
    if (auto* v = snap.find("rng")) rng_.restore(*v);
    if (auto* v = snap.find("faults")) faults_.restore(*v);
    return {};
}

} // namespace pl
