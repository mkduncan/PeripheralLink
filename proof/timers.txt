// How late a wait of 600 ms ends on this machine, for each way to wait.
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/task_policy.h>
#include <poll.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <sys/event.h>
#include <unistd.h>
using Clock = std::chrono::steady_clock;
using ms = std::chrono::milliseconds;

static void slices(Clock::time_point until, int slice) {
    while (Clock::now() < until) {
        const auto left = std::chrono::ceil<ms>(until - Clock::now()).count();
        std::this_thread::sleep_for(ms(std::clamp<long long>(left, 0, slice)));
    }
}
static void critical(Clock::time_point until) {
    const int kq = ::kqueue();
    struct kevent64_s change;
    EV_SET64(&change, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_USECONDS | NOTE_CRITICAL,
             std::chrono::ceil<std::chrono::microseconds>(until - Clock::now()).count(), 0, 0, 0);
    struct kevent64_s out;
    (void)::kevent64(kq, &change, 1, &out, 1, 0, nullptr);
    ::close(kq);
}
static void run(const char* name, const std::function<void(Clock::time_point)>& wait, const std::function<void()>& first = [] {}) {
    std::vector<double> late;
    std::mutex mu;
    std::vector<std::thread> threads;
    for (int t = 0; t < 10; ++t) {
        threads.emplace_back([&, t] {
            first();
            std::this_thread::sleep_for(ms(37 * t));
            for (int i = 0; i < 6; ++i) {
                const auto until = Clock::now() + ms(600);
                wait(until);
                const double l = std::chrono::duration<double, std::milli>(Clock::now() - until).count();
                std::lock_guard lk(mu);
                late.push_back(l);
            }
        });
    }
    for (auto& t : threads) t.join();
    std::sort(late.begin(), late.end());
    std::printf("TIMER %-34s n=%zu median_late_ms=%.1f p90=%.1f longest=%.1f\n", name, late.size(), late[late.size() / 2], late[late.size() * 9 / 10], late.back());
    std::fflush(stdout);
}
static void policy(task_policy_flavor_t flavor, const char* name) {
    struct task_qos_policy qos;
    qos.task_latency_qos_tier = LATENCY_QOS_TIER_0;
    qos.task_throughput_qos_tier = THROUGHPUT_QOS_TIER_0;
    const kern_return_t r = ::task_policy_set(mach_task_self(), flavor, reinterpret_cast<task_policy_t>(&qos), TASK_QOS_POLICY_COUNT);
    std::printf("POLICY %s = %d\n", name, r);
}
int main(int argc, char** argv) {
    const std::string only = argc > 1 ? argv[1] : "";
    const auto in_slices = [](Clock::time_point until) { slices(until, 100); };
    if (only == "base") policy(TASK_BASE_QOS_POLICY, "base");
    if (only == "override") policy(TASK_OVERRIDE_QOS_POLICY, "override");
    std::printf("qos_class=%u\n", static_cast<unsigned>(qos_class_self()));
    run("sleep", [](Clock::time_point until) { std::this_thread::sleep_until(until); });
    run("slices of 100 ms", in_slices);
    run("poll", [](Clock::time_point until) { (void)::poll(nullptr, 0, static_cast<int>(std::chrono::ceil<ms>(until - Clock::now()).count())); });
    if (!only.empty()) return 0;
    run("kqueue NOTE_CRITICAL", critical);
    run("slices, thread user-interactive", in_slices, [] { (void)::pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0); });
    run("condition variable", [](Clock::time_point until) { std::mutex m; std::condition_variable c; std::unique_lock lk(m); while (Clock::now() < until) (void)c.wait_until(lk, until); });
    return 0;
}
