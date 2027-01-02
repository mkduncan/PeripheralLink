# Lifecycle, State Machines & Concurrency Specification

**Document ID:** `PL-SPEC-CONC-001`  
**Version:** `1.0.0`  
**Status:** Normative  
**Traces To:** `REQ-ARCH-008`, `REQ-POL-001`, `REQ-POL-002`, `REQ-SES-003..005`, `REQ-SEC-001`

---

## 1. Explicit Connection State Machine

Every `IDevice` / managed connection implements one canonical, atomic, observable state machine with **8 explicit states**:

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> Connecting: connect()
    Connecting --> Probing: open_ok (probeable)
    Connecting --> ConnectedUnverified: open_ok (write_only or probe_disabled)
    Connecting --> Disconnected: connect_failed / cancelled
    Connecting --> Faulted: unrecoverable_device_error

    Probing --> Connected: probe_matched
    Probing --> ConnectedUnverified: send_only_fallback
    Probing --> Connecting: next_sweep_candidate
    Probing --> Disconnected: policy_exhausted / cancelled
    Probing --> Faulted: fatal_transport_error

    Connected --> Reconnecting: io_disconnect / liveness_lost / expected_reboot
    Connected --> Closing: close()
    Connected --> Faulted: surprise_removal / unrecoverable_fault

    ConnectedUnverified --> Reconnecting: io_disconnect
    ConnectedUnverified --> Closing: close()
    ConnectedUnverified --> Faulted: surprise_removal / unrecoverable_fault

    Reconnecting --> Connecting: backoff_elapsed (attempt <= max)
    Reconnecting --> Closing: close()
    Reconnecting --> Faulted: retries_exhausted / surprise_removal_permanent

    Faulted --> Closing: close()
    Faulted --> Connecting: explicit_reconnect()

    Closing --> Disconnected: all_in_flight_completed & handle_closed
```

### 1.1 Normative State Transition Table

| Current State | Trigger / Event | Guard | Next State | Side Effects & Emitted `DeviceEventKind` |
|---|---|---|---|---|
| `Disconnected` | `connect()` | Valid config & context active | `Connecting` | Allocate `session_id`; emit `StateChanged`. |
| `Connecting` | `open_ok` | Bidirectional & probe enabled | `Probing` | Start probe timer; emit `StateChanged`. |
| `Connecting` | `open_ok` | Write-only sink OR probe disabled | `ConnectedUnverified` | Emit `StateChanged` (`verified=false`). |
| `Connecting` | `open_fail` / `stop` | Policy retries exhausted or cancelled | `Disconnected` | Close any partial handle; return `AttemptSummary`. |
| `Probing` | `probe_matched` | Reply matches profile pattern | `Connected` | Start monitor/liveness if configured; emit `Connected`. |
| `Probing` | `probe_miss` | More serial sweep candidates | `Connecting` | Close current handle; advance sweep index. |
| `Probing` | `probe_miss` | Clean open & send-only fallback allowed | `ConnectedUnverified` | Retain/reopen caller settings; emit `ConnectedUnverified`. |
| `Probing` | `probe_miss` / `stop` | No fallback or cancelled | `Disconnected` | Close handle; emit `StateChanged`. |
| `Connected` | `disconnect` / `liveness_lost` / `reboot_expected` | Auto-reconnect enabled | `Reconnecting` | Cancel active I/O; increment generation; schedule backoff; emit `Disconnected`. |
| `Connected` | `surprise_removal` / fatal fault | Auto-reconnect off or unrecoverable | `Faulted` | Cancel all pending ops with `DeviceRemoved`/`IoError`; emit `Faulted`. |
| `Connected` / `ConnectedUnverified` | `close()` | Any | `Closing` | Signal `stop_source`; cancel all pending I/O; pause liveness. |
| `Reconnecting` | `backoff_elapsed` | `attempt <= max_reconnect_attempts` | `Connecting` | Attempt policy connect; preserve `logical_device_id` on topology match. |
| `Reconnecting` | `max_attempts` / fatal | Retries exhausted | `Faulted` | Emit `ReconnectExhausted`; fail waiters. |
| `Reconnecting` / `Faulted` | `close()` | Any | `Closing` | Cancel backoff timer & pending ops; release resources. |
| `Closing` | `teardown_complete` | `in_flight_ops == 0` & handle closed | `Disconnected` | Join/release per-connection tasks; emit `Closed`. |

**Invariants:**
- `close()` is **idempotent**: calling `close()` in `Closing` waits (bounded) until `Disconnected`; calling `close()` in `Disconnected` is a no-op returning `Ok`.
- State transitions are serialized under `state_mutex_` (Level 3) and published to an atomic shadow (`std::atomic<ConnectionState>`) for lock-free reads.

---

## 2. Thread Ownership Model

PeripheralLink supports two cleanly separated execution topologies:

1. **Hosted Real / V2 / V3 / V4 Mode (`pl::async::IoContext`):**
   - **Caller Thread(s):** Invoke synchronous convenience wrappers (`read`, `write`, `send_command`, `connect`) or initiate coroutines/futures. Synchronous calls submit async operations and block on an internal completion signal bounded by `pl::Deadline` and `std::stop_token`.
   - **I/O Event Loop Thread(s):** Bounded worker pool (default `1` I/O reactor thread per `SdkContext`, configurable `1..8`) multiplexing Win32 IOCP / `OVERLAPPED` events or POSIX `poll`/`epoll` + `eventfd` wakeups. Owns OS completion callbacks.
   - **Session Timer / Monitor Tasks:** Scheduled cooperatively on the `IoContext` timer wheel (no unbounded thread-per-device explosion). One `DeviceSession` never spawns more than 0–1 dedicated threads (only when a legacy blocking OS API such as Windows Print Spooler `WritePrinter` or blocking `OpenPrinterW` lacks async completion — isolated in a bounded blocking-adapter thread pool).
   - **Callback Dispatcher:** User event/monitor/diagnostic callbacks run on a dedicated serialized callback strand (never directly inside OS kernel/IOCP lock scopes).
2. **Deterministic V1 Simulation Mode:**
   - Runs **strictly single-threaded** on the simulation driver thread via virtual-clock event queue (`pl::sim::Engine`). Zero reliance on OS thread scheduling (`REQ-SIM-001`).

---

## 3. Strict Lock Ordering Hierarchy (Deadlock-Free Invariant)

Every mutex in `PeripheralLink` belongs to a strictly ordered numeric rank **L1 < L2 < ... < L8**. A thread holding a lock at rank $N$ **MUST ONLY** acquire locks at rank $> N$, and **MUST NEVER** acquire a lock at rank $\le N$.

| Rank | Lock Name | Scope & Purpose |
|---:|---|---|
| **L1** | `registry_mutex_` | `ProviderRegistry` & `ProfileRegistry` map mutations (read-mostly `std::shared_mutex`). |
| **L2** | `session_comm_mutex_` | `DeviceSession` single-flight communication lock (acquired with bounded wait + `stop_token`). |
| **L3** | `conn_state_mutex_` | Connection state machine transitions, reconnect state, generation counter. |
| **L4** | `transport_io_mutex_` | Transport handle lifecycle (`HANDLE` / `fd` / socket open/close/cancel coordination). |
| **L5** | `queue_mutex_` | Bounded send/receive/unsolicited queue condition variables and ring indices. |
| **L6** | `sim_engine_mutex_` | `pl::sim::Engine` event heap, virtual clock, and device model state (only when accessed cross-thread; single-threaded in pure V1). |
| **L7** | `diag_bus_mutex_` | Structured Diagnostics Bus ring buffer and subscriber list snapshot. |
| **L8** | `recorder_mutex_` | Recording file writer (JSONL / PCAPNG / btsnoop) and retention byte counter. |

**Mandatory Non-Negotiable Rules:**
1. **Zero Locks Across User Callbacks:** No lock at any rank (L1–L8) may be held when invoking an external user callback, plugin callback (`PlProviderDescriptorV1`), or JNI callback. Copy subscriber lists or snapshot events under lock, release the lock, then invoke.
2. **Zero Locks Across Blocking I/O:** `L3` (`conn_state_mutex_`) and `L4` (`transport_io_mutex_`) MUST NEVER be held across a blocking OS read/write/connect wait; acquire only to grab a refcounted handle / register an active `PendingOp`, release during the OS wait, and reacquire on completion.
3. **Debug Enforcement:** Debug and sanitizer builds MAY assert thread-local lock-rank tracking (`PL_ASSERT_LOCK_ORDER(rank)`) to catch ordering regressions automatically during tests.

---

## 4. Buffer & Request Lifetimes

1. **Synchronous API (`std::span<const std::byte>` / `std::span<std::byte>`):**
   - Caller retains ownership of the buffer for the duration of the synchronous call.
   - Because OS asynchronous I/O (specifically Windows `OVERLAPPED` `ReadFile`/`WriteFile` and USB `WinUsb_ReadPipe`/`WritePipe`) continues writing into the buffer until the kernel completes or cancels the IRP, the SDK **MUST NOT** return from a cancelled or timed-out synchronous call while the OS kernel still holds a pointer to a caller's stack buffer!
   - **Safe Ownership Rule:** Every async OS operation stages data in a heap-allocated, refcounted `IoOperation` (`std::shared_ptr<IoOpContext>`) owning its `OVERLAPPED` struct and internal staging buffer (or pinned refcounted buffer). On caller timeout/cancellation:
     1. Issue OS cancel (`CancelIoEx(handle, &op->overlapped)` / `PL_OP_CANCEL`).
     2. Wait a short bounded cancel-drain window (e.g., `50 ms`) for immediate completion.
     3. If the OS has not completed yet, the caller receives `Timeout`/`Cancelled` promptly while the `IoContext` retains the `std::shared_ptr<IoOpContext>` until final kernel completion fires — guaranteeing **zero use-after-free** even under buggy drivers, verified by ASan and Driver Verifier.
2. **Contract (`PLK1`) Request Tracking:** Every in-flight contract request is keyed by monotonic `request_id` (`uint64_t`) and `device_generation` (`uint32_t`). Late completions whose `device_generation` mismatches the active device are discarded cleanly without corrupting the new session.

---

## 5. Callback Execution Context & Reentrancy Rules

| Callback Surface | Execution Context | Reentrancy Rules |
|---|---|---|
| **Device lifecycle events (`subscribe_events`)** | Serialized `SdkContext` callback strand (never holding L1–L8). | Calling `close()`, `state()`, or `disconnect()` inside the callback is SAFE and MUST NOT deadlock (asynchronous close request queued if needed). |
| **Unsolicited monitor callback** | Serialized callback strand. | Must complete rapidly (`< 10 ms` recommended); slow consumers experience bounded-queue drop-oldest protection rather than stalling the I/O reactor. |
| **Diagnostics bus callback (`subscribe_diagnostics`)** | Invoked outside `L7` on emitter or dispatcher strand. | **Must NOT emit recursive diagnostics** (thread-local recursion guard drops reentrant diagnostic emissions and increments `dropped_reentrant_count`). |
| **C ABI / Java JNI consumers** | **Poll-based ring buffer strongly preferred (`pl_diag_poll_json`, `pl_session_poll_unsolicited`).** | Eliminates JVM thread-attach/detach overhead and cross-language callback reentrancy hazards. |

---

## 6. Bounded Queues & Backpressure

Unbounded queues are strictly forbidden (`REQ-SEC-001`, Section 9.6). Every queue declares compile-time defaults and runtime upper bounds:

| Queue | Default Capacity | Hard Max Bound | Full / Overflow Policy |
|---|---|---|---|
| **Async Outbound Write Queue (per connection)** | `64` ops / `2 MiB` | `512` ops / `16 MiB` | **Backpressure:** producer blocks up to `caller_deadline` + `stop_token`, then fails with `ErrorCode::QueueFull` / `Timeout`. |
| **Session RX Demux Buffer** | `128 KiB` | `4 MiB` | **Flow-control backpressure:** pauses reading from OS socket/serial pipe so OS TCP window / RTS-CTS naturally throttles peer. |
| **Unsolicited Monitor Line Queue** | `256` lines / `256 KiB` | `4096` lines / `4 MiB` | **Drop-Oldest:** evicts oldest unread line, increments `unsolicited_dropped_count`, emits throttled `Warn` diagnostic. |
| **Diagnostics Ring Buffer** | `2048` events | `65536` events | **Drop-Oldest:** overwrites oldest slot, increments `diag_overrun_count` exposed in poll metadata. |
| **Contract Pending Requests (`PLK1`)** | `128` in-flight | `1024` in-flight | **Immediate Rejection:** returns `PL_CSTATUS_NO_MEMORY` (`-14`) without queuing unbounded kernel/user state. |
| **Recorder Write Queue** | `1024` records / `4 MiB` | `8192` records / `32 MiB` | **Drop-Newest-Record (never stall live I/O):** increments `recorder_dropped_count` and writes a gap marker record. |

---

## 7. Deadlines, Cancellation (`std::stop_token`) & Reconnection Backoff

1. **No Infinite Waits:** Every public I/O, connect, lock-wait, drain, and shutdown method MUST accept a `pl::Deadline` (backed by monotonic steady clock or simulator virtual clock). Passing an invalid/negative duration fails immediately; default hard ceiling is `PL_MAX_DEADLINE_MS = 300000` (5 minutes) unless an explicit streaming session renews per-chunk deadlines.
2. **Unified `std::stop_token` Propagation:**
   - Every operation binds a `std::stop_callback` linking caller cancellation + connection shutdown `stop_source_` + context shutdown `stop_source_`.
   - Cancellation maps deterministically to platform primitives:
     - **Windows File/Serial/USBPRINT/LPT:** `CancelIoEx(handle, overlapped)`
     - **Windows WinUSB:** `CancelIoEx(device, &op->overlapped)`; `WinUsb_AbortPipe(iface, pipe_id)` only if the system refuses that
     - **Windows Winsock / Linux Sockets:** wakeup event/pipe breaking `WSAPoll`/`poll`, or `shutdown()` during close
     - **Linux POSIX Serial/PTY/ppdev:** `eventfd` / self-pipe paired in `poll()`
     - **Shared Contract (`PLK1`):** `PL_OP_CANCEL` carrying `target_request_id`
     - **V1 Simulator:** immediate removal/cancellation of pending event in the deterministic event heap.
   - Expected cancellation latency: `< 10 ms` on local/virtual transports (`benchmark` tracked).
3. **Reconnection Backoff:** Capped exponential backoff with jitter:
   $$\text{wait}_n = \min(\text{initial\_ms} \cdot 2^{\min(n, 16)}, \text{max\_ms}) \cdot (0.75 + 0.5 \cdot u_n), \quad u_n \in [0, 1]$$
   Defaults: `initial_ms = 200`, `max_ms = 10000`, `max_attempts = 10` (configurable). Backoff wait is immediately interruptible by `close()` or `std::stop_token`.

---

## 8. Graceful Shutdown Order (Under Active Load)

Destroying a `DeviceSession`, `DeviceHandle`, or `SdkContext` while asynchronous reads, writes, monitor loops, liveness timers, and reconnection timers are active MUST execute this exact deterministic teardown sequence within a bounded shutdown deadline (default `5000 ms`):

1. **Reject New Work:** Atomically set `closing_ = true` / transition connections to `Closing`. Any new `connect`/`read`/`write`/`send_command` immediately returns `ErrorCode::Closing`.
2. **Signal Cancellation:** Invoke `stop_source_.request_stop()` hierarchically (`SdkContext` -> `DeviceSession` -> `IDevice` -> pending `IoOperation`s).
3. **Cancel OS & Contract I/O:** Issue `CancelIoEx`, `PL_OP_CANCEL` / `PL_OP_SESSION_CLOSE`, and wake `poll`/`WSAPoll` reactors.
4. **Pause & Drain Session Timers:** Stop liveness timers and monitor readers; wake all callers blocked on `session_comm_mutex_` or bounded queues with `ErrorCode::Cancelled`.
5. **Wait Bounded In-Flight Drain:** Wait for `in_flight_ops == 0` up to `shutdown_drain_deadline`. Close OS handles (`CloseHandle`, `closesocket`, `close`) ONLY after cancellation has been issued and handle refcount reaches zero (preventing handle reuse races!).
6. **Join Worker & Callback Strands:** Drain remaining queued shutdown events on the callback strand, then join all internal worker threads cleanly (never `std::thread::detach()`).
7. **Flush Diagnostics & Recorder:** Flush final `Closed` / `ContextShutdown` diagnostics and finalize PCAPNG/btsnoop/JSONL file trailers.
8. **Unload Dynamic Plugins (Reverse Registration Order):** Call `provider->shutdown(ctx)` on every registered provider before calling `FreeLibrary` / `dlclose`, ensuring zero code execution after library unmap.
