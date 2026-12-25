# Simulation Engine, Fault Injection & Recording/Replay Specification

**Document ID:** `PL-SPEC-SIM-001`  
**Version:** `1.0.0`  
**Status:** Normative  
**Traces To:** `REQ-SIM-001`, `REQ-SIM-002`, `REQ-SIM-003`, `REQ-SIM-004`, `REQ-SEC-001`

---

## 1. Discrete-Event Simulation Core (`pl::sim::Engine`)

`pl::sim::Engine` is a first-party, lightweight, deterministic discrete-event simulation kernel driving V1 (in-process) and V2 (out-of-process) device models, multi-device topologies, protocol responders, and fault injectors.

### 1.1 Time Modes

| Mode | Clock Behavior | Use Case |
|---|---|---|
| **`Virtual`** | Clock jumps instantaneously to the earliest queued event's `timestamp_ns` (or caller's `step_by(delta_ns)` / `run_until(target_ns)`). Zero wall-clock sleeping. | Deterministic unit/integration tests, property tests, CI suites, fast soak tests (hours of simulated uptime in milliseconds). |
| **`Real`** | Synchronizes virtual clock 1:1 with host monotonic clock (`std::chrono::steady_clock`), pacing event dispatch to real time. | Interactive CLI, Studio GUI live lab, V2/V3/V4 interop with external applications expecting realistic timeouts. |
| **`Accelerated`** | Advances virtual time at `scale * wall_elapsed` (`scale > 0.0`, e.g., `10.0x`, `100.0x`, bounded `0.01..10000.0`). | Interactive demos and long-horizon reconnect/reboot soak runs. |

### 1.2 Deterministic Event Ordering & Tie-Breaking

Every scheduled event carries an immutable total-order key:

```cpp
struct EventKey {
    uint64_t timestamp_ns;    // Primary: monotonic virtual time (>= engine.now_ns())
    uint16_t priority;        // Secondary: smaller value executes first (0 = highest)
    uint64_t stable_event_id; // Tertiary: strict monotonic counter assigned on schedule()
};
```

**Priority Bands (Reserved):**
- `0..99`: System lifecycle & cancellation (`SimStop`, `DeviceReset`, `SurpriseRemove`, `RebootComplete`).
- `100..199`: Fault activation & link-layer state changes (`LinkDown`, `ModemLineChange`, `BusyAssert`).
- `200..499`: Transport delivery (`SerialByteRx`, `UsbUrbComplete`, `TcpSegmentDeliver`, `GattNotify`).
- `500..799`: Device engine & timers (`CommandProcess`, `IdleGapExpire`, `LivenessTimer`, `UnsolicitedHeartbeat`).
- `800..999`: Observers, telemetry, and recorder checkpoints (MUST NOT alter causal simulation state).

**Invariants:**
1. The priority queue is a deterministic binary min-heap ordered lexicographically by `(timestamp_ns, priority, stable_event_id)`.
2. Scheduling an event with `timestamp_ns < engine.now_ns()` is rejected (`InvalidArgument`) — time never moves backwards.
3. Because `stable_event_id` increments monotonically from `1` strictly in deterministic submission order on the simulation engine thread, **event execution order NEVER depends on host OS thread scheduling, pointer addresses, or hash-map iteration order** (all internal maps use ordered `std::map` / sorted vectors or stable integer IDs).

### 1.3 Seeded PRNG & Stream Isolation (`SplitMix64` + `PCG32`)

All stochastic behavior (fault probabilities, jitter, RSSI variation, ephemeral IDs, packet drop draws) MUST use the engine's deterministic PRNG hierarchy — NEVER `std::random_device`, `rand()`, or unseeded system time inside V1 models:

1. **Root Seed:** `uint64_t root_seed` (explicitly logged in every test record, snapshot, and recording header).
2. **Stream Derivation (`SplitMix64`):** Given `(root_seed, component_tag_hash)`, `SplitMix64` derives two independent 64-bit values `(initstate, initseq)` to seed a dedicated **`PCG32` (`pcg32_random_r`)** stream per component (per device instance, per fault rule, per network link).
3. **Observer-Independence Invariant:** Adding or enabling a diagnostic observer, recorder, or unrelated second device MUST NOT advance another device's or fault rule's `PCG32` stream.

### 1.4 Multi-Device Topologies & Shared-State Devices

- A `SimTopology` manages a collection of `SimDeviceNode` instances, virtual buses (serial null-modem pair, RS-485 half-duplex multidrop bus, USB virtual root hub, virtual Ethernet switch / isolated subnet, virtual BLE air medium), and fault interceptors.
- **Shared-State Guarantee (`REQ-SIM-002`):** One `ReferencePrinterInstance` attaches up to 10 transport endpoints (USB Printer, Serial, Parallel, Raw TCP, LPD, FTP, TFTP, Telnet, HTTP, SNMP, BT Classic SPP, BLE Provisioning) backed by one `PrinterState` object. State mutations via any endpoint take immediate effect across all others, while replies route strictly back to the originating endpoint.
- **Sandboxed Device Scripting (`pl::script`):** Optional per-device custom behavior executes in a deterministic fuel-capped bytecode/AST sandbox (`max_instructions = 10000` per handler, `max_memory = 256 KiB`, zero filesystem/network/subprocess APIs, seeded from the device's `PCG32` stream). Optional Lua 5.4.7 integration (if enabled at build time) strips `io`, `os`, `package`, `debug`, `loadfile`, and `dofile` and installs a debug instruction-count hook enforcing the identical fuel limit.

### 1.5 Snapshot, Restoration & Replay Serialization

`pl::sim::Engine::snapshot()` produces a versioned canonical JSON (or binary) `SimSnapshotV1` containing:
- `schema_version`, `root_seed`, `now_ns`, `next_stable_event_id`, `time_mode`
- Full `PCG32` `(state, inc)` tuples for every active named PRNG stream
- Serialized pending event queue entries (serializable typed event payloads + `EventKey`)
- Serialized state of every device node (e.g., `PrinterState`: variables, stored objects + CRC-32, print counters, firmware version, serial number, Wi-Fi provisioning config, active trait toggles)
- Active fault rules and their consumed trigger counts/timers

**Determinism Law:** Restoring `SimSnapshotV1` into a fresh `Engine` instance and stepping forward with identical external inputs MUST produce **bit-for-bit identical** event traces, device states, and outputs.

### 1.6 Explicit Determinism Boundary vs. Native Driver Stacks

| Layer / Fidelity | Determinism Guarantee | Required Labeling |
|---|---|---|
| **V1 (In-Process Simulation, Virtual Clock)** | **Strictly Deterministic** — identical seed + inputs -> identical event sequence and virtual timestamps. | `determinism: "strict"` |
| **V2 (Out-of-Process User-Mode Sim)** | **Model-Deterministic, Transport-Wall-Clock** — internal device state transitions & PRNG draws follow seed, but OS pipe/socket scheduling introduces real timing jitter. | `determinism: "model_only"` |
| **V3 / V4 (Native Virtual Devices, PTY, netns, UMDF/KMDF/UdeCx, QEMU)** | **Non-Deterministic Timing** — OS scheduler, kernel queues, and guest VM timing are outside simulation control. Engine captures exact observed timestamps, sequence numbers, and seed for auditability, and **MUST NEVER** claim deterministic scheduling across the native stack. | `determinism: "observed_nondeterministic"` |

---

## 2. Fault Injection Specification

### 2.1 Fault Rule Schema & Trigger Modes

Every fault rule (`FaultRule`) is reproducible, logged upon activation, and configured with:
- `fault_id`: unique identifier
- `target`: device ID, transport kind, or endpoint selector
- `fault_code`: canonical fault identifier (Section 2.2)
- `trigger`:
  - `Immediate` — active from start
  - `Scheduled { at_ns, duration_ns }` — active during `[at_ns, at_ns + duration_ns)`
  - `AfterOperations { skip_ops, affect_ops }` — activates on the $N$-th matching operation
  - `Probabilistic { probability_ppm, stream_tag }` — draws from isolated `PCG32` stream (`0..1_000_000` ppm)
  - `Conditional { match_command_prefix | match_usb_request | match_state }`
- `parameters`: fault-specific bounded params (delay ms, truncate bytes, error bitmask, target IP, new serial number)

### 2.2 Complete Section 10.4 Fault Taxonomy & Transport-Accurate Semantics

**Core Principle:** Every fault MUST exhibit the true physical/protocol semantics of its transport — never an unrealistic shortcut (`REQ-SIM-003`).

#### A. Lifecycle Faults
| Fault Code | Applicable Transports | Transport-Accurate Manifestation |
|---|---|---|
| `lifecycle.absent` | All | Device not present in discovery; open fails with `NotFound`. |
| `lifecycle.insert` | USB, Serial, BT, Net | Emits hot-plug / attach arrival event and registers topology node. |
| `lifecycle.remove` | All | Surprise removal: completes in-flight ops with `DeviceRemoved` (`PL_CSTATUS_DEVICE_REMOVED`), increments `device_generation`. |
| `lifecycle.reset` | USB, Serial, Net, Sim | Drops active session, resets transient state, increments generation; USB triggers bus reset / re-enumeration. |
| `lifecycle.reenumerate_new_id` | USB, Serial, Net | Detaches device after reboot and re-attaches on the **same `topology_key`** with a rotated `serial_number` (e.g., `PLREF-000001` -> `PLREF-000002`) or new DHCP IP. |
| `lifecycle.busy` | All | Open fails with `DeviceBusy` (`ERROR_SHARING_VIOLATION` / `EBUSY`). |
| `lifecycle.permission_denied` | All | Open fails with `PermissionDenied` (`ERROR_ACCESS_DENIED` / `EACCES`). |
| `lifecycle.driver_unavailable` | USB, Serial, Parallel, BT | Open fails with `DriverUnavailable` + diagnostic remediation hint. |
| `lifecycle.port_held` | Serial, USB, Parallel | Open fails with `PortHeldByOtherProcess` + synthetic owner metadata (e.g., `spoolsv.exe` / port monitor). |
| `lifecycle.post_enum_silence` | USB, Serial | Device enumerates cleanly, then ignores/times out all transfers for `duration_ms` before becoming responsive (tests `REQ-USB-005`). |

#### B. Transfer Faults
| Fault Code | Applicable Transports | Transport-Accurate Manifestation |
|---|---|---|
| `transfer.partial_read` | Stream, USB Bulk | Returns strictly fewer bytes (`1..N-1`) per `read()` call than requested, requiring caller loop reassembly. |
| `transfer.partial_write` | Stream, Sink | Accepts `1..N-1` bytes per `write()` call, verifying caller partial-write loops. |
| `transfer.timeout` | All | Holds operation silent until caller `Deadline` expires (`ErrorCode::Timeout`). |
| `transfer.delayed_completion` | All | Injects exact `delay_ms` (+ optional seeded jitter) before completing transfer normally. |
| `transfer.usb_stall` | USB EP0 / Bulk / Interrupt | Completes URB with `PL_CSTATUS_STALLED` (`ErrorCode::Stalled`); on `SOFT_RESET` EP0 verifies non-fatal handling; on Bulk requires `clear_halt()`. |
| `transfer.corrupt_bytes` | Serial, UDP, Raw Frame, Simulated Bus | Flips deterministic bitmask on wire bytes. **On TCP:** injected only at application/device-bug layer (not falsely claiming TCP silently delivered corrupted segments without checksum drop). |
| `transfer.malformed_message` | HTTP, SNMP, BLE Prov, USB Desc, IEEE 1284 | Returns structurally invalid BER/Protobuf/HTTP/descriptor bytes testing parser bounds & rejection. |
| `transfer.oversized_message` | HTTP, SNMP, BLE Prov, Session | Emits bytes exceeding `max_reply_bytes` / `ATT_MTU` / `PL_CONTRACT_MAX_PAYLOAD`, verifying hard-cap truncation/rejection. |
| `transfer.truncated_reply` | HTTP (fixed buffer), Session, USB | Cuts off reply mid-frame (e.g., HTTP 256-byte fixed buffer without chunked transfer, or premature EOF). |
| `transfer.blackhole_no_reply` | Serial, TCP, USB, BLE | Accepts and acknowledges writes cleanly (`Ok(n)`), updates internal state if configured, and **never transmits any reply** (tests send-only fallback & idle/first-byte timeout). |

#### C. Serial & Parallel Faults
| Fault Code | Applicable Transports | Transport-Accurate Manifestation |
|---|---|---|
| `serial.wrong_line_settings` | Serial | Device expects `(target_baud, target_framing, target_flow)`; mismatched host settings yield garbled framing errors or silent drops until host sweeps to match. |
| `serial.cts_deadlock` | Serial (`rtscts`) | Holds `CTS = false`. When host enables `RTS/CTS`, writes stall until deadline and diagnose `FlowControlBlocked`. When host uses `none` (3-wire), writes proceed unaffected. |
| `serial.line_error` | Serial | Injects `CE_FRAME` (framing), `CE_RXPARITY` (parity), `CE_OVERRUN` (FIFO overrun), or `CE_BREAK`. |
| `parallel.stuck_busy` | Parallel | Holds IEEE 1284 `nBusy` asserted indefinitely; forward writes and flushes MUST terminate cleanly on `Deadline` or `std::stop_token` without deadlock. |

#### D. Network Faults (Strict Layer Accuracy!)
| Fault Code | Layer & Transport-Accurate Manifestation |
|---|---|
| `net.packet_loss` | **Beneath TCP:** Dropped packets trigger TCP retransmission backoff, manifesting to the TCP application stream as **latency spikes, window stalls, or eventual connection timeout/reset — NEVER as silently missing bytes inside an intact TCP stream!** **Beneath UDP:** Manifests as dropped whole datagrams (message gaps). |
| `net.packet_duplication` | **Beneath TCP:** Duplicate segments are deduplicated by TCP sequence numbers (zero duplicate application bytes; minor RTT/SACK overhead). **Beneath UDP:** Application receives duplicate whole datagrams. |
| `net.packet_reordering` | **Beneath TCP:** Reordered segments buffer in TCP receive window (delay / fast-retransmit spike, strictly in-order application bytes). **Beneath UDP:** Application receives datagrams out of order. |
| `net.connection_refused` | Immediate TCP `RST` (`ECONNREFUSED` / `WSAECONNREFUSED`). |
| `net.connection_filtered` | Silent SYN drop (firewall blackhole) until connect deadline expires (`Timeout`). |
| `net.single_conn_in_use` | Reference device port 9100 rejects/closes 2nd concurrent TCP client while 1st client holds connection (`DeviceBusy` / `ConnectionRefused`). |
| `net.address_change` | Device switches IP (e.g., `192.0.2.10` -> `192.0.2.42`) after config change/reboot; old IP stops answering while new IP responds with identical `mac_address` and `serial_number`. |

#### E. Bluetooth & Wi-Fi Faults
| Fault Code | Applicable Transports | Transport-Accurate Manifestation |
|---|---|---|
| `bt.pairing_rejected` | BT Classic, BLE | Fails pairing/bonding with `AuthenticationFailed` (`SMP` Pairing Failed). |
| `bt.stale_bond` | BT Classic, BLE | Rejects encrypted access using cached bond (`ErrorCode::StaleBond` / `INSUFFICIENT_ENCRYPTION`) until client deletes bond and re-pairs cleanly. |
| `bt.rssi_variation` | BT Classic, BLE | Modulates RSSI over time (e.g., `-55 dBm` -> `-95 dBm`), optionally dropping link below disconnect threshold. |
| `wifi.assoc_failure` | Wi-Fi, BLE Prov | Rejects association (`AUTH_FAILED`, `WRONG_PSK`, `AP_NOT_FOUND`, `DHCP_TIMEOUT`) and reports failure status through BLE Provisioning `Data Out` notification. |
| `wifi.prov_timeout` | BLE Prov | Drops/delays Control Point response beyond provisioning deadline. |

#### F. System Faults
| Fault Code | Manifestation |
|---|---|
| `sys.resource_exhaustion` | Forces bounded queue/pool saturation (`PL_CSTATUS_NO_MEMORY` / `ErrorCode::QueueFull`) to verify backpressure and clean recovery without crash or leak. |
| `sys.simulator_crash` | Terminates V2 out-of-process simulator abruptly (pipe/socket EOF); verifies client transitions to `Reconnecting`/`Faulted` and cleans up pending requests without hanging. |
| `sys.service_restart` | Stops and restarts V2/Project B control service; verifies `PL_OP_HELLO` re-negotiation and stale `session_id` / `device_generation` rejection. |

### 2.3 Fault Activation Log Record

Every fault activation emits a structured record into both the Diagnostics Bus and the Recording Log:
```json
{
  "type": "fault_activation",
  "seq": 142,
  "timestamp_ns": 150000000,
  "seed": 42,
  "scenario_id": "compat-serial-cts-deadlock",
  "fault_id": "f-cts-01",
  "fault_code": "serial.cts_deadlock",
  "target_device": "ref-printer-01",
  "operation": "stream.write",
  "outcome": "blocked_until_deadline"
}
```

---

## 3. Recording & Replay Specification

### 3.1 Primary Event Log Format (`.plrec.jsonl`)

Newline-delimited UTF-8 JSON (RFC 8259), strictly one object per line:
- **Line 1 (Mandatory Header):**
  `{"record_type":"header","format_version":1,"created_utc":"...","clock_mode":"virtual","seed":42,"fidelity":"V1","platform":"windows-x64","redaction_enabled":true,"payload_logging_enabled":false,"capture_domain":"simulated"}`
- **Event Records:**
  `{"record_type":"io|event|fault|marker","seq":1,"timestamp_ns":100000,"correlation_id":"corr-1","request_id":7,"device_id":"ref-printer-01","transport_kind":"serial","direction":"tx|rx|ctrl","op":"stream.write","status":"ok","os_error":0,"byte_len":6,"payload_hex":"4049443F0D0A","redacted":false}`
- **Footer Record (on graceful close):**
  `{"record_type":"footer","total_records":420,"dropped_records":0,"sha256_body":"..."}`

### 3.2 Industry-Standard Capture Exports

| Format | Target Traffic | Standard Specification & Block/Header Structure |
|---|---|---|
| **PCAPNG (`.pcapng`)** | Ethernet/IP & USB | IETF PCAPNG: Section Header Block (`SHB`, `0x0A0D0D0A`, byte-order magic `0x1A2B3C4D`, v1.0), Interface Description Block (`IDB`, `0x00000001`: `LINKTYPE_ETHERNET = 1` or `LINKTYPE_RAW = 101` for IP; `LINKTYPE_USBPCAP = 249` / `LINKTYPE_USB_LINUX_MMAPPED = 220` for USB URBs), Enhanced Packet Block (`EPB`, `0x00000006` with nanosecond/microsecond timestamps and optional `epb_comment` carrying `correlation_id`). |
| **btsnoop v1 (`.log` / `.btsnoop`)** | Bluetooth HCI (Classic & LE) | RFC 1761 / Bluetooth SIG btsnoop v1: 16-byte file header (`"btsnoop\0"`, version `1` BE, datalink `1002` H4 UART BE) + per-packet 24-byte record header (`orig_len`, `incl_len`, `flags` dir/cmd, `cum_drops`, `timestamp_us` since 0000-01-01 epoch) + H4 packet (`0x01` CMD, `0x02` ACL, `0x03` SCO, `0x04` EVT). |

All exported PCAPNG and btsnoop files MUST validate cleanly when parsed by independent third-party decoders (e.g., standard Python/Wireshark `tshark` parsers).

### 3.3 Privacy, Redaction & Bounded Retention (`REQ-SIM-004`, `REQ-SEC-001`)

1. **Default Off:** Raw payload logging and capture recording are **OFF by default**.
2. **Physical Traffic Consent:** Recording live traffic to/from physical hardware (`capture_domain == "physical"`) requires explicit operator opt-in (`--allow-physical-capture` / explicit API consent flag).
3. **Mandatory Credential Redaction (Always On Unless Explicit Lab Override):** Before writing any JSONL, PCAPNG, or diagnostic record, the redactor scrubs:
   - BLE Wi-Fi Provisioning `SET_CONFIG` passphrases (`passphrase` Protobuf field zeroed/masked)
   - FTP `PASS <secret>` arguments
   - HTTP `Authorization:`, `Cookie:`, `Set-Cookie:`, and form password fields
   - SNMP community strings when `redact_community == true`
   - Replaced with `[REDACTED]` (JSONL) or fixed-length `0x2A` (`*`) padding preserving packet framing (PCAPNG/btsnoop) with `redacted: true` flag set.
4. **Bounded Retention:** Recorder enforces `max_file_bytes` (default `16 MiB`), `max_rotated_files` (default `5`), and `max_total_bytes` (default `80 MiB`). Rotation deletes the oldest segment atomically; disk usage NEVER grows unbounded. `pl-cli record --proxy` ends a recording at 64 MiB of traffic and saves it.
5. **Filtering & Partial Replay:** Replay CLI/API supports filtering by `time_window_ns`, `device_id`, `transport_kind`, `correlation_id`, or `record_type`, replaying captured stimulus streams against V1/V2 targets and diffing observed responses against recorded expectations.
