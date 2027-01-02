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

### 3.1 Verified Session Log Format (`.jsonl`)

Newline-delimited UTF-8 JSON (RFC 8259), strictly one object per line, LF (`\n`) endings only (CR is refused on load):

#### Format 1 (`format_version: 1`, exact byte-for-byte sessions)

Written whenever a recording has no field rules. Behaves identically across SDK 0.11.0 and 0.12.0+:

- **Line 1 (Header):**
  `{"record_type":"pl_session_header","format_version":1,"target_uri":"sim-tcp:192.0.2.10:9100","profile_id":"pl-ref-lp1","sim_seed":42,"sdk_version":"0.12.0"}`
- **Lines 2..N+1 (Entries):**
  `{"seq":1,"timestamp_ns":1700000000000000000,"correlation_id":"cli-rec-1","device_id":"ref-lp1","transport":"sim-tcp:192.0.2.10:9100","direction":0,"summary":"tx","payload_hex":"4049443f0d0a","redacted":false}`
  - `direction`: `0` = Tx (host/program to device), `1` = Rx (device to host/program), `2` = Event, `3` = Fault.
  - `seq`: strictly increasing positive integers.
  - A `"rules"` field is forbidden in Format 1 and MUST be refused.
- **Last Line (Footer):**
  `{"record_type":"pl_session_footer","entry_count":N,"entries_sha256":"<64 lower hex>","payload_sha256":"<64 lower hex>"}`
  - `entries_sha256`: FIPS 180-4 SHA-256 over the UTF-8 bytes of lines `1..N+1` (each terminated by `\n`).
  - `payload_sha256`: FIPS 180-4 SHA-256 over the concatenation of `(uint8_t direction, big-endian uint32_t payload_len, payload bytes)` for each entry in order.
  - A wrong digest is a tampered file: `Security`, and `"tampered": true` from `serve` and `replay`. Any other file that cannot be used has another code and `"tampered": false`. The exit code is `3` in both cases.

#### Format 2 (`format_version: 2`, recordings with field rules)

Written only when at least one entry carries a non-empty `"rules"` array. SDK 0.11.0 refuses `format_version: 2` (exit code `3`; until 0.15.0, `"tampered": true` stood for every file that could not be used).

- **Strict Schema:** Unknown keys in the header, any entry, any rule object, or the footer are refused. Unknown rule `kind`, `algorithm`, `encoding`, `case`, `fill`, or `time_format` values are refused.
- **Fixed-Length Message Invariant:** In Format 2 the byte length of a message never changes. Every rule covers a fixed byte range `[offset, offset + length)` within its entry (`length >= 1`, `offset + length <= payload.size()`). Rules on the same entry MUST NOT overlap. Up to 256 rules per entry.
- **Integrity Digests:** `entries_sha256` covers the header and all entry lines (including each entry's `"rules"`). `payload_sha256` continues to cover only the recorded `(direction, len, payload)` bytes. Hand-edited files MUST be validated and re-sealed with `pl-cli recording seal <file>`; unsealed edits fail verification with exit code `3`.
- **What `seal` Accepts:** `payload_sha256` stays right when only rules or other fields are edited. If it is wrong or missing, recorded bytes, directions, or entries were changed (the digest cannot tell which): `seal` leaves the file as it is and exits with `3`, unless `--accept-edited-bytes` is given.
- **Writing:** `allow`, `seal`, and `record` write the new file beside the recording and then exchange the names (`ReplaceFileW` on Windows, `rename` elsewhere). If that fails, the recording keeps every byte and the exit code is `1`; a new recording that cannot take the place of an old one stays beside it, and the message names it. A symbolic link and the permissions survive, with a POSIX or macOS access control list; if they cannot be carried over, or the file belongs to another user or to a group that the writer is not in, the old recording stays. Another hard link to the file keeps the old content.
- **Rule Kinds:**
  - `{"offset":O,"length":L,"kind":"any"}`: accepts any byte values (`0x00..0xFF`).
  - `{"offset":O,"length":L,"kind":"digits"}`: accepts ASCII decimal digits `'0'..'9'`.
  - `{"offset":O,"length":L,"kind":"hex","case":"any|upper|lower"}`: accepts ASCII hexadecimal digits (`case` optional, default `"any"`).
  - `{"offset":O,"length":L,"kind":"values","values":["..."]}` (or `"values_hex":["..."]`): accepts any member of a non-empty fixed-length set (up to 256 entries; each entry MUST have exact byte length `L`).
  - `{"offset":O,"length":L,"kind":"checksum","algorithm":"xor|sum|crc8|crc16","encoding":"binary|be|le|hex_upper|hex_lower","cover_offset":C,"cover_length":M,...}`:
    - Computes the checksum over `[cover_offset, cover_offset + cover_length)` in the **same entry** (`cover_length >= 1`, `cover_offset + cover_length <= payload.size()`). The covered range MUST NOT overlap `[offset, offset + length)` or any other checksum rule's field range.
    - 8-bit algorithms (`xor`, `sum` mod 256, `crc8`) require `encoding` in `{"binary" (L=1), "hex_upper" (L=2), "hex_lower" (L=2)}`. Optional `"init"` (`0..255`, default `0`); `crc8` also accepts `"poly"` (`0..255`, default `0x07`), `"ref_in"` (default `false`), `"ref_out"` (default `false`), `"xor_out"` (`0..255`, default `0x00`).
    - 16-bit algorithm (`crc16`) requires `encoding` in `{"be" (L=2), "le" (L=2), "hex_upper" (L=4), "hex_lower" (L=4)}`. Optional `"poly"` (`0..65535`, default `0x1021`), `"init"` (`0..65535`, default `0xFFFF`), `"ref_in"` (default `false`), `"ref_out"` (default `false`), `"xor_out"` (`0..65535`, default `0x0000`).
- **Reply Synthesis in `serve` (`Rx` entries, non-checksum rules only):**
  - `"fill":"request","from_offset":K`: copies `L` bytes from the live request `[K, K + L)` into the reply `[O, O + L)`.
  - `"fill":"time","time_format":"iso8601_utc|hms_utc|ymd_utc|ymdhms_compact|epoch_s_10"`: fills current UTC wall-clock time of exact length (`20`, `8`, `10`, `14`, or `10` bytes).
  - **Order of Operations:** `serve` applies `"fill":"request"` and `"fill":"time"` first, then computes all `"checksum"` rules over the filled reply buffer, then applies any `--fault` rules (so `byte_corruption` still produces an invalid checksum).
- **Comparison Semantics (`serve`, `replay`, `recording diff`):**
  - Over streams (TCP and POSIX terminals), `any`, `digits`, and `hex` are checked byte by byte on arrival; `values` when the last byte of its range arrives; `checksum` when both its field and its covered range have arrived. When consecutive same-direction stream entries are grouped into one exchange, rule offsets and `cover_offset` values are shifted by the entry's byte offset in the grouped message.
  - Over UDP, each datagram is compared as a complete message. A datagram with the exact bytes of the last answered request is treated as a repetition before any rule is tried (unless the recording's next request has those exact recorded bytes too), and receives the exact previously synthesized reply bytes without regenerating time.
  - In `replay --json`, when one or more bytes differed under a rule and all rules passed, `"ok"` is `true`, `"byte_exact"` is `false`, and `"allowed_differences"` gives the count of differing bytes.
- **Synthetic Example (generic bench scale frame, Format 2 entry):**
  Request `SEQ=0001 W? C=XXXX\r\n` with `digits` on `0001` (`offset: 4, length: 4`) and `crc16`/`hex_upper` on `XXXX` (`offset: 14, length: 4, cover_offset: 0, cover_length: 14`); reply `SEQ=0001 T=12:34:56 W=012.50 C=YYYY\r\n` with `fill: "request", from_offset: 4` on `0001`, `fill: "time", time_format: "hms_utc"` on `12:34:56`, `any` on `012.50`, and `crc16`/`hex_upper` on `YYYY`.

#### Format 3 (`format_version: 3`, fields that grow and counters)

Written only when at least one rule has `"max_length"` or `"fill":"counter"`; SDK 0.12.0 refuses `format_version: 3`. A file whose rules have neither stays Format 2, and one without rules Format 1. Everything said about Format 2 holds here too, except the fixed length of a message.

- **Field That Grows:** a rule of kind `any`, `digits`, or `hex` may have `"min_length":A,"max_length":B` (`1 <= A <= length <= B <= 65536`, both or neither). `length` stays the length in the recording; a live message may have `A` to `B` bytes there.
- **Delimiter:** the field ends at its delimiter, the byte after it in the same recorded entry. A rule is refused if there is no such byte, if another rule covers it, or if the field itself could contain it: a digit after `digits`, a hexadecimal digit of the accepted case after `hex`. For `any`, the first delimiter ends the field, so the recorded field must not contain one.
- **What Moves:** `offset`, `cover_offset`, `cover_length`, and `from_offset` always count in the recording. In a live message everything after a field that grows moves by the difference in length. A checksum range, or a range copied from the request, that begins or ends inside a field that grows is refused. A range that holds the whole field takes its length of the moment; a reply field that copies such a range must itself be one that grows.
- **Comparison:** over streams, a field that grows is checked byte by byte: a byte that its kind does not accept and that is not the delimiter fails, and so does a byte beyond `B`, or a delimiter before `A` bytes. A message that ends inside the field is incomplete, and the result names the rule. `serve` never reads more of a stream than the shortest message that the rules still allow, so what follows a request stays for the next one. `mismatch_byte_offset` counts in the live message.
- **Counter:** `"fill":"counter","count_from":K` (`0 <= K <= 9999999999`, kind `digits`, `Rx` entries only). `serve` puts `K` plus the number of requests with a recorded reply that came before into the field, over all clients with `--loop`; a request whose reply `--fault` held back counts too, and so does one that `--ask` has just added. With a fixed length, or below `min_length`, the number has leading zeros. A number that is too long for the field starts again at zero. A repeated UDP request gets the same bytes again and is not counted. Like the other fills, it comes before the checksums and before `--fault`.
- **Synthetic Example (Format 3 reply):** `JOBS=9 C=XXXX\r\n` with `{"offset":5,"length":1,"min_length":1,"max_length":4,"kind":"digits"}` and `crc16`/`hex_upper` on `XXXX` (`offset: 9, length: 4, cover_offset: 0, cover_length: 9`) also accepts `JOBS=1024 C=YYYY\r\n`, where `YYYY` is the checksum of `JOBS=1024 C=`.

#### Pauses Within a Reply (`pieces`, any format)

An `Rx` entry may say when its bytes came: `"pieces":[[7,0],[5,200113],[6,401020]]` are 7 bytes at `timestamp_ns`, 5 more 200,113 microseconds later, and 6 more 401,020 microseconds after the first ones. An entry without the field is as before, and nobody knows whether its reply had pauses.

- **Who Writes It:** `record --proxy`, `terminal --record` and `serve --ask`, for a reply of which something came 10 ms or more after its first byte. What comes within 10 ms is one piece. A reply has 10,000 pieces at most; if there are more, the shortest pauses are left out.
- **What Is Refused:** pieces without a byte, pieces that together have more or fewer bytes than the payload, a first time other than `0`, a time before the one ahead of it or more than a year later, and pieces of anything but a reply.
- **Older Versions:** a file of format 1 is read as before, without the pauses. In a file with rules, 0.15.0 and older refuse the entry with `Unknown field 'pieces' in entry with rules`.
- **Digests:** `entries_sha256` covers the pieces, and `payload_sha256` does not. Where credentials were taken out of a reply, its pieces are left out too.

#### Requests in Any Order (`serve --any-order`)

Without the option, a program must send the requests of the recording in their order. With it, each of them may come at any time and as often as the program likes. The file is the same.

- **Request:** over UDP, one datagram. Over a stream, what the program sent before a reply; a recorded entry that ends with CR or LF also ends a request there, unless the reply copies from the bytes before it. So several commands that were sent at once are several requests, and only the last one has the reply. Requests with the same rules, and the same bytes outside their fields, are one request with several answers.
- **Answers:** each client gets the answers to a request in the order of the recording, one after another, and then the last one again. Answers that were recorded after the same other requests without a reply go first, if the client has sent those, too. Every client begins with the first answer. An answer can also be that the device says nothing.
- **Which Request:** every rule of the recording applies. If the bytes fit two requests, the one without a field where the other one has a field is meant. If that does not decide it, `serve` does not start: the exit code is `3`, and `ambiguous_exchanges` names both. Of a checksum over other fields, only its digits count for this, so two requests that nothing but the kind of such a checksum tells apart are refused, too.
- **A Request That Begins a Longer One:** the longer one is meant. Over a stream, `serve` waits 300 ms for the program to send more, and each further part begins that time again. If it ends, the shorter request is answered, and what comes later begins a new one.
- **What Nobody Asked For:** what the device sent more than one second after the message before it is not part of the reply. It goes out once for each client, directly after that reply. What it sent before the first request goes out when the client is there.
- **Unknown Request:** it gets no answer. The session of that client ends, and the result names the exchange whose request is most like it (`mismatch_exchange`, `expected_hex`), and the first byte that differs (`mismatch_byte_offset`). With `--loop`, the next client is served; the exit code is `3` at the end.
- **End:** a session ends when the client leaves, and over UDP, or over a terminal, when it has been quiet for `--timeout`. Both are no error, `"timed_out": true` marks the second. Within a request, the end of `--timeout` is an error. The result has `requests`, their number, and `unused_requests`, those of the recording that never came; `loop_done` lists what no client has sent. `--until-stdin-ends` and Ctrl+C end the loop; what the program had sent before is judged, but not answered. `serve` waits up to 50 ms for the system to hand it over.
- **UDP:** each address and port is a client of its own, and they may take turns. One that was quiet for `--timeout` begins again. `--count <n>` serves the first `n`; without `--loop`, that is one. Datagrams of others are counted in `ignored_other_sender_datagrams`. A repeated datagram is a request like any other.
- **Rules and Faults:** fields are filled, counted, and followed by their checksums as above. `--fault` changes replies, and not what nobody asked for. The result counts all faults of a client and lists the first 16,384 (`fault_activations`). For a counter, what was sent before the first request counts as one, as it does without the option.
- **Limit of Terminals:** nothing tells the device exactly when one program closes the port and the next one opens it. If the second one follows at once, its first request can be counted for the first one, and get the answer that follows there.

#### Times as Recorded (`serve --recorded-times [--speed <n>]`)

Without the option, `serve` answers at once. With it, the reply comes as long after the request as it did in the recording, so that a program shows whether it waits long enough.

- **What Counts:** the time of an entry. `record`, `record --proxy` and `terminal --record` give a request the time of its last byte, and a reply that of its first one. If a reply has several entries, or an entry has several pieces, each comes at its own time; if a field that grows has changed the length of the reply, all of it comes at the time of the first one. An entry without a time, or with one before the entry ahead of it, comes at once. No pause is longer than a day.
- **Speed:** `--speed <n>` divides every time by `n`, from 0.01 to 1000.
- **Limits:** this time does not count for `--timeout`. `--fault` adds its delay to it.
- **With `--any-order`:** an answer has the time that it had in the recording, each time it is given. What nobody asked for comes at its time, or, if the program asks something before that, ahead of the answer. With `--ask`, a reply of the device has the device's time, and from then on that one.
- **What It Is Not:** a recording of 0.15.0 or older, and one of `record`, does not have the pauses within a reply. Over UDP, a datagram always comes as a whole.

#### Asking the Real Device (`serve --any-order --ask <uri|name>`)

With `--ask`, a request that is not in the recording goes to the device. The program gets the device's reply, and both are added to the recording, which answers that request from then on, for the same program too. Requests of the recording never reach the device.

- **Which Device:** the one that the recording names, in its `target_uri` or in an entry. `serve` does not start with another one (exit code `2`, `"error_code": "OTHER_DEVICE"`), unless `--accept-other-device` is given. It is opened when the first such request comes, stays open until the end, and is opened again if it has closed the connection, so a run that needs nothing new works without it.
- **When a Request Has Ended:** over UDP, it is one datagram. Over a stream, text ends with its line, so several new lines are several requests. Anything else ends when the program has sent nothing more for 300 ms, or for one second as long as it can still become a request of the recording. A request that has 1 MiB and no end yet goes to the device as far as it has come, and the rest follows as the next one. The device gets the bytes as they are.
- **When a Reply Has Ended:** it is passed on as it comes, and is complete after one second without more, or after 300 ms if something waits: the program has sent more or has left, over UDP any other datagram has come, or `serve` is to end. If something waits, it must be complete within `--timeout` (one second at least). It can have 16 MiB.
- **No Reply:** the device has `--timeout` for the first byte, and one second if something else waits. If the program has sent another request that goes to the device, that one follows after 300 ms, and both are added with the reply that then comes, as in a recording of `record --proxy`: over a stream as one exchange, over UDP as two, the first without a reply. If more than 64 such requests, or 16 MiB of them, came before a reply, the program gets it, and nothing is added.
- **What Is Added:** only a request with a complete reply. It comes to the end of the recording, but before requests at the end that had no reply, because the reply would become theirs. All other entries, and the rules, stay. The file is replaced as a whole, so whoever ends `pl-cli` at any moment finds the old recording or the new one. Several programs that add to one file take turns, and only the first one can add. If the file cannot be written, or another program has changed it meanwhile, the program still has its reply, and the session ends with exit code `1`.
- **Credentials:** a request or reply that `record` would redact is passed on and not added, unless `--keep-credentials` is given. Without it `pl-cli` does not show credentials either, neither those of a client nor those in the recording. Requests that are added together are also looked at together, because a pause can part a credential.
- **Device Not Reached:** then the request is an unknown one, as without `--ask` (exit code `3`), and `ask_error` says why.
- **What the Device Says Unasked:** what comes while no request waits is not passed on. If the recording begins with a greeting, the device's own greeting is waited for (`--timeout` at most) and dropped, because the program has the recorded one.
- **Results:** each request has a line (`"event": "request"`) with its `source` (`recording` or `device`), the `exchange`, and for the device `answered`, `added`, and a `reason` if it was not added. The results of a client and of the loop count `from_device` and `added_exchanges`.
- **Faults:** `--fault` cannot be combined with `--ask`.

### 3.2 Industry-Standard Capture Exports

| Format | Target Traffic | Standard Specification & Block/Header Structure |
|---|---|---|
| **PCAPNG (`.pcapng`)** | Ethernet/IP & USB | IETF PCAPNG: Section Header Block (`SHB`, `0x0A0D0D0A`, byte-order magic `0x1A2B3C4D`, v1.0), Interface Description Block (`IDB`, `0x00000001`: `LINKTYPE_ETHERNET = 1` or `LINKTYPE_RAW = 101` for IP; `LINKTYPE_USBPCAP = 249` / `LINKTYPE_USB_LINUX_MMAPPED = 220` for USB URBs), Enhanced Packet Block (`EPB`, `0x00000006` with nanosecond/microsecond timestamps and optional `epb_comment` carrying `correlation_id`). |
| **btsnoop v1 (`.log` / `.btsnoop`)** | Bluetooth HCI (Classic & LE) | RFC 1761 / Bluetooth SIG btsnoop v1: 16-byte file header (`"btsnoop\0"`, version `1` BE, datalink `1002` H4 UART BE) + per-packet 24-byte record header (`orig_len`, `incl_len`, `flags` dir/cmd, `cum_drops`, `timestamp_us` since 0000-01-01 epoch) + H4 packet (`0x01` CMD, `0x02` ACL, `0x03` SCO, `0x04` EVT). |

All exported PCAPNG and btsnoop files MUST validate cleanly when parsed by independent third-party decoders (e.g., standard Python/Wireshark `tshark` parsers).

### 3.3 Privacy, Redaction & Bounded Retention (`REQ-SIM-004`, `REQ-SEC-001`)

1. **Default Off:** Raw payload logging in the diagnostic bus is **OFF by default**.
2. **Explicit Target Selection:** Recording live traffic requires the caller to pass the target device address explicitly (or `--proxy` with an explicit device address); `pl-cli` never opens physical devices unless named on the command line.
3. **Mandatory Credential Redaction (Always On Unless Explicit Lab Override):** Before writing any JSONL, PCAPNG, or diagnostic record, the redactor scrubs:
   - BLE Wi-Fi Provisioning `SET_CONFIG` passphrases (`passphrase` Protobuf field zeroed/masked)
   - FTP `PASS <secret>` arguments
   - HTTP `Authorization:`, `Cookie:`, `Set-Cookie:`, and form password fields
   - SNMP community strings when `redact_community == true`
   - Replaced with `[REDACTED]` (JSONL) or fixed-length `0x2A` (`*`) padding preserving packet framing (PCAPNG/btsnoop) with `redacted: true` flag set (`pl-cli record --proxy --keep-credentials` disables redaction for lab use).
4. **Bounded Retention:** `TrafficRecorder` enforces its configured entry ring limit, and `pl-cli record --proxy` ends a recording at 64 MiB of traffic and saves it. `pl-cli terminal --record` goes on at 64 MiB and says how many bytes are not in the file. Each message counts 256 bytes more than it has. All of it can be one message, and is read again: `include/pl/recording_limits.hpp` holds the limits of both commands and of the reader, which takes a message of up to 200 MiB. Any other JSON may have 16 MiB.
5. **Diffing & Replay:** `pl-cli replay` verifies recordings against a live or simulated target byte for byte or under the recording's rules; `pl-cli recording diff <old.jsonl> <new.jsonl>` compares two recordings using the old recording's rules (`0` equal, `3` different, `2` invalid/missing file). It pairs the exchanges whose requests match and lists what was added, removed, and changed, in recordings of any length. With more than 1,000 changes between recordings whose differing parts are longer than about 200 exchanges, it compares by position and says so.
6. **Learning Rules:** `pl-cli recording allow --learn <a> <b> [...]` compares recordings of the same conversation and prints a rule for each field that differs, with two of its values; `--output <file>` writes the first recording with the rules. It looks for checksums first: one kind and one range that fit a message in every recording, and enough recordings that chance does not explain it (24 bits for a binary checksum, 16 for a hexadecimal one). Then it marks whole decimal numbers, with all parts of a clock, a date, or a decimal number; without a leading zero, and with a delimiter, a number becomes a field of 1 to 10 digits. Hexadecimal fields are marked between characters that are neither letters nor digits. A reply field that equals a field of its request in every recording, with two different values at least, is copied from the request. Everything else that differs, digits joined by two or more dots, and a different number of exchanges are named, and the exit code is `3`; `--output` still writes the file.
7. **Seeing and Removing Rules:** `pl-cli recording show <file>` prints the messages with their rules; redacted entries stay redacted. `pl-cli recording forbid <file>` removes the rule that begins at `--offset` of an entry. Without its last rule, the file is again the format 1 file it was, byte for byte.
