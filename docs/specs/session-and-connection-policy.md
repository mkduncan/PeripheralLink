# Device-Session Layer & Connection Policy Specification

**Document ID:** `PL-SPEC-SESSION-001`  
**Version:** `1.0.0`  
**Status:** Normative  
**Traces To:** `REQ-SES-001..005`, `REQ-POL-001`, `REQ-POL-002`, `REQ-SER-002..005`, `REQ-PAR-001`, `REQ-USB-005`, `REQ-SEC-001`

---

## Part A — Device-Session Layer (`pl::DeviceSession`)

The Device-Session Layer sits above any transport providing `"stream"` (or an explicit stream adapter such as `HttpMessageStreamAdapter`) and drives line-oriented, byte-transparent embedded protocols parameterized strictly by a `DeviceProfile`.

### 1. Profile-Driven Session Parameters

| Parameter | Type / Default | Bounds | Meaning |
|---|---|---|---|
| `line_ending` | `CR` (`\r`), `LF` (`\n`), `CRLF` (`\r\n`) / `CRLF` | Enum | Appended to outbound ASCII commands; accepted on inbound line split. |
| `idle_gap_ms` | `uint32_t` / `50` | `5..10000` | Quiet duration after last received byte that closes an unterminated reply. |
| `first_byte_timeout_ms` | `uint32_t` / `500` | `10..60000` | Maximum wait for the first reply byte after command transmission. |
| `reply_hard_cap_ms` | `uint32_t` / `2000` | `20..300000` | Absolute ceiling on reply collection even if bytes keep arriving continuously. |
| `max_reply_bytes` | `size_t` / `65536` | `256..4194304` | Hard memory bound on a single collected reply. |
| `echo_mode` | `None`, `StripExact`, `StripLine` / `StripLine` | Enum | Controls command echo stripping prior to returning reply bytes. |
| `unsolicited_prefixes` | `vector<string>` / `["!EVENT "]` | `<= 16` rules | Line prefixes identifying asynchronous unsolicited device status lines. |
| `unsolicited_queue_cap` | `size_t` / `256` | `1..4096` | Bounded queue capacity for unsolicited monitor delivery (drop-oldest with counter). |
| `liveness_command` | `string` / `"@STAT?"` | Read-only | Periodic health probe command. |
| `liveness_interval_ms` | `uint32_t` / `5000` | `0` (off) or `500..300000` | Probe cadence; `0` disables automatic background probes. |
| `liveness_max_failures` | `uint32_t` / `3` | `1..10` | Consecutive probe failures before transitioning connection to `Reconnecting`. |
| `download_chunk_bytes` | `size_t` / `1024` | `64..16384` | Chunk size for paced bulk binary download. |
| `download_pace_ms` | `uint32_t` / `5` | `0..1000` | Optional inter-chunk pacing delay. |
| `reboot_reconnect_window_ms` | `uint32_t` / `15000` | `1000..120000` | Post-download topology re-enumeration wait window. |

### 2. 8-Bit Byte Transparency & Line Framing (`REQ-SES-001`)

1. Outbound ASCII command lines are framed by appending the configured `line_ending` (`0x0D`, `0x0A`, or `0x0D 0x0A`).
2. **Raw Binary Segments:** Methods accepting binary payloads (`send_raw()`, `bulk_download()`, or compound command+payload such as `@PUT <name> <len>` followed by `<len>` raw bytes) MUST transmit all octets `0x00..0xFF` verbatim without NUL truncation, CR/LF translation, or software XON/XOFF mangling.
3. Inbound collection operates on raw `std::vector<std::byte>` buffers; line splitting for echo stripping and unsolicited classification scans strictly for `\r\n`, `\n`, or `\r` boundaries without stripping or altering non-ASCII bytes (`0x80..0xFF`) or embedded `0x00` inside binary responses.

### 3. Idle-Gap + Hard-Cap Reply Framing State Machine (`REQ-SES-002`)

Because embedded peripheral replies carry neither a length prefix nor an end-of-message sentinel, reply framing uses a deterministic two-timer state machine:

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> WaitingFirstByte: Command written\n(start hard_cap & first_byte timers)
    WaitingFirstByte --> Collecting: >=1 byte received\n(reset idle_gap timer)
    WaitingFirstByte --> EmptyReply: first_byte timer expires
    WaitingFirstByte --> Aborted: stop_token / hard_cap / IO error
    Collecting --> Collecting: >=1 byte received\n(append <= max_reply_bytes,\nreset idle_gap timer)
    Collecting --> ReplyComplete: idle_gap expires
    Collecting --> ReplyCapped: hard_cap expires OR\nbuffer == max_reply_bytes
    Collecting --> Aborted: stop_token / IO error
    EmptyReply --> Idle
    ReplyComplete --> Idle
    ReplyCapped --> Idle
    Aborted --> Idle
```

**Normative Rules:**
1. On every `read()` step, the transport read deadline is computed as:
   - In `WaitingFirstByte`: `min(caller_deadline, t_start + first_byte_timeout, t_start + reply_hard_cap)`.
   - In `Collecting`: `min(caller_deadline, t_last_byte + idle_gap, t_start + reply_hard_cap)`.
2. If `read()` returns `Timeout` in `Collecting`, the reply terminates cleanly with `ReplyTermination::IdleGap` (NOT an error!).
3. If `now >= t_start + reply_hard_cap` while bytes are still arriving, collection stops cleanly with `ReplyTermination::HardCap` and `truncated = true` (or `BufferCap` if `max_reply_bytes` reached) — preventing runaway devices from blocking callers forever.
4. If `WaitingFirstByte` expires with zero bytes received, return `ReplyTermination::NoReply` (empty payload) so callers/policy can distinguish silent/send-only devices from transport I/O faults.

**Replies That Say Where They End:** A profile whose `session` has one of `reply_length`, `reply_until`, `reply_frame` (`slip`, `cobs`) or `reply_length_at` replaces the pause as the end of a reply (`pl::ReplyFraming`):

5. The reply ends with its last byte, whatever pieces it comes in, with `ReplyTermination::Complete`. Of a frame, the reply is what the frame holds. A pause has no meaning, and nothing is taken out of the reply: no line end, echo or unsolicited line.
6. What comes behind the end of a reply is kept, and is the beginning of the next one.
7. If the reply is not complete at `min(caller_deadline, t_start + reply_hard_cap)`, the result is `Timeout`, with the number of bytes that have come and the first 64 of them. They are kept for the next reply. Zero bytes at the end of `first_byte_timeout` are `NoReply`, as above.
8. What cannot be a reply (a broken escape or block of a frame, a length below zero) is `Protocol`, and more than 1 MiB is `ResourceLimit`. A broken frame is dropped up to its end; otherwise all that has come is dropped.

### 4. Echo Stripping Algorithm (`REQ-SES-003`)

Devices with echo enabled repeat the sent command bytes (potentially fragmented across multiple reads) before transmitting their reply.

1. Let `E` be the exact wire command sent (`cmd_text + line_ending`), and `E_bare` be `cmd_text` without line ending.
2. When `echo_mode == StripExact`: if collected buffer begins with `E`, remove `E.size()` leading bytes.
3. When `echo_mode == StripLine`: inspect the first line of the collected buffer (up to first `\r\n`, `\n`, or `\r`). If that line equals `E_bare` (exact byte match; no fuzzy trimming that could eat genuine replies), remove that line and its trailing line ending.
4. **Anti-False-Strip Invariant:** If the leading bytes do NOT match the transmitted command, zero bytes are stripped. Echo stripping runs **at most once** per command invocation.
5. **Interleaved Unsolicited Edge Case:** If an unsolicited line (`!EVENT ...`) arrived *before* the echo, unsolicited extraction runs line-by-line first, preserving the echo line for exact stripping before returning the remaining reply lines.

### 5. Communication Lock & Unsolicited Monitor Demultiplexing (`REQ-SES-003`)

Every `DeviceSession` owns a single serialized **Communication Lock** (`comm_mutex_`) enforcing single-flight command-and-reply execution across all callers (user commands, liveness probes, bulk downloads):

1. **Bounded Lock Acquisition:** Waiting to acquire `comm_mutex_` MUST respect both `caller_deadline` and `std::stop_token` (implemented via condition-variable/timed-waiter queue, never an unbounded `std::mutex::lock()`).
2. **Monitor Mode Without Races:**
   - When monitor mode is active, a dedicated reader polls/reads the underlying `"stream"` ONLY while no foreground command owns the read path (using a handoff token protected by `comm_mutex_`, or waking/pausing the monitor reader via short cancellable poll slice / shared RX demux buffer before transmitting a command).
   - **Canonical Non-Racing Pattern (Single-Reader Demux):** When monitor mode is enabled, a single internal RX pump reads bytes from `IStream` into a bounded line/chunk inbox:
     - Any complete line matching `unsolicited_prefixes` (e.g., `!EVENT ...`) is ALWAYS routed immediately to the bounded unsolicited monitor queue/callback — whether idle or during an active command wait!
     - Non-unsolicited bytes during an active command are appended directly to the active command's reply collector (updating `t_last_byte` for idle-gap framing).
     - Non-unsolicited bytes arriving while no command is active are logged/delivered as unexpected unsolicited traffic (never silently discarded without diagnostic counter increment).
   - This eliminates all dual-reader races on `IStream::read()`.

### 6. Periodic Read-Only Liveness Probe (`REQ-SES-005`)

- Runs on a timer every `liveness_interval_ms` when connected in `Connected` state (skipped automatically in `ConnectedUnverified` / write-only sessions).
- Acquires `comm_mutex_` using `try_acquire_within(min(liveness_interval_ms / 4, 250ms))`. If a foreground command or bulk download already holds the lock (indicating active traffic), the probe is **deferred** to the next interval — liveness probes NEVER preempt or corrupt an in-progress bulk download.
- Sends `profile.liveness_command` (must be marked `CommandIdempotency::ReadOnlyIdempotent`).
- Resets `consecutive_failures = 0` on valid reply; increments on timeout/error. When `consecutive_failures >= liveness_max_failures`, emits `DeviceEventKind::LivenessLost` and triggers reconnection per `lifecycle-and-concurrency.md`.

### 7. Paced Bulk Binary Download & Post-Reboot Continuity (`REQ-SES-004`)

Algorithm for `bulk_download(header_cmd, payload_span, options, deadline, stop_token)`:

1. Acquire `comm_mutex_` exclusively for the entire transfer; pause liveness probes.
2. Validate `payload_span.size() <= options.max_download_bytes` (default `2 MiB` for Reference Device; configurable up to profile cap) and verify `header_cmd` contains no rejected control characters.
3. Transmit optional framing header command (e.g., `@FWBEGIN <len> <crc32><EOL>`).
4. Stream `payload_span` strictly in chunks of `chunk_size = profile.download_chunk_bytes` (default `1024` bytes):
   - Write each chunk with remaining overall `deadline` and `stop_token` (handling partial writes in a loop until chunk is completely written).
   - **NO Mid-Stream Flush/Reset Invariant:** MUST NOT invoke `flush()`, `purge()`, `reset()`, or interleave liveness probes between chunks.
   - If `download_pace_ms > 0` and more chunks remain, sleep `download_pace_ms` (interruptible by `stop_token` and virtual-clock-aware in V1 simulation).
   - Emit progress callback `{bytes_sent, total_bytes}`.
5. After final chunk, collect completion reply via standard idle-gap + hard-cap framing (e.g., `OK FW_ACCEPTED REBOOTING`).
6. **Post-Reboot Topology Continuity:** If `options.expect_reboot == true`:
   - Record pre-reboot `{logical_device_id, topology_key, previous_serial_number}`.
   - Transition connection to `Reconnecting` and poll discovery/reopen within `reboot_reconnect_window_ms` (bounded, cancellable).
   - When a device re-enumerates at the same `topology_key` (even if its `serial_number` changed, e.g., `PLREF-000001` -> `PLREF-000002`), preserve `logical_device_id`, append to `continuity_history`, emit `DeviceEventKind::ReenumeratedIdentityChanged`, verify with read-only probe, and complete `bulk_download` with `DownloadResult{verified_post_reboot = true, new_serial = ...}`.

### 8. Control-Character Injection Rejection (`REQ-SES-005`, `REQ-SEC-001`)

Any helper interpolating caller-supplied fields (key names, values, object names, LPD queue names, FTP filenames, HTTP header values) into commands or protocol headers MUST call `pl::validate_no_control_chars(field)`:
- Rejects `0x00..0x1F` (including `\r`, `\n`, `\0`, `\t`, `ESC`), `0x7F`, and UTF-8 C1 control characters (`U+0080..U+009F`).
- Protocol-specific validators additionally reject delimiter injection (e.g., `=` or whitespace in PLDL `@SET` keys; `/` or `..` in flat object names; `\r\n` in HTTP headers).
- Rejection returns `ErrorCode::InvalidArgument` BEFORE touching the communication lock or wire transport.

---

## Part B — OS-Free Connection Policy (`pl::ConnectionPolicy`)

**Normative Requirements:** `REQ-POL-001`, `REQ-POL-002`.

### 9. Pure, OS-Free Architecture

All decision logic lives in `pl::policy::ConnectionPolicyEngine`, which has **ZERO OS headers, ZERO syscalls, and ZERO wall-clock calls**. All external interactions pass through an injected `IPolicyAdapter`:

```cpp
struct IPolicyAdapter {
    virtual std::expected<OpenOutcome, Error> try_open(const LinkCandidate& c, Deadline d, std::stop_token st) = 0;
    virtual std::expected<ProbeOutcome, Error> try_probe(const ProbeSpec& p, Deadline d, std::stop_token st) = 0;
    virtual void close_current() noexcept = 0;
    virtual void wait_backoff(std::chrono::milliseconds delay, std::stop_token st) = 0;
    virtual TimePoint now() const noexcept = 0;
};
```

This guarantees exhaustive deterministic unit and property testing of every retry, sweep, fallback, cancellation, and error-summary path without physical hardware.

### 10. Normative Connection Decision State Machine

```mermaid
flowchart TD
    Start["Begin connect(target, caller_cfg, profile, deadline, stop)"] --> CheckWriteOnly{"Transport is\nWrite-Only Sink?"}
    CheckWriteOnly -- Yes --> OpenWO["Open with capped backoff retries\n(transient errors only)"]
    OpenWO -- Success --> RetWO["ConnectedUnverified\n(reason: WriteOnlyCannotProbe)"]
    OpenWO -- Fail --> RetFail["Fail + AttemptSummary"]

    CheckWriteOnly -- No --> TryCaller["Step 1: Open caller settings\n(capped backoff on transient errors)"]
    TryCaller -- Opened --> ProbeCaller{"Probe enabled?"}
    ProbeCaller -- No --> RetUnvNoProbe["ConnectedUnverified\n(reason: ProbeDisabled)"]
    ProbeCaller -- Yes --> RunProbe1["Run read-only profile probe"]
    RunProbe1 -- Match --> RetOK["Connected (Verified)"]
    RunProbe1 -- NoMatch/Timeout --> MarkClean["Record caller_opened_cleanly = true\nClose candidate"]

    TryCaller -- Transient/Hard Fail --> CheckSweep
    MarkClean --> CheckSweep{"Serial link AND\nsweep enabled AND\nNOT Bluetooth COM?"}

    CheckSweep -- Yes --> SweepLoop["Step 2: Iterate profile sweep_candidates\n(skipping caller setting, honoring deadline/stop)"]
    SweepLoop -- Open + Probe Match --> RetSwept["Connected (Verified,\nmatched_candidate)"]
    SweepLoop -- Exhausted --> CheckFallback

    CheckSweep -- No --> CheckFallback{"caller_opened_cleanly\nAND allow_send_only_fallback?"}
    CheckFallback -- Yes --> ReopenCaller["Step 3: Reopen caller settings cleanly"]
    ReopenCaller -- Success --> RetSendOnly["ConnectedUnverified\n(reason: SendOnlyNoReplyFallback)"]
    ReopenCaller -- Fail --> RetFail
    CheckFallback -- No --> RetFail
```

### 11. Normative Policy Rules

1. **Caller Settings First:** The caller's explicit settings are ALWAYS attempted first.
2. **Capped Exponential Backoff with Jitter:** Transient open failures (`Busy`, `PostEnumSilence`, `TemporarilyUnavailable`, `Timeout`) are retried up to `max_open_retries` (default `3`) with delay:
   $$\text{delay}_k = \min(\text{base\_ms} \cdot 2^k, \text{cap\_ms}) + \text{jitter}_k$$
   where $\text{jitter}_k \in [0, 0.25 \cdot \text{delay}_k]$ drawn from a deterministic PRNG seed in tests/simulation or monotonic entropy in production. Permanent errors (`InvalidArgument`, `PermissionDenied`, `NotFound`, `Unsupported`) MUST NOT waste retries (except `NotFound` during an explicit post-reboot wait window).
3. **Serial Settings Sweep:**
   - Executed ONLY for serial links where `candidate.is_bluetooth_serial == false` and `policy.enable_serial_sweep == true`.
   - Candidate order comes strictly from `profile.serial_sweep_order` (default generic order: `115200,8N1,none`, `19200,8N1,none`, `9600,8N1,none`, `38400,8N1,none`, `57600,8N1,none`, `115200,8N1,rtscts`, `19200,8N1,rtscts`, `9600,8N1,rtscts`).
   - Each candidate is verified exclusively with the **read-only** `profile.probe_command` and regex/substring `profile.probe_reply_pattern`. Mutating commands are forbidden during sweep.
4. **Send-Only Clean-Open Fallback:** If no probe receives a matching reply, but the caller's original settings opened without error (`caller_opened_cleanly == true`), the policy falls back to those settings and returns `ConnectionStatus::ConnectedUnverified` (`verified = false`, `fallback_reason = SendOnlyNoReply`), allowing send-only / 2-wire devices to function while honestly informing the caller that the device did not answer.
5. **Write-Only Immediate Connect:** For `IWriteOnlySink` transports (parallel forward channel, OS print queue), a clean open immediately succeeds as `ConnectionStatus::ConnectedUnverified` (`fallback_reason = WriteOnlyCannotProbe`); probing is never attempted.
6. **Attempt Summary on Failure:** When connection fails, the returned `pl::Error` attaches a `ConnectionAttemptSummary` containing an ordered vector of `AttemptRecord { candidate, attempt_index, open_error, os_error, probe_sent, probe_outcome, elapsed_ms, port_owner_hint }` plus `deadline_exhausted` and `cancelled` flags.

### 12. Non-Idempotent Command Resend Prohibition (`REQ-POL-002`)

Every session or protocol operation carries an explicit `CommandIdempotency` classification:

| Classification | Examples | Auto-Retry Allowed After Transmit Starts? |
|---|---|---|
| `ReadOnlyIdempotent` | `@ID?`, `@STAT?`, `@GET`, SNMP `GET`, HTTP `GET`, USB `GET_DEVICE_ID` | **Yes** (bounded by retry policy & deadline). |
| `CallerDeclaredIdempotent` | Caller explicitly sets `opts.idempotent = true` (e.g., idempotent `@SET media.darkness=15`) | **Yes** (bounded by retry policy & deadline). |
| `MutatingNonIdempotent` *(DEFAULT)* | `@PRINT`, `@PUT`, `@DEL`, `@FWBEGIN`, `@RESET`, raw print job, LPD job, HTTP `POST` | **STRICTLY FORBIDDEN** once `>= 1` byte has been handed to the OS/transport write layer and delivery outcome is unknown! |

**Rule:** If a write fails **before** any byte leaves the SDK (e.g., failed to acquire lock, port already disconnected prior to transmit), reporting failure or reconnecting before sending is safe. Once transmit has begun and a timeout, disconnect, or I/O error leaves delivery indeterminate, the SDK MUST return `ErrorCode::DeliveryIndeterminate` (with underlying error & `bytes_submitted`) and MUST NEVER silently resend — because a duplicated label print job or double-applied mutation is strictly worse than a reported failure.
