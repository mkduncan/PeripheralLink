# Writing and Loading External Device Profiles

PeripheralLink ships **only** generic interface profiles (`profiles/generic-stream.json`, `profiles/generic-printer.json`) and the synthetic Reference Label Printer profile (`profiles/pl-ref-lp1.json`). Real product profiles live outside the core repository as versioned JSON files validated against [`schemas/device-profile.schema.json`](../../schemas/device-profile.schema.json) (JSON Schema Draft 2020-12).

## 1. Profile Structure

A valid profile declares its schema version, optional probe/readiness behavior, connection-policy defaults, framing/session rules, and capability overrides:

```json
{
  "schema_version": "1.0.0",
  "profile_id": "com.example.lab-thermal-generic",
  "display_name": "Example Generic Line-Oriented Peripheral",
  "transport_hints": ["serial", "ethernet", "usb"],
  "session": {
    "line_ending": "CRLF",
    "idle_gap_ms": 50,
    "max_reply_ms": 1500,
    "strip_command_echo": false,
    "unsolicited_prefix": "!EVENT "
  },
  "connection_policy": {
    "max_retries": 3,
    "initial_backoff_ms": 100,
    "max_backoff_ms": 1000,
    "serial_sweep_enabled": true,
    "serial_sweep_candidates": [
      {"baud_rate": 115200, "data_bits": 8, "parity": "N", "stop_bits": 1, "flow_control": "none"},
      {"baud_rate": 9600, "data_bits": 8, "parity": "N", "stop_bits": 1, "flow_control": "none"}
    ],
    "probe_command": "@ID?",
    "probe_expect_prefix": "PL-REF-",
    "probe_timeout_ms": 300,
    "allow_unverified_send_only": true
  },
  "bulk_download": {
    "chunk_size_bytes": 1024,
    "inter_chunk_delay_ms": 2,
    "flush_before_close": false
  }
}
```

## 2. Safety & Validation Rules

1. **No Embedded Secrets:** Never place Wi-Fi passphrases, FTP passwords, SNMP community strings, or private keys in a profile. Pass credentials at runtime via caller API arguments or environment variables; PeripheralLink redacts sensitive fields from logs and captures automatically.
2. **Idempotent Probes Only:** `probe_command` MUST be strictly read-only and idempotent (e.g., an identification or status query). Connection sweeps NEVER transmit mutating commands.
3. **Control-Character Rejection:** Profile commands and header templates are checked for CR/LF/NUL injection before transmission (`REQ-SES-005`).
4. **Schema Validation:** External profiles are rejected before any I/O occurs if they violate `schemas/device-profile.schema.json` or exceed bounded JSON depth/size limits (`max_depth=32`, `max_bytes=1 MiB`).

## 3. Loading an External Profile

### From `pl-cli`
```powershell
pl-cli --profile path\to\my-device.profile.json --json send sim-tcp:192.0.2.10:9100 "@ID?"
```

### From C++23
```cpp
auto prof = pl::DeviceProfile::load_from_file("path/to/my-device.profile.json");
if (!prof) { /* inspect prof.error().code and message */ }
pl::DeviceSession session(*device, prof->session_config());
```

### From Java 8+ (JNI)
```java
try (PeripheralLink pl = new PeripheralLink();
     PeripheralLink.DeviceHandle dev = pl.connect("sim-tcp:192.0.2.10:9100", 1000);
     PeripheralLink.SessionHandle sess = dev.openSession("pl-ref-lp1")) {
    String reply = sess.sendCommand("@ID?", true, 1000);
}
```
