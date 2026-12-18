# Reference Device Specification — Generic Label Printer (`PL-REF-LP1`) & PLDL Command Set

This specification defines an **invented, vendor-neutral generic label-printer model** (`PL-REF-LP1`) and its invented command language (**PLDL — PeripheralLink Device Language**). It shares zero syntax, identifiers, or command names with any real manufacturer's printer language.

---

## 1. Synthetic Identity (100% Test-Designated)

| Attribute | Value | Standard / Provenance |
|---|---|---|
| Manufacturer String | `PeripheralLink Reference Lab` | Synthetic |
| Model Name | `PL-REF-LP1` | Synthetic |
| Default Serial Number | `PLREF-000001` (configurable; can rotate to `PLREF-000002` after firmware download reboot) | Synthetic |
| USB VID / PID | `0x1209` / `0x0001` | [pid.codes](https://pid.codes/1209/0001/) private test allocation (`0x1209:0x0001`–`0x000F`): **for private testing only; not unique; must not be redistributed on physical hardware** |
| USB Device Class | Printer Class `0x07`, SubClass `0x01`, Protocol `0x02` (Bidirectional); Full-Speed (64-byte Bulk OUT `0x01`, 64-byte Bulk IN `0x81`, 8-byte EP0 Control) | USB Printer Class 1.1 |
| IEEE 1284 Device ID | `MFG:PeripheralLink Reference Lab;CMD:PLDL-1;MDL:PL-REF-LP1;CLS:PRINTER;DES:Reference Generic Label Printer;SN:PLREF-000001;` | IEEE Std 1284-2000 |
| SNMP `sysObjectID` | `1.3.6.1.4.1.32473.1.1` | RFC 5612 Documentation Enterprise Number `32473` |
| SNMP `sysDescr` | `PeripheralLink Reference Label Printer PL-REF-LP1 FW 1.0.0` | RFC 1213 MIB-II |
| Test IPv4 / IPv6 | `192.0.2.10` / `2001:db8::10` (or `127.0.0.1` loopback for host V2 runs) | RFC 5737 / RFC 3849 |
| Test MAC Address | `00:00:5E:00:53:01` (docs) / `02:50:4C:00:00:01` (virtual NIC LAA) | RFC 9542 / IEEE 802 LAA |
| BLE Provisioning Service | `7eda1f2a-8e2a-41aa-bf19-c8bfb27a75e3` (Chars `d2ce8f44-c902-4f87-8d04-31c289a9cf6b` Version, `09a348f6-87fa-4e76-b07c-9a7b7e1efac5` Control Point, `edc81285-7667-4463-9dd9-331712d7c381` Data Out) | Project-defined synthetic Protobuf-over-GATT BLE Wi-Fi Provisioning Service (random RFC 4122 v4 UUIDs) |
| BLE Device Name | `PL-REF-LP1-PROV` | Synthetic |
| FTP Test Credentials | Configurable per-instance test token (no hardcoded real vendor default credentials; test fixtures pass explicit runtime token e.g. `testuser`/`testpass-ephemeral`) | Section 2.2 |

---

## 2. Multi-Interface Shared State Model

One `ReferencePrinterInstance` exposes **ten simultaneous interface bindings** sharing one synchronized internal `PrinterState` (variables, media/sensor status, stored objects, print job counters, firmware image & version, Wi-Fi provisioning state, and unsolicited event queue):

1. **USB Printer Class** (`0x07/0x01/0x02`): Bulk OUT/IN + EP0 `GET_DEVICE_ID`, `GET_PORT_STATUS`, `SOFT_RESET` + optional CDC-ACM alt personality.
2. **Serial (RS-232 / Virtual COM / PTY)**: Configurable baud/8N1/flow control (`none`, `rtscts`, `xonxoff`), CTS/DSR/DCD/RI modem lines, floating-CTS deadlock trait, wrong-line-settings mismatch trait, send-only silent trait.
3. **Parallel (IEEE 1284 Forward Sink)**: Write-only forward channel, configurable `BUSY` line stuck-high trait, `PAPER_OUT` / `FAULT` status bits.
4. **Raw TCP (default port 9100)**: Bidirectional PLDL command & print-job stream; configurable single-connection lock (`max_connections=1`).
5. **LPD / LPR (default port 515, RFC 1179)**: Accepts arbitrary queue names; receives control + data files and executes embedded PLDL print jobs.
6. **FTP (RFC 959, `/` path separator)**: Lists, stores (`STOR`), retrieves (`RETR`), and deletes (`DELE`) objects in the printer's virtual `/objects/` and `/firmware/` directories.
7. **TFTP (RFC 1350)** & **Telnet (RFC 854/855)**: Lightweight firmware/object transfer and interactive Telnet PLDL console with option negotiation (`IAC WILL ECHO`, `IAC WILL SGA`).
8. **Embedded HTTP Configuration Server**: Form/CGI endpoints (`/status`, `/config`, `/cmd`) with toggleable small fixed-buffer reply truncation unless `X-Chunked: 1` / `TE: chunked` is requested.
9. **SNMP v1/v2c Agent**: Responds to `GET`, `GETNEXT`, and `SET` on MIB-II `system` (`1.3.6.1.2.1.1.*`) and enterprise tree `1.3.6.1.4.1.32473.1.*` (status, printed label count, media darkness, speed, serial number).
10. **Bluetooth Classic SPP + BLE Wi-Fi Provisioning Service**: Classic RFCOMM carries PLDL; BLE carries ONLY the Protobuf-over-GATT BLE Wi-Fi Provisioning service (`GET_STATUS`, `START_SCAN`, `STOP_SCAN`, `SET_CONFIG`, `FORGET_CONFIG`) updating the printer's shared Wi-Fi state and advertisement flags (`provisioned`, `wifi_connected`).

**Shared State Guarantee:** Changing a variable (e.g., `@SET media.darkness=18`) over Serial or HTTP is immediately visible via `@GET media.darkness` over Raw TCP, USB, Telnet, or SNMP! Every reply is returned strictly on the interface on which its command arrived (Section 3.6).

---

## 3. PLDL — Invented Command Set

Line-oriented ASCII protocol, 8-bit byte-transparent for binary payloads. Configurable line ending (`CR`, `LF`, or `CRLF`). Replies carry **no length prefix and no end-of-message sentinel** (framing relies on idle gap + hard cap per Section 3.6!).

| Command | Read-Only? | Description & Reply Format |
|---|---|---|
| `@ID?` | Yes (Probe!) | Returns single-line identity: `PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1` |
| `@STAT?` | Yes (Liveness!) | Returns key=value status: `STATE=READY PAPER=OK COVER=CLOSED RIBBON=OK JOBS=0 TEMP_C=31` |
| `@GET <key>` | Yes | Returns `<key>=<value>` or `ERR NOT_FOUND <key>` |
| `@SET <key>=<value>` | No | Mutates allowed variable (e.g., `media.darkness`, `media.speed`, `media.width_mm`, `net.mode`, `net.ip`, `echo`, `line_ending`); returns `OK <key>=<value>` or `ERR INVALID_VALUE` |
| `@PRINT <copies>` | No | Increments `jobs_completed` and `labels_printed` by `<copies>` (bounded `1..1000`); returns `OK PRINTED <copies>` (or `ERR PAPER_OUT` / `ERR COVER_OPEN`) |
| `@LIST` | Yes | Lists stored objects: `OBJ <name> <bytes> <crc32>` per line, or `OBJ NONE` |
| `@PUT <name> <byte_len>` | No | Followed immediately by `<byte_len>` raw arbitrary 8-bit bytes (`0x00..0xFF`); stores object in virtual flash; returns `OK STORED <name> <byte_len> <crc32>` |
| `@FETCH <name>` | Yes | Returns raw stored object metadata + hex or binary payload (`OK DATA <name> <byte_len>`) |
| `@DEL <name>` | No | Deletes stored object; returns `OK DELETED <name>` or `ERR NOT_FOUND` |
| `@FWBEGIN <byte_len> <crc32>` | No | Initiates paced bulk firmware upload (`<= 2 MiB`); consumes exact `<byte_len>` raw bytes across arbitrary chunk boundaries (1 KB typical) with zero mid-stream reset; validates CRC-32; updates firmware version; optionally triggers simulated reboot & serial-number rotation if `reboot_on_fw_update` trait is enabled; returns `OK FW_ACCEPTED REBOOTING` or `ERR CRC_MISMATCH` |
| `@RESET` | No | Resets transient session buffers and optionally simulates device reboot |

**Unsolicited Status Lines:** When enabled or when state changes (cover opened, paper out, temperature warning, periodic heartbeat), the device emits unsolicited lines prefixed with `!EVENT ` (e.g., `!EVENT PAPER_LOW`, `!EVENT HEARTBEAT UPTIME=42`) at any time on active bidirectional interfaces.

---

## 4. Toggleable Compatibility Traits Matrix (All Section 3 Traits)

Compatibility baseline device traits are exposed as explicit boolean/numeric toggles in `ReferencePrinterTraits`:

| Trait Toggle | Section 3 Ref | Behaviour When Enabled |
|---|---|---|
| `usb_stall_soft_reset` | 3.1 | Endpoint 0 stalls `SOFT_RESET` (`0x21/0x02`) |
| `usb_post_enum_silence_ms` | 3.1 | Ignores transfers for N ms immediately after enumeration |
| `usb_cdc_alt_personality` | 3.1 | Exposes secondary CDC-ACM serial interface |
| `usb_multi_binding_sim` | 3.1 | Simulates simultaneous USBPRINT + WinUSB + PrintQueue bindings for same topology |
| `serial_floating_cts_deadlock` | 3.2 | Holds CTS de-asserted (`false`) so RTS/CTS writes stall until deadline |
| `serial_wrong_line_settings` | 3.2 | Corrupts/drops frames unless host sweeps to configured target baud/framing |
| `serial_send_only_silent` | 3.2 | Accepts bytes cleanly and updates state, never sends any reply |
| `serial_bt_slow_open_ms` | 3.2 | Delays open by N ms and flags port as Bluetooth SPP (skip sweep) |
| `parallel_stuck_busy` | 3.3 | Keeps IEEE 1284 `BUSY` asserted indefinitely |
| `tcp_single_connection_only` | 3.4 | Rejects/refuses second concurrent TCP connection while one is open |
| `http_fixed_buffer_bytes` | 3.4 | Truncates non-chunked HTTP responses beyond N bytes (e.g. 256 B) unless chunked requested |
| `net_dhcp_address_change` | 3.4 | Moves listening endpoint to a new address after `@SET net.ip=...` / reboot |
| `ble_require_encryption` | 3.5 | Rejects unencrypted GATT read/write with `INSUFFICIENT_ENCRYPTION` until paired |
| `ble_stale_bond_fault` | 3.5 | Rejects existing bond once until client deletes bond and re-pairs |
| `session_echo_commands` | 3.6 | Echoes every received command line before emitting its reply |
| `session_line_ending` | 3.6 | Selects `CR`, `LF`, or `CRLF` |
| `session_unsolicited_events` | 3.6 | Emits periodic/triggered `!EVENT ...` lines asynchronously |
| `session_reply_delay_ms` | 3.6 | Introduces inter-line gap testing idle-gap framing & hard-cap cutoff |
| `fw_reboot_new_serial` | 3.6 | Reboots after `@FWBEGIN` completion and re-enumerates with rotated serial number on same topology |
