# PeripheralLink Transport Semantics & Fidelity Levels Specification

**Document ID:** `PL-SPEC-TRANS-001`  
**Version:** `1.0.0`  
**Status:** Normative  
**Traces To:** `REQ-USB-001..007`, `REQ-SER-001..008`, `REQ-PAR-001..003`, `REQ-NET-001..006`, `REQ-BT-001..004`, `REQ-WIFI-001..002`, `REQ-ARCH-001`, `REQ-VIRT-002`

Key words `MUST`, `MUST NOT`, `SHALL`, `SHOULD`, and `MAY` are interpreted per RFC 2119.

---

## 1. Semantic Non-Collapse Principle

Interfaces differ fundamentally in framing, directionality, addressing, control-plane state, and failure semantics. PeripheralLink MUST NOT collapse dissimilar transports behind a single byte-stream abstraction (`REQ-ARCH-001`). Every transport provider exposes `IDevice` plus the exact orthogonal capability interfaces matching its native semantics:

| Interface Family | Primary Capabilities | Optional / Extended Capabilities | Explicit Adapters Only |
|---|---|---|---|
| **Serial** | `"device"`, `"stream"` | `"management"` (port ownership, virtual COM lifecycle) | — |
| **USB** | `"device"`, `"usb_endpoint"` | `"stream"` (Printer bulk pipes, CDC-ACM), `"write_only_sink"` (OS Print Queue RAW), `"management"` | — |
| **Parallel** | `"device"`, `"write_only_sink"` | `"stream"` (only where OS exposes reverse-channel IEEE 1284), `"management"` | — |
| **Bluetooth Classic** | `"device"`, `"stream"` (RFCOMM/SPP) | `"datagram"` (L2CAP seqpacket), `"management"` (adapter, pairing, SDP) | — |
| **Bluetooth LE** | `"device"`, `"gatt_attribute"` | `"management"` (adapter, scan, bond/pair, RSSI) | `GattByteStreamAdapter` (explicit opt-in over TX/RX chars) |
| **Ethernet / IP** | `"device"`, `"stream"` (TCP), `"datagram"` (UDP), `"message"` (HTTP) | `"raw_frame"` (Ethernet/VLAN, extended), `"management"` (adapters, ARP/neighbor, netns) | `HttpMessageStreamAdapter` (profile-driven HTTP tunnel) |
| **Wi-Fi** | `"device"`, `"management"` (adapter, scan, state, explicit assoc) | Reuses Ethernet/IP `"stream"`, `"datagram"`, `"message"` bound to the wireless interface (ZERO duplication) | — |

---

## 2. Serial (RS-232 / RS-422 / RS-485 / Virtual COM / PTY)

**Normative Requirements:** `REQ-SER-001` through `REQ-SER-008`.

### 2.1 Transport Semantics

1. **Framing & Line Coding:** Full-duplex asynchronous byte stream with configurable baud rate (standard `300..921600` plus arbitrary non-standard and high USB-serial rates up to OS driver limits), data bits (`5`, `6`, `7`, `8`), parity (`None`, `Even`, `Odd`, `Mark`, `Space`), and stop bits (`1`, `1.5`, `2`).
2. **Flow Control:** `None`, `RTS/CTS` (hardware), `DTR/DSR` (hardware), and `XON/XOFF` (software, `0x11`/`0x13`).
   - **Floating-CTS Deadlock Rule (`REQ-SER-002`):** On a 3-wire RS-232 cable with `RTS/CTS` enabled, `CTS` remains de-asserted and writes block indefinitely if unbounded. Every serial `write()` and `drain()` MUST enforce a caller `pl::Deadline` and `std::stop_token`. When a write times out with zero bytes transmitted while `flow_control == RtsCts` and modem status reports `CTS == false`, the transport MUST diagnose and surface `ErrorCode::FlowControlBlocked` (with diagnostic detail `"RTS/CTS enabled but CTS is de-asserted"`).
3. **Modem Control & Status Lines:** Explicit control of output lines (`DTR`, `RTS`, `BREAK`) and inspection of input lines (`CTS`, `DSR`, `DCD`, `RI`).
4. **Line Modes (`REQ-SER-007`):**
   - **RS-232** full-duplex (3-wire or full-wire).
   - **RS-422** balanced full-duplex point-to-point/multidrop.
   - **RS-485** half-duplex with hardware/driver RTS-direction toggle (`TIOCSRS485` on Linux; software/simulated RTS turnaround delay where OS lacks native RS-485 IOCTL) and addressed multidrop arbitration in simulation.
5. **Line Errors:** Framing (`CE_FRAME`), parity (`CE_RXPARITY`), receiver overrun (`CE_OVERRUN` / `CE_RXOVER`), and break interrupt (`CE_BREAK`) MUST be surfaced as structured diagnostics and optionally error callbacks/counters.
6. **Port Classification (`REQ-SER-005`, `REQ-SER-006`):**
   - **Bluetooth SPP COM ports** (detected via Windows PnP `BTHENUM` / Bluetooth device class or Linux `/dev/rfcomm*`): flagged `is_bluetooth_serial = true`. Line coding changes are advisory/no-op on the RF link; open deadlines default to an extended window (e.g., `10 000 ms`) for radio link setup; the Connection Policy MUST skip baud/framing sweeps.
   - **Non-peripheral ports** (management-engine serial-over-LAN ports, virtual print-monitor COM ports, internal debug ports): flagged `deprioritized = true` with `PortClassification` metadata so discovery lists them clearly without probing them ahead of peripheral ports.
7. **Port Ownership & Recovery (`REQ-SER-008`):** `ERROR_ACCESS_DENIED` / `ERROR_SHARING_VIOLATION` / `EBUSY` triggers read-only ownership inspection (`diagnose_port_owner`), reporting owning PID/process/service where OS permissions allow.

### 2.2 UART Behavior Comparison Matrix Across Backends

Every backend MUST honestly declare which UART behaviors it reproduces. Pseudo-terminals do **not** emulate physical UART timing or modem wires, and callers MUST NOT treat PTY tests as proof of RS-232 hardware flow control.

| UART Behavior | Physical Hardware (V5) | Windows UMDF2 Virtual Serial (V3) | Linux PTY `/dev/ptmx` (V3) | QEMU Emulated 16550A UART (V4) | V1 In-Process Sim (V1) |
|---|---|---|---|---|---|
| **OS-visible port / third-party app access** | Yes (`COMn` / `/dev/tty*`) | Yes (`COMn` via `SerCx2`/UMDF2) | Yes (`/dev/pts/N`) | Yes (guest `COM1` / `/dev/ttyS0`) | No (in-process only) |
| **Baud-rate bit pacing** | Hardware clock exact | Configurable in user-mode peer | **No** (kernel ring buffer runs at memory speed unless throttled by peer) | Optional/throttled via chardev | Exact virtual-clock bit timing (`10 bits/byte` for `8N1`) |
| **Data/parity/stop mismatch corruption** | Hardware framing/parity error | Simulated via peer contract (`PL_SERIAL_OP_SET_LINE_CODING`) | **No** (`termios` stored, bytes unaltered by kernel PTY) | Partial (guest LSR/LCR registers modeled by 16550A) | Exact mismatch detection & configurable byte corruption/drop |
| **RTS/CTS hardware flow control & floating-CTS block** | Electrical pin gating | Modeled via `IOCTL_SERIAL_SET_HANDFLOW` + modem-line contract | **No** (`CRTSCTS` flag accepted, no hardware CTS gating) | Modeled via 16550A MCR/MSR registers | Exact CTS/RTS state machine & floating-CTS write deadlock |
| **DTR/DSR/DCD/RI/BREAK modem lines** | Electrical pins | Supported via `IOCTL_SERIAL_GET_MODEMSTATUS` / `SET_BREAK` | **Limited** (no peer-controllable CTS/DSR/DCD/RI; `tcsendbreak` is no-op/signal) | Full 16550A MSR/MCR/LCR register semantics | Full peer-controllable line state & event notifications |
| **Framing / parity / overrun error injection** | Electrical/FIFO faults | Supported via `PL_SERIAL_OP_INJECT_ERROR` -> `ClearCommError` | **No** (not injectable through standard PTY slave) | Supported via 16550A LSR interrupt bits | Deterministic per-byte/scheduled injection |
| **Bounded Tx drain (`FlushFileBuffers`/`tcdrain`)** | Drains UART shift register | Drains driver TX queue up to deadline/cancel | Drains PTY kernel buffer (may block if master stops reading -> bounded via thread/poll) | Drains 16550A TX FIFO | Virtual-clock TX queue drain with strict deadline/cancel |
| **RS-485 direction control & multidrop bus** | Transceiver/driver dependent | Simulated via peer topology | **No** (`TIOCSRS485` returns `ENOTTY`) | Guest driver dependent | Full half-duplex bus arbitration & collision/turnaround modeling |
| **Surprise removal / hot-plug** | Physical unplug | Supported via `PL_OP_DEVICE_REMOVE` PnP removal | Master FD close -> `EIO`/`SIGHUP` on slave | QMP `device_del` / chardev disconnect | Immediate deterministic `DeviceRemoved` event |

---

## 3. USB

**Normative Requirements:** `REQ-USB-001` through `REQ-USB-007`.

### 3.1 Core Semantics & Non-Negotiable Rules

1. **Connector Shapes Are Not Transports:** USB-A, USB-B, USB-C, and Micro-USB are mechanical/electrical connectors. USB semantics are governed exclusively by bus topology, device speed (Low/Full/High/SuperSpeed), descriptors (Device, Configuration, Interface, Endpoint, String, BOS), transfer types (Control, Bulk, Interrupt; Isochronous extended), and interface class specifications.
2. **No Autonomous Driver Rebinding (`REQ-USB-007`):** PeripheralLink MUST NEVER detach a kernel driver from real physical hardware or install a replacement driver (e.g., overwriting a class driver with WinUSB) without explicit owner approval.
3. **Transfer Semantics:**
   - **Control (EP0):** 8-byte setup packet + optional IN/OUT data phase + status phase. Full-speed embedded printers commonly have `bMaxPacketSize0 = 8`.
   - **Bulk (IN/OUT):** Reliable byte-stream-like packets with explicit short-packet / Zero-Length Packet (ZLP) boundaries. Full-speed bulk max packet size is commonly `64` bytes (`512` bytes High-Speed).
   - **Interrupt:** Bounded-latency periodic transfers (used by HID and CDC-ACM notification endpoints).
   - **Isochronous (Extended):** Time-bounded without retransmission.
   - **Stall Handling:** Endpoint STALL (`HALT`) MUST be reported explicitly as `ErrorCode::Stalled` (`PL_CSTATUS_STALLED`); callers or class helpers clear bulk/interrupt halts via `CLEAR_FEATURE(ENDPOINT_HALT)`. On EP0 control transfers, STALL is protocol-level and self-clears on the next SETUP packet.
   - **Post-Enumeration Silence (`REQ-USB-005`):** Embedded peripherals frequently ignore transfers for 100–2000 ms immediately after USB configuration/enumeration. Opening and initial probing MUST apply bounded wait-and-retry with backoff rather than treating the first timeout as permanent failure or resetting/uninstalling the device.

### 3.2 Windows Multi-Path Access & Deduplication (`REQ-USB-003`, `REQ-USB-004`)

On Windows, a USB printer-class device may be bound to the in-box USB printer class driver (`usbprint.sys`), a vendor bulk driver, or WinUSB, and simultaneously have a Windows Print Spooler queue holding the port. PeripheralLink MUST reach the unit without rebinding drivers via automatic path selection:

| Access Path | OS Interface / Driver | Capabilities Exposed | Directionality | Class Control Requests | When Selected Automatically |
|---|---|---|---|---|---|
| **1. Class Driver (`usbprint`)** | `GUID_DEVINTERFACE_USBPRINT` (`{28D78FAD-5A12-11D1-AE5B-0000F803A8C2}`), `CreateFileW` + `OVERLAPPED` | `"device"`, `"stream"`, `"usb_endpoint"` (class IOCTL subset) | Bidirectional (Bulk OUT/IN) | `IOCTL_USBPRINT_GET_1284_ID`, `IOCTL_USBPRINT_GET_LPT_STATUS`, `IOCTL_USBPRINT_SOFT_RESET` | Preferred when bound to in-box class driver and port is not exclusively locked by spooler. |
| **2. Generic Driver (`winusb` / `libusb` / `usbfs`)** | `WinUsb_Initialize` (Windows) / `usbdevfs` or dynamic `libusb-1.0` (Linux/macOS) | `"device"`, `"usb_endpoint"`, `"stream"` (when bulk IN+OUT pair exists) | Bidirectional + full EP0/descriptor access | Direct EP0 SETUP (`0xA1/0x00`, `0xA1/0x01`, `0x21/0x02`) | Preferred when device is already bound to WinUSB/generic driver or for vendor-defined bulk devices. |
| **3. OS Print Queue (`printqueue`)** | Windows Print Spooler (`OpenPrinterW`, `StartDocPrinterW` with `RAW` datatype, `WritePrinter`) / CUPS raw queue | `"device"`, `"write_only_sink"` | **Write-only** (reads forbidden by capability type) | None (spooler owns port) | Automatic fallback when spooler port monitor holds exclusive lock on `usbprint`, or when explicitly requested via `printqueue:<name>`. |

**Multi-Binding Deduplication (`REQ-USB-004`):** One physical/virtual USB unit exposed simultaneously as a `USBPRINT` interface, a `WinUSB` interface, and a Print Spooler queue MUST be correlated via parent PnP `CM_Get_Parent` / USB hub+port `topology_key` (and secondary `(VID, PID, SerialNumber)` match) and reported as **one** `DeviceRecord` containing multiple ordered `DeviceBinding` entries.

**Permission & Ownership Diagnostics:** Open failures (`ERROR_ACCESS_DENIED`, `ERROR_SHARING_VIOLATION`, `EACCES`, `EBUSY`) MUST explain whether the Print Spooler, another process, missing udev permissions, or a bound kernel driver owns the interface.

### 3.3 Supported USB Classes (`REQ-USB-001`, `REQ-USB-002`, `REQ-USB-006`)

| USB Class | Classification | Class/Sub/Proto | Specific Semantic Rules |
|---|---|---|---|
| **Printer Class** | **Core** | `0x07 / 0x01 / 0x01..0x03` | Bidirectional (`0x02`) uses 1 Bulk OUT + 1 Bulk IN; unidirectional (`0x01`) exposes `"write_only_sink"`. Class requests: `GET_DEVICE_ID` (`bmRequestType=0xA1, bRequest=0x00`, 2-byte big-endian length prefix + IEEE 1284 `KEY:VAL;` pairs), `GET_PORT_STATUS` (`0xA1, 0x01`, 1-byte bitmask: Bit 5 Paper Empty, Bit 4 Select, Bit 3 Not Error), `SOFT_RESET` (`0x21, 0x02`). **Mandatory tolerance:** STALL on `SOFT_RESET` MUST be treated as normal/non-fatal (`REQ-USB-002`), logged at `Info`/`Debug`, and MUST NOT fail the connection. |
| **CDC-ACM** | **Core** | `0x02 / 0x02` (+ Data `0x0A`) | Alternative serial personality on multi-mode devices; exposes OS virtual COM / `/dev/ttyACM*` or direct bulk+control (`SET_LINE_CODING`, `SET_CONTROL_LINE_STATE`). |
| **HID** | **Core** | `0x03 / *` | Report-oriented Interrupt IN/OUT + Feature reports via `hidsdi.h` (Windows) / `hidraw` (Linux) / virtual VHF (Windows) / UHID (Linux). Note: Windows VHF creates a virtual HID device without emulating a USB host controller; fidelity reports keep this distinction explicit. |
| **Vendor-Defined Bulk** | **Core** | `0xFF / *` | Endpoints and protocol rules supplied strictly by an external Device Profile (`REQ-ARCH-007`); zero product-specific hardcoding. |
| **Composite Devices** | **Core** | `0x00` or `0xEF/0x02/0x01` (IAD) | Multiple interfaces (e.g., Printer + CDC-ACM) grouped under one `logical_device_id` with per-interface claim/release and alternate-setting selection. |
| **USBTMC & Hubs** | **Extended** | `0xFE/0x03`, `0x09` | Documented in interface inventory; USBTMC message framing (`DevDepMsgOut`/`In`), hub topology inspection. |
| **Mass Storage** | **Virtual Test Fixture Only** | `0x08 / 0x06 / 0x50` | Used solely as a synthetic virtual test fixture for composite/enumeration tests; not a general storage client. |

---

## 4. Parallel (IEEE Std 1284)

**Normative Requirements:** `REQ-PAR-001` through `REQ-PAR-003`.

### 4.1 Modes & Signal Semantics

1. **Forward Channel (Compatibility Mode):** Host-to-device byte transfers gated by `nBusy` (status pin 11, inverted in PC SPP status register) and `Strobe`/`nAck` handshaking. Many embedded devices implement **only** the forward channel, so no reverse-channel read is possible; verification MUST occur over another link or state oracle.
   - **Typed Write-Only Safety:** When a parallel port only supports forward writes, the transport exposes `"write_only_sink"` and MUST NOT expose `"stream"`.
   - **Stuck-BUSY Boundedness (`REQ-PAR-001`):** A printer or instrument can hold `BUSY` asserted indefinitely (paper out, cover open, thermal pause, disconnected cable). Every write and flush MUST enforce `pl::Deadline` and `std::stop_token` (using Windows `OVERLAPPED` + `CancelIoEx` or non-blocking/timed `ppdev` polling) and return `ErrorCode::Timeout` or `ErrorCode::DeviceBusy` without hanging the caller or shutdown thread.
2. **IEEE 1284 Reverse & Bidirectional Modes (`REQ-PAR-002`):**
   - Negotiation via IEEE 1284 extensibility request bytes: `0x00` (Nibble), `0x04` (Nibble Device ID), `0x01` (Byte), `0x10` (ECP), `0x40` (EPP).
   - Status lines: `BUSY`, `ACK`, `PAPER_OUT` (`PError`), `SELECT`, `FAULT` (`nFault`).
   - Control lines: `STROBE`, `AUTOFD`, `INIT` (`nInit`), `SELECTIN`.

### 4.2 Operating System Limits & Hardware Distinctions (`REQ-PAR-003`)

| Platform | Native API & Capabilities | Explicit OS Limitation |
|---|---|---|
| **Windows (Host)** | `\\.\LPTn` (`CreateFileW` overlapped forward writes, `CancelIoEx`) + Windows Print Spooler RAW queue | Standard Win32 user-mode API does **not** expose direct IEEE 1284 nibble/byte/ECP/EPP register negotiation or arbitrary status/control pin toggling on `LPTn` without kernel support (`IOCTL_PAR_*` requires specific class driver access). PeripheralLink reports reverse-channel/pin control as `ErrorCode::Unsupported` on Windows host when unavailable. |
| **Linux (Host / QEMU Guest)** | `parport` / `ppdev` (`/dev/parportN`: `PPCLAIM`, `PPNEGOT`, `PPGETSTATUS`, `PPWCONTROL`, `PPSETMODE`, `IEEE1284_MODE_*`, `PPRELEASE`) | Requires `/dev/parportN` device permissions (`lp` group) and physical or QEMU-emulated parallel controller hardware. |
| **macOS** | None (no native IEEE 1284 parallel port subsystem) | V1/V2 simulation only; native client reports `ErrorCode::Unsupported`. |

- **True Parallel vs. USB-to-Parallel Adapter (`REQ-PAR-003`):** USB-to-parallel cables enumerate as **USB Printer Class (`0x07/0x01`)**, not IEEE 1284 register-level parallel ports, and do not expose `ppdev`/`LPT` control registers. Discovery MUST classify them under `usb` (never mislabeling them as native parallel ports).
- **No Unrestricted Port I/O:** PeripheralLink MUST NEVER grant user-mode applications raw x86 `IN`/`OUT` (`0x378`/`0x278`) port I/O access (`REQ-PAR-003`, `REQ-SEC-001`).

---

## 5. Bluetooth (Classic & Low Energy)

**Normative Requirements:** `REQ-BT-001` through `REQ-BT-004`.

### 5.1 Common Semantics

- Adapter enumeration, radio power/discoverability state, inquiry/LE scan discovery, RSSI, connection parameters, disconnect events, and permission/radio-off diagnostics.
- Pairing and bonding lifecycle MUST explicitly support **stale-bond replacement** (removing an invalidated OS/virtual bond and re-pairing cleanly when a peer rejects an outdated LTK/link key) (`REQ-BT-001`).
- Every connected Bluetooth link MUST surface its **Security Level** (`BluetoothSecurityLevel`) to the caller:
  - `Level1_None`: No encryption, no authentication.
  - `Level2_UnauthenticatedEncryption`: Encrypted, paired without MITM protection (e.g., LE JustWorks).
  - `Level3_AuthenticatedEncryption`: Encrypted with MITM protection (Passkey/Numeric Comparison/OOB).
  - `Level4_AuthenticatedSecureConnections`: LE Secure Connections with 128-bit strength and MITM protection.

### 5.2 Bluetooth Classic (`REQ-BT-002`)

- **RFCOMM / SPP:** Accessible via native Bluetooth sockets (`AF_BTH` / `BTHPROTO_RFCOMM` on Windows; `AF_BLUETOOTH` / `BTPROTO_RFCOMM` on Linux) OR via OS-created Bluetooth COM ports (delegating to the Serial provider with `is_bluetooth_serial = true`). Exposes `"device"` + `"stream"`.
- **L2CAP:** Packet-preserving channels exposing `"device"` + `"datagram"` (seqpacket) or `"stream"`.
- **SDP:** Service discovery resolving RFCOMM channel numbers and UUIDs.
- **HID (Extended):** Classic Bluetooth HID and HID over GATT (HOGP).

### 5.3 Bluetooth Low Energy (GATT Attribute Model vs. Stream Layering) (`REQ-BT-003`)

1. **Attribute-First Principle:** BLE GATT is transaction- and attribute-oriented (services, characteristics, descriptors, MTU-bounded reads/writes, notifications, and indications). The BLE transport MUST expose `"gatt_attribute"` (`IGattAttribute`) directly and MUST NOT disguise GATT behind a generic serial/stream abstraction.
2. **Explicit Stream Layering:** When a device runs a byte stream over GATT TX/RX characteristics, callers MUST opt into `pl::adapters::GattByteStreamAdapter`, which explicitly chunks writes to `effective_mtu - 3` bytes, preserves notification ordering, and keeps underlying `IGattAttribute` security/MTU properties inspectable.
3. **MTU & Framing:** Effective ATT payload is `ATT_MTU - 3` (minimum 20 bytes at default MTU 23; up to 512 bytes when negotiated).

### 5.4 BLE Wi-Fi Provisioning Service (`REQ-BT-004`)

PeripheralLink implements a project-defined synthetic Protobuf-over-GATT BLE Wi-Fi Provisioning Service (random RFC 4122 v4 UUIDs; not a vendor UUID):

- **Primary Service UUID:** `7eda1f2a-8e2a-41aa-bf19-c8bfb27a75e3`
- **Characteristics:**
  - Version (`d2ce8f44-c902-4f87-8d04-31c289a9cf6b`): Read — protocol version.
  - Control Point (`09a348f6-87fa-4e76-b07c-9a7b7e1efac5`): Write + Indicate/Notify — carries command requests and responses.
  - Data Out (`edc81285-7667-4463-9dd9-331712d7c381`): Notify — carries asynchronous scan results and state updates.
- **Message Framing:** Exactly **one complete bounded Protobuf message per GATT write or notification** (no arbitrary multi-message stream concatenation; payload size strictly bounded to `<= 4096` bytes and validated by a fuzzed first-party Protobuf codec).
- **Operations:** `GET_STATUS (0)`, `START_SCAN (1)`, `STOP_SCAN (2)`, `SET_CONFIG (3)`, `FORGET_CONFIG (4)`.
- **Advertisement Parsing:** Extracts Service Data flags for `provisioned` and `wifi_connected` during passive LE scanning.
- **Encryption-Triggered Pairing & Stale Bonds:** Characteristics require link encryption (`INSUFFICIENT_ENCRYPTION` triggers OS/virtual pairing on first access). If a stale bond causes authentication failure, the client surfaces `ErrorCode::StaleBond` and supports explicit bond removal + re-pairing.
- **Dedicated Role:** Devices using LE solely for Wi-Fi provisioning carry no application/print data over BLE.

> [!WARNING]
> **Unauthenticated Pairing Security Warning (`REQ-BT-004`, Section 7.4 & 14):**
> Many headless peripherals pair over BLE without user authentication (LE JustWorks, `Level2_UnauthenticatedEncryption`). While the radio link is encrypted against passive eavesdroppers (especially with LE Secure Connections), an active man-in-the-middle (MITM) attacker within radio range during initial pairing can intercept everything crossing the link — **including Wi-Fi SSIDs and passphrases (PSKs)**.
>
> Accordingly, PeripheralLink MUST:
> 1. Surface `BluetoothSecurityLevel` on every provisioning session and status result.
> 2. Emit a `Warn`-level structured diagnostic event (`ble.unauthenticated_pairing_warning`) whenever credentials are transmitted over `Level1_None` or `Level2_UnauthenticatedEncryption`.
> 3. Display a visible security warning in CLI (`pl-cli provision`) and Studio GUI, and NEVER log transmitted Wi-Fi passphrases.

---

## 6. Ethernet & IP Networking

**Normative Requirements:** `REQ-NET-001` through `REQ-NET-006`.

1. **Addressing:** Full dual-stack IPv4 and IPv6, including bracketed IPv6 literals (`[2001:db8::10]:9100`) and RFC 6874 link-local zone IDs (`[fe80::1%25eth0]:9100`), while preserving compatibility with IPv4-only embedded peripherals.
2. **Capabilities & Protocols:**
   - **TCP (`"stream"`):** Non-blocking connect with strict deadline, TCP keepalive (`SO_KEEPALIVE` + idle/interval where OS supports), `TCP_NODELAY` configurable, local interface/IP bind (`SO_BINDTODEVICE` / `bind()`), concurrent connection pool, and graceful handling of **single-connection embedded devices** (port 9100 refusing/resetting a second connection while one session is active -> maps cleanly to `ErrorCode::DeviceBusy` / `ConnectionRefused` without dropping the active session).
   - **UDP (`"datagram"`):** Unicast, directed broadcast, and multicast (`IP_ADD_MEMBERSHIP` / `IPV6_JOIN_GROUP`), preserving datagram boundaries.
   - **TLS:** Provided strictly via OS Schannel (Windows) or system OpenSSL 3.x (Linux/macOS) with full hostname and certificate-chain verification by default.
   - **Raw Frames (`"raw_frame"`, Extended):** Raw Ethernet and 802.1Q VLAN tagging only where explicitly authorized by OS privilege.
   - **Tier 1 Protocol Modules (separate from transports):** Raw TCP (port 9100), LPD/LPR (RFC 1179, port 515, arbitrary queue names), FTP (RFC 959, `/` separator), TFTP (RFC 1350), Telnet (RFC 854/855), HTTP/1.1 (with explicit handling of small fixed-buffer truncation and chunked response opt-in), and SNMP v1/v2c (`GET`/`GETNEXT`/`SET`, primary identity `sysObjectID`, fallback `sysDescr`).
3. **Discovery Policy (`REQ-NET-004`):**
   - Standards-based and passive methods run FIRST: neighbor/ARP cache lookup (`GetIpNetTable2` / `/proc/net/arp` + `rtnetlink`) with MAC-prefix matching, plus Tier 2 mDNS/DNS-SD and SSDP listeners when enabled.
   - Active probing (bounded TCP connect on configured raw port + SNMP `sysObjectID` query) MUST be **explicitly opt-in**, **confined strictly to caller-specified CIDR subnets**, and **capped in host count** (default cap `256` hosts, hard max `4096`, bounded concurrency & per-host deadline).
4. **Address Shift & Reboot Continuity:** IP and MAC addresses are transient locators. When a device changes address (DHCP <-> static) or reboots after reconfiguration, continuity is tracked via `logical_device_id`, `mac_address`, `snmp_sys_object_id`, and serial number.
5. **Host Network Isolation (`REQ-NET-006`):** PeripheralLink MUST NEVER modify host routing tables or bridge virtual networks onto physical adapters without explicit owner approval.

---

## 7. Wi-Fi

**Normative Requirements:** `REQ-WIFI-001`, `REQ-WIFI-002`.

1. **Management Surface (`"management"`):** Adapter enumeration, passive/active scan results (SSID, BSSID, channel/frequency, security suite, RSSI), current connection state, and asynchronous interface-change notifications via Windows Native Wifi (`wlanapi.h`) and Linux `nl80211`/`cfg80211`.
2. **Strict Non-Mutation Default (`REQ-WIFI-001`):** Association and disassociation occur **ONLY** upon explicit caller request. PeripheralLink MUST NEVER alter saved host wireless profiles or credentials autonomously. Access-point mode is classified **Extended** (only where OS exposes it).
3. **Zero IP Transport Duplication (`REQ-WIFI-002`):** Once associated, all TCP, UDP, HTTP, LPD, FTP, TFTP, Telnet, and SNMP traffic over Wi-Fi uses the exact Ethernet/IP transport providers bound to the wireless interface's local IP/interface index.
4. **Virtualization:** On Linux (in a capable VM/host with root + `mac80211_hwsim` + `hostapd`/`wpa_supplicant`), V4 simulates real virtual radios, APs, stations, scanning, WPA2/WPA3 authentication success/failure, roaming, and RSSI/channel impairment. On Windows host, native Wi-Fi virtualization is experimental/blocked; V1/V2 virtual radio + provisioning simulation is verified.

---

## 8. Fidelity Levels (V0–V5) & Software Limits

### 8.1 Normative Definitions

| Level | Name | Definition | What It Proves | What It Does NOT Prove |
|---|---|---|---|---|
| **V0** | Not Implemented | No implementation exists for this interface/platform cell. | Nothing. | Everything. |
| **V1** | In-Process Model | In-process deterministic discrete-event mock or behavioral device model (`pl::sim`). | SDK logic, parsers, session framing, connection policy, fault recovery, state machines, determinism. | OS API calls, kernel buffering, IPC serialization, driver compatibility, physical hardware. |
| **V2** | Out-of-Process User-Mode Sim | Separate simulator process communicating over local sockets/pipes/PTYs/loopback TCP/UDP or `PLK1` control plane. | Cross-process framing, real OS socket/pipe I/O, service-crash recovery, multi-client contention, protocol interoperability with external user-mode clients. | Kernel PnP/IRP lifecycle, OS class driver binding, USB/PCI bus timing, physical electrical/RF layers. |
| **V3** | OS-Visible Virtual Device | Virtual device or interface registered with the host OS (Windows UMDF2 COM, NetAdapterCx NIC; Linux PTY, TUN/TAP, `veth`, `netns`). | Unmodified third-party OS apps & OS utilities can open, configure, and transact with the device through normal OS APIs. | Hardware controller register/DMA timing, native bus host-controller stack (e.g., xHCI/16550A), physical hardware quirks. |
| **V4** | Emulated Bus / Controller | Emulated bus or host controller exercising the OS's unmodified native driver stack (Windows KMDF UdeCx; Linux `dummy_hcd`, `hci_vhci`, `mac80211_hwsim`; QEMU UART/Parallel/USB/NIC). | Native OS bus/class driver interoperability (e.g., in-box `usbprint.sys`, Windows Print Spooler, Linux `parport`, BlueZ HCI, `cfg80211`). | Physical electrical signaling, analog RF behavior, real silicon errata, physical cable faults. |
| **V5** | Physical Hardware Verified | Recorded interoperability test evidence gathered against physical hardware. | End-to-end real-world interoperability with that specific hardware unit & firmware version. | Generalization to untested firmware revisions or untested hardware models. |

**Strict Fidelity Invariant:** A result at fidelity level $V_k$ NEVER establishes the guarantees of level $V_{k+1}$. Every test record, matrix cell, benchmark, and CLI/GUI report MUST carry its exact achieved fidelity level.

### 8.2 Explicit Software Verification Limits

Software simulation and virtualization (V1–V4) **cannot** verify and MUST explicitly disclaim:
- **Electrical & Physical Layer:** RS-232/485 voltage swings, ground loops, cable capacitance, termination reflections, USB D+/D− eye diagrams, VBUS inrush/brownout, parallel port TTL rise times, ESD/EMI noise.
- **Radio Frequency (RF) Layer:** 2.4/5/6 GHz multipath fading, co-channel interference, antenna gain, regulatory transmit power limits, Bluetooth/Wi-Fi coexistence timing on real silicon.
- **Physical Mechanics & Vendor Firmware Quirks:** Real thermal printhead/stepper timing, physical media jam mechanics, undocumented real-device silicon errata, and proprietary firmware edge cases outside an external user profile.

### 8.3 Current Platform Fidelity Status (Aligned with Recorded Verification)

| Interface Family | Windows (Target / Current Pre-1.0 Status) | Linux (Target / Current Pre-1.0 Status) | macOS (Target / Current Status) |
|---|---|---|---|
| **Serial** | Target V3 (UMDF2 COM) / Current: **V1 simulated tested**; Win32 COM path unverified on physical hardware; `pl_vserial.dll` (UMDF 2.33, **V3**) was test-signed with a throwaway certificate and loaded in a disposable virtual machine, in CI run `50311844841` (`PeripheralLink-Virtualization` `v0.2.0` `0389b87`, running SDK `3485783` `pl-cli.exe`, framework verifier read back before test in KVM; hosted job `155191845164` read back empty before restart) | Target V3 (PTY / `pl_vtty`), V4 (QEMU UART) / Current: **V1 simulated & V3 Linux PTY verified** (`50328192311`); `pl_vtty` (**V3**, `50311844882`, SDK `3485783`) and QEMU client tracked in `PeripheralLink-Virtualization` | Target V3 (PTY) / **V1 simulated in CI** |
| **USB** | Target V4 (KMDF UdeCx) / Current: **V1 simulated tested**; native WinUSB tested at SDK `v0.3.0` (`4a43596`) against `pl_vusb.sys` (`0x1209:0x0004`, `PeripheralLink-Virtualization` `v0.3.1` `2133765`, `50475457675`/`50475457720`/`50479358965`, `5/5` per rig, `comp_fail=0` across 5 consecutive guest runs; `unverified` unit-tested in `v0.3.1` with injected tree + `--self-test-planted-v4`); `pl_vhid.sys` (**V3**) and `pl_vusb.sys` (**V4**) were test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier (`0x001209bb`, non-zero counters), in CI run `50475457720` | Target V4 (`dummy_hcd`/ConfigFS/USB-IP) / Current: **V4 native Linux `usbfs` verified in `v0.3.0` (`4a43596`) CI (`50453409685`, KVM `6.12.122` KASAN+UBSAN+lockdep)** against ConfigFS `sslb` (`0x1209:0x0006`, incl. mid-transfer unplug `DeviceRemoved`), `printer` (`0x1209:0x0001`, incl. `pl-cli`), `acm` (`0x1209:0x0002`), `hid` (`0x1209:0x0003`, interrupt OUT/IN + timeout), and `ecm` (`0x1209:0x0007`, alt-setting `0->1->0` + bulk frame); zero new dependencies | Target V2 / **V1 simulated in CI (IOKit unimplemented)** |
| **Parallel** | Target V2 host, V4 QEMU guest / Current: **V1 simulated tested** (native Win32 LPT unverified on hardware); V4 QEMU open | Target V4 (QEMU `parport`/`ppdev`) / Current: **V1 simulated tested**; `ppdev` & QEMU open | Target V2 / **V1 simulated in CI** |
| **Bluetooth (Classic + LE)** | Design notes only (no Windows virtual radio) / Current: **V1 simulated only** | Target V3 (`hci_vhci`) / Current: **V3 native Linux `AF_BLUETOOTH` Classic RFCOMM/L2CAP verified in `v0.3.0` (`4a43596`) CI (`50453409685`, KVM `6.12.122` KASAN+UBSAN+lockdep, 2 `hci_vhci` + `btvirt` controllers, 3 cycles, `0` failures; unified to **V3** across both repos in `v0.3.1`)**; BLE GATT & SDP remain V1 simulated | Target V2 / **V1 simulated in CI (CoreBluetooth unimplemented)** |
| **Ethernet / IP** | Target V3 (NetAdapterCx) / Current: **V1 simulated & V2 out-of-process loopback TCP verified**; `pl_vnet.sys` (**V3**, bidirectional UDP payloads) was test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier (`0x001209bb`, non-zero counters), in CI run `50311844841` | Target V3 (TAP/`veth`/`netns`) / Current: **V1 simulated, V2 loopback & V3 two-namespace `veth` verified** (`50328192311`) | Target V2 / **V1/V2 simulated & loopback in CI** |
| **Wi-Fi** | Design notes only (no Windows virtual radio) / Current: **V1 simulated tested**; native `wlanapi` adapter enumeration only (`unverified`) | Target V4 (`mac80211_hwsim`) / Current: **V4 native Linux `nl80211` discovery/status/scan, opt-in association & SDK UDP over `wlan1` verified in `82ab7a0` CI (`50527516111`, KVM `6.12.122` vs `mac80211_hwsim` + `hostapd`, `PL-Hwsim-TestNet`)**; association is refused by default (`PermissionDenied`), opt-in `allow_explicit_associate` associates via ephemeral `wpa_supplicant`, and UDP round-trips through the SDK UDP provider bound to `wlan1` via `SO_BINDTODEVICE` (`SDK_WIFI_UDP_ROUNDTRIP_OK`, `rx=2->4`, `tx=4->6`, `bad_iface_rejected=1`; `V4` strictly on `mac80211_hwsim`, `unverified` otherwise) | Target V2 / **V1 simulated in CI (CoreWLAN unimplemented)** |
