# PeripheralLink Architecture Specification

## 1. System Topology

```mermaid
flowchart TB
    subgraph Apps["Consumers & Tools"]
        CLI["pl-cli"]
        Studio["PeripheralLink Studio (Win32/GDI+)"]
        JNI["Java 8 Bytecode JNI Binding"]
        MCP["MCP Virtual-Lab Server"]
        Runner["Multi-Interface Scenario Runner"]
        ExtApp["Third-Party / Independent OS Apps"]
    end

    subgraph ProjectA["PeripheralLink (Project A — User-Mode C++23 SDK)"]
        CABI["Stable C ABI (include/pl/c_api.h)"]
        Session["Device-Session Layer (3.6) & Connection Policy (9.4)"]
        Profiles["Device Profile Engine (JSON Schema)"]
        Proto["Protocol Modules (Raw/LPD/FTP/TFTP/Telnet/HTTP/SNMP/BLE-Prov/Tier2)"]
        Registry["Open Provider Registry & Dynamic Plugin Loader"]
        Caps["Capability Interfaces: IDevice | IStream | IDatagram | IMessage | IWriteOnlySink | IUsbEndpoint | IGattAttribute | IRawFrame | IManagement"]
        Sim["Discrete-Event Simulation Core + Fault Injection + Reference Device + Recorder (PCAPNG/btsnoop)"]
        Diag["Structured Diagnostics Bus (Callbacks + Ring Buffer)"]
        Providers["Built-in Providers: serial | usb | parallel | bluetooth | ethernet | wifi"]
        OOT["Out-of-Tree Provider Plugin: rfc2217 (.dll/.so)"]
    end

    Contract["PeripheralLink-Contract (Freestanding C11 v0.1.1, PLK1 wire major 1)"]

    subgraph ProjectB["PeripheralLink-Virtualization (Project B)"]
        WinDrv["Windows: UMDF2 Serial | KMDF UdeCx USB | VHF HID | NetAdapterCx NIC"]
        LinVirt["Linux: PTY | netns/veth/TUN/netem | dummy_hcd/ConfigFS/USB-IP | hci_vhci | mac80211_hwsim"]
        QEMU["QEMU QMP Orchestrator (UART/Parallel/USB/NIC)"]
    end

    CLI & Studio & MCP & Runner --> Session & Proto & Registry & Sim
    JNI --> CABI --> Session & Registry & Diag
    Session --> Profiles & Caps
    Proto --> Caps
    Registry --> Providers & OOT
    Providers --> Sim
    Providers --> Contract
    Contract --> WinDrv & LinVirt & QEMU
    ExtApp --> WinDrv & LinVirt & QEMU
```

## 2. Capability Interfaces

No transport is forced into a single byte-stream abstraction. Every open handle inherits `IDevice` and exposes zero or more orthogonal capability interfaces via string-keyed lookup (`query_capability("stream")`, etc.):

| Capability String | C++ Interface | Applicable Transports | Key Operations |
|---|---|---|---|
| `"device"` | `IDevice` | All | `identity()`, `descriptor()`, `state()`, `capabilities()`, `open()`, `close()`, `reset()`, `subscribe_events()` |
| `"stream"` | `IStream` | Serial, TCP, RFCOMM/SPP, CDC-ACM, USB Printer bulk pipes, PTY/pipe/socket, RFC 2217 | `read(span, deadline, stop)`, `write(span, deadline, stop)`, `drain(deadline, stop)`, `flush()`, `available_bytes()` |
| `"datagram"` | `IDatagram` | UDP (unicast/broadcast/multicast), L2CAP seqpacket | `send_to(bytes, peer, deadline, stop)`, `recv_from(buf, deadline, stop)`, `max_datagram_size()` |
| `"message"` | `IMessage` | HTTP request/response, CoAP, QMP | `transact(MessageReq, deadline, stop)` |
| `"write_only_sink"` | `IWriteOnlySink` | Parallel forward channel, OS Print Queue (RAW) | `write_sink(span, deadline, stop)`, `drain_sink(deadline, stop)` (compile-time & runtime impossible to call `read`) |
| `"usb_endpoint"` | `IUsbEndpoint` | USB WinUSB/libusb/UdeCx/sim, USBPRINT IOCTL bridge | `descriptors()`, `claim_interface()`, `set_alt_setting()`, `control_transfer()`, `bulk_transfer()`, `interrupt_transfer()`, `clear_halt()`, `bus_reset()` |
| `"gatt_attribute"` | `IGattAttribute` | Bluetooth LE GATT | `discover_services()`, `read_char()`, `write_char()`, `subscribe_notify()`, `mtu()`, `security_level()` |
| `"raw_frame"` | `IRawFrame` | Raw Ethernet / VLAN (extended) | `send_frame()`, `recv_frame()`, `mtu()`, `vlan_tag()` |
| `"management"` | `IManagement` | Adapters, Wi-Fi scan/assoc, BT pairing, port ownership, Project B virtual lifecycle | `list_adapters()`, `port_owner()`, `pair()`, `remove_bond()`, `wifi_scan()`, `virtual_create()`, `virtual_remove()` |

Explicit adapters (Planned — Not Yet Implemented in `v0.1.1`):
- `GattByteStreamAdapter` (*planned*): explicitly layers a byte stream over TX/RX GATT characteristics (never hides `IGattAttribute`).
- `HttpMessageStreamAdapter` (*planned*): explicitly tunnels line/command payloads over HTTP CGI/form templates defined by a device profile.

## 3. Identity, Multi-Binding Deduplication & Reboot Continuity (Section 9.3)

A `DeviceIdentity` separates:
- **`logical_device_id`**: stable UUID/hash assigned by the SDK for the logical unit.
- **`topology_key`**: bus-anchored physical/virtual location (e.g. `usb-bus:1:port:2.1`, `pci:0000:00:14.0`, `virtual:sim-0`).
- **`hardware_ids`**: optional `{vid, pid, serial_number, ieee1284_id, mac_address, snmp_sys_object_id, bt_address}`.
- **`bindings`**: vector of `DeviceBinding` entries (e.g. one USB printer simultaneously reachable via `usbprint://...`, `winusb://...`, and `printqueue://...`), deduplicated into ONE `DeviceRecord` via shared `topology_key` or `(vid, pid, serial_number)` correlation!
- **`continuity_history`**: when a device reboots after bulk download and re-enumerates on the same `topology_key` with a different `serial_number`, the SDK emits `DeviceEventKind::ReenumeratedIdentityChanged` and preserves `logical_device_id` linkage while recording both previous and current serial numbers.

IP addresses, MAC addresses, COM port names, and USB bus addresses are explicitly tagged as **transient locators**, never permanent identities.

## 4. Port Ownership & Recovery Separation (Section 9.7)

- **Read-only diagnosis (`diagnose_port_owner` — partially implemented / OS lookups planned):** Reports structured error context (`ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` / `EBUSY`). Automated Restart Manager / Print Spooler queue ownership lookup on Windows and `/proc/*/fd` owner scanning on Linux are **planned / not yet implemented in `v0.1.1`**.
- **Forcible recovery (`ForceRecoveryPolicy` — Planned, Not Yet Implemented in `v0.1.1`):** Planned separate opt-in privileged module, disabled by default, refusing execution unless explicitly authorized by operator flag + target VM/lab guard, recording every action to the audit log, and restoring pre-state on completion. No forcible recovery module exists in `v0.1.1`.

## 5. Structured Diagnostics Bus (Section 9.8)

Every SDK event is a `DiagnosticEvent`:
- `uint64_t seq`, `int64_t timestamp_ns`
- `DiagLevel level` (`Trace`, `Debug`, `Info`, `Warn`, `Error`, `Critical`)
- `std::string source`, `std::string operation`
- `int32_t pl_error`, `int64_t os_error` (raw Win32 `GetLastError()` / `WSAGetLastError()` / POSIX `errno`)
- `uint64_t request_id`, `std::string device_id`, `std::string correlation_id`
- `std::string message`
- `bool payload_redacted` (payload logging is **OFF by default**; enabled only explicitly and subject to credential redaction).

Supports both push callback sinks and a fixed-capacity lock-bounded ring buffer (`poll_diagnostics`) for JNI / C ABI / GUI polling.
