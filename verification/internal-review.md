# Internal Automated Code & Security Review Summary

**Date:** 2026-12-13  
**Scope:** Pre-1.0 (`v0.1.2`) internal static and dynamic engineering review across all four PeripheralLink repositories (`PeripheralLink`, `PeripheralLink-Contract`, `PeripheralLink-Provider-Rfc2217`, and `PeripheralLink-Virtualization`).  
**Authorship & Review Note:** This is an **internal engineering review** conducted during pre-release hardening (not an independent third-party external security audit). Live test executions on clean committed trees are tracked separately in each repository's `docs/VERIFICATION.md`.

---

## 1. Key Areas Hardened Prior to Initial Release (`v0.1.0`)

1. **Wire & Protocol Parsing Hardening:**
   - Replaced loose hex parsing in the HTTP chunked decoder (`src/protocols/protocols.cpp`) with strict `std::from_chars` checks, subtraction-form bounds, and a 4 MiB body cap.
   - Enforced normative URI envelope checks (`<= 2048` bytes, no control chars, spaces, malformed `%XX`, or `..` traversal) in `pl::validate_uri_envelope()`.
   - Guarded empty FTP `RETR`/`DELE` arguments, HTTP method/path CRLF smuggling, BLE Protobuf RSSI signed-overflow edge cases, and multi-block TFTP `RRQ`/`WRQ` limits.
2. **Memory, Concurrency & ABI Safety:**
   - Added C++ exception firewalls across `extern "C"` entry points in `src/core/c_api.cpp` with two-call buffer sizing.
   - Added reference-counted plugin module lifetime management (`ProviderRegistry::RegisteredEntry`) so dynamically loaded providers outlive `ProviderRegistry` destruction while devices remain open.
   - Added `GetOverlappedResult` IRP drain after `CancelIoEx` in Windows overlapped I/O paths and eliminated detached client threads in `ReferenceTcpServer`.
   - Hardened `bindings/java/native/pl_jni.c` with NULL checks, `off`/`len` array bounds checks, and dynamic buffer sizing.
   - Moved `DeviceSession` unsolicited callbacks outside mutex locks and switched to `std::timed_mutex` with explicit `DeliveryIndeterminate` reporting on post-transmit non-idempotent failures.
3. **Host Safety & Identifier Hygiene:**
   - Externalized the proprietary-name denylist out of `scripts/hygiene_scan.py` (passed via `--denylist <path>`), switched virtual USB test identifiers to pid.codes private test IDs (`0x1209:0x0001`–`0x000F`, private testing only), replaced non-LAA test MAC addresses with RFC 9542 documentation MACs (`00:00:5E:00:53:xx`), and eliminated shell command injection in `linux/network/pl_net_virt.sh`.
   - Tightened MCP server policy enforcement (`src/mcp/main.cpp`) and lab VM safety checks (`lab-provisioning/guest-wdk-build-and-verify.ps1`).

---

## 2. Known Pre-1.0 Limitations & Open Engineering Work

This review explicitly does **not** claim production readiness. Major open areas documented in each repository's `README.md` and `docs/VERIFICATION.md` include:

- **Windows WDF drivers (`PeripheralLink-Virtualization`):** All 4 MSBuild `.vcxproj` driver projects build (`/W4 /WX`, NuGet WDK `10.0.26100.6584`, `KMDF 1.33`, `UMDF 2.33`, `UdeCx 1.1`, `NetAdapterCx 2.5`) with `0` `/analyze` warnings, pass `InfVerif /v /u` + `Inf2Cat` + `signtool verify /v /pa`, and pass CodeQL (`mustfix`/`recommended`, `0` findings) in `windows-driver-rig.yml` (`49080355806` on `main` `9a0575e`); on hosted `windows-2025` (`TESTSIGNING` on), all 4 drivers (`pl_vserial`, `pl_vhid`, `pl_vnet`, `pl_vusb`) were test-signed with a throwaway certificate and loaded with the framework verifier enabled (`VerifierOn=1` readback, Driver Verifier flags `0x00000000`), each answering `HELLO` + 1 control request. In `windows-guest-rig.yml` (`49073090586` on PR #12 head `2a60fc7`, tree matching `main` `1512dbb`), `pl_vhid.sys`, `pl_vnet.sys`, and `pl_vusb.sys` loaded in a Windows Server 2025 Evaluation KVM guest under Driver Verifier (`0x001209bb`, `load: 1 / unload: 1`, `0` bugchecks). **No data has passed through any driver yet;** full functional IOCTLs, HID client report round-trips, `pl_vserial` COM naming, `pl_vnet` broker TX/RX datapath, and `pl_vusb` broker URB queue remain open.
- **Native OS transports (`PeripheralLink`):** CI verifies simulated (`V1`), loopback TCP (`V2`), Linux PTY/two-namespace `veth` (`V3`, `main` run `50210609254`), **native Linux `usbfs` USB (`V4`, `main` run `50210609254` on `fb90a78`)**, and **native Linux `AF_BLUETOOTH` RFCOMM/L2CAP & `nl80211` Wi-Fi discovery/status/scan (`V4`, PR #10 run `50218134168` on `ba776fc`, KVM `6.12.122`)**. Native Windows/macOS USB (WinUSB/USBPRINT discovery, IOKit), native BLE GATT/SDP and Windows/macOS Bluetooth, native Wi-Fi association (and Windows/macOS scan/connect), physical parallel port I/O, and full lifecycle/reconnection state machine remain incomplete or unverified on physical hardware.
- **Linux KVM device scripts & live QEMU guests:** `PeripheralLink-Virtualization` `linux-guest-rig.yml` (`49627897274` on `main` `e28f08c`) boots KVM guests that run project tests + `pl_pty_bridge` and exercise mainline subsystems with system tools (`/dev/uhid` `V3`, `mac80211_hwsim` WPA2 + UDP `V4`, `hci_vhci` 2 controllers with no traffic `V3`). The SDK's own Linux `usbfs`, `AF_BLUETOOTH` RFCOMM/L2CAP, and `nl80211` Wi-Fi (read-only) backends are now verified at `V4` in `ci.yml` (`50218134168`); adding `pl_vtty` and live `pl_qemu_orchestrator` guest runs remains open.
- **RFC 2217 interoperability:** `PeripheralLink-Provider-Rfc2217` is verified in CI against upstream third-party `ser2net 4.6.0` over a Linux kernel PTY (`V3`), in addition to its loopback/simulated RFC 2217 server; physical RFC 2217 hardware servers (`V5`) remain untested.
