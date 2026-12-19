# Internal Automated Code & Security Review Summary

**Date:** 2026-12-13  
**Scope:** Pre-1.0 (`v0.2.1`) internal static and dynamic engineering review across all four PeripheralLink repositories (`PeripheralLink`, `PeripheralLink-Contract`, `PeripheralLink-Provider-Rfc2217`, and `PeripheralLink-Virtualization`).  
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

- **Windows WDF drivers (`PeripheralLink-Virtualization`):** All 4 MSBuild `.vcxproj` driver projects build (`/W4 /WX`, NuGet WDK `10.0.26100.6584`) with `0` `/analyze` warnings, `InfVerif /v /u` + `Inf2Cat`, and `0` CodeQL (`mustfix`/`recommended`) findings (`50311844823`). In the Server 2025 Eval KVM guest (`50311844841` on `v0.2.0` `0389b87`), `pl_vhid.sys` (`V3`), `pl_vnet.sys` (`V3`), and `pl_vusb.sys` (`V4`) were test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier (`0x001209bb`, `0` bugchecks), and `pl_vserial.dll` (`V3`, UMDF 2.33) passed in both KVM (`50311844841`, framework verifier read back before test) and hosted (`50311844823`, initial readback empty before restart). Both `pl-cli.exe` serial parity and WinUSB runs in `0389b87` used SDK commit `3485783`.
- **Native OS transports (`PeripheralLink`):** CI verifies simulated (`V1`), loopback TCP (`V2`), Linux PTY/two-namespace `veth` (`V3`), and in `main` run `50328192311` (`4646cd1`, KVM `6.12.122`): **native Linux `usbfs` USB (`V4`)**, **native Linux `AF_BLUETOOTH` RFCOMM/L2CAP (`V4`)**, and **native Linux `nl80211` Wi-Fi read-only discovery/status/scan (`V4`; association refused by design)**. Native Windows WinUSB was tested against `pl_vusb` at SDK commit `3485783` (`50311844823`/`50311844841`; SDK `v0.2.0` `4646cd1` pending lab pin update). Native Windows USBPRINT, macOS USB, native BLE GATT/SDP and Windows/macOS Bluetooth, native Wi-Fi association (and Windows/macOS scan/connect), physical parallel port I/O, and full lifecycle/reconnection state machine remain incomplete or unverified on physical hardware.
- **Linux KVM device scripts & live QEMU guests:** `PeripheralLink-Virtualization` `linux-guest-rig.yml` (`50311844882` on `v0.2.0` `0389b87`) boots KVM guests that run project tests + `pl_pty_bridge`, `pl_vtty` (`V3`, SDK `3485783`), and mainline subsystems (`dummy_hcd` `V4`, `/dev/uhid` `V3`, `mac80211_hwsim` WPA2 + UDP `V4`, `hci_vhci` `V3`). The SDK's own Linux `usbfs`, `AF_BLUETOOTH` RFCOMM/L2CAP, and `nl80211` Wi-Fi (read-only) backends are verified at `V4` in `ci.yml` (`main` `50328192311`).
- **RFC 2217 interoperability:** `PeripheralLink-Provider-Rfc2217` was verified in CI against upstream third-party `ser2net 4.6.0` over a Linux kernel PTY (`V3`) with SDK `v0.1.2` (loaded `27/27` through SDK `v0.2.0`'s `ProviderRegistry::load_plugin()` for both `v0.1.2` and `v0.2.0` headers in `50376366902`); physical RFC 2217 hardware servers (`V5`) remain untested.
