# Internal Automated Code & Security Review Summary

**Date:** 2026-12-11  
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

- **Windows WDF drivers (`PeripheralLink-Virtualization`):** All 5 WDK C sources compile with `/W4 /WX` (0 errors) and link cleanly into unsigned binaries (`pl_vhid.sys`, `pl_vnet.sys`, `pl_vusb.sys`, `pl_vserial.dll`) against NuGet WDK `10.0.28000.3231` in CI (**never loaded**). `InfVerif`, test-signing, Driver Verifier, `pl_vnet` host packet datapath, and VM execution remain open pending a disposable Windows VM.
- **Native OS transports (`PeripheralLink`):** Native Windows/Linux hardware paths (WinUSB/USBPRINT discovery, native Bluetooth, physical parallel port I/O, full lifecycle/reconnection state machine) are incomplete or unverified on physical hardware; CI currently verifies simulated (`V1`), loopback TCP (`V2`), and Linux PTY/two-namespace `veth` (`V3`, run `48729583755`) paths.
- **Linux V4 kernel modules & live QEMU guests:** `dummy_hcd`, `hci_vhci`, `mac80211_hwsim`, and live QEMU guest execution require a dedicated Linux/QEMU VM and remain `blocked`.
- **RFC 2217 interoperability:** `PeripheralLink-Provider-Rfc2217` is verified in CI against upstream third-party `ser2net 4.6.0` over a Linux kernel PTY (`V3`), in addition to its loopback/simulated RFC 2217 server; physical RFC 2217 hardware servers (`V5`) remain untested.
