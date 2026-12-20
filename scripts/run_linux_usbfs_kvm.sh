#!/usr/bin/env bash
set -euo pipefail

PINNED_KERNEL_VERSION="6.12.123"
PINNED_KERNEL_SHA256="392e4f76ff9c70efabf4dc6d35ed340934b8b8c58e1c02fe8e19c53d842d37d5"

CHECK_PIN_ONLY=0
if [ "${1:-}" = "--check-pin" ]; then
    CHECK_PIN_ONLY=1
fi

KVER="${KERNEL_VERSION:-$PINNED_KERNEL_VERSION}"
KSHA="${KERNEL_SHA256:-$PINNED_KERNEL_SHA256}"
if [ "$KVER" != "$PINNED_KERNEL_VERSION" ]; then
    echo "ERROR: Debug kernel version mismatch: got '$KVER', pinned '$PINNED_KERNEL_VERSION'" >&2
    exit 1
fi
if [ "$KSHA" != "$PINNED_KERNEL_SHA256" ]; then
    echo "ERROR: Debug kernel SHA-256 pin mismatch: got '$KSHA', pinned '$PINNED_KERNEL_SHA256'" >&2
    exit 1
fi
echo "Pinned debug kernel verified: version=$KVER sha256=$KSHA"
if [ "$CHECK_PIN_ONLY" -eq 1 ]; then
    exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK_ROOT="${SDK_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
VIRT_ROOT="${VIRT_ROOT:-$(cd "$SDK_ROOT/../PeripheralLink-Virtualization" && pwd)}"
BUILD_DIR="${BUILD_DIR:-$SDK_ROOT/build/linux-x64-modern}"
CACHE_DIR="${CACHE_DIR:-/tmp/pl-debug-kernel-cache}"
OUT_DIR="${OUT_DIR:-/tmp/pl-usbfs-kvm-out}"
WORK_DIR="${WORK_DIR:-/tmp/pl-debug-kernel-work}"
IO_DIR="${IO_DIR:-${RUNNER_TEMP:-$PWD/.pl-usbfs-vng-io}/pl-usbfs-vng}"
FRAG_PATH="$VIRT_ROOT/rigs/linux/kasan-lockdep.config"
EXTRA_FRAG="$SDK_ROOT/scripts/sdk-kvm-extra.config"

mkdir -p "$CACHE_DIR" "$OUT_DIR" "$WORK_DIR" "$IO_DIR/out" "$IO_DIR/stage/bin" "$IO_DIR/stage/virt"
trap 'cp -f "$IO_DIR/out/"* "$OUT_DIR/" 2>/dev/null || true' EXIT

test -f "$FRAG_PATH" || { echo "ERROR: Missing kernel config fragment: $FRAG_PATH" >&2; exit 1; }
test -f "$EXTRA_FRAG" || { echo "ERROR: Missing extra kernel config fragment: $EXTRA_FRAG" >&2; exit 1; }
for bin in pl-cli test_usb test_linux_usbfs_gadget_v4 test_linux_bt_wifi_v4; do
    test -x "$BUILD_DIR/$bin" || { echo "ERROR: Missing built binary: $BUILD_DIR/$bin" >&2; exit 1; }
    cp "$BUILD_DIR/$bin" "$IO_DIR/stage/bin/"
done
rm -rf "$IO_DIR/stage/virt/linux"
cp -R "$VIRT_ROOT/linux" "$IO_DIR/stage/virt/linux"

if [ ! -e /dev/kvm ] || [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    echo "ERROR: /dev/kvm is missing or inaccessible" >&2
    ls -l /dev/kvm 2>/dev/null || true
    exit 1
fi

FRAG_SHA="$(cat "$FRAG_PATH" "$EXTRA_FRAG" | sha256sum | awk '{print $1}')"
STAMP="${KVER}:${PINNED_KERNEL_SHA256}:${FRAG_SHA}"

if [ -f "$CACHE_DIR/bzImage" ] && [ -f "$CACHE_DIR/STAMP" ] && [ -f "$CACHE_DIR/PGP_VERIFIED" ] && [ -d "$CACHE_DIR/mods/lib/modules" ] && [ "$(cat "$CACHE_DIR/STAMP")" = "$STAMP" ] && [ "$(cat "$CACHE_DIR/PGP_VERIFIED")" = "true" ]; then
    echo "=== Debug kernel cache HIT ($STAMP, PGP verified) ==="
else
    echo "=== Building Linux $KVER with KASAN + UBSAN + lockdep + dummy_hcd/ConfigFS ==="
    TARBALL="linux-${KVER}.tar.xz"
    SIGNFILE="linux-${KVER}.tar.sign"
    BASE_URL="https://cdn.kernel.org/pub/linux/kernel/v6.x"
    curl -fsSL -o "$WORK_DIR/sha256sums.asc" "$BASE_URL/sha256sums.asc"
    curl -fsSL -o "$WORK_DIR/$SIGNFILE" "$BASE_URL/$SIGNFILE"
    curl -fsSL -o "$WORK_DIR/$TARBALL" "$BASE_URL/$TARBALL"

    EXPECTED_SHA="$(awk -v tb="$TARBALL" '$2 == tb { print $1; exit }' "$WORK_DIR/sha256sums.asc")"
    test -n "$EXPECTED_SHA" || { echo "ERROR: Missing SHA-256 for $TARBALL in sha256sums.asc" >&2; exit 1; }
    if [ "$EXPECTED_SHA" != "$PINNED_KERNEL_SHA256" ]; then
        echo "ERROR: Upstream sha256sums.asc disagrees with pinned SHA-256 for $TARBALL: got $EXPECTED_SHA pinned $PINNED_KERNEL_SHA256" >&2
        exit 1
    fi
    ACTUAL_SHA="$(sha256sum "$WORK_DIR/$TARBALL" | awk '{print $1}')"
    if [ "$PINNED_KERNEL_SHA256" != "$ACTUAL_SHA" ]; then
        echo "ERROR: SHA-256 mismatch for $TARBALL: expected $PINNED_KERNEL_SHA256 got $ACTUAL_SHA" >&2
        exit 1
    fi
    echo "Verified $TARBALL pinned SHA-256: $ACTUAL_SHA"

    export GNUPGHOME="$WORK_DIR/gnupg"
    rm -rf "$GNUPGHOME"
    mkdir -p "$GNUPGHOME"
    chmod 700 "$GNUPGHOME"
    KEY_GREGKH="647F28654894E3BD457199BE38DBBDC86092693E"
    KEY_SASHAL="E27E5D8A3403A2EF66873BBCDEA66FF797772CDC"
    gpg --batch --locate-keys gregkh@kernel.org sashal@kernel.org || \
        gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys "$KEY_GREGKH" "$KEY_SASHAL" || \
        gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "$KEY_GREGKH" "$KEY_SASHAL"

    rm -f "$WORK_DIR/gpg-status.txt"
    xz -cd "$WORK_DIR/$TARBALL" | gpg --batch --status-fd 3 --verify "$WORK_DIR/$SIGNFILE" - 3>"$WORK_DIR/gpg-status.txt"
    cat "$WORK_DIR/gpg-status.txt"
    grep -E -q "^\[GNUPG:\] VALIDSIG (${KEY_GREGKH}|${KEY_SASHAL})\\b" "$WORK_DIR/gpg-status.txt" || {
        echo "ERROR: PGP VALIDSIG check failed for $TARBALL ($SIGNFILE)" >&2
        exit 1
    }
    echo "Verified kernel tarball PGP signature ($SIGNFILE)"

    rm -rf "$WORK_DIR/src"
    mkdir -p "$WORK_DIR/src"
    tar -C "$WORK_DIR/src" --strip-components=1 -xf "$WORK_DIR/$TARBALL"
    rm -f "$WORK_DIR/$TARBALL"

    SRC="$WORK_DIR/src"
    make -C "$SRC" x86_64_defconfig
    "$SRC/scripts/kconfig/merge_config.sh" -m -O "$SRC" "$SRC/.config" "$FRAG_PATH" "$EXTRA_FRAG"
    make -C "$SRC" olddefconfig

    for opt in \
        CONFIG_KASAN=y CONFIG_UBSAN=y CONFIG_PROVE_LOCKING=y CONFIG_MODULES=y \
        CONFIG_USB_DUMMY_HCD=m CONFIG_USB_CONFIGFS=m CONFIG_USB_CONFIGFS_F_LB_SS=y \
        CONFIG_USB_CONFIGFS_ACM=y CONFIG_USB_CONFIGFS_F_PRINTER=y \
        CONFIG_USB_CONFIGFS_ECM=y CONFIG_USB_PRINTER=m CONFIG_USB_ACM=m; do
        grep -q "^${opt}$" "$SRC/.config" || { echo "ERROR: Missing $opt in merged .config" >&2; exit 1; }
    done

    make -C "$SRC" -j"$(nproc)" bzImage modules

    KREL="$(make -s -C "$SRC" kernelrelease)"
    rm -rf "$CACHE_DIR/mods"
    mkdir -p "$CACHE_DIR/mods"
    make -C "$SRC" INSTALL_MOD_PATH="$CACHE_DIR/mods" INSTALL_MOD_STRIP=1 modules_install
    PATH="/sbin:/usr/sbin:$PATH" depmod -b "$CACHE_DIR/mods" "$KREL"

    cp "$SRC/arch/x86/boot/bzImage" "$CACHE_DIR/bzImage"
    printf '%s\n' "$KREL" > "$CACHE_DIR/KREL"
    printf '%s\n' "$STAMP" > "$CACHE_DIR/STAMP"
    printf 'true\n' > "$CACHE_DIR/PGP_VERIFIED"

    rm -rf "$WORK_DIR/src" "$GNUPGHOME"
fi

cat > "$IO_DIR/guest_usbfs_v4_test.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

GUEST_OUT="$1"
IO_ROOT="$(dirname "$GUEST_OUT")"
mkdir -p "$GUEST_OUT"

echo "=== Guest Kernel ==="
uname -a
dmesg > /tmp/boot-dmesg.txt
grep -q 'Hypervisor detected: KVM' /tmp/boot-dmesg.txt || { echo "ERROR: Guest dmesg does not show KVM" >&2; exit 1; }

test -r /proc/config.gz
zcat /proc/config.gz > /tmp/proc-config.txt
for opt in CONFIG_KASAN=y CONFIG_UBSAN=y CONFIG_PROVE_LOCKING=y CONFIG_USB_DUMMY_HCD=m CONFIG_USB_CONFIGFS_ECM=y CONFIG_BT_HCIVHCI=m CONFIG_BT_RFCOMM=m CONFIG_MAC80211_HWSIM=m; do
    grep -q "^${opt}$" /tmp/proc-config.txt || { echo "ERROR: Runtime /proc/config.gz missing $opt" >&2; exit 1; }
done

export LLVM_PROFILE_FILE="$GUEST_OUT/kvm-%p.profraw"
GUEST_FAIL=0
{
    echo "=== Running SDK unit test_usb ==="
    "$IO_ROOT/stage/bin/test_usb"

    echo "=== Running SDK V4 usbfs ConfigFS gadget verification ==="
    "$IO_ROOT/stage/bin/test_linux_usbfs_gadget_v4" \
        --virt-root "$IO_ROOT/stage/virt" \
        --pl-cli "$IO_ROOT/stage/bin/pl-cli" \
        --out-json "$GUEST_OUT/usbfs-v4-kvm-summary.json"
} | tee "$GUEST_OUT/usbfs-v4-test.log" || GUEST_FAIL=1

{
    echo "=== Running SDK V4 native Bluetooth (RFCOMM/L2CAP) & Wi-Fi (nl80211) verification ==="
    "$IO_ROOT/stage/bin/test_linux_bt_wifi_v4" \
        --out-json "$GUEST_OUT/bt-wifi-v4-kvm-summary.json"
} | tee "$GUEST_OUT/bt-wifi-v4-test.log" || {
    GUEST_FAIL=1
    cp -f /tmp/pl_btvirt_v4.log /tmp/pl_hostapd_v4.log "$GUEST_OUT/" 2>/dev/null || true
    cat /tmp/pl_btvirt_v4.log 2>/dev/null || true
    cat /tmp/pl_hostapd_v4.log 2>/dev/null || true
}
if [ "$GUEST_FAIL" -ne 0 ]; then
    dmesg > "$GUEST_OUT/guest-dmesg.txt" 2>/dev/null || true
    chmod -R a+rX "$GUEST_OUT"
    exit 1
fi

dmesg > "$GUEST_OUT/guest-dmesg.txt"
grep -E -q '(KASAN|KernelAddressSanitizer)' "$GUEST_OUT/guest-dmesg.txt" || { echo "ERROR: KASAN init not found in dmesg" >&2; exit 1; }
grep -E -q '(Lock dependency validator|lockdep)' "$GUEST_OUT/guest-dmesg.txt" || { echo "ERROR: lockdep init not found in dmesg" >&2; exit 1; }

FAULT_RE='(^|[] ])(BUG:|Oops:|KASAN:|UBSAN:|Call Trace:|WARNING: CPU:|general protection fault|possible circular locking dependency|---\[ end trace)'
if grep -E -q "$FAULT_RE" "$GUEST_OUT/guest-dmesg.txt"; then
    echo "ERROR: Sanitizer/lockdep/kernel warning detected in dmesg:" >&2
    grep -E -n "$FAULT_RE" "$GUEST_OUT/guest-dmesg.txt" >&2
    exit 1
fi

chmod -R a+rX "$GUEST_OUT"
echo "LINUX_USBFS_V4_KVM_PASS"
EOF
chmod +x "$IO_DIR/guest_usbfs_v4_test.sh"

timeout 300s vng --force-9p --run "$CACHE_DIR/bzImage" --memory 2G --cpus 2 --user root --rwdir="$IO_DIR" --rodir="/lib/modules=$CACHE_DIR/mods/lib/modules" -- bash "$IO_DIR/guest_usbfs_v4_test.sh" "$IO_DIR/out"

cp -f "$IO_DIR/out/"* "$OUT_DIR/"
python3 - "$OUT_DIR/usbfs-v4-kvm-summary.json" "$OUT_DIR/bt-wifi-v4-kvm-summary.json" <<'PY'
import json, sys
for p in sys.argv[1:]:
    d = json.load(open(p, encoding="utf-8"))
    print(f"=== {p} ===")
    print(json.dumps(d, indent=2))
    assert d.get("status") == "pass", f"{p}: status != pass ({d})"
    assert int(d.get("failures", 1)) == 0, f"{p}: failures != 0 ({d})"
u = json.load(open(sys.argv[1], encoding="utf-8"))
assert u["gadgets"]["ecm_0x1209_0x0007"]["alt_setting_ok"] is True, "ecm alt_setting_ok failed"
assert u["gadgets"]["ecm_0x1209_0x0007"]["invalid_alt_rejected_ok"] is True, "ecm invalid_alt_rejected_ok failed"
assert u["gadgets"]["ecm_0x1209_0x0007"]["alt1_bulk_ok"] is True, "ecm alt1_bulk_ok failed"
assert u["gadgets"]["sslb_0x1209_0x0006"]["unplug_ok"] is True, "unplug_ok failed"
assert u["gadgets"]["hid_0x1209_0x0003"]["timeout_ok"] is True, "hid timeout_ok failed"
assert u["gadgets"]["hid_0x1209_0x0003"]["interrupt_ok"] is True, "hid interrupt_ok failed"
bw = json.load(open(sys.argv[2], encoding="utf-8"))
assert bw["wifi"]["assoc_denied_ok"] is True, "wifi assoc_denied_ok failed"
assert bw["wifi"]["assoc_ok"] is True, "wifi assoc_ok failed"
assert bw["wifi"]["udp_ok"] is True, "wifi udp_ok failed"
assert bw["wifi"]["sdk_udp_ok"] is True, "wifi sdk_udp_ok failed"
assert bw["wifi"]["sdk_udp_bind_invalid_rejected_ok"] is True, "wifi sdk_udp_bind_invalid_rejected_ok failed"
assert "test_python_udp_ok" not in bw["wifi"], "legacy test_python_udp_ok must not be present"
assert bw["wifi"]["non_hwsim_unverified_ok"] is True, "wifi non_hwsim_unverified_ok failed"
print("KVM_V4_PHASE_B_JSON_GATES_OK")
PY
grep -q 'SDK_WIFI_UDP_ROUNDTRIP_OK' "$OUT_DIR/bt-wifi-v4-test.log" || { echo "ERROR: Missing SDK_WIFI_UDP_ROUNDTRIP_OK in bt-wifi-v4-test.log" >&2; exit 1; }
if [ "${REQUIRE_PROFRAW:-0}" = "1" ]; then
    cnt=$(ls -1 "$OUT_DIR"/kvm-*.profraw 2>/dev/null | wc -l | tr -d ' ')
    echo "Collected KVM .profraw files: $cnt"
    test "$cnt" -ge 1 || { echo "ERROR: REQUIRE_PROFRAW=1 but no kvm-*.profraw found in $OUT_DIR" >&2; exit 1; }
fi
