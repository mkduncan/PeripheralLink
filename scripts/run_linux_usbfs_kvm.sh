#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK_ROOT="${SDK_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
VIRT_ROOT="${VIRT_ROOT:-$(cd "$SDK_ROOT/../PeripheralLink-Virtualization" && pwd)}"
BUILD_DIR="${BUILD_DIR:-$SDK_ROOT/build/linux-x64-modern}"
KERNEL_SERIES="${KERNEL_SERIES:-6.12}"
CACHE_DIR="${CACHE_DIR:-/tmp/pl-debug-kernel-cache}"
OUT_DIR="${OUT_DIR:-/tmp/pl-usbfs-kvm-out}"
WORK_DIR="${WORK_DIR:-/tmp/pl-debug-kernel-work}"
IO_DIR="${IO_DIR:-${RUNNER_TEMP:-$PWD/.pl-usbfs-vng-io}/pl-usbfs-vng}"
FRAG_PATH="$VIRT_ROOT/rigs/linux/kasan-lockdep.config"

mkdir -p "$CACHE_DIR" "$OUT_DIR" "$WORK_DIR" "$IO_DIR/out" "$IO_DIR/stage/bin" "$IO_DIR/stage/virt"
trap 'cp -f "$IO_DIR/out/"* "$OUT_DIR/" 2>/dev/null || true' EXIT

test -f "$FRAG_PATH" || { echo "ERROR: Missing kernel config fragment: $FRAG_PATH" >&2; exit 1; }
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

if [ -n "${KERNEL_VERSION:-}" ]; then
    KVER="$KERNEL_VERSION"
else
    KVER="$(python3 - "$KERNEL_SERIES" <<'PY'
import json, sys, urllib.request
series = sys.argv[1] + "."
with urllib.request.urlopen("https://www.kernel.org/releases.json", timeout=20) as resp:
    data = json.load(resp)
for rel in data.get("releases", []):
    ver = rel.get("version", "")
    if ver.startswith(series):
        print(ver)
        sys.exit(0)
sys.exit(1)
PY
)"
fi

if [ -z "$KVER" ]; then
    echo "ERROR: Could not resolve kernel version for series $KERNEL_SERIES" >&2
    exit 1
fi
echo "Resolved debug kernel version: $KVER"

FRAG_SHA="$(sha256sum "$FRAG_PATH" | awk '{print $1}')"
STAMP="${KVER}:${FRAG_SHA}"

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
    ACTUAL_SHA="$(sha256sum "$WORK_DIR/$TARBALL" | awk '{print $1}')"
    if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
        echo "ERROR: SHA-256 mismatch for $TARBALL: expected $EXPECTED_SHA got $ACTUAL_SHA" >&2
        exit 1
    fi
    echo "Verified $TARBALL SHA-256: $ACTUAL_SHA"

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
    "$SRC/scripts/kconfig/merge_config.sh" -m -O "$SRC" "$SRC/.config" "$FRAG_PATH"
    make -C "$SRC" olddefconfig

    for opt in \
        CONFIG_KASAN=y CONFIG_UBSAN=y CONFIG_PROVE_LOCKING=y CONFIG_MODULES=y \
        CONFIG_USB_DUMMY_HCD=m CONFIG_USB_CONFIGFS=m CONFIG_USB_CONFIGFS_F_LB_SS=y \
        CONFIG_USB_CONFIGFS_ACM=y CONFIG_USB_CONFIGFS_F_PRINTER=y \
        CONFIG_USB_PRINTER=m CONFIG_USB_ACM=m; do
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
for opt in CONFIG_KASAN=y CONFIG_UBSAN=y CONFIG_PROVE_LOCKING=y CONFIG_USB_DUMMY_HCD=m CONFIG_BT_HCIVHCI=m CONFIG_BT_RFCOMM=m CONFIG_MAC80211_HWSIM=m; do
    grep -q "^${opt}$" /tmp/proc-config.txt || { echo "ERROR: Runtime /proc/config.gz missing $opt" >&2; exit 1; }
done

{
    echo "=== Running SDK unit test_usb ==="
    "$IO_ROOT/stage/bin/test_usb"

    echo "=== Running SDK V4 usbfs ConfigFS gadget verification ==="
    "$IO_ROOT/stage/bin/test_linux_usbfs_gadget_v4" \
        --virt-root "$IO_ROOT/stage/virt" \
        --pl-cli "$IO_ROOT/stage/bin/pl-cli" \
        --out-json "$GUEST_OUT/usbfs-v4-kvm-summary.json"
} | tee "$GUEST_OUT/usbfs-v4-test.log"

echo 1 > /proc/sys/kernel/print-fatal-signals 2>/dev/null || true
BTMON_PID=""
if command -v btmon >/dev/null 2>&1; then
    btmon -t -w /tmp/pl_btmon_v4.btsnoop >/dev/null 2>&1 &
    BTMON_PID=$!
fi
{
    echo "=== Running SDK V4 native Bluetooth (RFCOMM/L2CAP) & Wi-Fi (nl80211) verification ==="
    "$IO_ROOT/stage/bin/test_linux_bt_wifi_v4" \
        --out-json "$GUEST_OUT/bt-wifi-v4-kvm-summary.json"
} | tee "$GUEST_OUT/bt-wifi-v4-test.log" || {
    if [ -n "$BTMON_PID" ]; then kill "$BTMON_PID" 2>/dev/null || true; wait "$BTMON_PID" 2>/dev/null || true; fi
    if command -v btmon >/dev/null 2>&1 && [ -f /tmp/pl_btmon_v4.btsnoop ]; then
        btmon -r /tmp/pl_btmon_v4.btsnoop 2>&1 | tail -n 200 > "$GUEST_OUT/btmon-failure.txt" || true
        echo "=== btmon tail (last 80 lines) ==="
        tail -n 80 "$GUEST_OUT/btmon-failure.txt" || true
    fi
    dmesg > "$GUEST_OUT/guest-dmesg.txt" 2>/dev/null || true
    cp -f /tmp/pl_btvirt_v4.log /tmp/pl_hostapd_v4.log "$GUEST_OUT/" 2>/dev/null || true
    cat /tmp/pl_btvirt_v4.log 2>/dev/null || true
    cat /tmp/pl_hostapd_v4.log 2>/dev/null || true
    exit 1
}
if [ -n "$BTMON_PID" ]; then kill "$BTMON_PID" 2>/dev/null || true; wait "$BTMON_PID" 2>/dev/null || true; fi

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
test -f "$OUT_DIR/usbfs-v4-kvm-summary.json"
grep -q '"status": "pass"' "$OUT_DIR/usbfs-v4-kvm-summary.json"
cat "$OUT_DIR/usbfs-v4-kvm-summary.json"
test -f "$OUT_DIR/bt-wifi-v4-kvm-summary.json"
grep -q '"status": "pass"' "$OUT_DIR/bt-wifi-v4-kvm-summary.json"
cat "$OUT_DIR/bt-wifi-v4-kvm-summary.json"
