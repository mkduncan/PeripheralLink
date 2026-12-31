#!/bin/sh
# Full Linux GCC 15+ cross-repository build & verification script (WSL2 / Native Linux).
# Derives workspace root dynamically (zero hardcoded host paths):
#   1. PeripheralLink-Contract (freestanding C11 + conformance)
#   2. PeripheralLink-Provider-Rfc2217 (shared .so loaded via dlopen ABI v1)
#   3. PeripheralLink SDK (all 6 built-in providers + Tier 1/2 + 7 test suites + CLI)
#   4. PeripheralLink-Virtualization (driver cores + QEMU QMP orchestrator tests)
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WS="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT="/tmp/pl_linux_full"
rm -rf "$OUT"
mkdir -p "$OUT/obj"

echo "=== [1/4] Compile & Test PeripheralLink-Contract (freestanding C11) ==="
gcc -std=c11 -ffreestanding -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion \
    -I"$WS/PeripheralLink-Contract/include" \
    -c "$WS/PeripheralLink-Contract/src/pl_contract_wire.c" -o "$OUT/obj/pl_contract_wire.o"
gcc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
    -I"$WS/PeripheralLink-Contract/include" -I"$WS/PeripheralLink-Contract/vectors" \
    "$WS/PeripheralLink-Contract/tests/test_contract.c" "$OUT/obj/pl_contract_wire.o" \
    -o "$OUT/test_contract"
"$OUT/test_contract"

echo "=== [2/4] Compile & Test PeripheralLink-Provider-Rfc2217 (.so + POSIX SIGPIPE/RFC2217 suite) ==="
g++ -std=c++23 -O2 -fPIC -shared -Wall -Wextra -Wpedantic \
    -I"$WS/PeripheralLink/include" \
    "$WS/PeripheralLink-Provider-Rfc2217/src/rfc2217_provider.cpp" \
    -o "$OUT/libpl_provider_rfc2217.so" -lpthread
mkdir -p "$WS/PeripheralLink-Provider-Rfc2217/build/linux-gcc"
cp "$OUT/libpl_provider_rfc2217.so" "$WS/PeripheralLink-Provider-Rfc2217/build/linux-gcc/libpl_provider_rfc2217.so"
g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic \
    -I"$WS/PeripheralLink/include" \
    "$WS/PeripheralLink-Provider-Rfc2217/tests/test_rfc2217_provider.cpp" \
    -lpthread -ldl -o "$OUT/test_rfc2217_provider"
"$OUT/test_rfc2217_provider" "$OUT/libpl_provider_rfc2217.so"

echo "=== [3/4] Compile & Test PeripheralLink SDK (all 6 built-in providers + 7 test suites + CLI) ==="
PL_DEFS="-DPL_ENABLE_SERIAL=1 -DPL_ENABLE_ETHERNET=1 -DPL_ENABLE_USB=1 -DPL_ENABLE_PARALLEL=1 -DPL_ENABLE_BLUETOOTH=1 -DPL_ENABLE_WIFI=1"
SDK_SRCS="
src/core/json.cpp
src/core/diagnostics.cpp
src/core/capabilities.cpp
src/core/registry.cpp
src/core/reply_framing.cpp
src/core/profile.cpp
src/core/connection_policy.cpp
src/core/session.cpp
src/core/recorder.cpp
src/core/replace_file.cpp
src/core/c_api.cpp
src/sim/simulator.cpp
src/sim/reference_printer.cpp
src/sim/tcp_server.cpp
src/protocols/protocols.cpp
src/protocols/protocols_tier2.cpp
src/protocols/ble_wifi_provisioning.cpp
src/testing/conformance_kit.cpp
src/testing/scenario_runner.cpp
src/providers/serial/serial_provider.cpp
src/providers/ethernet/ethernet_provider.cpp
src/providers/usb/usb_provider.cpp
src/providers/parallel/parallel_provider.cpp
src/providers/bluetooth/bluetooth_provider.cpp
src/providers/wifi/wifi_provider.cpp
"

OBJS="$OUT/obj/pl_contract_wire.o"
for s in $SDK_SRCS; do
    base="$(echo "$s" | tr '/.' '__')"
    g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic $PL_DEFS \
        -I"$WS/PeripheralLink/include" -I"$WS/PeripheralLink-Contract/include" \
        -c "$WS/PeripheralLink/$s" -o "$OUT/obj/$base.o"
    OBJS="$OBJS $OUT/obj/$base.o"
done
ar rcs "$OUT/libperipherallink.a" $OBJS

for t in test_core_serial_tcp test_usb test_protocols test_bluetooth_wifi test_parallel_scenarios test_tier2_extensions test_soak_stress test_posix_serial_break test_reply_framing; do
    g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic $PL_DEFS \
        -DPL_SOURCE_DIR="\"$WS/PeripheralLink\"" \
        -I"$WS/PeripheralLink/include" -I"$WS/PeripheralLink-Contract/include" \
        "$WS/PeripheralLink/tests/$t.cpp" "$OUT/libperipherallink.a" \
        -lpthread -ldl -o "$OUT/$t"
    echo "--- Running $t ---"
    "$OUT/$t"
done

g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic $PL_DEFS \
    -I"$WS/PeripheralLink/include" -I"$WS/PeripheralLink-Contract/include" \
    "$WS"/PeripheralLink/src/cli/*.cpp "$OUT/libperipherallink.a" \
    -lpthread -ldl -o "$OUT/pl-cli"
"$OUT/pl-cli" --plugin "$OUT/libpl_provider_rfc2217.so" --json send "sim-rfc2217:192.0.2.10:2217@115200,8N1,none" "@ID?"

echo "=== [4/4] Compile & Test PeripheralLink-Virtualization (Driver Cores + QEMU QMP) ==="
VDIR="$WS/PeripheralLink-Virtualization"
for csrc in windows/serial_umdf/pl_vserial.c windows/net_netadaptercx/pl_vnet.c windows/usb_udecx/pl_vusb.c windows/hid_vhf/pl_vhid.c; do
    base="$(echo "$csrc" | tr '/.' '__')"
    gcc -std=c11 -O2 -Wall -Wextra -Wpedantic \
        -I"$WS/PeripheralLink-Contract/include" \
        -I"$VDIR/windows/serial_umdf" -I"$VDIR/windows/net_netadaptercx" \
        -I"$VDIR/windows/usb_udecx" -I"$VDIR/windows/hid_vhf" \
        -c "$VDIR/$csrc" -o "$OUT/obj/$base.o"
done
VOBJS="$OUT/obj/pl_contract_wire.o $OUT/obj/windows_serial_umdf_pl_vserial_c.o $OUT/obj/windows_net_netadaptercx_pl_vnet_c.o $OUT/obj/windows_usb_udecx_pl_vusb_c.o $OUT/obj/windows_hid_vhf_pl_vhid_c.o"
g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic \
    -I"$WS/PeripheralLink-Contract/include" \
    -I"$VDIR/windows/serial_umdf" -I"$VDIR/windows/net_netadaptercx" \
    -I"$VDIR/windows/usb_udecx" -I"$VDIR/windows/hid_vhf" \
    "$VDIR/tests/test_virt_serial_net.cpp" $VOBJS -o "$OUT/test_virt_serial_net"
"$OUT/test_virt_serial_net"
g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic \
    -I"$WS/PeripheralLink-Contract/include" \
    -I"$VDIR/windows/serial_umdf" -I"$VDIR/windows/net_netadaptercx" \
    -I"$VDIR/windows/usb_udecx" -I"$VDIR/windows/hid_vhf" \
    "$VDIR/tests/test_virt_usb_hid.cpp" $VOBJS -o "$OUT/test_virt_usb_hid"
"$OUT/test_virt_usb_hid"
g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic \
    -I"$VDIR/qemu" "$VDIR/qemu/pl_qemu_orchestrator.cpp" "$VDIR/tests/test_virt_qemu_qmp.cpp" \
    -lpthread -o "$OUT/test_virt_qemu_qmp"
"$OUT/test_virt_qemu_qmp"

rm -rf "$OUT"
echo "ALL_LINUX_GCC15_4_REPO_TESTS_PASSED"
