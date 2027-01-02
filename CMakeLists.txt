cmake_minimum_required(VERSION 3.24)
project(PeripheralLink VERSION 0.15.0 LANGUAGES C CXX)

option(PL_BUILD_CLI           "Build pl-cli command-line tool" ON)
option(PL_BUILD_TESTS         "Build unit, integration, and conformance tests" ON)
option(PL_BUILD_GUI           "Build PeripheralLink Studio GUI (Windows)" OFF)
option(PL_BUILD_JAVA          "Build Java 8+ JNI binding" OFF)
option(PL_BUILD_PYTHON        "Build the shared library of the C interface for the Python package" OFF)
option(PL_BUILD_MCP           "Build MCP virtual-lab server" OFF)
option(PL_BUILD_FUZZ          "Build Clang libFuzzer targets" OFF)
option(PL_ENABLE_SERIAL       "Enable serial transport provider" ON)
option(PL_ENABLE_ETHERNET     "Enable Ethernet/IP transport provider" ON)
option(PL_ENABLE_USB          "Enable USB transport provider" ON)
option(PL_ENABLE_PARALLEL     "Enable Parallel IEEE 1284 transport provider" ON)
option(PL_ENABLE_BLUETOOTH    "Enable Bluetooth Classic/LE transport provider" ON)
option(PL_ENABLE_WIFI         "Enable Wi-Fi access management provider" ON)
option(PL_ENABLE_ASAN         "Enable AddressSanitizer" OFF)
option(PL_ENABLE_UBSAN        "Enable UndefinedBehaviorSanitizer (Clang/GCC)" OFF)
option(PL_ENABLE_COVERAGE     "Enable LLVM source-based code coverage" OFF)
option(PL_STATIC_RUNTIME      "Link static C/C++ runtime (/MT on MSVC, -static-libgcc/-static-libstdc++ on GCC)" OFF)
set(PL_LEGACY_TARGET "OFF" CACHE STRING "Legacy OS compatibility profile: OFF, win7, winvista, winxp, linux-legacy, macos-legacy")
set_property(CACHE PL_LEGACY_TARGET PROPERTY STRINGS OFF win7 winvista winxp linux-legacy macos-legacy)

if(PL_STATIC_RUNTIME AND MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(PL_BUILD_JAVA OR PL_BUILD_PYTHON)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

# Consume canonical PeripheralLink-Contract package by version (zero duplication)
set(PL_CONTRACT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../PeripheralLink-Contract" CACHE PATH "Path to canonical PeripheralLink-Contract")
find_package(PeripheralLinkContract 0.1 QUIET CONFIG)
if(PeripheralLinkContract_FOUND AND TARGET PeripheralLink::peripherallink_contract)
    set(PL_CONTRACT_TARGET PeripheralLink::peripherallink_contract)
else()
    if(EXISTS "${PL_CONTRACT_DIR}/CMakeLists.txt")
        set(PL_CONTRACT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        add_subdirectory("${PL_CONTRACT_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/contract_pkg")
        set(PL_CONTRACT_TARGET PeripheralLink::Contract)
    else()
        message(FATAL_ERROR "PeripheralLink-Contract v0.1 not found via find_package or PL_CONTRACT_DIR=${PL_CONTRACT_DIR}")
    endif()
endif()

set(PL_CORE_SOURCES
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
)

set(PL_PROVIDER_DEFS "")
if(PL_ENABLE_SERIAL)
    list(APPEND PL_CORE_SOURCES src/providers/serial/serial_provider.cpp)
    list(APPEND PL_PROVIDER_DEFS PL_ENABLE_SERIAL=1)
endif()
if(PL_ENABLE_ETHERNET)
    list(APPEND PL_CORE_SOURCES src/providers/ethernet/ethernet_provider.cpp)
    list(APPEND PL_PROVIDER_DEFS PL_ENABLE_ETHERNET=1)
endif()
if(PL_ENABLE_USB)
    list(APPEND PL_CORE_SOURCES src/providers/usb/usb_provider.cpp)
    list(APPEND PL_PROVIDER_DEFS PL_ENABLE_USB=1)
endif()
if(PL_ENABLE_PARALLEL)
    list(APPEND PL_CORE_SOURCES src/providers/parallel/parallel_provider.cpp)
    list(APPEND PL_PROVIDER_DEFS PL_ENABLE_PARALLEL=1)
endif()
if(PL_ENABLE_BLUETOOTH)
    list(APPEND PL_CORE_SOURCES src/providers/bluetooth/bluetooth_provider.cpp)
    list(APPEND PL_PROVIDER_DEFS PL_ENABLE_BLUETOOTH=1)
endif()
if(PL_ENABLE_WIFI)
    list(APPEND PL_CORE_SOURCES src/providers/wifi/wifi_provider.cpp)
    list(APPEND PL_PROVIDER_DEFS PL_ENABLE_WIFI=1)
endif()

add_library(peripherallink STATIC ${PL_CORE_SOURCES})
add_library(PeripheralLink::SDK ALIAS peripherallink)
set_target_properties(peripherallink PROPERTIES EXPORT_NAME _peripherallink_lib)
target_compile_features(peripherallink PUBLIC cxx_std_23)
target_compile_definitions(peripherallink PUBLIC ${PL_PROVIDER_DEFS})

if(APPLE)
    target_compile_options(peripherallink PUBLIC
        $<$<AND:$<COMPILE_LANGUAGE:CXX>,$<CXX_COMPILER_ID:AppleClang>>:-fexperimental-library>
    )
    target_link_options(peripherallink PUBLIC
        $<$<CXX_COMPILER_ID:AppleClang>:-fexperimental-library>
    )
endif()

target_include_directories(peripherallink
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_link_libraries(peripherallink PUBLIC ${PL_CONTRACT_TARGET})

if(WIN32)
    # Note: wlanapi.dll is loaded dynamically at runtime via LoadLibraryW (avoids static wlanapi.dll
    # imports on systems without WLAN; built for Windows 7 PE 6.01; never run on Windows 7, Vista, or XP).
    target_link_libraries(peripherallink PUBLIC ws2_32 winspool setupapi iphlpapi advapi32 cfgmgr32)
    target_compile_definitions(peripherallink PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
    if(PL_LEGACY_TARGET STREQUAL "win7")
        target_compile_definitions(peripherallink PUBLIC _WIN32_WINNT=0x0601 WINVER=0x0601 NTDDI_VERSION=0x06010000 PL_LEGACY_WIN7=1)
    elseif(PL_LEGACY_TARGET STREQUAL "winvista")
        target_compile_definitions(peripherallink PUBLIC _WIN32_WINNT=0x0600 WINVER=0x0600 NTDDI_VERSION=0x06000000 PL_LEGACY_WINVISTA=1)
    elseif(PL_LEGACY_TARGET STREQUAL "winxp")
        target_compile_definitions(peripherallink PUBLIC _WIN32_WINNT=0x0501 WINVER=0x0501 NTDDI_VERSION=0x05010300 PL_LEGACY_WINXP=1)
    endif()
else()
    find_package(Threads REQUIRED)
    target_link_libraries(peripherallink PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
endif()

function(pl_apply_flags target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /permissive- /utf-8)
        if(PL_ENABLE_ASAN)
            target_compile_options(${target_name} PRIVATE /fsanitize=address)
        endif()
        if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND (PL_LEGACY_TARGET STREQUAL "win7" OR PL_LEGACY_TARGET STREQUAL "winvista" OR PL_LEGACY_TARGET STREQUAL "winxp"))
            target_compile_options(${target_name} PRIVATE /arch:SSE2)
        endif()
        get_target_property(_ttype ${target_name} TYPE)
        if(_ttype STREQUAL "EXECUTABLE")
            if(PL_LEGACY_TARGET STREQUAL "win7")
                target_link_options(${target_name} PRIVATE /SUBSYSTEM:CONSOLE,6.01)
            elseif(PL_LEGACY_TARGET STREQUAL "winvista")
                target_link_options(${target_name} PRIVATE /SUBSYSTEM:CONSOLE,6.00)
            elseif(PL_LEGACY_TARGET STREQUAL "winxp")
                target_link_options(${target_name} PRIVATE /SUBSYSTEM:CONSOLE,5.01)
            endif()
        endif()
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "AppleClang")
            target_compile_options(${target_name} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fexperimental-library>)
            target_link_options(${target_name} PRIVATE -fexperimental-library)
        endif()
        if(PL_STATIC_RUNTIME AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_link_options(${target_name} PRIVATE -static-libgcc -static-libstdc++)
        endif()
        if(PL_ENABLE_ASAN)
            target_compile_options(${target_name} PRIVATE -fsanitize=address -fno-omit-frame-pointer)
            target_link_options(${target_name} PRIVATE -fsanitize=address)
        endif()
        if(PL_ENABLE_UBSAN)
            target_compile_options(${target_name} PRIVATE -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
            target_link_options(${target_name} PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
        endif()
        if(PL_ENABLE_COVERAGE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_compile_options(${target_name} PRIVATE -fprofile-instr-generate -fcoverage-mapping)
            target_link_options(${target_name} PRIVATE -fprofile-instr-generate)
        endif()
    endif()
endfunction()

pl_apply_flags(peripherallink)

if(PL_BUILD_CLI)
    add_executable(pl-cli src/cli/main.cpp src/cli/any_order.cpp src/cli/ask_device.cpp src/cli/exchanges.cpp src/cli/learn_rules.cpp src/cli/terminal.cpp)
    target_link_libraries(pl-cli PRIVATE peripherallink)
    pl_apply_flags(pl-cli)
endif()

if(PL_BUILD_MCP)
    add_executable(pl-mcp-server src/mcp/main.cpp)
    target_link_libraries(pl-mcp-server PRIVATE peripherallink)
    pl_apply_flags(pl-mcp-server)
endif()

if(PL_BUILD_GUI)
    add_executable(pl-studio src/studio/main.cpp)
    target_link_libraries(pl-studio PRIVATE peripherallink)
    if(WIN32)
        target_link_libraries(pl-studio PRIVATE gdiplus comctl32 user32 gdi32 ole32)
    endif()
    pl_apply_flags(pl-studio)
endif()

if(PL_BUILD_TESTS)
    enable_testing()
    add_executable(test_core_serial_tcp tests/test_core_serial_tcp.cpp)
    target_link_libraries(test_core_serial_tcp PRIVATE peripherallink)
    target_compile_definitions(test_core_serial_tcp PRIVATE PL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    pl_apply_flags(test_core_serial_tcp)
    add_test(NAME core_serial_tcp COMMAND test_core_serial_tcp)

    add_executable(test_usb tests/test_usb.cpp)
    target_link_libraries(test_usb PRIVATE peripherallink)
    pl_apply_flags(test_usb)
    add_test(NAME usb_provider COMMAND test_usb)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(test_linux_usbfs_gadget_v4 tests/test_linux_usbfs_gadget_v4.cpp)
        target_link_libraries(test_linux_usbfs_gadget_v4 PRIVATE peripherallink)
        pl_apply_flags(test_linux_usbfs_gadget_v4)

        add_executable(test_linux_bt_wifi_v4 tests/test_linux_bt_wifi_v4.cpp)
        target_link_libraries(test_linux_bt_wifi_v4 PRIVATE peripherallink)
        pl_apply_flags(test_linux_bt_wifi_v4)
    elseif(WIN32)
        add_executable(test_windows_winusb_v4 tests/test_windows_winusb_v4.cpp)
        target_link_libraries(test_windows_winusb_v4 PRIVATE peripherallink)
        pl_apply_flags(test_windows_winusb_v4)
    endif()

    add_executable(test_protocols tests/test_protocols.cpp)
    target_link_libraries(test_protocols PRIVATE peripherallink)
    pl_apply_flags(test_protocols)
    add_test(NAME network_protocols COMMAND test_protocols)

    add_executable(test_reply_framing tests/test_reply_framing.cpp)
    target_link_libraries(test_reply_framing PRIVATE peripherallink)
    pl_apply_flags(test_reply_framing)
    add_test(NAME reply_framing COMMAND test_reply_framing)

    add_executable(test_native_udp tests/test_native_udp.cpp)
    target_link_libraries(test_native_udp PRIVATE peripherallink)
    if(WIN32)
        target_link_libraries(test_native_udp PRIVATE ws2_32)
    endif()
    pl_apply_flags(test_native_udp)
    add_test(NAME native_udp_loopback COMMAND test_native_udp)

    add_executable(test_bluetooth_wifi tests/test_bluetooth_wifi.cpp)
    target_link_libraries(test_bluetooth_wifi PRIVATE peripherallink)
    pl_apply_flags(test_bluetooth_wifi)
    add_test(NAME bluetooth_wifi COMMAND test_bluetooth_wifi)

    if(UNIX)
        add_executable(test_posix_serial_break tests/test_posix_serial_break.cpp)
        target_link_libraries(test_posix_serial_break PRIVATE peripherallink ${CMAKE_DL_LIBS})
        pl_apply_flags(test_posix_serial_break)
        add_test(NAME serial_break COMMAND test_posix_serial_break)
    endif()

    add_executable(test_parallel_scenarios tests/test_parallel_scenarios.cpp)
    target_link_libraries(test_parallel_scenarios PRIVATE peripherallink)
    pl_apply_flags(test_parallel_scenarios)
    add_test(NAME parallel_scenarios COMMAND test_parallel_scenarios)

    add_executable(test_tier2_extensions tests/test_tier2_extensions.cpp)
    target_link_libraries(test_tier2_extensions PRIVATE peripherallink)
    target_compile_definitions(test_tier2_extensions PRIVATE PL_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    pl_apply_flags(test_tier2_extensions)
    add_test(NAME tier2_extensions COMMAND test_tier2_extensions)

    add_executable(test_soak_stress tests/test_soak_stress.cpp)
    target_link_libraries(test_soak_stress PRIVATE peripherallink)
    pl_apply_flags(test_soak_stress)
    add_test(NAME soak_stress COMMAND test_soak_stress)

    add_executable(test_plugin_abi_compat tests/test_plugin_abi_compat.cpp)
    target_link_libraries(test_plugin_abi_compat PRIVATE peripherallink)
    pl_apply_flags(test_plugin_abi_compat)

    add_executable(pl_benchmark benchmarks/pl_benchmark.cpp)
    target_link_libraries(pl_benchmark PRIVATE peripherallink)
    pl_apply_flags(pl_benchmark)

    set(Python3_FIND_STRATEGY LOCATION)
    set(Python3_FIND_REGISTRY NEVER)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME schema_validation
                 COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/validate_schemas.py"
                         --repo-root "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME clock_limits_self_test
                 COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/clock_limits.py" --self-test)
        if(PL_BUILD_CLI)
            add_test(NAME cli_active_probe
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_probe.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_record_replay
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_record_replay.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_error_paths
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_errors.py"
                             "$<TARGET_FILE:pl-cli>" "${CMAKE_CURRENT_SOURCE_DIR}")
            add_test(NAME cli_fault_injection
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_fault.py"
                             "$<TARGET_FILE:pl-cli>" "${CMAKE_CURRENT_SOURCE_DIR}")
            add_test(NAME cli_named_virtual_devices
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_virtual.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_serve_recording
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_serve.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_send
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_send.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_record_proxy
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_record_proxy.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_recording_rules
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_rules.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_growing_fields
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_growing.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_any_order
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_any_order.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_ask_device
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_ask_device.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_terminal
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_terminal.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_framing
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_framing.py"
                             "$<TARGET_FILE:pl-cli>")
            add_test(NAME cli_recorded_times
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_recorded_times.py"
                             "$<TARGET_FILE:pl-cli>")
            # Its times are those of a machine that has something else to do now and then, not of one that is always busy.
            set_tests_properties(cli_recorded_times PROPERTIES RUN_SERIAL TRUE)
            if(PL_ENABLE_ASAN OR PL_ENABLE_COVERAGE)
                set(PL_SLOW_BUILD --slow-build)
            endif()
            add_test(NAME cli_long_recordings
                     COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_cli_long_recordings.py"
                             "$<TARGET_FILE:pl-cli>" ${PL_SLOW_BUILD})
            # The slowest ones first, so that "ctest --parallel" does not wait for one of them at the end.
            set_tests_properties(cli_ask_device cli_record_proxy cli_serve_recording cli_any_order cli_long_recordings PROPERTIES COST 100)
        endif()
    endif()

    # A folder for each test, so that tests which run at the same time do not meet.
    get_property(PL_TEST_NAMES DIRECTORY PROPERTY TESTS)
    foreach(PL_TEST_NAME IN LISTS PL_TEST_NAMES)
        file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/test-dirs/${PL_TEST_NAME}")
        set_tests_properties(${PL_TEST_NAME} PROPERTIES WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/test-dirs/${PL_TEST_NAME}")
    endforeach()
endif()

if(PL_BUILD_FUZZ AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(peripherallink PRIVATE -fsanitize=fuzzer-no-link -fno-omit-frame-pointer)
    if(WIN32)
        target_compile_definitions(peripherallink PUBLIC _DISABLE_STRING_ANNOTATION _DISABLE_VECTOR_ANNOTATION)
    endif()
    foreach(fuzz_name fuzz_json_profile fuzz_snmp_ber fuzz_ble_prov_http_tftp fuzz_recording_rules fuzz_reply_framing)
        add_executable(${fuzz_name} tests/fuzz_targets/${fuzz_name}.cpp)
        target_link_libraries(${fuzz_name} PRIVATE peripherallink)
        target_compile_options(${fuzz_name} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -Wall -Wextra)
        target_link_options(${fuzz_name} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
    endforeach()
endif()

if(PL_BUILD_JAVA)
    find_package(JNI QUIET)
    if(JNI_FOUND)
        add_library(peripherallink_jni SHARED bindings/java/native/pl_jni.c)
        target_link_libraries(peripherallink_jni PRIVATE peripherallink)
        target_include_directories(peripherallink_jni PRIVATE ${JNI_INCLUDE_DIRS})
    elseif(DEFINED ENV{JAVA_HOME})
        add_library(peripherallink_jni SHARED bindings/java/native/pl_jni.c)
        target_link_libraries(peripherallink_jni PRIVATE peripherallink)
        target_include_directories(peripherallink_jni PRIVATE
            "$ENV{JAVA_HOME}/include"
            "$ENV{JAVA_HOME}/include/win32"
            "$ENV{JAVA_HOME}/include/linux"
            "$ENV{JAVA_HOME}/include/darwin"
        )
    else()
        message(FATAL_ERROR "PL_BUILD_JAVA=ON requires JNI headers (find_package(JNI) or JAVA_HOME)")
    endif()
    if(MSVC)
        target_compile_options(peripherallink_jni PRIVATE /W4 /utf-8)
    else()
        target_compile_options(peripherallink_jni PRIVATE -Wall -Wextra -Wpedantic)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "AppleClang")
            target_link_options(peripherallink_jni PRIVATE -fexperimental-library)
        endif()
        if(PL_STATIC_RUNTIME AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_link_options(peripherallink_jni PRIVATE -static-libgcc -static-libstdc++)
        endif()
    endif()
endif()

if(PL_BUILD_PYTHON)
    # scripts/build_python_wheel.py puts it into the wheel. It exports the C interface and nothing else.
    add_library(peripherallink_c SHARED src/core/c_api.cpp)
    target_link_libraries(peripherallink_c PRIVATE peripherallink)
    target_compile_definitions(peripherallink_c PRIVATE PL_BUILD_SHARED)
    pl_apply_flags(peripherallink_c)
    if(WIN32)
        target_compile_definitions(peripherallink_c PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
    elseif(APPLE)
        target_link_options(peripherallink_c PRIVATE "LINKER:-exported_symbol,_pl_*")
    else()
        target_link_options(peripherallink_c PRIVATE "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cmake/peripherallink_c.map" "LINKER:--no-undefined")
        set_target_properties(peripherallink_c PROPERTIES LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/peripherallink_c.map")
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_link_options(peripherallink_c PRIVATE -static-libgcc -static-libstdc++)
        endif()
    endif()
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS peripherallink
    EXPORT PeripheralLinkTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/scripts/new_provider.py")
    install(PROGRAMS scripts/new_provider.py DESTINATION scripts)
endif()
if(PL_BUILD_CLI)
    install(TARGETS pl-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
if(PL_BUILD_MCP)
    install(TARGETS pl-mcp-server RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
if(PL_BUILD_JAVA AND TARGET peripherallink_jni)
    install(TARGETS peripherallink_jni
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
    install(DIRECTORY bindings/java/src/ DESTINATION bindings/java/src)
endif()
install(EXPORT PeripheralLinkTargets
    FILE PeripheralLinkTargets.cmake
    NAMESPACE PeripheralLink::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/PeripheralLink
)
configure_package_config_file(
    cmake/PeripheralLinkConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/PeripheralLinkConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/PeripheralLink
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/PeripheralLinkConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/PeripheralLinkConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/PeripheralLinkConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/PeripheralLink
)
