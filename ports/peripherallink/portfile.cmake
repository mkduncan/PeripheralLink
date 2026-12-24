vcpkg_check_linkage(ONLY_STATIC_LIBRARY)

if(EXISTS "${CURRENT_PORT_DIR}/src.tar.gz")
    vcpkg_extract_archive(
        ARCHIVE "${CURRENT_PORT_DIR}/src.tar.gz"
        DESTINATION "${CURRENT_BUILDTREES_DIR}/src-local"
    )
    set(SOURCE_PATH "${CURRENT_BUILDTREES_DIR}/src-local")
elseif(EXISTS "${CURRENT_PORT_DIR}/../../src/core/session.cpp")
    set(SOURCE_PATH "${CURRENT_PORT_DIR}/../..")
else()
    message(FATAL_ERROR "PeripheralLink source not found beside portfile.cmake (expected src.tar.gz or repository checkout)")
endif()

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DPL_BUILD_CLI=OFF
        -DPL_BUILD_TESTS=OFF
        -DPL_BUILD_GUI=OFF
        -DPL_BUILD_MCP=OFF
        -DPL_BUILD_JAVA=OFF
        -DPL_BUILD_FUZZ=OFF
)

vcpkg_cmake_build()
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(
    PACKAGE_NAME PeripheralLink
    CONFIG_PATH lib/cmake/PeripheralLink
)

file(REMOVE_RECURSE
    "${CURRENT_PACKAGES_DIR}/debug/include"
    "${CURRENT_PACKAGES_DIR}/debug/share"
    "${CURRENT_PACKAGES_DIR}/debug/scripts"
    "${CURRENT_PACKAGES_DIR}/scripts"
)

vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
