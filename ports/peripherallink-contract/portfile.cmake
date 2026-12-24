vcpkg_check_linkage(ONLY_STATIC_LIBRARY)

vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO mkduncan/PeripheralLink-Contract
    REF 8bb74238532795fb55e602a442074c77f0585664
    SHA512 8866d5f42e3cc75ca6f9bdb038279988927f35cb369dbbbde7947ebead01955e18964ff696346fbd8d5a7e824d4a3e9b2189bbd0c15f5e3a29b5578edda1e370
    HEAD_REF main
)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DPL_CONTRACT_BUILD_TESTS=OFF
        -DPL_CONTRACT_BUILD_FUZZ=OFF
)

vcpkg_cmake_build()
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(
    PACKAGE_NAME PeripheralLinkContract
    CONFIG_PATH lib/cmake/PeripheralLinkContract
)

file(REMOVE_RECURSE
    "${CURRENT_PACKAGES_DIR}/debug/include"
    "${CURRENT_PACKAGES_DIR}/debug/share"
)

vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
