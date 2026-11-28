cmake_minimum_required(VERSION 3.24)
project(grdr_windows_native C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(GRDR_BUILD_KMDF_DRIVER "Build kernel-mode grdr-driver.sys (requires Enterprise WDK + WHCP)" OFF)

set(GRDR_BRAND_MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/../../contracts/interface/brand/brand.toml")
set(GRDR_NS "grdr")
set(GRDR_PRODUCT_NAME "Guardrails ADR")
set(GRDR_SHORT_NAME "Guardrails")
set(GRDR_DAEMON_SERVICE "grdr-daemon")
set(GRDR_DRIVER_ALTITUDE "370500" CACHE STRING "FSFilter Activity Monitor altitude (360000-389999)")

if(EXISTS "${GRDR_BRAND_MANIFEST}")
    file(READ "${GRDR_BRAND_MANIFEST}" _brand_toml)
    if(_brand_toml MATCHES "\\[identity\\][^\r\n]*[\r\n]+[^\\[]*namespace[ \t]*=[ \t]*\"([^\"]+)\"")
        set(GRDR_NS "${CMAKE_MATCH_1}")
    endif()
    if(_brand_toml MATCHES "\\[identity\\][^\r\n]*[\r\n]+[^\\[]*product_name[ \t]*=[ \t]*\"([^\"]+)\"")
        set(GRDR_PRODUCT_NAME "${CMAKE_MATCH_1}")
    endif()
    if(_brand_toml MATCHES "\\[identity\\][^\r\n]*[\r\n]+[^\\[]*short_name[ \t]*=[ \t]*\"([^\"]+)\"")
        set(GRDR_SHORT_NAME "${CMAKE_MATCH_1}")
    endif()
    if(_brand_toml MATCHES "\\[os_identity\\][^\r\n]*[\r\n]+[^\\[]*windows_daemon_service[ \t]*=[ \t]*\"([^\"]+)\"")
        set(GRDR_DAEMON_SERVICE "${CMAKE_MATCH_1}")
    endif()
endif()

string(SUBSTRING "${GRDR_NS}" 0 1 _ns_head)
string(SUBSTRING "${GRDR_NS}" 1 -1 _ns_tail)
string(TOUPPER "${_ns_head}" _ns_head_upper)
set(GRDR_NS_CAP "${_ns_head_upper}${_ns_tail}")

add_compile_definitions(
    GRDR_BRAND_NS="${GRDR_NS}"
    GRDR_BRAND_NS_W=L"${GRDR_NS}"
    GRDR_BRAND_NS_CAP_W=L"${GRDR_NS_CAP}"
    GRDR_PRODUCT_NAME_W=L"${GRDR_PRODUCT_NAME}"
    GRDR_SHORT_NAME_W=L"${GRDR_SHORT_NAME}"
    GRDR_DAEMON_SERVICE_W=L"${GRDR_DAEMON_SERVICE}"
    GRDR_DRIVER_ALTITUDE_W=L"${GRDR_DRIVER_ALTITUDE}"
)

add_subdirectory(grdr-wsl)
add_subdirectory(grdr-amsi)

if(GRDR_BUILD_KMDF_DRIVER)
    add_subdirectory(grdr-driver)
endif()
