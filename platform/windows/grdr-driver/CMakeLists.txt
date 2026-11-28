# Requires Enterprise WDK + Microsoft WHCP HLK / EV code signing ([EXT]).
cmake_minimum_required(VERSION 3.24)
project(grdr_driver C)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/grdr_driver.inf.in"
    "${CMAKE_CURRENT_BINARY_DIR}/grdr_driver.inf"
    @ONLY
)

find_package(WDK QUIET)
if(NOT WDK_FOUND)
    message(FATAL_ERROR "Windows Driver Kit (WDK) is required to build grdr-driver.sys ([EXT])")
endif()

wdk_add_driver(grdr_driver
    KMDF 1.15
    grdr_driver.c
    grdr_driver_ipc.c
    grdr_driver_hooks.c
    grdr_driver_internal.h
    grdr_driver_protocol.h
)
target_link_libraries(grdr_driver WDK::FLTMGR WDK::FWPKCLNT WDK::NETIO)
