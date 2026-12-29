cmake_minimum_required(VERSION 3.22.1)
project(netpulse_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(
    netpulse_native
    SHARED
    domain_trie.cpp
    offline_brain.cpp
    anomaly_engine.cpp
    breakage_detector.cpp
    dns_parser.cpp
    sni_parser.cpp
    udp_proxy.cpp
    tcp_proxy.cpp
    tun_engine.cpp
    jni_bridge.cpp
)

target_include_directories(netpulse_native PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_compile_options(
    netpulse_native
    PRIVATE
    -O3
    -Wall
    -Wextra
    -Werror=return-type
    -fno-exceptions
    -fno-rtti
    -ffunction-sections
    -fdata-sections
    -fvisibility=hidden
)

target_link_options(
    netpulse_native
    PRIVATE
    -Wl,--gc-sections
    -Wl,-z,max-page-size=16384
)

find_library(LOG_LIB log)
find_library(Z_LIB z)

target_link_libraries(
    netpulse_native
    PRIVATE
    ${LOG_LIB}
    ${Z_LIB}
)
