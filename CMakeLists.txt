cmake_minimum_required(VERSION 3.16)
project(NetSniff VERSION 1.0.0 LANGUAGES CXX)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "Use a separate build directory: cmake -S . -B build")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
find_package(PCAP REQUIRED)

add_library(netsniff_core STATIC)
target_sources(netsniff_core PRIVATE
    src/Capture.cpp
    src/Packet.cpp
    src/Report.cpp
    src/Statistics.cpp
)
target_include_directories(netsniff_core PUBLIC include)
target_link_libraries(netsniff_core PUBLIC PCAP::PCAP)

add_executable(target_exec src/main.cpp src/Cli.cpp)
target_link_libraries(target_exec PRIVATE netsniff_core)
target_compile_definitions(target_exec PRIVATE NETSNIFF_VERSION="${PROJECT_VERSION}")

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(netsniff_core PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(target_exec PRIVATE -Wall -Wextra -Wpedantic)
endif()
