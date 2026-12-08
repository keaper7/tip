find_path(PCAP_INCLUDE_DIR NAMES pcap/pcap.h)
find_library(PCAP_LIBRARY NAMES pcap)

# CMake 4 can leave CMAKE_OSX_SYSROOT empty while Clang still uses the SDK.
if(APPLE AND (NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY))
    execute_process(COMMAND xcrun --sdk macosx --show-sdk-path
        OUTPUT_VARIABLE _pcap_sdk OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _pcap_sdk_status ERROR_QUIET)
    if(_pcap_sdk_status EQUAL 0 AND IS_DIRECTORY "${_pcap_sdk}")
        find_path(PCAP_INCLUDE_DIR NAMES pcap/pcap.h HINTS "${_pcap_sdk}/usr/include")
        find_library(PCAP_LIBRARY NAMES pcap HINTS "${_pcap_sdk}/usr/lib")
    endif()
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(PCAP
    REQUIRED_VARS PCAP_LIBRARY PCAP_INCLUDE_DIR
    REASON_FAILURE_MESSAGE "Install libpcap-dev on Ubuntu or the Command Line Tools on macOS.")

if(PCAP_FOUND AND NOT TARGET PCAP::PCAP)
    add_library(PCAP::PCAP UNKNOWN IMPORTED)
    set_target_properties(PCAP::PCAP PROPERTIES
        IMPORTED_LOCATION "${PCAP_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${PCAP_INCLUDE_DIR}")
endif()

mark_as_advanced(PCAP_INCLUDE_DIR PCAP_LIBRARY)
