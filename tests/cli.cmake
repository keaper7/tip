file(MAKE_DIRECTORY "${OUT}")

function(run_case expected_code pattern)
    execute_process(COMMAND "${NETSNIFF}" ${ARGN}
        RESULT_VARIABLE code OUTPUT_VARIABLE output ERROR_VARIABLE error TIMEOUT 10)
    if(NOT "${code}" STREQUAL "${expected_code}" OR NOT "${output}${error}" MATCHES "${pattern}")
        message(FATAL_ERROR "Command ${ARGN} returned ${code}\n${output}\n${error}")
    endif()
endfunction()

run_case(0 "Usage:")
run_case(0 "NetSniff [0-9]" --version)
run_case(0 "Packets: 7  Bytes: 380  Malformed: 1" -r "${DEMO}")
run_case(0 "192[.]0[.]2[.]10:51514 -> 198[.]51[.]100[.]20:443 len=54" -r "${DEMO}" -v)
run_case(0 "Packets: 1  Bytes: 54  Malformed: 0" -r "${DEMO}" -f "tcp port 443"
    -w "${OUT}/filtered.pcap" --export "${OUT}/report.json")
run_case(0 "Packets: 1  Bytes: 54  Malformed: 0" -r "${OUT}/filtered.pcap")
file(READ "${OUT}/report.json" json)
if(NOT json MATCHES "\"total\":\\{\"packets\":1,\"bytes\":54\\}")
    message(FATAL_ERROR "Unexpected JSON report: ${json}")
endif()

run_case(0 "Packets: 2  Bytes: 96" -r "${DEMO}" -c 2 --top 1
    --export "${OUT}/report.csv" --format csv)
file(READ "${OUT}/report.csv" csv)
if(NOT csv MATCHES "flow,TCP,192[.]0[.]2[.]10,51514,198[.]51[.]100[.]20,443,1,54,,,")
    message(FATAL_ERROR "Unexpected CSV report: ${csv}")
endif()

run_case(0 "Packets: 0  Bytes: 0  Malformed: 0" -r "${DEMO}" -f "tcp port 1")
run_case(1 "Unknown or misplaced option" --unknown)
run_case(1 "different files" -r "${DEMO}" -w "${DEMO}")
run_case(1 "-c expects a positive integer" -r "${DEMO}" -c 0)
run_case(3 "Invalid BPF filter" -r "${DEMO}" -f "tcp and")
run_case(4 "Cannot open" -r "${OUT}/missing.pcap")
file(WRITE "${OUT}/broken.pcap" "this is not a pcap")
run_case(4 "Cannot open" -r "${OUT}/broken.pcap")
