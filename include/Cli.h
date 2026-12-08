#pragma once

#include "Report.h"

#include <cstddef>
#include <cstdint>
#include <ostream>
#include <string>

namespace netsniff {

enum class Mode { Help, Version, Interfaces, Live, Offline };

struct Config {
    Mode mode = Mode::Help;
    std::string interface;
    std::string input;
    std::string filter;
    std::string outputPcap;
    std::string report;
    ExportFormat format = ExportFormat::Json;
    std::uint64_t packetLimit = 0;
    unsigned duration = 0;
    unsigned statsInterval = 0;
    unsigned top = 10;
    int snaplen = 65535;
    bool promiscuous = true;
    bool verbose = false;
};

Config parseArgs(int argc, char* argv[]);
void printHelp(std::ostream& out);

} // namespace netsniff
