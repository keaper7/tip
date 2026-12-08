#include "Cli.h"

#include <charconv>
#include <filesystem>
#include <stdexcept>
#include <string_view>

namespace netsniff {
namespace {

template <typename Number>
Number positiveNumber(std::string_view text, std::string_view option) {
    Number number{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
    if (error != std::errc{} || end != text.data() + text.size() || number <= 0) {
        throw std::invalid_argument(std::string(option) + " expects a positive integer.");
    }
    return number;
}

bool sameFile(const std::string& left, const std::string& right) {
    if (left.empty() || right.empty()) {
        return false;
    }
    namespace fs = std::filesystem;
    std::error_code error;
    if (fs::equivalent(left, right, error)) {
        return true;
    }
    const auto first = fs::weakly_canonical(fs::absolute(left));
    const auto second = fs::weakly_canonical(fs::absolute(right));
    return first == second;
}

} // namespace

Config parseArgs(int argc, char* argv[]) {
    Config config;
    if (argc == 1) {
        return config;
    }

    const std::string_view first = argv[1];
    if (argc == 2 && (first == "-h" || first == "--help")) {
        return config;
    }
    if (argc == 2 && first == "--version") {
        config.mode = Mode::Version;
        return config;
    }
    if (argc == 2 && (first == "-D" || first == "--list")) {
        config.mode = Mode::Interfaces;
        return config;
    }

    bool formatSet = false;
    bool liveSettings = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view option = argv[i];
        const auto value = [&]() -> std::string {
            if (++i >= argc || std::string_view(argv[i]).empty() || argv[i][0] == '-') {
                throw std::invalid_argument("Missing value for " + std::string(option) + '.');
            }
            return argv[i];
        };

        if (option == "-i") {
            config.interface = value();
        } else if (option == "-r") {
            config.input = value();
        } else if (option == "-f") {
            config.filter = value();
        } else if (option == "-w") {
            config.outputPcap = value();
        } else if (option == "-v" || option == "--verbose") {
            config.verbose = true;
        } else if (option == "--no-promisc") {
            config.promiscuous = false;
            liveSettings = true;
        } else if (option == "-s") {
            config.snaplen = positiveNumber<int>(value(), option);
            liveSettings = true;
        } else if (option == "-c") {
            config.packetLimit = positiveNumber<std::uint64_t>(value(), option);
        } else if (option == "-t") {
            config.duration = positiveNumber<unsigned>(value(), option);
            liveSettings = true;
        } else if (option == "--stats") {
            config.statsInterval = positiveNumber<unsigned>(value(), option);
            liveSettings = true;
        } else if (option == "--top") {
            config.top = positiveNumber<unsigned>(value(), option);
        } else if (option == "--export") {
            config.report = value();
        } else if (option == "--format") {
            const auto format = value();
            if (format != "csv" && format != "json") {
                throw std::invalid_argument("--format expects csv or json.");
            }
            config.format = format == "csv" ? ExportFormat::Csv : ExportFormat::Json;
            formatSet = true;
        } else {
            throw std::invalid_argument("Unknown or misplaced option: " + std::string(option));
        }
    }

    if (config.interface.empty() == config.input.empty()) {
        throw std::invalid_argument("Choose one source with -i <interface> or -r <file.pcap>.");
    }
    config.mode = config.interface.empty() ? Mode::Offline : Mode::Live;
    if (config.mode == Mode::Offline && liveSettings) {
        throw std::invalid_argument("-s, -t, --stats and --no-promisc require live capture (-i).");
    }
    if (formatSet && config.report.empty()) {
        throw std::invalid_argument("--format requires --export <file>.");
    }
    if (sameFile(config.input, config.outputPcap) || sameFile(config.input, config.report) ||
        sameFile(config.outputPcap, config.report)) {
        throw std::invalid_argument("Input, pcap output and report must use different files.");
    }
    return config;
}

void printHelp(std::ostream& out) {
    out << "NetSniff " << NETSNIFF_VERSION << " - packet capture and traffic statistics\n"
        << "Usage:\n"
        << "  target_exec -i <interface> [options]\n"
        << "  target_exec -r <file.pcap> [options]\n"
        << "  target_exec -D | --list\n\n"
        << "  -f <BPF>                Capture filter, e.g. 'tcp port 443'\n"
        << "  -c <N>                  Stop after N accepted packets\n"
        << "  -t <seconds>            Capture duration (live)\n"
        << "  -s <bytes>              Snapshot length, default 65535 (live)\n"
        << "  --no-promisc            Turn off promiscuous mode (live)\n"
        << "  --stats <seconds>       Print intermediate statistics (live)\n"
        << "  -v, --verbose           Print packet headers\n"
        << "  --top <N>               Limit the host and flow tables, default 10\n"
        << "  -w <file.pcap>          Write captured or filtered packets\n"
        << "  --export <file>         Save the final statistics\n"
        << "  --format <csv|json>     Export format, default json\n"
        << "  -h, --help              Show this help\n"
        << "  --version               Show the version\n";
}

} // namespace netsniff
