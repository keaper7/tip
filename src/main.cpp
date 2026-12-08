#include "Capture.h"
#include "Cli.h"
#include "Packet.h"
#include "Report.h"
#include "Statistics.h"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <iostream>
#include <thread>

namespace {

using namespace netsniff;
using Clock = std::chrono::steady_clock;

volatile std::sig_atomic_t stopping = 0;

void stopCapture(int) {
    stopping = 1;
}

void printInterfaces() {
    const auto interfaces = Capture::listInterfaces();
    if (interfaces.empty()) {
        std::cout << "No capture interfaces found.\n";
    }
    for (const auto& device : interfaces) {
        std::cout << device.name << (device.up ? " [up]" : " [down]");
        if (!device.description.empty()) {
            std::cout << "  " << device.description;
        }
        for (const auto& address : device.addresses) {
            std::cout << "  " << address;
        }
        std::cout << '\n';
    }
}

double captureTime(timeval time) {
    return static_cast<double>(time.tv_sec) + time.tv_usec / 1000000.0;
}

void analyze(const Config& config) {
    const bool live = config.mode == Mode::Live;
    auto capture = live ? Capture::live(config.interface, config.snaplen, config.promiscuous)
                        : Capture::offline(config.input);
    const auto linkType = capture.linkType();
    if (!supportsLinkType(linkType)) {
        std::cerr << "Unsupported link type " << linkType << ". Frames will be counted as Other.\n";
    }
    capture.setFilter(config.filter);

    PcapWriter writer;
    writer.open(capture, config.outputPcap);

    Statistics stats;
    const auto start = Clock::now();
    auto lastReport = start;
    Counter lastTotal;
    double firstPacket = 0;
    double lastPacket = 0;
    PacketView raw;

    while (!stopping) {
        const auto now = Clock::now();
        if (config.duration && now - start >= std::chrono::seconds(config.duration)) {
            break;
        }
        if (config.statsInterval && now - lastReport >= std::chrono::seconds(config.statsInterval)) {
            const auto snapshot = stats.snapshot(config.top, std::chrono::duration<double>(now - start).count());
            printStats(std::cout, snapshot, "Capture so far");
            const Counter delta{snapshot.total.packets - lastTotal.packets, snapshot.total.bytes - lastTotal.bytes};
            printRate(std::cout, "Last interval", delta, std::chrono::duration<double>(now - lastReport).count());
            std::cout << std::flush;
            lastTotal = snapshot.total;
            lastReport = now;
        }

        const auto result = capture.read(raw);
        if (result == ReadResult::End) {
            break;
        }
        if (result == ReadResult::Timeout) {
            // A live interface may be idle, so check the timer and signals again shortly.
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }

        if (!live) {
            const auto time = captureTime(raw.header->ts);
            if (stats.total().packets == 0) {
                firstPacket = lastPacket = time;
            } else {
                firstPacket = std::min(firstPacket, time);
                lastPacket = std::max(lastPacket, time);
            }
        }
        const auto packet = parsePacket(linkType, raw.bytes, raw.header->caplen, raw.header->len, raw.header->ts);
        stats.add(packet);
        writer.write(raw);
        if (config.verbose) {
            printPacket(std::cout, packet);
            if (live) {
                std::cout << std::flush;
            }
        }
        if (config.packetLimit && stats.total().packets >= config.packetLimit) {
            break;
        }
    }

    const auto elapsed = live ? std::chrono::duration<double>(Clock::now() - start).count()
                              : lastPacket - firstPacket;
    writer.finish();
    const auto final = stats.snapshot(config.top, elapsed);
    printStats(std::cout, final, "Final statistics");
    if (live) {
        const auto dropped = capture.dropped();
        if (dropped) {
            std::cout << "Dropped by libpcap: " << *dropped << '\n';
        }
    }
    if (!config.report.empty()) {
        exportStats(final, config.report, config.format);
    }
}

} // namespace

int main(int argc, char* argv[]) {
    try {
        const auto config = parseArgs(argc, argv);
        switch (config.mode) {
            case Mode::Help:
                printHelp(std::cout);
                break;
            case Mode::Version:
                std::cout << "NetSniff " << NETSNIFF_VERSION << '\n';
                break;
            case Mode::Interfaces:
                printInterfaces();
                break;
            case Mode::Live:
            case Mode::Offline:
                std::signal(SIGINT, stopCapture);
                std::signal(SIGTERM, stopCapture);
                analyze(config);
                break;
        }
        return 0;
    } catch (const CaptureError& error) {
        std::cerr << error.what() << '\n';
        return error.exitCode();
    } catch (const std::invalid_argument& error) {
        std::cerr << error.what() << " Use --help for usage.\n";
        return 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 4;
    }
}
