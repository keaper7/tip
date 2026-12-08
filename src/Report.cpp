#include "Report.h"

#include <ctime>
#include <fstream>
#include <iomanip>
#include <locale>
#include <sstream>
#include <stdexcept>

namespace netsniff {
namespace {

std::string endpoint(const IpAddress& address, std::optional<std::uint16_t> port) {
    auto text = address.toString();
    if (port) {
        if (address.version == 6) {
            text = '[' + text + ']';
        }
        text += ':' + std::to_string(*port);
    }
    return text;
}

std::string macAddress(const std::array<std::uint8_t, 6>& bytes) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i != 0) {
            out << ':';
        }
        out << std::setw(2) << static_cast<int>(bytes[i]);
    }
    return out.str();
}

std::string tcpFlags(std::uint8_t flags) {
    const char* names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
    std::string result;
    for (int i = 0; i < 8; ++i) {
        if (flags & (1 << i)) {
            if (!result.empty()) {
                result += ',';
            }
            result += names[i];
        }
    }
    return result;
}

double rate(double amount, double seconds) {
    return seconds > 0 ? amount / seconds : 0;
}

void jsonCounter(std::ostream& out, Counter count) {
    out << "{\"packets\":" << count.packets << ",\"bytes\":" << count.bytes << '}';
}

void writeJson(std::ostream& out, const Snapshot& stats) {
    out << "{\n  \"total\":";
    jsonCounter(out, stats.total);
    out << ",\n  \"malformed\":" << stats.malformed
        << ",\n  \"seconds\":" << stats.seconds
        << ",\n  \"packets_per_second\":" << rate(stats.total.packets, stats.seconds)
        << ",\n  \"bits_per_second\":" << rate(stats.total.bytes * 8.0, stats.seconds)
        << ",\n  \"protocols\":{";

    const char* separator = "";
    for (std::size_t i = 0; i < stats.protocols.size(); ++i) {
        if (stats.protocols[i].packets == 0) {
            continue;
        }
        out << separator << "\n    \"" << protocolName(static_cast<Protocol>(i)) << "\":";
        jsonCounter(out, stats.protocols[i]);
        separator = ",";
    }

    out << "\n  },\n  \"hosts\":[";
    separator = "";
    for (const auto& [address, traffic] : stats.hosts) {
        out << separator << "\n    {\"address\":\"" << address.toString() << "\",\"sent\":";
        jsonCounter(out, traffic.sent);
        out << ",\"received\":";
        jsonCounter(out, traffic.received);
        out << '}';
        separator = ",";
    }

    out << "\n  ],\n  \"flows\":[";
    separator = "";
    for (const auto& [flow, count] : stats.flows) {
        out << separator << "\n    {\"protocol\":\"" << protocolName(flow.protocol)
            << "\",\"source\":\"" << flow.source.toString() << "\",\"source_port\":" << flow.sourcePort
            << ",\"destination\":\"" << flow.destination.toString()
            << "\",\"destination_port\":" << flow.destinationPort << ",\"traffic\":";
        jsonCounter(out, count);
        out << '}';
        separator = ",";
    }
    out << "\n  ]\n}\n";
}

void writeCsv(std::ostream& out, const Snapshot& stats) {
    out << "category,protocol,source,source_port,destination,destination_port,"
           "packets,bytes,received_packets,received_bytes,value\n";
    out << "total,,,,,," << stats.total.packets << ',' << stats.total.bytes << ",,,\n"
        << "malformed,,,,,,,,,," << stats.malformed << '\n'
        << "seconds,,,,,,,,,," << stats.seconds << '\n'
        << "packets_per_second,,,,,,,,,," << rate(stats.total.packets, stats.seconds) << '\n'
        << "bits_per_second,,,,,,,,,," << rate(stats.total.bytes * 8.0, stats.seconds) << '\n';

    for (std::size_t i = 0; i < stats.protocols.size(); ++i) {
        const auto count = stats.protocols[i];
        if (count.packets != 0) {
            out << "protocol," << protocolName(static_cast<Protocol>(i)) << ",,,,,"
                << count.packets << ',' << count.bytes << ",,,\n";
        }
    }
    for (const auto& [address, traffic] : stats.hosts) {
        out << "host,," << address.toString() << ",,,," << traffic.sent.packets << ',' << traffic.sent.bytes
            << ',' << traffic.received.packets << ',' << traffic.received.bytes << ",\n";
    }
    for (const auto& [flow, count] : stats.flows) {
        out << "flow," << protocolName(flow.protocol) << ',' << flow.source.toString() << ','
            << flow.sourcePort << ',' << flow.destination.toString() << ',' << flow.destinationPort
            << ',' << count.packets << ',' << count.bytes << ",,,\n";
    }
}

} // namespace

void printPacket(std::ostream& out, const Packet& packet) {
    const std::time_t seconds = packet.timestamp.tv_sec;
    std::tm local{};
    if (localtime_r(&seconds, &local)) {
        out << std::put_time(&local, "%H:%M:%S");
    } else {
        out << "--:--:--";
    }
    out << '.' << std::setfill('0') << std::setw(6) << packet.timestamp.tv_usec << std::setfill(' ')
        << ' ' << protocolName(packet.protocol) << ' ';

    if (packet.source.version) {
        out << endpoint(packet.source, packet.ports ? std::optional{packet.ports->source} : std::nullopt)
            << " -> "
            << endpoint(packet.destination, packet.ports ? std::optional{packet.ports->destination} : std::nullopt);
    } else if (packet.hasMac) {
        out << macAddress(packet.sourceMac) << " -> " << macAddress(packet.destinationMac);
    } else {
        out << "- -> -";
    }

    out << " len=" << packet.length;
    if (packet.protocol == Protocol::TCP && packet.ports) {
        const auto flags = tcpFlags(packet.tcpFlags);
        if (!flags.empty()) {
            out << " [" << flags << ']';
        }
    }
    if (packet.malformed) {
        out << " [malformed]";
    }
    out << '\n';
}

void printRate(std::ostream& out, const char* label, Counter total, double seconds) {
    out << label << ": " << std::fixed << std::setprecision(2)
        << rate(total.packets, seconds) << " pkt/s, "
        << rate(total.bytes * 8.0, seconds) << " bit/s\n" << std::defaultfloat;
}

void printStats(std::ostream& out, const Snapshot& stats, const char* heading) {
    out << '\n' << heading << '\n'
        << "Packets: " << stats.total.packets << "  Bytes: " << stats.total.bytes
        << "  Malformed: " << stats.malformed << '\n'
        << "Duration: " << std::fixed << std::setprecision(2) << stats.seconds << " s\n";
    printRate(out, "Average", stats.total, stats.seconds);
    out << "\nProtocol       Packets         Bytes   Traffic %\n";

    for (std::size_t i = 0; i < stats.protocols.size(); ++i) {
        const auto count = stats.protocols[i];
        if (count.packets == 0) {
            continue;
        }
        out << std::left << std::setw(10) << protocolName(static_cast<Protocol>(i)) << std::right
            << std::setw(12) << count.packets << std::setw(14) << count.bytes
            << std::setw(11) << std::fixed << std::setprecision(1)
            << rate(count.bytes * 100.0, stats.total.bytes) << "%\n" << std::defaultfloat;
    }

    if (!stats.hosts.empty()) {
        out << "\nTop IP addresses (sent/received packets, bytes)\n";
        for (const auto& [address, traffic] : stats.hosts) {
            out << address.toString() << "  sent=" << traffic.sent.packets << '/' << traffic.sent.bytes
                << "  received=" << traffic.received.packets << '/' << traffic.received.bytes << '\n';
        }
    }
    if (!stats.flows.empty()) {
        out << "\nTop TCP/UDP flows\n";
        for (const auto& [flow, count] : stats.flows) {
            out << protocolName(flow.protocol) << ' ' << endpoint(flow.source, flow.sourcePort)
                << " -> " << endpoint(flow.destination, flow.destinationPort)
                << "  packets=" << count.packets << "  bytes=" << count.bytes << '\n';
        }
    }
}

void exportStats(const Snapshot& stats, const std::string& path, ExportFormat format) {
    std::ofstream out(path);
    out.imbue(std::locale::classic());
    out << std::setprecision(10);
    if (!out) {
        throw std::runtime_error("Cannot open report file: " + path);
    }
    if (format == ExportFormat::Json) {
        writeJson(out, stats);
    } else {
        writeCsv(out, stats);
    }
    out.close();
    if (!out) {
        throw std::runtime_error("Cannot write report file: " + path);
    }
}

} // namespace netsniff
