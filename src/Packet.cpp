#include "Packet.h"

#include <algorithm>
#include <arpa/inet.h>
#include <pcap/pcap.h>

namespace netsniff {
namespace {

constexpr std::uint16_t ipv4Type = 0x0800;
constexpr std::uint16_t arpType = 0x0806;
constexpr std::uint16_t ipv6Type = 0x86dd;

std::uint16_t read16(const std::uint8_t* bytes) {
    return static_cast<std::uint16_t>((bytes[0] << 8) | bytes[1]);
}

IpAddress ipAddress(const std::uint8_t* bytes, std::uint8_t version) {
    IpAddress address;
    address.version = version;
    std::copy_n(bytes, version == 4 ? 4 : 16, address.bytes.begin());
    return address;
}

Protocol transportProtocol(std::uint8_t number, Protocol network) {
    switch (number) {
        case 6: return Protocol::TCP;
        case 17: return Protocol::UDP;
        case 1: return network == Protocol::IPv4 ? Protocol::ICMP : Protocol::Other;
        case 58: return network == Protocol::IPv6 ? Protocol::ICMPv6 : Protocol::Other;
        default: return Protocol::Other;
    }
}

void parseTransport(const std::uint8_t* bytes, std::size_t size, std::uint8_t number,
                    bool laterFragment, bool moreFragments, Packet& packet) {
    packet.protocol = transportProtocol(number, packet.network);
    if (laterFragment) {
        return;
    }

    switch (packet.protocol) {
        case Protocol::TCP: {
            if (size < 20) {
                packet.malformed |= !moreFragments;
                return;
            }
            const auto headerSize = static_cast<std::size_t>(bytes[12] >> 4) * 4;
            if (headerSize < 20 || (headerSize > size && !moreFragments)) {
                packet.malformed = true;
                return;
            }
            packet.tcpFlags = bytes[13];
            break;
        }
        case Protocol::UDP: {
            if (size < 8) {
                packet.malformed |= !moreFragments;
                return;
            }
            const auto datagramSize = read16(bytes + 4);
            if (datagramSize < 8 || (datagramSize > size && !moreFragments)) {
                packet.malformed = true;
                return;
            }
            break;
        }
        case Protocol::ICMP:
        case Protocol::ICMPv6:
            packet.malformed |= size < 4 && !moreFragments;
            return;
        default:
            return;
    }
    packet.ports = Ports{read16(bytes), read16(bytes + 2)};
}

void parseIPv4(const std::uint8_t* bytes, std::size_t size, Packet& packet) {
    packet.network = Protocol::IPv4;
    if (size < 20 || bytes[0] >> 4 != 4) {
        packet.malformed = true;
        return;
    }

    const auto headerSize = static_cast<std::size_t>(bytes[0] & 15) * 4;
    const auto totalSize = read16(bytes + 2);
    if (headerSize < 20 || headerSize > size || totalSize < headerSize) {
        packet.malformed = true;
        return;
    }

    packet.source = ipAddress(bytes + 12, 4);
    packet.destination = ipAddress(bytes + 16, 4);
    packet.malformed |= totalSize > size;
    const auto fragment = read16(bytes + 6);
    parseTransport(bytes + headerSize, std::min<std::size_t>(totalSize, size) - headerSize,
                   bytes[9], (fragment & 0x1fff) != 0, (fragment & 0x2000) != 0, packet);
}

void parseIPv6(const std::uint8_t* bytes, std::size_t size, Packet& packet) {
    packet.network = Protocol::IPv6;
    if (size < 40 || bytes[0] >> 4 != 6) {
        packet.malformed = true;
        return;
    }

    packet.source = ipAddress(bytes + 8, 6);
    packet.destination = ipAddress(bytes + 24, 6);
    const auto payloadSize = read16(bytes + 4);
    packet.malformed |= payloadSize > size - 40;
    auto remaining = std::min<std::size_t>(payloadSize, size - 40);
    auto next = bytes[6];
    bytes += 40;
    bool moreFragments = false;

    while (next == 0 || next == 43 || next == 44 || next == 51 || next == 60) {
        if (remaining < 8) {
            packet.malformed = true;
            return;
        }

        std::size_t extensionSize = 8;
        if (next == 44) {
            const auto fragment = read16(bytes + 2);
            if ((fragment & 0xfff8) != 0) {
                packet.protocol = transportProtocol(bytes[0], packet.network);
                return;
            }
            moreFragments = (fragment & 1) != 0;
        } else if (next == 51) {
            extensionSize = (static_cast<std::size_t>(bytes[1]) + 2) * 4;
            if (extensionSize < 12) {
                packet.malformed = true;
                return;
            }
        } else {
            extensionSize = (static_cast<std::size_t>(bytes[1]) + 1) * 8;
        }

        if (extensionSize > remaining) {
            packet.malformed = true;
            return;
        }
        next = bytes[0];
        bytes += extensionSize;
        remaining -= extensionSize;
    }

    if (next == 59) {
        packet.protocol = Protocol::IPv6;
        return;
    }
    parseTransport(bytes, remaining, next, false, moreFragments, packet);
}

void parseArp(const std::uint8_t* bytes, std::size_t size, Packet& packet) {
    packet.network = packet.protocol = Protocol::ARP;
    if (size < 8) {
        packet.malformed = true;
        return;
    }
    const std::size_t hardwareLength = bytes[4];
    const std::size_t protocolLength = bytes[5];
    if (size < 8 + 2 * (hardwareLength + protocolLength)) {
        packet.malformed = true;
        return;
    }
    if (read16(bytes + 2) == ipv4Type && protocolLength == 4) {
        packet.source = ipAddress(bytes + 8 + hardwareLength, 4);
        packet.destination = ipAddress(bytes + 8 + 2 * hardwareLength + protocolLength, 4);
    }
}

struct LinkHeader {
    std::size_t size = 0;
    std::uint16_t type = 0;
};

LinkHeader readLinkHeader(int linkType, const std::uint8_t* bytes, std::size_t size, Packet& packet) {
    switch (linkType) {
        case DLT_EN10MB:
            if (size >= 14) {
                std::copy_n(bytes, 6, packet.destinationMac.begin());
                std::copy_n(bytes + 6, 6, packet.sourceMac.begin());
                packet.hasMac = true;
                return {14, read16(bytes + 12)};
            }
            break;
        case DLT_LINUX_SLL:
            if (size >= 16) {
                return {16, read16(bytes + 14)};
            }
            break;
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2:
            if (size >= 20) {
                return {20, read16(bytes)};
            }
            break;
#endif
        case DLT_NULL:
        case DLT_LOOP:
            if (size >= 4) {
                // DLT_NULL can come from a machine with a different byte order.
                const auto family = bytes[0] != 0 && linkType == DLT_NULL ? bytes[0] : bytes[3];
                if (family == 2) {
                    return {4, ipv4Type};
                }
                if (family == 10 || family == 24 || family == 28 || family == 30) {
                    return {4, ipv6Type};
                }
                return {4, 0};
            }
            break;
        case DLT_RAW:
            if (size > 0) {
                const auto version = bytes[0] >> 4;
                if (version == 4) {
                    return {0, ipv4Type};
                }
                if (version == 6) {
                    return {0, ipv6Type};
                }
            }
            break;
        case DLT_IPV4:
            return {0, ipv4Type};
        case DLT_IPV6:
            return {0, ipv6Type};
        default:
            return {};
    }
    packet.malformed = true;
    return {};
}

} // namespace

const char* protocolName(Protocol protocol) {
    switch (protocol) {
        case Protocol::ARP: return "ARP";
        case Protocol::IPv4: return "IPv4";
        case Protocol::IPv6: return "IPv6";
        case Protocol::TCP: return "TCP";
        case Protocol::UDP: return "UDP";
        case Protocol::ICMP: return "ICMP";
        case Protocol::ICMPv6: return "ICMPv6";
        default: return "Other";
    }
}

bool IpAddress::operator==(const IpAddress& other) const {
    return version == other.version && bytes == other.bytes;
}

bool IpAddress::operator<(const IpAddress& other) const {
    if (version != other.version) {
        return version < other.version;
    }
    return bytes < other.bytes;
}

std::string IpAddress::toString() const {
    if (version == 0) {
        return "-";
    }
    char result[INET6_ADDRSTRLEN]{};
    const auto* address = inet_ntop(version == 4 ? AF_INET : AF_INET6,
                                    bytes.data(), result, sizeof(result));
    return address ? address : "-";
}

std::size_t IpHash::operator()(const IpAddress& address) const {
    std::size_t hash = 2166136261U ^ address.version;
    const auto size = address.version == 4 ? 4 : 16;
    for (int i = 0; i < size; ++i) {
        hash = (hash ^ address.bytes[i]) * 16777619U;
    }
    return hash;
}

bool supportsLinkType(int linkType) {
    switch (linkType) {
        case DLT_EN10MB:
        case DLT_LINUX_SLL:
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2:
#endif
        case DLT_NULL:
        case DLT_LOOP:
        case DLT_RAW:
        case DLT_IPV4:
        case DLT_IPV6:
            return true;
        default:
            return false;
    }
}

Packet parsePacket(int linkType, const std::uint8_t* data,
                   std::uint32_t capturedLength, std::uint32_t length, timeval timestamp) {
    Packet packet;
    packet.timestamp = timestamp;
    packet.length = length;
    packet.malformed = capturedLength != length;
    const auto size = std::min(capturedLength, length);
    if (size == 0) {
        packet.malformed = true;
        return packet;
    }
    auto header = readLinkHeader(linkType, data, size, packet);

    while (header.type == 0x8100 || header.type == 0x88a8 || header.type == 0x9100) {
        if (size - header.size < 4) {
            packet.malformed = true;
            return packet;
        }
        header.type = read16(data + header.size + 2);
        header.size += 4;
    }

    switch (header.type) {
        case ipv4Type: parseIPv4(data + header.size, size - header.size, packet); break;
        case ipv6Type: parseIPv6(data + header.size, size - header.size, packet); break;
        case arpType: parseArp(data + header.size, size - header.size, packet); break;
    }
    return packet;
}

} // namespace netsniff
