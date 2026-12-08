#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <sys/time.h>

namespace netsniff {

enum class Protocol { Other, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, Count };

const char* protocolName(Protocol protocol);

struct IpAddress {
    std::array<std::uint8_t, 16> bytes{};
    std::uint8_t version = 0;

    bool operator==(const IpAddress& other) const;
    bool operator<(const IpAddress& other) const;
    std::string toString() const;
};

struct IpHash {
    std::size_t operator()(const IpAddress& address) const;
};

struct Ports {
    std::uint16_t source;
    std::uint16_t destination;
};

struct Packet {
    timeval timestamp{};
    std::uint32_t length = 0;
    Protocol network = Protocol::Other;
    Protocol protocol = Protocol::Other;
    IpAddress source;
    IpAddress destination;
    std::optional<Ports> ports;
    std::array<std::uint8_t, 6> sourceMac{};
    std::array<std::uint8_t, 6> destinationMac{};
    std::uint8_t tcpFlags = 0;
    bool hasMac = false;
    bool malformed = false;
};

bool supportsLinkType(int linkType);
Packet parsePacket(int linkType, const std::uint8_t* data,
                   std::uint32_t capturedLength, std::uint32_t length, timeval timestamp = {});

} // namespace netsniff
