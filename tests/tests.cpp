#include "Packet.h"
#include "Statistics.h"

#include <algorithm>
#include <array>
#include <iostream>
#include <pcap/pcap.h>
#include <stdexcept>
#include <vector>

namespace {

using namespace netsniff;
using Bytes = std::vector<std::uint8_t>;

void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Packet decode(int link, const Bytes& bytes) {
    return parsePacket(link, bytes.data(), bytes.size(), bytes.size());
}

Bytes tcpIPv4() {
    return {
        0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 2,
        0x12, 0x34, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0,
        0x50, 0x12, 0, 0, 0, 0, 0, 0,
    };
}

void ipv4AndLinkHeaders() {
    const auto ip = tcpIPv4();
    Bytes vlan(22, 0);
    vlan[12] = 0x88;
    vlan[13] = 0xa8;
    vlan[16] = 0x81;
    vlan[20] = 0x08;
    vlan.insert(vlan.end(), ip.begin(), ip.end());

    const auto packet = decode(DLT_EN10MB, vlan);
    check(packet.hasMac && !packet.malformed, "Double-tagged Ethernet frame");
    check(packet.protocol == Protocol::TCP && packet.network == Protocol::IPv4, "TCP/IPv4");
    check(packet.source.toString() == "192.0.2.1" && packet.destination.toString() == "192.0.2.2",
          "IPv4 address conversion");
    check(packet.ports && packet.ports->source == 4660 && packet.ports->destination == 80 &&
          packet.tcpFlags == 0x12, "TCP ports and flags");

    const std::array<std::pair<int, Bytes>, 5> formats{{
        {DLT_RAW, {}}, {DLT_IPV4, {}}, {DLT_NULL, {2, 0, 0, 0}},
        {DLT_LOOP, {0, 0, 0, 2}}, {DLT_LINUX_SLL, Bytes(16, 0)},
    }};
    for (auto [link, prefix] : formats) {
        if (link == DLT_LINUX_SLL) {
            prefix[14] = 8;
        }
        prefix.insert(prefix.end(), ip.begin(), ip.end());
        check(supportsLinkType(link) && decode(link, prefix).protocol == Protocol::TCP, "Link type");
    }

    auto options = ip;
    options.insert(options.begin() + 20, 4, 0);
    options[0] = 0x46;
    options[3] = 44;
    const auto packetWithOptions = decode(DLT_RAW, options);
    check(packetWithOptions.ports && packetWithOptions.ports->destination == 80, "IPv4 header with options");

    auto fragment = ip;
    fragment[7] = 1;
    const auto parsedFragment = decode(DLT_RAW, fragment);
    check(!parsedFragment.ports && !parsedFragment.malformed, "Later IPv4 fragment");

    auto badTcp = ip;
    badTcp[32] = 0x40;
    check(decode(DLT_RAW, badTcp).malformed, "Invalid TCP data offset");
    auto badIp = ip;
    badIp[3] = 19;
    check(decode(DLT_RAW, badIp).malformed, "Invalid IPv4 total length");
    check(!supportsLinkType(-1) && decode(-1, ip).protocol == Protocol::Other, "Unknown link type");

    for (std::uint32_t cut = 0; cut < vlan.size(); ++cut) {
        check(parsePacket(DLT_EN10MB, vlan.data(), cut, vlan.size()).malformed, "Truncated capture");
        check(parsePacket(DLT_EN10MB, vlan.data(), cut, cut).malformed, "Incomplete protocol header");
    }
}

void ipv6Headers() {
    Bytes ipv6(40, 0);
    ipv6[0] = 0x60;
    ipv6[5] = 16;
    ipv6[6] = 60;
    ipv6[8] = 0x20;
    ipv6[9] = 1;
    ipv6[23] = 1;
    ipv6[39] = 2;
    const Bytes extensionAndUdp{17, 0, 0, 0, 0, 0, 0, 0, 0, 53, 0, 54, 0, 8, 0, 0};
    ipv6.insert(ipv6.end(), extensionAndUdp.begin(), extensionAndUdp.end());
    const auto packet = decode(DLT_IPV6, ipv6);
    check(!packet.malformed && packet.protocol == Protocol::UDP, "IPv6 extension and UDP");
    check(packet.ports && packet.ports->destination == 54, "UDP ports");
    check(packet.source.toString() == "2001::1" && packet.destination.toString() == "::2", "IPv6 addresses");

    auto badUdp = ipv6;
    badUdp[53] = 16;
    check(decode(DLT_RAW, badUdp).malformed, "Invalid UDP length");
    auto badExtension = ipv6;
    badExtension[41] = 40;
    check(decode(DLT_RAW, badExtension).malformed, "Invalid IPv6 extension length");
    ipv6[6] = 44;
    ipv6[43] = 8;
    auto fragment = decode(DLT_RAW, ipv6);
    check(fragment.protocol == Protocol::UDP && !fragment.ports && !fragment.malformed,
          "Later IPv6 fragment");
    ipv6[5] = 0;
    ipv6[6] = 59;
    ipv6.resize(40);
    check(decode(DLT_RAW, ipv6).protocol == Protocol::IPv6, "IPv6 without next header");
}

void countTraffic() {
    Statistics stats;
    auto forward = decode(DLT_RAW, tcpIPv4());
    auto reverse = forward;
    std::swap(reverse.source, reverse.destination);
    std::swap(reverse.ports->source, reverse.ports->destination);
    reverse.length = 52;

    stats.add(forward);
    stats.add(reverse);
    stats.add(forward);
    stats.add(parsePacket(DLT_EN10MB, nullptr, 0, 60));

    const auto snapshot = stats.snapshot(1, 2);
    check(snapshot.total.packets == 4 && snapshot.total.bytes == 192, "Overall traffic");
    check(snapshot.malformed == 1 && snapshot.seconds == 2, "Malformed count and duration");
    check(snapshot.protocols[static_cast<std::size_t>(Protocol::TCP)].bytes == 132,
          "TCP traffic");
    check(snapshot.hosts.size() == 1 && snapshot.hosts.front().first == forward.source, "Stable top IP");
    const auto& host = snapshot.hosts.front().second;
    check(host.sent.packets == 2 && host.sent.bytes == 80 && host.received.bytes == 52,
          "Traffic direction");
    check(snapshot.flows.size() == 1 && snapshot.flows.front().second.bytes == 80, "Top flow");
    check(Statistics{}.snapshot(10, 0).hosts.empty(), "Empty statistics");
}

} // namespace

int main() {
    try {
        ipv4AndLinkHeaders();
        ipv6Headers();
        countTraffic();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Test failed: " << error.what() << '\n';
        return 1;
    }
}
