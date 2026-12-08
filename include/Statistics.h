#pragma once

#include "Packet.h"

#include <array>
#include <unordered_map>
#include <utility>
#include <vector>

namespace netsniff {

struct Counter {
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;

    void add(std::uint32_t length);
};

struct HostTraffic {
    Counter sent;
    Counter received;
};

struct FlowKey {
    IpAddress source;
    IpAddress destination;
    std::uint16_t sourcePort;
    std::uint16_t destinationPort;
    Protocol protocol;

    bool operator==(const FlowKey& other) const;
    bool operator<(const FlowKey& other) const;
};

struct FlowHash {
    std::size_t operator()(const FlowKey& flow) const;
};

constexpr auto protocolCount = static_cast<std::size_t>(Protocol::Count);

struct Snapshot {
    Counter total;
    std::uint64_t malformed = 0;
    double seconds = 0;
    std::array<Counter, protocolCount> protocols{};
    std::vector<std::pair<IpAddress, HostTraffic>> hosts;
    std::vector<std::pair<FlowKey, Counter>> flows;
};

class Statistics {
public:
    void add(const Packet& packet);
    Counter total() const;
    Snapshot snapshot(std::size_t top, double seconds) const;

private:
    Counter total_;
    std::uint64_t malformed_ = 0;
    std::array<Counter, protocolCount> protocols_{};
    std::unordered_map<IpAddress, HostTraffic, IpHash> hosts_;
    std::unordered_map<FlowKey, Counter, FlowHash> flows_;
};

} // namespace netsniff
