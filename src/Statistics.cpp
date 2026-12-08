#include "Statistics.h"

#include <algorithm>
#include <tuple>

namespace netsniff {
namespace {

template <typename Map, typename Metric>
auto topEntries(const Map& map, std::size_t limit, Metric bytes) {
    using Entry = typename Map::value_type;
    using Item = std::pair<typename Map::key_type, typename Map::mapped_type>;
    std::vector<const Entry*> entries;
    entries.reserve(map.size());
    for (const auto& entry : map) {
        entries.push_back(&entry);
    }

    const auto count = std::min(limit, entries.size());
    std::partial_sort(entries.begin(), entries.begin() + count, entries.end(),
        [&bytes](const Entry* left, const Entry* right) {
            const auto leftBytes = bytes(left->second);
            const auto rightBytes = bytes(right->second);
            return leftBytes == rightBytes ? left->first < right->first : leftBytes > rightBytes;
        });

    std::vector<Item> result;
    result.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        result.emplace_back(entries[i]->first, entries[i]->second);
    }
    return result;
}

} // namespace

void Counter::add(std::uint32_t length) {
    ++packets;
    bytes += length;
}

bool FlowKey::operator==(const FlowKey& other) const {
    return std::tie(source, destination, sourcePort, destinationPort, protocol)
        == std::tie(other.source, other.destination, other.sourcePort, other.destinationPort, other.protocol);
}

bool FlowKey::operator<(const FlowKey& other) const {
    return std::tie(source, destination, sourcePort, destinationPort, protocol)
         < std::tie(other.source, other.destination, other.sourcePort, other.destinationPort, other.protocol);
}

std::size_t FlowHash::operator()(const FlowKey& flow) const {
    auto hash = IpHash{}(flow.source);
    hash = (hash * 31) ^ IpHash{}(flow.destination);
    hash = (hash * 31) ^ flow.sourcePort;
    hash = (hash * 31) ^ flow.destinationPort;
    return (hash * 31) ^ static_cast<std::size_t>(flow.protocol);
}

void Statistics::add(const Packet& packet) {
    total_.add(packet.length);
    malformed_ += packet.malformed;
    protocols_[static_cast<std::size_t>(packet.protocol)].add(packet.length);

    if (packet.source.version) {
        hosts_[packet.source].sent.add(packet.length);
    }
    if (packet.destination.version) {
        hosts_[packet.destination].received.add(packet.length);
    }
    if (packet.ports && packet.source.version && packet.destination.version) {
        const FlowKey flow{packet.source, packet.destination, packet.ports->source,
                           packet.ports->destination, packet.protocol};
        flows_[flow].add(packet.length);
    }
}

Counter Statistics::total() const {
    return total_;
}

Snapshot Statistics::snapshot(std::size_t top, double seconds) const {
    Snapshot result;
    result.total = total_;
    result.malformed = malformed_;
    result.seconds = seconds;
    result.protocols = protocols_;
    result.hosts = topEntries(hosts_, top, [](const HostTraffic& traffic) {
        return traffic.sent.bytes + traffic.received.bytes;
    });
    result.flows = topEntries(flows_, top, [](const Counter& traffic) { return traffic.bytes; });
    return result;
}

} // namespace netsniff
