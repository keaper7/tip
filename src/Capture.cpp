#include "Capture.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <iostream>

namespace netsniff {
namespace {

std::string interfaceAddress(const sockaddr* address) {
    if (!address) {
        return {};
    }

    char text[INET6_ADDRSTRLEN]{};
    if (address->sa_family == AF_INET) {
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(address);
        if (inet_ntop(AF_INET, &ipv4->sin_addr, text, sizeof(text))) {
            return text;
        }
    } else if (address->sa_family == AF_INET6) {
        const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(address);
        if (inet_ntop(AF_INET6, &ipv6->sin6_addr, text, sizeof(text))) {
            return text;
        }
    }
    return {};
}

} // namespace

CaptureError::CaptureError(int exitCode, const std::string& message)
    : std::runtime_error(message), exitCode_(exitCode) {}

int CaptureError::exitCode() const {
    return exitCode_;
}

Capture::Capture(pcap_t* handle) : handle_(handle, pcap_close) {}

std::vector<NetworkInterface> Capture::listInterfaces() {
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* first = nullptr;
    if (pcap_findalldevs(&first, error) != 0) {
        throw CaptureError(4, std::string("Cannot list interfaces: ") + error);
    }

    const std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> devices(first, pcap_freealldevs);
    std::vector<NetworkInterface> result;
    for (auto* device = devices.get(); device; device = device->next) {
        NetworkInterface entry{device->name, device->description ? device->description : "",
                               {}, (device->flags & PCAP_IF_UP) != 0};
        for (auto* address = device->addresses; address; address = address->next) {
            auto text = interfaceAddress(address->addr);
            if (!text.empty()) {
                entry.addresses.push_back(std::move(text));
            }
        }
        std::sort(entry.addresses.begin(), entry.addresses.end());
        entry.addresses.erase(std::unique(entry.addresses.begin(), entry.addresses.end()), entry.addresses.end());
        result.push_back(std::move(entry));
    }
    return result;
}

Capture Capture::live(const std::string& device, int snaplen, bool promiscuous) {
    char error[PCAP_ERRBUF_SIZE]{};
    Capture capture(pcap_create(device.c_str(), error));
    auto* handle = capture.handle_.get();
    if (!handle) {
        throw CaptureError(4, "Cannot open " + device + ": " + error);
    }

    if (pcap_set_snaplen(handle, snaplen) != 0 ||
        pcap_set_promisc(handle, promiscuous) != 0 ||
        pcap_set_timeout(handle, 50) != 0) {
        throw CaptureError(4, "Cannot configure " + device + ": " + pcap_geterr(handle));
    }

    errno = 0;
    const auto status = pcap_activate(handle);
    const auto systemError = errno;
    if (status == PCAP_ERROR_PERM_DENIED || status == PCAP_ERROR_PROMISC_PERM_DENIED ||
        (status == PCAP_ERROR && (systemError == EACCES || systemError == EPERM))) {
        throw CaptureError(2, "Capture permission denied on " + device +
            ". Check permissions for /dev/bpf* (macOS) or CAP_NET_RAW (Linux).");
    }
    if (status < 0) {
        const std::string reason = pcap_geterr(handle);
        throw CaptureError(4, "Cannot open " + device + ": " +
            (reason.empty() ? pcap_statustostr(status) : reason));
    }
    if (status > 0) {
        std::cerr << "pcap: " << pcap_statustostr(status) << '\n';
    }
    if (pcap_setnonblock(handle, 1, error) != 0) {
        throw CaptureError(4, "Cannot set non-blocking mode on " + device + ": " + error);
    }
    return capture;
}

Capture Capture::offline(const std::string& path) {
    char error[PCAP_ERRBUF_SIZE]{};
    Capture capture(pcap_open_offline(path.c_str(), error));
    if (!capture.handle_) {
        throw CaptureError(4, "Cannot open " + path + ": " + error);
    }
    return capture;
}

int Capture::linkType() const {
    return pcap_datalink(handle_.get());
}

void Capture::setFilter(const std::string& expression) {
    if (expression.empty()) {
        return;
    }
    bpf_program program{};
    if (pcap_compile(handle_.get(), &program, expression.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
        throw CaptureError(3, std::string("Invalid BPF filter: ") + pcap_geterr(handle_.get()));
    }
    const auto status = pcap_setfilter(handle_.get(), &program);
    pcap_freecode(&program);
    if (status != 0) {
        throw CaptureError(3, std::string("Cannot apply BPF filter: ") + pcap_geterr(handle_.get()));
    }
}

ReadResult Capture::read(PacketView& packet) {
    pcap_pkthdr* header = nullptr;
    const unsigned char* data = nullptr;
    switch (pcap_next_ex(handle_.get(), &header, &data)) {
        case 1:
            packet = {header, data};
            return ReadResult::Packet;
        case 0:
            return ReadResult::Timeout;
        case PCAP_ERROR_BREAK:
            return ReadResult::End;
        default:
            throw CaptureError(4, std::string("Cannot read packet: ") + pcap_geterr(handle_.get()));
    }
}

std::optional<unsigned> Capture::dropped() const {
    pcap_stat stats{};
    if (pcap_stats(handle_.get(), &stats) == 0) {
        return stats.ps_drop;
    }
    return std::nullopt;
}

PcapWriter::PcapWriter() : handle_(nullptr, pcap_dump_close) {}

void PcapWriter::open(const Capture& capture, const std::string& path) {
    if (path.empty()) {
        return;
    }
    handle_.reset(pcap_dump_open(capture.handle_.get(), path.c_str()));
    if (!handle_) {
        throw CaptureError(4, "Cannot write " + path + ": " + pcap_geterr(capture.handle_.get()));
    }
}

void PcapWriter::write(const PacketView& packet) {
    if (handle_) {
        pcap_dump(reinterpret_cast<unsigned char*>(handle_.get()), packet.header, packet.bytes);
    }
}

void PcapWriter::finish() {
    if (handle_ && pcap_dump_flush(handle_.get()) != 0) {
        throw CaptureError(4, "Cannot finish writing pcap file.");
    }
    handle_.reset();
}

} // namespace netsniff
