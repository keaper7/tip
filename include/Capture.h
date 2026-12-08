#pragma once

#include <memory>
#include <optional>
#include <pcap/pcap.h>
#include <stdexcept>
#include <string>
#include <vector>

namespace netsniff {

class CaptureError : public std::runtime_error {
public:
    CaptureError(int exitCode, const std::string& message);
    int exitCode() const;

private:
    int exitCode_;
};

struct NetworkInterface {
    std::string name;
    std::string description;
    std::vector<std::string> addresses;
    bool up;
};

struct PacketView {
    // libpcap owns these buffers until the next read.
    const pcap_pkthdr* header = nullptr;
    const unsigned char* bytes = nullptr;
};

enum class ReadResult { Packet, Timeout, End };

class Capture {
public:
    static std::vector<NetworkInterface> listInterfaces();
    static Capture live(const std::string& device, int snaplen, bool promiscuous);
    static Capture offline(const std::string& path);

    int linkType() const;
    void setFilter(const std::string& expression);
    ReadResult read(PacketView& packet);
    std::optional<unsigned> dropped() const;

private:
    explicit Capture(pcap_t* handle);
    std::unique_ptr<pcap_t, decltype(&pcap_close)> handle_;
    friend class PcapWriter;
};

class PcapWriter {
public:
    PcapWriter();
    void open(const Capture& capture, const std::string& path);
    void write(const PacketView& packet);
    void finish();

private:
    std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)> handle_;
};

} // namespace netsniff
