#include "Packet.h"

#include <cstddef>
#include <cstdint>
#include <pcap/pcap.h>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2 || size > 65536) {
        return 0;
    }
    const int linkTypes[] = {DLT_EN10MB, DLT_RAW, DLT_NULL, DLT_LOOP, DLT_LINUX_SLL, DLT_IPV4, DLT_IPV6};
    const auto linkType = linkTypes[data[0] % 7];
    const auto caplen = static_cast<std::uint32_t>(size - 2);
    netsniff::parsePacket(linkType, data + 2, caplen, caplen + (data[1] & 15));
    return 0;
}
