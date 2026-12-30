#pragma once
#include "core/PacketMeta.h"

// Layer 2 (data link) info
struct DataLinkInfo {
    std::string src_mac;
    std::string dst_mac;
    uint16_t ethertype = 0;
};

// Layer 3 (network) info
struct NetworkInfo {
    std::string src_ip;
    std::string dst_ip;
    uint8_t protocol = 0; // 6=TCP, 17=UDP, 1=ICMP
    bool ipv6 = false;
    bool fragmented = false;
    bool more_fragments = false;
    uint32_t fragment_offset = 0;
};
// Layer 4 (transport) info
struct TransportInfo {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;
    uint8_t tcp_flags = 0; // Only for TCP
    uint8_t icmp_type = 0; // Only for ICMP
    uint8_t icmp_code = 0; // Only for ICMP
};

// Parsed packet structure
struct ParsedPacket {
    PacketMeta meta;
    DataLinkInfo datalink;
    NetworkInfo network;
    TransportInfo transport;
    const uint8_t* payload = nullptr;
    size_t payload_len = 0;
};

bool parsePacket(const uint8_t* data, size_t len, const PacketMeta& meta, ParsedPacket& out);