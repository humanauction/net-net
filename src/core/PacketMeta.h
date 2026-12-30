#pragma once
#include <string>
#include <cstdint>
#include <chrono>

enum class PacketLinkType : uint8_t {
    Ethernet,
    Raw,
    NullLoopback,
    Loopback,
    LinuxCooked,
    LinuxCookedV2,
    Unsupported
};

// Metadata from capture adapter
struct PacketMeta {
    std::chrono::system_clock::time_point timestamp;
    std::string iface;
    uint32_t cap_len;
    uint32_t orig_len;
    PacketLinkType link_type = PacketLinkType::Ethernet;
};