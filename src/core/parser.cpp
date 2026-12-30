#include "core/Parser.h"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>

namespace {

constexpr uint16_t kEtherTypeIpv4 = 0x0800;
constexpr uint16_t kEtherTypeIpv6 = 0x86dd;
constexpr uint8_t kMaxVlanTags = 4;
constexpr uint8_t kMaxIpv6Extensions = 8;

uint16_t readBe16(const uint8_t* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

void formatMac(const uint8_t* data, std::string& output) {
    char mac[18]{};
    std::snprintf(
        mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
        data[0], data[1], data[2], data[3], data[4], data[5]);
    output = mac;
}

bool isVlan(uint16_t ethertype) {
    return ethertype == 0x8100 || ethertype == 0x88a8 || ethertype == 0x9100;
}

bool isIpv6Family(uint32_t family) {
    return family == AF_INET6 || family == 10 || family == 24 ||
           family == 28 || family == 30;
}

bool parseLinkHeader(
    const uint8_t* data,
    size_t len,
    PacketLinkType link_type,
    ParsedPacket& out,
    size_t& network_offset,
    uint16_t& ethertype) {
    switch (link_type) {
    case PacketLinkType::Ethernet:
        if (len < 14) return false;
        formatMac(data, out.datalink.dst_mac);
        formatMac(data + 6, out.datalink.src_mac);
        ethertype = readBe16(data + 12);
        network_offset = 14;
        break;
    case PacketLinkType::Raw:
        if (len == 0) return false;
        if ((data[0] >> 4) == 4) ethertype = kEtherTypeIpv4;
        else if ((data[0] >> 4) == 6) ethertype = kEtherTypeIpv6;
        else return false;
        network_offset = 0;
        break;
    case PacketLinkType::NullLoopback:
    case PacketLinkType::Loopback: {
        if (len < 4) return false;
        uint32_t family = 0;
        if (link_type == PacketLinkType::NullLoopback) {
            std::memcpy(&family, data, sizeof(family));
            if (family != AF_INET && !isIpv6Family(family)) {
                family = (static_cast<uint32_t>(data[0]) << 24) |
                         (static_cast<uint32_t>(data[1]) << 16) |
                         (static_cast<uint32_t>(data[2]) << 8) |
                         static_cast<uint32_t>(data[3]);
            }
        } else {
            family = (static_cast<uint32_t>(data[0]) << 24) |
                     (static_cast<uint32_t>(data[1]) << 16) |
                     (static_cast<uint32_t>(data[2]) << 8) |
                     static_cast<uint32_t>(data[3]);
        }
        if (family == AF_INET) ethertype = kEtherTypeIpv4;
        else if (isIpv6Family(family)) ethertype = kEtherTypeIpv6;
        else return false;
        network_offset = 4;
        break;
    }
    case PacketLinkType::LinuxCooked:
        if (len < 16) return false;
        ethertype = readBe16(data + 14);
        network_offset = 16;
        if (readBe16(data + 4) == 6) formatMac(data + 6, out.datalink.src_mac);
        break;
    case PacketLinkType::LinuxCookedV2:
        if (len < 20) return false;
        ethertype = readBe16(data);
        network_offset = 20;
        if (data[11] == 6) formatMac(data + 12, out.datalink.src_mac);
        break;
    case PacketLinkType::Unsupported:
        return false;
    }

    if (link_type == PacketLinkType::Ethernet ||
        link_type == PacketLinkType::LinuxCooked ||
        link_type == PacketLinkType::LinuxCookedV2) {
        for (uint8_t depth = 0; isVlan(ethertype); ++depth) {
            if (depth == kMaxVlanTags || network_offset > len ||
                len - network_offset < 4) {
                return false;
            }
            ethertype = readBe16(data + network_offset + 2);
            network_offset += 4;
        }
    }

    out.datalink.ethertype = ethertype;
    return true;
}

bool formatIpv4Address(const uint8_t* address, std::string& output) {
    char text[INET_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET, address, text, sizeof(text)) == nullptr) return false;
    output = text;
    return true;
}

bool formatIpv6Address(const uint8_t* address, std::string& output) {
    char text[INET6_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET6, address, text, sizeof(text)) == nullptr) return false;
    output = text;
    return true;
}

bool parseTransport(
    const uint8_t* data,
    size_t packet_end,
    size_t& offset,
    ParsedPacket& out) {
    if (offset > packet_end) return false;
    const size_t remaining = packet_end - offset;
    switch (out.network.protocol) {
    case 6: {
        if (remaining < 20) return false;
        const uint8_t* tcp = data + offset;
        const size_t header_size = static_cast<size_t>(tcp[12] >> 4) * 4;
        if (header_size < 20 || header_size > remaining) return false;
        out.transport.protocol = 6;
        out.transport.src_port = readBe16(tcp);
        out.transport.dst_port = readBe16(tcp + 2);
        out.transport.tcp_flags = tcp[13];
        offset += header_size;
        return true;
    }
    case 17: {
        if (remaining < 8) return false;
        const uint8_t* udp = data + offset;
        if (readBe16(udp + 4) < 8) return false;
        out.transport.protocol = 17;
        out.transport.src_port = readBe16(udp);
        out.transport.dst_port = readBe16(udp + 2);
        offset += 8;
        return true;
    }
    case 1:
    case 58: {
        if (remaining < 8) return false;
        const uint8_t* icmp = data + offset;
        out.transport.protocol = out.network.protocol;
        out.transport.icmp_type = icmp[0];
        out.transport.icmp_code = icmp[1];
        offset += 8;
        return true;
    }
    default:
        return true;
    }
}

bool parseIpv4(
    const uint8_t* data,
    size_t len,
    size_t& offset,
    ParsedPacket& out,
    size_t& packet_end) {
    if (offset > len || len - offset < 20) return false;
    const uint8_t* ip = data + offset;
    if ((ip[0] >> 4) != 4) return false;
    const size_t header_size = static_cast<size_t>(ip[0] & 0x0f) * 4;
    const uint16_t total_size = readBe16(ip + 2);
    if (header_size < 20 || header_size > len - offset || total_size < header_size) return false;
    if (!formatIpv4Address(ip + 12, out.network.src_ip) ||
        !formatIpv4Address(ip + 16, out.network.dst_ip)) {
        return false;
    }

    packet_end = std::min(len, offset + static_cast<size_t>(total_size));
    if (packet_end < offset + header_size) return false;
    out.network.ipv6 = false;
    out.network.protocol = ip[9];

    const uint16_t fragment_field = readBe16(ip + 6);
    out.network.fragment_offset = static_cast<uint32_t>(fragment_field & 0x1fff) * 8;
    out.network.more_fragments = (fragment_field & 0x2000) != 0;
    out.network.fragmented = out.network.more_fragments || out.network.fragment_offset != 0;
    if (out.network.fragment_offset != 0) return false;

    offset += header_size;
    return parseTransport(data, packet_end, offset, out);
}

bool isIpv6Extension(uint8_t protocol) {
    return protocol == 0 || protocol == 43 || protocol == 44 ||
           protocol == 51 || protocol == 60 || protocol == 135 ||
           protocol == 139 || protocol == 140;
}

bool parseIpv6(
    const uint8_t* data,
    size_t len,
    size_t& offset,
    ParsedPacket& out,
    size_t& packet_end) {
    if (offset > len || len - offset < 40) return false;
    const uint8_t* ip = data + offset;
    if ((ip[0] >> 4) != 6) return false;
    if (!formatIpv6Address(ip + 8, out.network.src_ip) ||
        !formatIpv6Address(ip + 24, out.network.dst_ip)) {
        return false;
    }

    const uint16_t payload_size = readBe16(ip + 4);
    packet_end = std::min(len, offset + 40 + static_cast<size_t>(payload_size));
    size_t cursor = offset + 40;
    uint8_t next_header = ip[6];
    out.network.ipv6 = true;

    for (uint8_t count = 0; isIpv6Extension(next_header); ++count) {
        if (count == kMaxIpv6Extensions || cursor > packet_end) return false;
        const size_t remaining = packet_end - cursor;
        if (next_header == 44) {
            if (remaining < 8) return false;
            const uint8_t* fragment = data + cursor;
            const uint16_t fragment_field = readBe16(fragment + 2);
            out.network.fragment_offset = fragment_field & 0xfff8;
            out.network.more_fragments = (fragment_field & 0x0001) != 0;
            out.network.fragmented = true;
            next_header = fragment[0];
            cursor += 8;
            if (out.network.fragment_offset != 0) return false;
            continue;
        }

        if (remaining < 2) return false;
        const uint8_t* extension = data + cursor;
        const size_t header_size = next_header == 51
            ? (static_cast<size_t>(extension[1]) + 2) * 4
            : (static_cast<size_t>(extension[1]) + 1) * 8;
        if (header_size < 8 || header_size > remaining) return false;
        next_header = extension[0];
        cursor += header_size;
    }

    out.network.protocol = next_header;
    const bool parsed = parseTransport(data, packet_end, cursor, out);
    offset = cursor;
    return parsed;
}

} // namespace

bool parsePacket(const uint8_t* data, size_t len, const PacketMeta& meta, ParsedPacket& out) {
    out = ParsedPacket{};
    if (data == nullptr || len == 0) return false;

    size_t offset = 0;
    uint16_t ethertype = 0;
    if (!parseLinkHeader(data, len, meta.link_type, out, offset, ethertype)) return false;

    size_t packet_end = len;
    bool parsed = false;
    if (ethertype == kEtherTypeIpv4) {
        parsed = parseIpv4(data, len, offset, out, packet_end);
    } else if (ethertype == kEtherTypeIpv6) {
        parsed = parseIpv6(data, len, offset, out, packet_end);
    }
    if (!parsed) return false;

    out.meta = meta;
    out.payload = data + offset;
    out.payload_len = packet_end > offset ? packet_end - offset : 0;
    return true;
}
