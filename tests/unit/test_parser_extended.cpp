#include <gtest/gtest.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cstring>
#include <array>
#include "core/Parser.h"

class ParserExtendedTest : public ::testing::Test {
protected:
    void createEthernetHeader(uint8_t* buf, uint16_t ethertype) {
        memset(buf, 0, 14);
        buf[0] = 0xaa; buf[1] = 0xbb; buf[2] = 0xcc;
        buf[3] = 0xdd; buf[4] = 0xee; buf[5] = 0xff;
        buf[6] = 0x11; buf[7] = 0x22; buf[8] = 0x33;
        buf[9] = 0x44; buf[10] = 0x55; buf[11] = 0x66;
        buf[12] = (ethertype >> 8) & 0xff;
        buf[13] = ethertype & 0xff;
    }

    void createIPv4Header(uint8_t* buf, uint8_t proto, 
                          const char* src, const char* dst) {
        memset(buf, 0, 20);
        buf[0] = 0x45;
        buf[2] = 0x00;
        buf[3] = 0x28;
        buf[9] = proto;
        inet_pton(AF_INET, src, buf + 12);
        inet_pton(AF_INET, dst, buf + 16);
    }

    void createIPv6Header(uint8_t* buf, uint8_t next_header,
                          const char* src, const char* dst) {
        memset(buf, 0, 40);
        buf[0] = 0x60; // Version 6
        buf[4] = 0x00;
        buf[5] = 0x14;
        buf[6] = next_header;
        inet_pton(AF_INET6, src, buf + 8);
        inet_pton(AF_INET6, dst, buf + 24);
    }
};


// ============================================================
// NEW TESTS FOR BRANCH COVERAGE
// ============================================================



TEST_F(ParserExtendedTest, ParseICMPPacket) {
    uint8_t pkt[54];
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 1, "192.168.1.1", "8.8.8.8");
    
    pkt[34] = 8;  // ICMP Echo Request
    pkt[35] = 0;
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 54;
    meta.orig_len = 54;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 54, meta, out));
    
    EXPECT_EQ(out.network.src_ip, "192.168.1.1");
    EXPECT_EQ(out.network.dst_ip, "8.8.8.8");
    EXPECT_EQ(out.network.protocol, 1); // ICMP
}

TEST_F(ParserExtendedTest, ParseTruncatedPacket) {
    uint8_t pkt[20];
    createEthernetHeader(pkt, 0x0800);
    memset(pkt + 14, 0, 6);
    
    PacketMeta meta;
    ParsedPacket out;
    
    EXPECT_FALSE(parsePacket(pkt, 20, meta, out));
}

TEST_F(ParserExtendedTest, ParseZeroLengthPacket) {
    uint8_t pkt[1];
    PacketMeta meta;
    ParsedPacket out;
    
    EXPECT_FALSE(parsePacket(pkt, 0, meta, out));
}

TEST_F(ParserExtendedTest, ParseUDPPacket) {
    uint8_t pkt[42];
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 17, "172.16.0.1", "172.16.0.2");
    
    pkt[34] = 0x00; pkt[35] = 0x35; // Src port 53
    pkt[36] = 0x04; pkt[37] = 0xD2; // Dst port 1234
    pkt[38] = 0x00; pkt[39] = 0x08; // UDP length
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 42;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 42, meta, out));
    
    EXPECT_EQ(out.transport.protocol, 17);
    EXPECT_EQ(out.transport.src_port, 53);
    EXPECT_EQ(out.transport.dst_port, 1234);
}

TEST_F(ParserExtendedTest, ParseTCPHighPorts) {
    uint8_t pkt[54];
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 6, "10.0.0.1", "10.0.0.2");
    
    pkt[34] = 0xFF; pkt[35] = 0xFF; // 65535
    pkt[36] = 0xFF; pkt[37] = 0xFF; // 65535
    pkt[46] = 0x50;
    pkt[47] = 0x02;
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 54;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 54, meta, out));
    
    EXPECT_EQ(out.transport.protocol, 6);
    EXPECT_EQ(out.transport.src_port, 65535);
    EXPECT_EQ(out.transport.dst_port, 65535);
}

// Test IPv6 + TCP
TEST_F(ParserExtendedTest, ParseIPv6TCPPacket) {
    uint8_t pkt[74]; // 14 eth + 40 ipv6 + 20 tcp
    createEthernetHeader(pkt, 0x86DD); // IPv6 ethertype
    createIPv6Header(pkt + 14, 6, "2001:db8::1", "2001:db8::2");
    
    // TCP header at offset 54
    pkt[54] = 0x00; pkt[55] = 0x50; // src port 80
    pkt[56] = 0x01; pkt[57] = 0xbb; // dst port 443
    pkt[66] = 0x50; // Data offset
    pkt[67] = 0x02; // SYN flag
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 74;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 74, meta, out));
    
    EXPECT_EQ(out.network.src_ip, "2001:db8::1");
    EXPECT_EQ(out.network.dst_ip, "2001:db8::2");
    EXPECT_EQ(out.network.protocol, 6);
    EXPECT_EQ(out.transport.src_port, 80);
    EXPECT_EQ(out.transport.dst_port, 443);
    EXPECT_EQ(out.transport.tcp_flags, 0x02);
}

// Test IPv6 + UDP
TEST_F(ParserExtendedTest, ParseIPv6UDPPacket) {
    uint8_t pkt[62]; // 14 eth + 40 ipv6 + 8 udp
    createEthernetHeader(pkt, 0x86DD);
    createIPv6Header(pkt + 14, 17, "fe80::1", "fe80::2");
    
    // UDP header at offset 54
    pkt[54] = 0x00; pkt[55] = 0x35; // src port 53
    pkt[56] = 0x04; pkt[57] = 0xD2; // dst port 1234
    pkt[58] = 0x00; pkt[59] = 0x08; // UDP length
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 62;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 62, meta, out));
    
    EXPECT_EQ(out.network.src_ip, "fe80::1");
    EXPECT_EQ(out.network.dst_ip, "fe80::2");
    EXPECT_EQ(out.transport.protocol, 17);
    EXPECT_EQ(out.transport.src_port, 53);
    EXPECT_EQ(out.transport.dst_port, 1234);
}

// Test IPv6 + ICMP
TEST_F(ParserExtendedTest, ParseIPv6ICMPPacket) {
    uint8_t pkt[62]; // 14 eth + 40 ipv6 + 8 icmp
    createEthernetHeader(pkt, 0x86DD);
    createIPv6Header(pkt + 14, 58, "::1", "::1"); // ICMPv6 = 58
    
    pkt[54] = 128; // ICMPv6 Echo Request
    pkt[55] = 0;
    
    PacketMeta meta;
    meta.iface = "lo";
    meta.cap_len = 62;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 62, meta, out));
    
    EXPECT_EQ(out.network.src_ip, "::1");
    EXPECT_EQ(out.network.dst_ip, "::1");
    EXPECT_EQ(out.network.protocol, 58);
    EXPECT_EQ(out.transport.icmp_type, 128);
    EXPECT_EQ(out.transport.icmp_code, 0);
}

// Test ICMP with different types
TEST_F(ParserExtendedTest, ParseICMPDestinationUnreachable) {
    uint8_t pkt[54];
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 1, "8.8.8.8", "192.168.1.1");
    
    pkt[34] = 3;  // ICMP Destination Unreachable
    pkt[35] = 1;  // Host Unreachable
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 54;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 54, meta, out));
    
    EXPECT_EQ(out.network.protocol, 1);
    EXPECT_EQ(out.transport.icmp_type, 3);
    EXPECT_EQ(out.transport.icmp_code, 1);
}

// Test TCP truncated (less than 20 bytes)
TEST_F(ParserExtendedTest, ParseTCPTruncated) {
    uint8_t pkt[48]; // 14 eth + 20 ipv4 + 14 bytes (not enough for TCP)
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 6, "10.0.0.1", "10.0.0.2");
    memset(pkt + 34, 0, 14);
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 48;
    
    ParsedPacket out;
    EXPECT_FALSE(parsePacket(pkt, 48, meta, out));
}

// Test UDP truncated (less than 8 bytes)
TEST_F(ParserExtendedTest, ParseUDPTruncated) {
    uint8_t pkt[40]; // 14 eth + 20 ipv4 + 6 bytes (not enough for UDP)
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 17, "172.16.0.1", "172.16.0.2");
    memset(pkt + 34, 0, 6);
    
    PacketMeta meta;
    meta.iface = "eth0";
    meta.cap_len = 40;
    
    ParsedPacket out;
    EXPECT_FALSE(parsePacket(pkt, 40, meta, out));
}

// Test ICMP truncated
TEST_F(ParserExtendedTest, ParseICMPTruncated) {
    uint8_t pkt[35]; // 14 eth + 20 ipv4 + 1 byte (not enough for ICMP)
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 1, "192.168.1.1", "8.8.8.8");
    pkt[34] = 8;
    
    PacketMeta meta;
    meta.cap_len = 35;
    
    ParsedPacket out;
    EXPECT_FALSE(parsePacket(pkt, 35, meta, out));
}

// Test non-IP ethertype (ARP)
TEST_F(ParserExtendedTest, ParseARPPacket) {
    uint8_t pkt[42];
    createEthernetHeader(pkt, 0x0806); // ARP
    memset(pkt + 14, 0, 28);
    
    PacketMeta meta;
    meta.cap_len = 42;
    
    ParsedPacket out;
    EXPECT_FALSE(parsePacket(pkt, 42, meta, out));
}

// Test unknown IP protocol
TEST_F(ParserExtendedTest, ParseUnknownIPProtocol) {
    uint8_t pkt[34];
    createEthernetHeader(pkt, 0x0800);
    createIPv4Header(pkt + 14, 253, "10.0.0.1", "10.0.0.2"); // Reserved protocol
    
    PacketMeta meta;
    meta.cap_len = 34;
    
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, 34, meta, out));
    EXPECT_EQ(out.network.protocol, 253);
    EXPECT_EQ(out.transport.protocol, 0); // Should default to 0
}

TEST_F(ParserExtendedTest, ParseVlanTaggedIpv4) {
    uint8_t pkt[58]{};
    createEthernetHeader(pkt, 0x8100);
    pkt[16] = 0x08;
    pkt[17] = 0x00;
    createIPv4Header(pkt + 18, 6, "10.0.0.1", "10.0.0.2");
    pkt[38] = 0x00;
    pkt[39] = 0x50;
    pkt[40] = 0x01;
    pkt[41] = 0xbb;
    pkt[50] = 0x50;

    PacketMeta meta;
    meta.link_type = PacketLinkType::Ethernet;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt, sizeof(pkt), meta, out));
    EXPECT_EQ(out.datalink.ethertype, 0x0800);
    EXPECT_EQ(out.transport.src_port, 80);
    EXPECT_EQ(out.transport.dst_port, 443);
}

TEST_F(ParserExtendedTest, ParsesStackedVlanTagsAndRejectsTruncatedTags) {
    std::array<uint8_t, 62> pkt{};
    createEthernetHeader(pkt.data(), 0x88a8);
    pkt[16] = 0x81;
    pkt[17] = 0x00;
    pkt[20] = 0x08;
    pkt[21] = 0x00;
    createIPv4Header(pkt.data() + 22, 6, "10.0.0.1", "10.0.0.2");
    pkt[42] = 0x00;
    pkt[43] = 0x50;
    pkt[44] = 0x01;
    pkt[45] = 0xbb;
    pkt[54] = 0x50;

    PacketMeta meta;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt.data(), pkt.size(), meta, out));
    EXPECT_EQ(out.datalink.ethertype, 0x0800);
    EXPECT_EQ(out.transport.src_port, 80);
    EXPECT_EQ(out.transport.dst_port, 443);

    createEthernetHeader(pkt.data(), 0x8100);
    EXPECT_FALSE(parsePacket(pkt.data(), 16, meta, out));

    pkt[16] = 0x00;
    pkt[17] = 0x01;
    pkt[18] = 0x81;
    pkt[19] = 0x00;
    EXPECT_FALSE(parsePacket(pkt.data(), 18, meta, out));
}

TEST_F(ParserExtendedTest, RejectsTruncatedSupportedAndUnsupportedLinkHeaders) {
    std::array<uint8_t, 20> pkt{};
    PacketMeta meta;
    ParsedPacket out;

    meta.link_type = PacketLinkType::Ethernet;
    EXPECT_FALSE(parsePacket(pkt.data(), 13, meta, out));
    meta.link_type = PacketLinkType::Raw;
    EXPECT_FALSE(parsePacket(pkt.data(), 0, meta, out));
    meta.link_type = PacketLinkType::NullLoopback;
    EXPECT_FALSE(parsePacket(pkt.data(), 3, meta, out));
    meta.link_type = PacketLinkType::Loopback;
    EXPECT_FALSE(parsePacket(pkt.data(), 3, meta, out));
    meta.link_type = PacketLinkType::LinuxCooked;
    EXPECT_FALSE(parsePacket(pkt.data(), 15, meta, out));
    meta.link_type = PacketLinkType::LinuxCookedV2;
    EXPECT_FALSE(parsePacket(pkt.data(), 19, meta, out));
    meta.link_type = PacketLinkType::Unsupported;
    EXPECT_FALSE(parsePacket(pkt.data(), pkt.size(), meta, out));
}

TEST_F(ParserExtendedTest, ParsesIpv4Options) {
    std::array<uint8_t, 58> pkt{};
    createEthernetHeader(pkt.data(), 0x0800);
    createIPv4Header(pkt.data() + 14, 6, "10.0.0.1", "10.0.0.2");
    pkt[14] = 0x46;
    pkt[17] = 44;
    pkt[34] = 1;
    pkt[35] = 1;
    pkt[36] = 1;
    pkt[37] = 1;
    pkt[38] = 0x00;
    pkt[39] = 0x50;
    pkt[40] = 0x01;
    pkt[41] = 0xbb;
    pkt[50] = 0x50;

    PacketMeta meta;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt.data(), pkt.size(), meta, out));
    EXPECT_EQ(out.transport.src_port, 80);
    EXPECT_EQ(out.transport.dst_port, 443);
}

TEST_F(ParserExtendedTest, RejectMalformedAndTruncatedIpv4Headers) {
    std::array<uint8_t, 54> pkt{};
    createEthernetHeader(pkt.data(), 0x0800);
    createIPv4Header(pkt.data() + 14, 6, "10.0.0.1", "10.0.0.2");
    pkt[14] = 0x46;

    PacketMeta meta;
    ParsedPacket out;
    EXPECT_FALSE(parsePacket(pkt.data(), pkt.size(), meta, out));

    pkt[14] = 0x45;
    pkt[16] = 0;
    pkt[17] = 19;
    EXPECT_FALSE(parsePacket(pkt.data(), pkt.size(), meta, out));
}

TEST_F(ParserExtendedTest, ParsesFirstIpv4FragmentAndSkipsNonInitialFragment) {
    std::array<uint8_t, 54> pkt{};
    createEthernetHeader(pkt.data(), 0x0800);
    createIPv4Header(pkt.data() + 14, 6, "10.0.0.1", "10.0.0.2");
    pkt[20] = 0x20;
    pkt[34 + 12] = 0x50;

    PacketMeta meta;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt.data(), pkt.size(), meta, out));
    EXPECT_TRUE(out.network.fragmented);
    EXPECT_TRUE(out.network.more_fragments);
    EXPECT_EQ(out.network.fragment_offset, 0u);

    pkt[20] = 0;
    pkt[21] = 1;
    EXPECT_FALSE(parsePacket(pkt.data(), pkt.size(), meta, out));
}

TEST_F(ParserExtendedTest, ParsesIpv6HopByHopExtensionBeforeTcp) {
    std::array<uint8_t, 82> pkt{};
    createEthernetHeader(pkt.data(), 0x86dd);
    createIPv6Header(pkt.data() + 14, 0, "2001:db8::1", "2001:db8::2");
    pkt[14 + 4] = 0;
    pkt[14 + 5] = 28;
    pkt[54] = 6;
    pkt[55] = 0;
    pkt[62] = 0x01;
    pkt[63] = 0xbb;
    pkt[64] = 0x01;
    pkt[65] = 0xbb;
    pkt[74] = 0x50;

    PacketMeta meta;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt.data(), pkt.size(), meta, out));
    EXPECT_EQ(out.network.protocol, 6);
    EXPECT_EQ(out.transport.src_port, 443);
    EXPECT_EQ(out.transport.dst_port, 443);
}

TEST_F(ParserExtendedTest, ParsesChainedIpv6ExtensionsBeforeTcp) {
    std::array<uint8_t, 90> pkt{};
    createEthernetHeader(pkt.data(), 0x86dd);
    createIPv6Header(pkt.data() + 14, 0, "2001:db8::1", "2001:db8::2");
    pkt[14 + 4] = 0;
    pkt[14 + 5] = 36;
    pkt[54] = 60;
    pkt[55] = 0;
    pkt[62] = 6;
    pkt[63] = 0;
    pkt[70] = 0x01;
    pkt[71] = 0xbb;
    pkt[72] = 0x00;
    pkt[73] = 0x50;
    pkt[82] = 0x50;

    PacketMeta meta;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt.data(), pkt.size(), meta, out));
    EXPECT_EQ(out.network.protocol, 6);
    EXPECT_EQ(out.transport.src_port, 443);
    EXPECT_EQ(out.transport.dst_port, 80);
}

TEST_F(ParserExtendedTest, HandlesIpv6FragmentHeader) {
    std::array<uint8_t, 82> pkt{};
    createEthernetHeader(pkt.data(), 0x86dd);
    createIPv6Header(pkt.data() + 14, 44, "2001:db8::1", "2001:db8::2");
    pkt[14 + 4] = 0;
    pkt[14 + 5] = 28;
    pkt[54] = 6;
    pkt[57] = 1;
    pkt[74] = 0x50;

    PacketMeta meta;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(pkt.data(), pkt.size(), meta, out));
    EXPECT_TRUE(out.network.fragmented);
    EXPECT_TRUE(out.network.more_fragments);

    pkt[57] = 8;
    EXPECT_FALSE(parsePacket(pkt.data(), pkt.size(), meta, out));
}

TEST_F(ParserExtendedTest, RejectsTruncatedIpv6ExtensionAndFragmentHeaders) {
    std::array<uint8_t, 62> pkt{};
    createEthernetHeader(pkt.data(), 0x86dd);
    createIPv6Header(pkt.data() + 14, 0, "2001:db8::1", "2001:db8::2");
    pkt[14 + 4] = 0;
    pkt[14 + 5] = 7;

    PacketMeta meta;
    ParsedPacket out;
    EXPECT_FALSE(parsePacket(pkt.data(), 14 + 40 + 7, meta, out));

    pkt[14 + 6] = 44;
    EXPECT_FALSE(parsePacket(pkt.data(), 14 + 40 + 7, meta, out));
}

TEST_F(ParserExtendedTest, RejectsIpv6ExtensionChainsBeyondLimit) {
    constexpr size_t extension_count = 9;
    std::array<uint8_t, 14 + 40 + extension_count * 8 + 20> pkt{};
    createEthernetHeader(pkt.data(), 0x86dd);
    createIPv6Header(pkt.data() + 14, 0, "2001:db8::1", "2001:db8::2");
    const uint16_t payload_size = static_cast<uint16_t>(extension_count * 8 + 20);
    pkt[18] = static_cast<uint8_t>(payload_size >> 8);
    pkt[19] = static_cast<uint8_t>(payload_size & 0xff);
    for (size_t i = 0; i < extension_count; ++i) {
        const size_t offset = 54 + i * 8;
        pkt[offset] = i + 1 == extension_count ? 6 : 0;
        pkt[offset + 1] = 0;
    }

    PacketMeta meta;
    ParsedPacket out;
    EXPECT_FALSE(parsePacket(pkt.data(), pkt.size(), meta, out));
}

TEST_F(ParserExtendedTest, SupportsRawAndLinuxCookedLinkTypes) {
    std::array<uint8_t, 40> ip_packet{};
    createIPv4Header(ip_packet.data(), 6, "10.0.0.1", "10.0.0.2");
    ip_packet[20] = 0x00;
    ip_packet[21] = 0x50;
    ip_packet[22] = 0x01;
    ip_packet[23] = 0xbb;
    ip_packet[32] = 0x50;

    PacketMeta meta;
    meta.link_type = PacketLinkType::Raw;
    ParsedPacket out;
    ASSERT_TRUE(parsePacket(ip_packet.data(), ip_packet.size(), meta, out));
    EXPECT_EQ(out.datalink.ethertype, 0x0800);
    EXPECT_EQ(out.transport.src_port, 80);

    std::array<uint8_t, 56> sll_packet{};
    sll_packet[5] = 6;
    sll_packet[14] = 0x08;
    sll_packet[15] = 0x00;
    std::memcpy(sll_packet.data() + 16, ip_packet.data(), ip_packet.size());
    meta.link_type = PacketLinkType::LinuxCooked;
    ASSERT_TRUE(parsePacket(sll_packet.data(), sll_packet.size(), meta, out));
    EXPECT_EQ(out.transport.dst_port, 443);

    std::array<uint8_t, 60> sll2_packet{};
    sll2_packet[0] = 0x08;
    sll2_packet[1] = 0x00;
    sll2_packet[11] = 6;
    std::memcpy(sll2_packet.data() + 20, ip_packet.data(), ip_packet.size());
    meta.link_type = PacketLinkType::LinuxCookedV2;
    ASSERT_TRUE(parsePacket(sll2_packet.data(), sll2_packet.size(), meta, out));
    EXPECT_EQ(out.transport.src_port, 80);

    std::array<uint8_t, 44> null_packet{};
    const uint32_t ipv4_family = AF_INET;
    std::memcpy(null_packet.data(), &ipv4_family, sizeof(ipv4_family));
    std::memcpy(null_packet.data() + 4, ip_packet.data(), ip_packet.size());
    meta.link_type = PacketLinkType::NullLoopback;
    ASSERT_TRUE(parsePacket(null_packet.data(), null_packet.size(), meta, out));

    std::array<uint8_t, 44> loop_packet{};
    loop_packet[0] = static_cast<uint8_t>((AF_INET >> 24) & 0xff);
    loop_packet[1] = static_cast<uint8_t>((AF_INET >> 16) & 0xff);
    loop_packet[2] = static_cast<uint8_t>((AF_INET >> 8) & 0xff);
    loop_packet[3] = static_cast<uint8_t>(AF_INET & 0xff);
    std::memcpy(loop_packet.data() + 4, ip_packet.data(), ip_packet.size());
    meta.link_type = PacketLinkType::Loopback;
    ASSERT_TRUE(parsePacket(loop_packet.data(), loop_packet.size(), meta, out));
}



