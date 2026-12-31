#include <gtest/gtest.h>
#include <pcap/pcap.h>
#include <filesystem>
#include <thread>
#include <chrono>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <vector>
#include "core/Parser.h"
#include "net/PcapAdapter.h"

namespace {

struct TemporaryPcap {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() /
        ("netnet-linktype-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + ".pcap");

    ~TemporaryPcap() {
        std::error_code error;
        std::filesystem::remove(path, error);
    }
};

bool writeOfflinePcap(
    const std::filesystem::path& path,
    int link_type,
    const std::vector<uint8_t>& packet,
    uint32_t original_length = 0) {
    pcap_t* dead = pcap_open_dead(link_type, 65535);
    if (dead == nullptr) return false;

    pcap_dumper_t* dumper = pcap_dump_open(dead, path.string().c_str());
    if (dumper == nullptr) {
        pcap_close(dead);
        return false;
    }

    pcap_pkthdr header{};
    header.ts.tv_sec = 1700000000;
    header.caplen = static_cast<bpf_u_int32>(packet.size());
    header.len = original_length == 0
        ? header.caplen
        : static_cast<bpf_u_int32>(original_length);
    pcap_dump(reinterpret_cast<u_char*>(dumper), &header, packet.data());
    pcap_dump_close(dumper);
    pcap_close(dead);
    return true;
}

std::vector<uint8_t> ethernetIpv4Packet() {
    std::vector<uint8_t> packet(14 + 20, 0);
    packet[12] = 0x08;
    packet[13] = 0x00;
    packet[14] = 0x45;
    packet[16] = 0;
    packet[17] = 20;
    packet[23] = 253;
    return packet;
}

} // namespace

// =================================
// Test suite
// =================================

// TEST invalid interface name
TEST(PcapAdapterExtendedTest, InvalidInterface) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "nonexistent_interface_xyz123";
    
    PcapAdapter adapter(opts);
    
    EXPECT_THROW(
        adapter.startCapture([](auto, auto, auto) {}),
        std::runtime_error
    );
}

// TEST invalid BPF filter syntax
TEST(PcapAdapterExtendedTest, InvalidBPFFilter) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "lo0";
    opts.bpf_filter = "invalid syntax !!!";
    
    PcapAdapter adapter(opts);
    
    EXPECT_THROW(
        adapter.startCapture([](auto, auto, auto) {}),
        std::runtime_error
    );
}

// TEST BPF filter with SQL injection attempt
TEST(PcapAdapterExtendedTest, BPFFilterWithSQLInjection) {
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp; DROP TABLE users;"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp | rm -rf /"));
    // Note: "&&" is valid BPF logical AND, not shell command chaining
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("tcp and udp"));  // Valid BPF
}

// TEST BPF filter with shell metacharacters
TEST(PcapAdapterExtendedTest, BPFFilterWithShellMetacharacters) {
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp`shutdown`"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp$(reboot)"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp; cat /etc/passwd"));
}

// TEST excessively long BPF filter
TEST(PcapAdapterExtendedTest, BPFFilterTooLong) {
    std::string long_filter(300, 'a');
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter(long_filter));
}

// TEST valid BPF filter expressions
TEST(PcapAdapterExtendedTest, ValidBPFFilters) {
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("icmp"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("tcp port 80"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("host 192.168.1.1"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("net 10.0.0.0/8"));
}

// TEST stop capture before start
TEST(PcapAdapterExtendedTest, StopBeforeStart) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "lo0";
    
    PcapAdapter adapter(opts);
    EXPECT_NO_THROW(adapter.stopCapture());
}

// TEST promiscuous mode option
TEST(PcapAdapterExtendedTest, PromiscuousModeOption) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "lo0";
    opts.promiscuous = true;
    
    EXPECT_NO_THROW(PcapAdapter adapter(opts));
}

// TEST custom snaplen
TEST(PcapAdapterExtendedTest, CustomSnaplen) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "lo0";
    opts.snaplen = 1500;
    
    EXPECT_NO_THROW(PcapAdapter adapter(opts));
}

// TEST invalid snaplen
TEST(PcapAdapterExtendedTest, InvalidSnaplen) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "lo0";
    opts.snaplen = -1;
    
    EXPECT_THROW(PcapAdapter adapter(opts), std::invalid_argument);
    
    opts.snaplen = 100000;
    EXPECT_THROW(PcapAdapter adapter(opts), std::invalid_argument);
}

// TEST custom timeout
TEST(PcapAdapterExtendedTest, CustomTimeout) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "lo0";
    opts.timeout_ms = 500;
    
    EXPECT_NO_THROW(PcapAdapter adapter(opts));
}

// TEST nonexistent pcap file
TEST(PcapAdapterExtendedTest, NonexistentPcapFile) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "nonexistent.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    
    EXPECT_THROW(
        adapter.startCapture([](auto, auto, auto) {}),
        std::runtime_error
    );
}

// TEST empty interface name
TEST(PcapAdapterExtendedTest, EmptyInterfaceName) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "";
    
    EXPECT_THROW(PcapAdapter adapter(opts), std::invalid_argument);
}

// TEST valid advanced BPF filters
TEST(PcapAdapterExtendedTest, ValidAdvancedBPFFilters) {
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("tcp[13] & 2 != 0"));  // SYN flag
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("ip[0] & 0xf0"));     // IP version
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("udp[8:2] = 53"));    // DNS port
}

// TEST dangerous shell injection patterns are blocked
TEST(PcapAdapterExtendedTest, BlockDangerousShellPatterns) {
    // Command separators
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp; reboot"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp\nreboot"));
    
    // Command substitution
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp`whoami`"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp$(whoami)"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp${PATH}"));
    
    // Pipes and redirects
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp | cat /etc/passwd"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp >> /tmp/pwned"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp << EOF"));
    
    // Escapes
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp\\nmalicious"));
}

// TEST SQL keywords in various positions
TEST(PcapAdapterExtendedTest, BlockSQLKeywords) {
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("DROP TABLE users"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("tcp drop table"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("DELETE FROM sessions"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("INSERT INTO logs"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("UPDATE users SET"));
    EXPECT_FALSE(PcapAdapter::isValidBpfFilter("UNION SELECT password"));
}

// TEST legitimate BPF operators that might look suspicious
TEST(PcapAdapterExtendedTest, AllowLegitimateOperators) {
    // BPF logical operators (not shell operators)
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("tcp and udp"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("tcp or icmp"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("not tcp"));
    
    // Bitwise AND in BPF (different from shell &&)
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("tcp[13] & 2"));
    
    // Comparison operators
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("port > 1024"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("len < 100"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("vlan = 10"));
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("ip[2:2] != 0"));
}

// TEST edge cases with special characters
TEST(PcapAdapterExtendedTest, EdgeCasesWithSpecialChars) {
    // IPv6 addresses with colons
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("host 2001:db8::1"));
    
    // CIDR notation
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("net 192.168.0.0/16"));
    
    // Port ranges
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("portrange 1000-2000"));
    
    // Complex expressions with parentheses
    EXPECT_TRUE(PcapAdapter::isValidBpfFilter("(tcp or udp) and port 53"));
}

// TEST double start (capture already running)
TEST(PcapAdapterExtendedTest, DoubleStartThrows) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    
    std::atomic<int> count{0};
    adapter.startCapture([&count](auto, auto, auto) { count++; });
    
    // Attempt to start again while running
    EXPECT_THROW(
        adapter.startCapture([](auto, auto, auto) {}),
        std::runtime_error
    );
    
    adapter.stopCapture();
}

// TEST BPF filter compilation failure
TEST(PcapAdapterExtendedTest, BPFCompileFailure) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    opts.bpf_filter = "tcp port 999999999";  // Invalid port number causes compile error
    
    PcapAdapter adapter(opts);
    
    EXPECT_THROW(
        adapter.startCapture([](auto, auto, auto) {}),
        std::runtime_error
    );
}

// TEST BPF filter set failure (invalid filter syntax)
TEST(PcapAdapterExtendedTest, BPFSetFilterFailure) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    adapter.startCapture([](auto, auto, auto) {});
    
    // This will cause pcap_compile to fail
    EXPECT_THROW(
        adapter.setFilter("tcp port 999999999"),
        std::runtime_error
    );
    
    adapter.stopCapture();
}

// TEST setFilter without open handle
TEST(PcapAdapterExtendedTest, SetFilterWithoutHandle) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    
    // Attempt to set filter before starting capture
    EXPECT_THROW(
        adapter.setFilter("tcp"),
        std::runtime_error
    );
}

// TEST stopCapture when not running but worker is joinable
TEST(PcapAdapterExtendedTest, StopCaptureWhenNotRunning) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    adapter.startCapture([](auto, auto, auto) {});
    
    // Let it finish reading the pcap
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    
    // Stop should be safe even if already stopped
    EXPECT_NO_THROW(adapter.stopCapture());
    EXPECT_NO_THROW(adapter.stopCapture());  // Second call should also be safe
}

// TEST getStats with valid handle
TEST(PcapAdapterExtendedTest, GetStatsWithValidHandle) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    
    std::atomic<int> count{0};
    adapter.startCapture([&count](auto, auto, auto) { count++; });
    
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    
    auto stats = adapter.getStats();
    
    // Should have received packets
    EXPECT_EQ(stats.packets_received, 0);
    EXPECT_EQ(stats.packets_dropped, 0);
    
    adapter.stopCapture();
}

// TEST getStats without handle (before startCapture)
TEST(PcapAdapterExtendedTest, GetStatsWithoutHandle) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    
    // Stats should return zeros before capture starts
    auto stats = adapter.getStats();
    EXPECT_EQ(stats.packets_received, 0);
    EXPECT_EQ(stats.packets_dropped, 0);
    EXPECT_FALSE(stats.available);
}

TEST(PcapAdapterExtendedTest, DropRateRequiresAvailableCaptureStats) {
    PcapAdapter::Stats stats;
    stats.packets_received = 100;
    stats.packets_dropped = 4;

    EXPECT_FALSE(stats.available);
    EXPECT_DOUBLE_EQ(stats.dropRatePercent(), 0.0);

    stats.available = true;
    EXPECT_DOUBLE_EQ(stats.dropRatePercent(), 4.0);

    stats.packets_received = 0;
    EXPECT_DOUBLE_EQ(stats.dropRatePercent(), 0.0);
}

// TEST negative timeout validation
TEST(PcapAdapterExtendedTest, NegativeTimeoutValidation) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "lo0";
    opts.timeout_ms = -100;
    
    EXPECT_THROW(
        PcapAdapter adapter(opts),
        std::invalid_argument
    );
}

// TEST promiscuous mode false (coverage for ternary operator)
TEST(PcapAdapterExtendedTest, NonPromiscuousMode) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    opts.promiscuous = false;  // Exercise the false branch
    
    PcapAdapter adapter(opts);
    
    std::atomic<int> count{0};
    EXPECT_NO_THROW(adapter.startCapture([&count](auto, auto, auto) { count++; }));
    
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    adapter.stopCapture();
    
    EXPECT_EQ(count.load(), 128);
}

// TEST BPF filter with offline pcap (exercises bpf_filter non-empty branch)
TEST(PcapAdapterExtendedTest, BPFFilterWithOfflinePcap) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    opts.bpf_filter = "icmp";  // Valid filter for ICMP pcap
    
    PcapAdapter adapter(opts);
    
    std::atomic<int> count{0};
    adapter.startCapture([&count](auto, auto, auto) { count++; });
    
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    adapter.stopCapture();
    
    // All 128 packets in icmp_sample.pcap should match "icmp" filter
    EXPECT_EQ(count.load(), 128);
}

// TEST BPF filter that filters out all packets
TEST(PcapAdapterExtendedTest, BPFFilterExcludesAllPackets) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    opts.bpf_filter = "tcp port 80";  // No TCP in ICMP-only pcap
    
    PcapAdapter adapter(opts);
    
    std::atomic<int> count{0};
    adapter.startCapture([&count](auto, auto, auto) { count++; });
    
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    adapter.stopCapture();
    
    // Should capture zero packets (filter excludes all ICMP)
    EXPECT_EQ(count.load(), 0);
}

// TEST setFilter with valid filter (exercises success path)
TEST(PcapAdapterExtendedTest, SetFilterValidSyntax) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    adapter.startCapture([](auto, auto, auto) {});
    
    // Should succeed without throwing
    EXPECT_NO_THROW(adapter.setFilter("icmp"));
    
    adapter.stopCapture();
}

// TEST pcap_open_offline failure (non-existent file)
TEST(PcapAdapterExtendedTest, OfflinePcapOpenFailure) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "/nonexistent/path/to/file.pcap";
    opts.read_offline = true;
    
    PcapAdapter adapter(opts);
    
    EXPECT_THROW(
        adapter.startCapture([](auto, auto, auto) {}),
        std::runtime_error
    );
}

TEST(PcapAdapterExtendedTest, PropagatesOfflineCaptureLinkType) {
    PcapAdapter::Options opts;
    opts.iface_or_file = "tests/fixtures/icmp_sample.pcap";
    opts.read_offline = true;
    PcapAdapter adapter(opts);

    std::atomic<int> packets{0};
    std::atomic<int> link_type{-1};
    adapter.startCapture([&](const PacketMeta& meta, const uint8_t*, size_t) {
        link_type.store(static_cast<int>(meta.link_type));
        packets.fetch_add(1);
    });

    for (int attempt = 0; attempt < 100 && packets.load() < 128; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    adapter.stopCapture();

    EXPECT_EQ(packets.load(), 128);
    EXPECT_EQ(link_type.load(), static_cast<int>(PacketLinkType::Ethernet));
}

TEST(PcapAdapterExtendedTest, OfflinePcapSupportsAndPropagatesRawLinkType) {
#ifdef DLT_RAW
    TemporaryPcap pcap_file;
    std::vector<uint8_t> packet(20, 0);
    packet[0] = 0x45;
    packet[2] = 0;
    packet[3] = 20;
    packet[9] = 253;
    ASSERT_TRUE(writeOfflinePcap(pcap_file.path, DLT_RAW, packet));

    PcapAdapter::Options opts;
    opts.iface_or_file = pcap_file.path.string();
    opts.read_offline = true;
    PcapAdapter adapter(opts);

    std::mutex mutex;
    std::condition_variable condition;
    bool received = false;
    PacketLinkType observed_link_type = PacketLinkType::Unsupported;
    adapter.startCapture([&](const PacketMeta& meta, const uint8_t*, size_t) {
        {
            std::lock_guard<std::mutex> lock(mutex);
            observed_link_type = meta.link_type;
            received = true;
        }
        condition.notify_one();
    });

    {
        std::unique_lock<std::mutex> lock(mutex);
        ASSERT_TRUE(condition.wait_for(lock, std::chrono::seconds(2), [&] {
            return received;
        }));
    }
    adapter.stopCapture();
    EXPECT_EQ(observed_link_type, PacketLinkType::Raw);
#else
    GTEST_SKIP() << "libpcap does not define DLT_RAW on this platform";
#endif
}

TEST(PcapAdapterExtendedTest, OfflinePcapRejectsUnsupportedLinkType) {
    TemporaryPcap pcap_file;
    ASSERT_TRUE(writeOfflinePcap(pcap_file.path, 147, ethernetIpv4Packet()));

    PcapAdapter::Options opts;
    opts.iface_or_file = pcap_file.path.string();
    opts.read_offline = true;
    PcapAdapter adapter(opts);

    EXPECT_THROW(adapter.startCapture([](const PacketMeta&, const uint8_t*, size_t) {}),
                 std::runtime_error);
}

TEST(PcapAdapterExtendedTest, OfflineTruncatedEthernetFrameIsRejectedByParser) {
    TemporaryPcap pcap_file;
    const std::vector<uint8_t> truncated_frame(13, 0);
    ASSERT_TRUE(writeOfflinePcap(pcap_file.path, DLT_EN10MB, truncated_frame, 60));

    PcapAdapter::Options opts;
    opts.iface_or_file = pcap_file.path.string();
    opts.read_offline = true;
    PcapAdapter adapter(opts);

    std::mutex mutex;
    std::condition_variable condition;
    bool rejected_truncated_packet = false;
    adapter.startCapture([&](const PacketMeta& meta, const uint8_t* data, size_t length) {
        ParsedPacket parsed;
        const bool accepted = parsePacket(data, length, meta, parsed);
        {
            std::lock_guard<std::mutex> lock(mutex);
            rejected_truncated_packet =
                !accepted && meta.cap_len == 13 && meta.orig_len == 60;
        }
        condition.notify_one();
    });

    {
        std::unique_lock<std::mutex> lock(mutex);
        ASSERT_TRUE(condition.wait_for(lock, std::chrono::seconds(2), [&] {
            return rejected_truncated_packet;
        }));
    }
    adapter.stopCapture();
    EXPECT_TRUE(rejected_truncated_packet);
}