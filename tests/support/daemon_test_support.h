#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

namespace netnet::test {

inline std::filesystem::path uniqueTempPath(std::string_view stem,
                                            std::string_view extension) {
    static std::atomic_uint64_t sequence{0};
#if defined(_WIN32)
    const auto process_id = _getpid();
#else
    const auto process_id = getpid();
#endif
    const auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           (std::string(stem) + "-" + std::to_string(process_id) + "-" +
            std::to_string(tick) + "-" + std::to_string(sequence.fetch_add(1)) +
            std::string(extension));
}

} // namespace netnet::test
