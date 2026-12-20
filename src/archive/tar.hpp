#pragma once

#include "util/bytes.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace warden {

enum class TarEntryType {
    RegularFile,
    Directory,
    Symlink,
    Hardlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Other,
};

struct TarEntry {
    std::string name;
    std::string linkname;
    TarEntryType type = TarEntryType::Other;
    uint64_t size = 0;
    ByteVec content; // populated only if within entry & budget limits
    bool content_skipped_size = false;
    bool content_skipped_budget = false;
};

struct TarReadOptions {
    uint64_t max_entry_size_bytes = 25ULL * 1024 * 1024;
    uint64_t max_total_budget_bytes = 100ULL * 1024 * 1024;
    uint64_t compressed_file_size = 0;
    uint64_t bomb_min_uncomp_bytes = 500ULL * 1024 * 1024;
    double bomb_min_ratio = 100.0;
};

struct TarReadResult {
    bool is_tar = false;
    bool corrupt = false;
    bool tar_bomb = false;
    std::string error;
    uint64_t total_uncompressed_bytes = 0;
    double compression_ratio = 0.0;
    std::vector<TarEntry> entries;
};

TarReadResult read_tar_archive(const std::string& path, const TarReadOptions& opts);

} // namespace warden
