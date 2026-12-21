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
    std::vector<std::string> alt_names; // conflicting names across raw ustar, GNU 'L', PAX 'g'/'x'
    std::string linkname;
    std::vector<std::string> alt_linknames;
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
    ByteVec post_eof_nonzero_sample; // bounded sample of non-zero trailing bytes after zero EOF blocks
    uint64_t post_eof_nonzero_bytes = 0;
    ByteVec compressed_trailing_sample; // bounded sample of non-zero raw bytes after compressed stream end
    uint64_t compressed_trailing_bytes = 0;
};

struct CompressedReadResult {
    bool is_compressed = false;
    bool ok = false;
    bool limit_hit = false;
    std::string error;
    ByteVec data;
    ByteVec trailing_raw_sample;
    uint64_t trailing_raw_bytes = 0;
};

TarReadResult read_tar_archive(const std::string& path, const TarReadOptions& opts);
TarReadResult read_tar_buffer(const ByteVec& data, const TarReadOptions& opts);
CompressedReadResult decompress_single_compressed_file(const std::string& path, uint64_t max_bytes);
CompressedReadResult decompress_single_compressed_buffer(const ByteVec& data, uint64_t max_bytes);

} // namespace warden
