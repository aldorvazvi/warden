#pragma once

#include "util/bytes.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace warden {

struct ZipEntryInfo {
    std::string filename;
    uint16_t version_made_by = 0;
    uint16_t flags = 0;
    uint16_t compression_method = 0; // 0 = STORED, 8 = DEFLATED
    uint32_t crc32 = 0;
    uint32_t external_attrs = 0;
    uint64_t compressed_size = 0;
    uint64_t uncompressed_size = 0;
    uint64_t local_header_offset = 0;

    bool is_encrypted() const { return (flags & 0x0001u) != 0; }
    bool is_directory() const { return !filename.empty() && filename.back() == '/'; }
    bool is_symlink() const {
        uint8_t host_os = static_cast<uint8_t>(version_made_by >> 8);
        uint32_t mode = (external_attrs >> 16) & 0xF000u;
        return (host_os == 3 /* UNIX */ || host_os == 19 /* macOS */) && mode == 0xA000u;
    }
};

enum class ZipReadStatus {
    Ok,
    Encrypted,
    UnsupportedMethod,
    SizeLimitExceeded,
    Corrupt,
};

struct ZipReadResult {
    ZipReadStatus status = ZipReadStatus::Ok;
    ByteVec data;
    std::string error;
    bool header_mismatch = false;
    bool crc_mismatch = false;
    std::string lfh_filename;
};

class ZipArchive {
public:
    static std::optional<ZipArchive> open_buffer(const uint8_t* data, size_t len, std::string* err_out = nullptr);
    static std::optional<ZipArchive> open_buffer(const ByteVec& data, std::string* err_out = nullptr) {
        return open_buffer(data.data(), data.size(), err_out);
    }
    static std::optional<ZipArchive> open_buffer(ByteVec&& data, std::string* err_out = nullptr);
    static std::optional<ZipArchive> open_file(const std::string& path, std::string* err_out = nullptr);

    const std::vector<ZipEntryInfo>& entries() const { return entries_; }
    const ByteVec& raw_buffer() const { return owned_buf_; }
    size_t eocd_end_offset() const { return eocd_end_offset_; }

    ZipReadResult read_entry(size_t index, uint64_t max_uncompressed_bytes = 256ULL * 1024 * 1024) const;

private:
    static std::optional<ZipArchive> parse_owned(ByteVec owned, std::string* err_out);

    ByteVec owned_buf_;
    const uint8_t* buf_ = nullptr;
    size_t len_ = 0;
    size_t eocd_end_offset_ = 0;
    std::vector<ZipEntryInfo> entries_;
};

class ZipWriter {
public:
    static constexpr uint16_t kStored = 0;
    static constexpr uint16_t kDeflated = 8;

    void add_entry(const std::string& filename, const uint8_t* data, size_t len,
                   uint16_t compression_method = kDeflated);
    void add_entry(const std::string& filename, const ByteVec& data,
                   uint16_t compression_method = kDeflated) {
        add_entry(filename, data.data(), data.size(), compression_method);
    }
    void add_entry(const std::string& filename, std::string_view text,
                   uint16_t compression_method = kDeflated) {
        add_entry(filename, reinterpret_cast<const uint8_t*>(text.data()), text.size(), compression_method);
    }

    ByteVec finish_to_buffer();
    void finish_to_file(const std::string& path);

private:
    struct PendingEntry {
        std::string filename;
        uint16_t method = 0;
        uint32_t crc = 0;
        uint32_t comp_size = 0;
        uint32_t uncomp_size = 0;
        uint32_t local_offset = 0;
    };

    ByteVec out_;
    std::vector<PendingEntry> entries_;
};

} // namespace warden
