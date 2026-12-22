#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace warden {

struct FileHashStats {
    uint64_t size = 0;
    std::string sha256;
    double entropy = 0.0;
    ByteVec header; // first up to 4096 bytes
};

std::string sha256_hex_bytes(const uint8_t* data, size_t len);
std::string sha1_hex_bytes(const uint8_t* data, size_t len);
FileHashStats compute_sha256_and_entropy(const std::string& path);
std::string detect_magic(const ByteVec& header);
std::string get_extension(const std::string& path);

struct EntryFilenameRisks {
    std::vector<std::string> bidi_codes;
    bool double_ext_exec = false;
    std::string double_ext_desc;
};

EntryFilenameRisks check_filename_risks(const std::string& filename);
// Sorted, de-duplicated "U+XXXX" labels of Unicode Bidi control characters found in arbitrary UTF-8 text.
std::vector<std::string> find_bidi_codepoints(std::string_view text);
void inspect_filename(const std::string& path, FileReport& report);
void inspect_extension_vs_magic(FileReport& report);
void inspect_macos_metadata(const std::string& path, FileReport& report);

std::vector<std::pair<size_t, std::string>> scan_embedded_exec_signatures(
    const uint8_t* data, size_t len, size_t start_offset = 0);

inline std::vector<std::pair<size_t, std::string>> scan_embedded_exec_signatures(
    const ByteVec& data, size_t start_offset = 0) {
    return scan_embedded_exec_signatures(data.data(), data.size(), start_offset);
}

} // namespace warden
