#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"

#include <cstdint>
#include <string>

namespace warden {

void analyze_zip_or_epub(const std::string& path, FileReport& report);
void analyze_zip_bytes(const ByteVec& data, const std::string& prefix,
                       FileReport& report, bool is_epub_hint = false,
                       int depth = 1, uint64_t* shared_bytes_read = nullptr);
void analyze_markup_file(const std::string& path, FileReport& report);
void analyze_markup_bytes(const ByteVec& data, const std::string& label,
                          FileReport& report, bool check_external_urls = false);

} // namespace warden
