#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"

#include <string>

namespace warden {

void analyze_zip_or_epub(const std::string& path, FileReport& report);
void analyze_zip_bytes(const ByteVec& data, const std::string& prefix,
                       FileReport& report, bool is_epub_hint = false);

} // namespace warden
