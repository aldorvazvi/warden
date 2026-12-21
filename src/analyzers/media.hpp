#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"
#include <optional>
#include <string>

namespace warden {

void analyze_media_or_image(const std::string& path, FileReport& report);

// Structurally locate the real end offset (first IEND chunk end for PNG, real EOI for JPEG)
// rather than scanning backwards from EOF.
std::optional<size_t> find_png_eof_offset(const ByteVec& data);
std::optional<size_t> find_jpeg_eof_offset(const ByteVec& data);

} // namespace warden
