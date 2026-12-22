#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"

#include <string>

namespace warden {

void analyze_torrent(const std::string& path, FileReport& report);
void analyze_torrent_bytes(const ByteVec& data, const std::string& label,
                           FileReport& report, bool emit_meta = false);

} // namespace warden
