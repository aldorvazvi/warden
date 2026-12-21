#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"
#include <string>

namespace warden {

bool analyze_tarball(const std::string& path, FileReport& report);
bool analyze_tar_bytes(const ByteVec& data, const std::string& prefix, FileReport& report, int depth = 1);

} // namespace warden
