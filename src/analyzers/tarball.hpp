#pragma once

#include "core/models.hpp"
#include <string>

namespace warden {

bool analyze_tarball(const std::string& path, FileReport& report);

} // namespace warden
