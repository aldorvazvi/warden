#pragma once

#include "core/models.hpp"
#include <string>

namespace warden {

void analyze_media_or_image(const std::string& path, FileReport& report);

} // namespace warden
