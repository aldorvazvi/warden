#pragma once

#include "core/models.hpp"
#include <string>

namespace warden {

void analyze_pdf(const std::string& path, FileReport& report);

} // namespace warden
