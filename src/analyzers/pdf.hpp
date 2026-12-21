#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"
#include <string>

namespace warden {

void analyze_pdf(const std::string& path, FileReport& report);
void analyze_pdf_bytes(const ByteVec& data, FileReport& report, const std::string& context_prefix = "");

} // namespace warden
