#pragma once

#include "core/models.hpp"
#include "util/bytes.hpp"
#include <string>
#include <string_view>

namespace warden {

void analyze_pdf(const std::string& path, FileReport& report);
void analyze_pdf_view(std::string_view sv, FileReport& report, const std::string& context_prefix = "");
void analyze_pdf_bytes(const ByteVec& data, FileReport& report, const std::string& context_prefix = "");

} // namespace warden
