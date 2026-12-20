#pragma once

#include "core/models.hpp"
#include "util/json.hpp"

#include <optional>
#include <string>
#include <vector>

namespace warden {

struct SanitizeResult {
    std::string source_path;
    std::optional<std::string> output_path;
    bool success = false;
    std::vector<std::string> actions;
    std::vector<std::string> notes;
    std::optional<FileReport> before_report;
    std::optional<FileReport> after_report;

    JsonValue to_json() const;
};

std::string default_clean_path(const std::string& path);
SanitizeResult sanitize_file(const std::string& source_path,
                             const std::optional<std::string>& out_path = std::nullopt);

} // namespace warden
