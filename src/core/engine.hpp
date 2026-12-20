#pragma once

#include "core/models.hpp"
#include "core/reputation.hpp"

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace warden {

struct ScanOptions {
    bool check_vt = false;
    bool check_mb = false;
    std::optional<std::string> vt_api_key;
    std::optional<std::string> mb_api_key;
    bool use_cache = true;
    bool wait_for_rate_limit = true;
    double timeout = kDefaultHttpTimeout;
};

FileReport scan_file(const std::string& path, const ScanOptions& opts = {});

std::pair<std::vector<std::string>, std::vector<std::string>> collect_targets(
    const std::vector<std::string>& paths,
    bool recursive = false,
    bool include_hidden = false);

} // namespace warden
