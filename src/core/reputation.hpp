#pragma once

#include "core/config.hpp"
#include "core/models.hpp"
#include "util/json.hpp"

#include <functional>
#include <map>
#include <optional>
#include <string>

namespace warden {

inline constexpr double kDefaultHttpTimeout = 10.0;

struct HttpResponse {
    int status = 0; // 0 = network/transport error
    std::optional<JsonValue> payload;
    std::string error;
};

using HttpCallable = std::function<HttpResponse(
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    const std::optional<std::string>& post_body,
    double timeout_seconds)>;

using SleepCallable = std::function<void(double seconds)>;

HttpResponse default_http_call(
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    const std::optional<std::string>& post_body,
    double timeout_seconds);

struct VTOptions {
    std::optional<std::string> api_key;
    double timeout = kDefaultHttpTimeout;
    bool use_cache = true;
    bool wait_for_rate_limit = true;
    VTQuotaTracker* tracker = nullptr;
    SleepCallable sleep_fn;
    HttpCallable http_call;
};

struct MBOptions {
    std::optional<std::string> api_key;
    double timeout = kDefaultHttpTimeout;
    HttpCallable http_call;
};

void query_virustotal(FileReport& report, const VTOptions& opts = {});
void query_malwarebazaar(FileReport& report, const MBOptions& opts = {});

} // namespace warden
