#pragma once

#include "util/json.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>

namespace warden {

inline constexpr int kVtLimitPerMin = 4;
inline constexpr int kVtLimitPerDay = 500;
inline constexpr int kVtLimitPerMonth = 15500;
inline constexpr double kDefaultCacheTtlSeconds = 7.0 * 24.0 * 3600.0;
inline constexpr double kDefaultNegativeCacheTtlSeconds = 3600.0;

std::string get_config_dir();
std::string config_path();
std::string quota_path();
std::string vt_cache_path();
std::string allowlist_path();

JsonValue load_config();
std::string save_api_key(const std::string& key_name, const std::string& value);
std::string resolve_vt_api_key(const std::optional<std::string>& explicit_key = std::nullopt);
std::string resolve_mb_api_key(const std::optional<std::string>& explicit_key = std::nullopt);

struct VTQuotaSnapshot {
    std::string day_utc;
    std::string month_utc;
    int used_min = 0;
    int limit_min = kVtLimitPerMin;
    int remaining_min = kVtLimitPerMin;
    int used_day = 0;
    int limit_day = kVtLimitPerDay;
    int remaining_day = kVtLimitPerDay;
    int used_month = 0;
    int limit_month = kVtLimitPerMonth;
    int remaining_month = kVtLimitPerMonth;
    double wait_seconds_for_next = 0.0;

    JsonValue to_json() const;
};

class VTQuotaTracker {
public:
    using ClockFn = std::function<double()>;

    explicit VTQuotaTracker(
        int per_min = kVtLimitPerMin,
        int per_day = kVtLimitPerDay,
        int per_month = kVtLimitPerMonth,
        ClockFn clock = nullptr);

    VTQuotaSnapshot snapshot() const;
    VTQuotaSnapshot record_request();

private:
    int per_min_;
    int per_day_;
    int per_month_;
    ClockFn clock_;

    double now_seconds() const;
};

struct VTCacheEntry {
    double cached_at = 0.0;
    int http_status = 0;
    JsonValue payload; // Null if 404
};

std::optional<VTCacheEntry> vt_cache_get(
    const std::string& sha256,
    double ttl_seconds = kDefaultCacheTtlSeconds,
    std::optional<double> now = std::nullopt,
    double negative_ttl_seconds = kDefaultNegativeCacheTtlSeconds);

void vt_cache_put(
    const std::string& sha256,
    int http_status,
    const JsonValue& payload,
    std::optional<double> now = std::nullopt);

struct AllowlistEntry {
    std::string added_at;
    std::string filename;
    std::string reason;
};

std::map<std::string, AllowlistEntry> load_allowlist();
std::optional<AllowlistEntry> allowlist_get(const std::string& sha256);
std::string allowlist_add(const std::string& sha256, const std::string& filename = "", const std::string& reason = "");
bool allowlist_remove(const std::string& sha256);

} // namespace warden
