#include "core/config.hpp"
#include "util/bytes.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace warden {

namespace {

double system_now_seconds() {
    using namespace std::chrono;
    return duration<double>(system_clock::now().time_since_epoch()).count();
}

void ensure_dir(const std::string& dir) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(dir, ec);
    chmod(dir.c_str(), 0700);
}

void write_json_atomic(const std::string& path, const JsonValue& data, mode_t mode = 0600) {
    namespace fs = std::filesystem;
    std::string parent = fs::path(path).parent_path().string();
    if (!parent.empty()) ensure_dir(parent);

    std::string tmp_path = path + ".tmp." + std::to_string(getpid());
    int fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        throw std::runtime_error("Cannot create temp file: " + tmp_path);
    }

    std::string body = data.dump(2) + "\n";
    size_t written = 0;
    while (written < body.size()) {
        ssize_t n = write(fd, body.data() + written, body.size() - written);
        if (n < 0) {
            close(fd);
            unlink(tmp_path.c_str());
            throw std::runtime_error("Failed writing file: " + tmp_path);
        }
        written += static_cast<size_t>(n);
    }
    close(fd);

    if (rename(tmp_path.c_str(), path.c_str()) != 0) {
        unlink(tmp_path.c_str());
        throw std::runtime_error("Failed renaming temp file to: " + path);
    }
    chmod(path.c_str(), mode);
}

JsonValue read_json_object(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) return JsonValue::object();
    std::ostringstream oss;
    oss << ifs.rdbuf();
    try {
        JsonValue v = JsonValue::parse(oss.str());
        if (v.is_object()) return v;
    } catch (...) {
    }
    return JsonValue::object();
}

std::pair<std::string, std::string> utc_day_and_month(double ts) {
    std::time_t tt = static_cast<std::time_t>(ts);
    std::tm gmt{};
    gmtime_r(&tt, &gmt);
    char day_buf[16];
    char mon_buf[16];
    std::strftime(day_buf, sizeof(day_buf), "%Y-%m-%d", &gmt);
    std::strftime(mon_buf, sizeof(mon_buf), "%Y-%m", &gmt);
    return {day_buf, mon_buf};
}

std::string utc_iso8601_now() {
    std::time_t tt = std::time(nullptr);
    std::tm gmt{};
    gmtime_r(&tt, &gmt);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &gmt);
    return buf;
}

struct QuotaState {
    std::vector<double> recent;
    std::map<std::string, int> daily;
    std::map<std::string, int> monthly;
};

QuotaState load_clean_quota(double now) {
    QuotaState st;
    JsonValue raw = read_json_object(quota_path());
    auto [day_key, month_key] = utc_day_and_month(now);

    if (const auto* rec = raw.get("vt_recent_timestamps"); rec && rec->is_array()) {
        for (const auto& item : rec->as_array()) {
            double t = item.as_double();
            if (now - t < 60.0) st.recent.push_back(t);
        }
        std::sort(st.recent.begin(), st.recent.end());
    }
    if (const auto* d = raw.get("vt_daily"); d && d->is_object()) {
        std::string min_day = day_key.substr(0, 7);
        for (const auto& [k, v] : d->as_object()) {
            if (k >= min_day) st.daily[k] = static_cast<int>(v.as_int());
        }
    }
    if (const auto* m = raw.get("vt_monthly"); m && m->is_object()) {
        std::string min_mon = month_key.substr(0, 4);
        for (const auto& [k, v] : m->as_object()) {
            if (k >= min_mon) st.monthly[k] = static_cast<int>(v.as_int());
        }
    }
    return st;
}

} // namespace

std::string get_config_dir() {
    namespace fs = std::filesystem;
    if (const char* ov = std::getenv("WARDEN_CONFIG_DIR"); ov && *ov) {
        std::string s = trim_ascii(ov);
        if (!s.empty()) return fs::absolute(s).string();
    }
    const char* home = std::getenv("HOME");
    std::string base = (home && *home) ? std::string(home) : ".";
    return (fs::path(base) / ".config" / "warden").string();
}

std::string config_path() {
    return (std::filesystem::path(get_config_dir()) / "config.json").string();
}

std::string quota_path() {
    return (std::filesystem::path(get_config_dir()) / "quota.json").string();
}

std::string vt_cache_path() {
    return (std::filesystem::path(get_config_dir()) / "vt_cache.json").string();
}

std::string allowlist_path() {
    return (std::filesystem::path(get_config_dir()) / "allowlist.json").string();
}

JsonValue load_config() {
    return read_json_object(config_path());
}

std::string save_api_key(const std::string& key_name, const std::string& value) {
    JsonValue cfg = load_config();
    cfg[key_name] = trim_ascii(value);
    std::string p = config_path();
    write_json_atomic(p, cfg, 0600);
    return p;
}

std::string resolve_vt_api_key(const std::optional<std::string>& explicit_key) {
    if (explicit_key.has_value()) return trim_ascii(*explicit_key);
    if (const char* env = std::getenv("VIRUSTOTAL_API_KEY"); env && *env) {
        std::string s = trim_ascii(env);
        if (!s.empty()) return s;
    }
    JsonValue cfg = load_config();
    if (const auto* v = cfg.get("virustotal_api_key")) {
        return trim_ascii(v->as_string_or(""));
    }
    return "";
}

std::string resolve_mb_api_key(const std::optional<std::string>& explicit_key) {
    if (explicit_key.has_value()) return trim_ascii(*explicit_key);
    if (const char* env = std::getenv("MALWAREBAZAAR_API_KEY"); env && *env) {
        std::string s = trim_ascii(env);
        if (!s.empty()) return s;
    }
    JsonValue cfg = load_config();
    if (const auto* v = cfg.get("malwarebazaar_api_key")) {
        return trim_ascii(v->as_string_or(""));
    }
    return "";
}

JsonValue VTQuotaSnapshot::to_json() const {
    JsonValue o = JsonValue::object();
    o["day_utc"] = day_utc;
    o["month_utc"] = month_utc;
    o["used_min"] = used_min;
    o["limit_min"] = limit_min;
    o["remaining_min"] = remaining_min;
    o["used_day"] = used_day;
    o["limit_day"] = limit_day;
    o["remaining_day"] = remaining_day;
    o["used_month"] = used_month;
    o["limit_month"] = limit_month;
    o["remaining_month"] = remaining_month;
    o["wait_seconds_for_next"] = wait_seconds_for_next;
    return o;
}

VTQuotaTracker::VTQuotaTracker(int per_min, int per_day, int per_month, ClockFn clock)
    : per_min_(per_min), per_day_(per_day), per_month_(per_month), clock_(std::move(clock)) {}

double VTQuotaTracker::now_seconds() const {
    return clock_ ? clock_() : system_now_seconds();
}

VTQuotaSnapshot VTQuotaTracker::snapshot() const {
    double now = now_seconds();
    auto [day_key, month_key] = utc_day_and_month(now);
    QuotaState st = load_clean_quota(now);

    int used_min = static_cast<int>(st.recent.size());
    int used_day = st.daily.count(day_key) ? st.daily[day_key] : 0;
    int used_month = st.monthly.count(month_key) ? st.monthly[month_key] : 0;

    double wait_s = 0.0;
    if (used_min >= per_min_ && !st.recent.empty()) {
        double oldest = st.recent.front();
        wait_s = std::max(0.0, 60.0 - (now - oldest) + 0.25);
    }

    VTQuotaSnapshot snap;
    snap.day_utc = day_key;
    snap.month_utc = month_key;
    snap.used_min = used_min;
    snap.limit_min = per_min_;
    snap.remaining_min = std::max(0, per_min_ - used_min);
    snap.used_day = used_day;
    snap.limit_day = per_day_;
    snap.remaining_day = std::max(0, per_day_ - used_day);
    snap.used_month = used_month;
    snap.limit_month = per_month_;
    snap.remaining_month = std::max(0, per_month_ - used_month);
    snap.wait_seconds_for_next = std::round(wait_s * 100.0) / 100.0;
    return snap;
}

VTQuotaSnapshot VTQuotaTracker::record_request() {
    double now = now_seconds();
    auto [day_key, month_key] = utc_day_and_month(now);
    QuotaState st = load_clean_quota(now);

    st.recent.push_back(now);
    st.daily[day_key] = st.daily[day_key] + 1;
    st.monthly[month_key] = st.monthly[month_key] + 1;

    JsonValue out = JsonValue::object();
    JsonValue rec = JsonValue::array();
    for (double t : st.recent) rec.as_array().emplace_back(t);
    out["vt_recent_timestamps"] = std::move(rec);

    JsonValue d = JsonValue::object();
    for (const auto& [k, v] : st.daily) d[k] = v;
    out["vt_daily"] = std::move(d);

    JsonValue m = JsonValue::object();
    for (const auto& [k, v] : st.monthly) m[k] = v;
    out["vt_monthly"] = std::move(m);

    write_json_atomic(quota_path(), out, 0600);
    return snapshot();
}

std::optional<VTCacheEntry> vt_cache_get(const std::string& sha256, double ttl_seconds,
                                         std::optional<double> now) {
    double cur = now.value_or(system_now_seconds());
    JsonValue cache = read_json_object(vt_cache_path());
    const JsonValue* entry = cache.get(sha256);
    if (!entry || !entry->is_object()) return std::nullopt;
    double cached_at = entry->get("cached_at") ? entry->get("cached_at")->as_double(0.0) : 0.0;
    if (cur - cached_at > ttl_seconds) return std::nullopt;

    VTCacheEntry out;
    out.cached_at = cached_at;
    out.http_status = entry->get("http_status") ? static_cast<int>(entry->get("http_status")->as_int(0)) : 0;
    if (const auto* pl = entry->get("payload")) out.payload = *pl;
    return out;
}

void vt_cache_put(const std::string& sha256, int http_status, const JsonValue& payload,
                  std::optional<double> now) {
    double cur = now.value_or(system_now_seconds());
    JsonValue cache = read_json_object(vt_cache_path());
    JsonValue pruned = JsonValue::object();
    for (const auto& [k, v] : cache.as_object()) {
        if (v.is_object()) {
            double ca = v.get("cached_at") ? v.get("cached_at")->as_double(0.0) : 0.0;
            if (cur - ca <= kDefaultCacheTtlSeconds) {
                pruned[k] = v;
            }
        }
    }
    JsonValue item = JsonValue::object();
    item["cached_at"] = cur;
    item["http_status"] = http_status;
    item["payload"] = payload;
    pruned[sha256] = std::move(item);
    write_json_atomic(vt_cache_path(), pruned, 0600);
}

std::map<std::string, AllowlistEntry> load_allowlist() {
    std::map<std::string, AllowlistEntry> out;
    JsonValue raw = read_json_object(allowlist_path());
    for (const auto& [k, v] : raw.as_object()) {
        if (!v.is_object()) continue;
        AllowlistEntry e;
        if (const auto* a = v.get("added_at")) e.added_at = a->as_string_or("");
        if (const auto* f = v.get("filename")) e.filename = f->as_string_or("");
        if (const auto* r = v.get("reason")) e.reason = r->as_string_or("");
        out[to_lower_ascii(k)] = std::move(e);
    }
    return out;
}

std::optional<AllowlistEntry> allowlist_get(const std::string& sha256) {
    auto all = load_allowlist();
    auto it = all.find(to_lower_ascii(sha256));
    if (it == all.end()) return std::nullopt;
    return it->second;
}

std::string allowlist_add(const std::string& sha256, const std::string& filename, const std::string& reason) {
    std::string key = to_lower_ascii(trim_ascii(sha256));
    auto all = load_allowlist();
    all[key] = AllowlistEntry{utc_iso8601_now(), filename, trim_ascii(reason)};

    JsonValue obj = JsonValue::object();
    for (const auto& [k, v] : all) {
        JsonValue item = JsonValue::object();
        item["added_at"] = v.added_at;
        item["filename"] = v.filename;
        item["reason"] = v.reason;
        obj[k] = std::move(item);
    }
    std::string p = allowlist_path();
    write_json_atomic(p, obj, 0600);
    return p;
}

bool allowlist_remove(const std::string& sha256) {
    std::string key = to_lower_ascii(trim_ascii(sha256));
    auto all = load_allowlist();
    if (!all.erase(key)) return false;

    JsonValue obj = JsonValue::object();
    for (const auto& [k, v] : all) {
        JsonValue item = JsonValue::object();
        item["added_at"] = v.added_at;
        item["filename"] = v.filename;
        item["reason"] = v.reason;
        obj[k] = std::move(item);
    }
    write_json_atomic(allowlist_path(), obj, 0600);
    return true;
}

} // namespace warden
