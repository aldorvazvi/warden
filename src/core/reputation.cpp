#include "core/reputation.hpp"
#include "util/bytes.hpp"
#include "version.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <iostream>
#include <mutex>
#include <thread>

namespace warden {

namespace {

constexpr size_t kMaxHttpResponseBytes = 4ULL * 1024 * 1024; // 4 MiB
constexpr double kVtNotFoundCacheTtlSeconds = 3600.0;        // 1 hour for negative 404 lookups

void ensure_curl_global_init() {
    static std::once_flag once;
    std::call_once(once, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

bool has_header_injection_chars(std::string_view s) {
    for (unsigned char c : s) {
        if (c == '\r' || c == '\n' || c == '\0') return true;
    }
    return false;
}

struct CurlBuf {
    std::string data;
    bool overflow = false;
};

size_t curl_write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    if (size != 0 && nmemb > SIZE_MAX / size) return 0;
    size_t total = size * nmemb;
    auto* buf = static_cast<CurlBuf*>(userdata);
    if (total > kMaxHttpResponseBytes || buf->data.size() > kMaxHttpResponseBytes - total) {
        buf->overflow = true;
        return 0; // aborts curl transfer with CURLE_WRITE_ERROR
    }
    buf->data.append(ptr, total);
    return total;
}

void default_sleep(double seconds) {
    if (seconds > 0.0) {
        std::this_thread::sleep_for(std::chrono::duration<double>(seconds));
    }
}

void apply_vt_response(FileReport& report, int status, const std::optional<JsonValue>& payload,
                       const std::string& err, bool cached) {
    std::string suffix = cached ? " (cached)" : "";

    if (status == 200 && payload.has_value() && payload->is_object()) {
        const JsonValue* data = payload->get("data");
        const JsonValue* attrs = (data && data->is_object()) ? data->get("attributes") : nullptr;
        const JsonValue* stats = (attrs && attrs->is_object()) ? attrs->get("last_analysis_stats") : nullptr;

        auto safe_stat = [&](const char* key) -> int64_t {
            if (!stats || !stats->get(key)) return 0;
            int64_t v = stats->get(key)->as_int(0);
            return std::clamp<int64_t>(v, 0, 1000000000LL);
        };
        int64_t malicious = safe_stat("malicious");
        int64_t suspicious = safe_stat("suspicious");
        int64_t undetected = safe_stat("undetected");
        int64_t harmless = safe_stat("harmless");
        int64_t total = malicious + suspicious + undetected + harmless;

        JsonValue vt_meta = JsonValue::object();
        vt_meta["status"] = "found";
        vt_meta["cached"] = cached;
        vt_meta["malicious"] = malicious;
        vt_meta["suspicious"] = suspicious;
        vt_meta["undetected"] = undetected;
        vt_meta["harmless"] = harmless;
        vt_meta["total"] = total;
        if (attrs && attrs->get("meaningful_name") && attrs->get("meaningful_name")->is_string()) {
            std::string mn = attrs->get("meaningful_name")->as_string();
            if (!mn.empty()) vt_meta["meaningful_name"] = mn;
        }
        report.metadata["virustotal"] = std::move(vt_meta);

        if (malicious >= 2) {
            report.add(
                Severity::DANGER,
                "VT_MALICIOUS",
                "VirusTotal: " + std::to_string(malicious) + "/" + std::to_string(total) +
                    " engines flagged this hash as malicious (suspicious=" + std::to_string(suspicious) + ")" + suffix,
                report.virustotal_url);
        } else if (malicious == 1 || suspicious >= 1) {
            report.add(
                Severity::WARN,
                "VT_SUSPICIOUS",
                "VirusTotal: " + std::to_string(malicious) + " malicious, " + std::to_string(suspicious) +
                    " suspicious out of " + std::to_string(total) + " engines" + suffix,
                report.virustotal_url);
        } else {
            report.add(
                Severity::INFO,
                "VT_CLEAN",
                "VirusTotal: 0/" + std::to_string(total) + " detections (clean)" + suffix);
        }
    } else if (status == 404) {
        JsonValue vt_meta = JsonValue::object();
        vt_meta["status"] = "not_found";
        vt_meta["cached"] = cached;
        report.metadata["virustotal"] = std::move(vt_meta);
        report.add(
            Severity::INFO,
            "VT_NOT_FOUND",
            "VirusTotal: hash not found in database (file has not been submitted)" + suffix);
    } else if (status == 401 || status == 403) {
        JsonValue vt_meta = JsonValue::object();
        vt_meta["status"] = "auth_error";
        vt_meta["http_status"] = status;
        report.metadata["virustotal"] = std::move(vt_meta);
        report.add(
            Severity::WARN,
            "VT_AUTH_ERROR",
            "VirusTotal API rejected credentials (HTTP " + std::to_string(status) + ")");
    } else if (status == 429) {
        JsonValue vt_meta = JsonValue::object();
        vt_meta["status"] = "rate_limited";
        vt_meta["http_status"] = 429;
        report.metadata["virustotal"] = std::move(vt_meta);
        report.add(
            Severity::WARN,
            "VT_RATE_LIMITED",
            "VirusTotal API rate limit exceeded (free tier: 4 req/min)");
    } else {
        JsonValue vt_meta = JsonValue::object();
        vt_meta["status"] = "error";
        vt_meta["http_status"] = status;
        vt_meta["error"] = err;
        report.metadata["virustotal"] = std::move(vt_meta);
        report.add(
            Severity::WARN,
            "VT_LOOKUP_ERROR",
            "VirusTotal lookup failed (HTTP " + std::to_string(status) + ": " +
                (err.empty() ? std::string("unknown error") : err) + ")");
    }
}

} // namespace

HttpResponse default_http_call(
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    const std::optional<std::string>& post_body,
    double timeout_seconds) {
    ensure_curl_global_init();
    HttpResponse resp;
    CURL* curl = curl_easy_init();
    if (!curl) {
        resp.error = "curl_easy_init failed";
        return resp;
    }

    CurlBuf body_buf;
    struct curl_slist* hdr_list = nullptr;
    for (const auto& [k, v] : headers) {
        if (has_header_injection_chars(k) || has_header_injection_chars(v)) {
            if (hdr_list) curl_slist_free_all(hdr_list);
            curl_easy_cleanup(curl);
            resp.error = "Invalid control characters in HTTP header";
            return resp;
        }
        std::string line = k + ": " + v;
        hdr_list = curl_slist_append(hdr_list, line.c_str());
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdr_list);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body_buf);
    // Do NOT follow redirects automatically: prevents leaking auth headers (x-apikey / Auth-Key) cross-origin
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#if defined(CURLOPT_PROTOCOLS_STR)
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
#elif defined(CURLOPT_PROTOCOLS)
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
#endif
    double safe_timeout = (std::isfinite(timeout_seconds) && timeout_seconds > 0.0)
                              ? std::min(timeout_seconds, 3600.0)
                              : kDefaultHttpTimeout;
    long timeout_ms = static_cast<long>(safe_timeout * 1000.0);
    if (timeout_ms <= 0) timeout_ms = 10000;
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, timeout_ms);

    if (post_body.has_value()) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_body->data());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(post_body->size()));
    }

    CURLcode rc = curl_easy_perform(curl);
    if (body_buf.overflow) {
        resp.status = 0;
        resp.error = "HTTP response exceeded 4 MiB safety limit";
    } else if (rc != CURLE_OK) {
        resp.status = 0;
        resp.error = curl_easy_strerror(rc);
    } else {
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        resp.status = static_cast<int>(http_code);
        if (!body_buf.data.empty()) {
            try {
                resp.payload = JsonValue::parse(body_buf.data);
            } catch (const std::exception&) {
                if (resp.status == 200) {
                    resp.error = "Invalid JSON response";
                }
            }
        }
        if (resp.status >= 400 && resp.error.empty()) {
            resp.error = "HTTP Error " + std::to_string(resp.status);
        }
    }

    if (hdr_list) curl_slist_free_all(hdr_list);
    curl_easy_cleanup(curl);
    return resp;
}

void query_virustotal(FileReport& report, const VTOptions& opts) {
    std::string key = resolve_vt_api_key(opts.api_key);
    if (key.empty()) {
        report.add(
            Severity::WARN,
            "VT_NO_API_KEY",
            "VirusTotal lookup skipped: no API key configured",
            "Run 'warden --set-vt-key' or set VIRUSTOTAL_API_KEY");
        return;
    }

    // 1. Check local SHA-256 cache first (0 quota used; shorter TTL for negative 404s)
    if (opts.use_cache) {
        if (auto cached = vt_cache_get(report.sha256, kDefaultCacheTtlSeconds, std::nullopt, kVtNotFoundCacheTtlSeconds)) {
            std::optional<JsonValue> pl;
            if (!cached->payload.is_null()) pl = cached->payload;
            apply_vt_response(report, cached->http_status, pl, "", true);
            return;
        }
    }

    // 2. Enforce local quota tracker (4/min, 500/day, 15,500/month)
    VTQuotaTracker default_tracker;
    VTQuotaTracker& qtracker = opts.tracker ? *opts.tracker : default_tracker;
    VTQuotaSnapshot snap = qtracker.snapshot();

    if (snap.remaining_month <= 0) {
        JsonValue meta = JsonValue::object();
        meta["status"] = "quota_exceeded";
        meta["scope"] = "monthly";
        report.metadata["virustotal"] = std::move(meta);
        report.add(
            Severity::WARN,
            "VT_QUOTA_EXCEEDED",
            "VirusTotal monthly quota exhausted (" + format_with_commas(snap.used_month) + "/" +
                format_with_commas(snap.limit_month) + " for " + snap.month_utc + " UTC)");
        return;
    }

    if (snap.remaining_day <= 0) {
        JsonValue meta = JsonValue::object();
        meta["status"] = "quota_exceeded";
        meta["scope"] = "daily";
        report.metadata["virustotal"] = std::move(meta);
        report.add(
            Severity::WARN,
            "VT_QUOTA_EXCEEDED",
            "VirusTotal daily quota exhausted (" + std::to_string(snap.used_day) + "/" +
                std::to_string(snap.limit_day) + " for " + snap.day_utc + " UTC)");
        return;
    }

    if (snap.remaining_min <= 0) {
        double wait_s = std::clamp(snap.wait_seconds_for_next, 0.0, 65.0);
        if (opts.wait_for_rate_limit && wait_s > 0.0) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.1f", wait_s);
            std::cerr << "warden: waiting " << buf << "s for VirusTotal 4/min rate limit..." << std::endl;
            if (opts.sleep_fn) opts.sleep_fn(wait_s);
            else default_sleep(wait_s);
        } else {
            JsonValue meta = JsonValue::object();
            meta["status"] = "rate_limited";
            meta["scope"] = "local_per_min";
            report.metadata["virustotal"] = std::move(meta);
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.1f", wait_s);
            report.add(
                Severity::WARN,
                "VT_RATE_LIMITED",
                "VirusTotal per-minute quota reached (" + std::to_string(snap.used_min) + "/" +
                    std::to_string(snap.limit_min) + "); retry in " + std::string(buf) + "s or omit --no-wait");
            return;
        }
    }

    // 3. Perform live lookup & record against quota
    std::string url = "https://www.virustotal.com/api/v3/files/" + report.sha256;
    std::map<std::string, std::string> headers = {
        {"x-apikey", key},
        {"Accept", "application/json"},
        {"User-Agent", std::string("warden/") + kVersion},
    };

    HttpCallable caller = opts.http_call ? opts.http_call : default_http_call;
    HttpResponse resp = caller(url, headers, std::nullopt, opts.timeout);
    if (resp.status != 0) {
        qtracker.record_request();
    }

    // Cache compact definitive answers (200 or 404)
    if (resp.status == 200 && resp.payload.has_value() && resp.payload->is_object()) {
        const JsonValue* data = resp.payload->get("data");
        const JsonValue* attrs = (data && data->is_object()) ? data->get("attributes") : nullptr;
        JsonValue compact = JsonValue::object();
        JsonValue cdata = JsonValue::object();
        JsonValue cattrs = JsonValue::object();
        if (attrs && attrs->get("last_analysis_stats")) {
            cattrs["last_analysis_stats"] = *attrs->get("last_analysis_stats");
        } else {
            cattrs["last_analysis_stats"] = JsonValue::object();
        }
        if (attrs && attrs->get("meaningful_name")) {
            cattrs["meaningful_name"] = *attrs->get("meaningful_name");
        } else {
            cattrs["meaningful_name"] = nullptr;
        }
        cdata["attributes"] = std::move(cattrs);
        compact["data"] = std::move(cdata);
        vt_cache_put(report.sha256, 200, compact);
    } else if (resp.status == 404) {
        vt_cache_put(report.sha256, 404, JsonValue(nullptr));
    }

    apply_vt_response(report, resp.status, resp.payload, resp.error, false);
}

void query_malwarebazaar(FileReport& report, const MBOptions& opts) {
    std::string key = resolve_mb_api_key(opts.api_key);
    std::map<std::string, std::string> headers = {
        {"Content-Type", "application/x-www-form-urlencoded"},
        {"Accept", "application/json"},
        {"User-Agent", std::string("warden/") + kVersion},
    };
    if (!key.empty()) {
        headers["Auth-Key"] = key;
    }

    std::string body = "query=get_info&hash=" + report.sha256;
    HttpCallable caller = opts.http_call ? opts.http_call : default_http_call;
    HttpResponse resp = caller("https://mb-api.abuse.ch/api/v1/", headers, body, opts.timeout);

    if (resp.status == 200 && resp.payload.has_value() && resp.payload->is_object()) {
        std::string qstatus = resp.payload->get("query_status")
                                  ? resp.payload->get("query_status")->as_string_or("")
                                  : "";
        if (qstatus == "ok") {
            std::string sig = "unknown";
            std::string ftype;
            std::vector<std::string> tags;
            if (const auto* items = resp.payload->get("data");
                items && items->is_array() && !items->as_array().empty() &&
                items->as_array()[0].is_object()) {
                const auto& first = items->as_array()[0];
                if (const auto* s = first.get("signature"); s && s->is_string() && !s->as_string().empty()) {
                    sig = s->as_string();
                }
                if (const auto* ft = first.get("file_type"); ft && ft->is_string()) {
                    ftype = ft->as_string();
                }
                if (const auto* t = first.get("tags"); t && t->is_array()) {
                    for (const auto& item : t->as_array()) {
                        if (item.is_string()) tags.push_back(item.as_string());
                    }
                }
            }
            JsonValue meta = JsonValue::object();
            meta["status"] = "known_malware";
            meta["signature"] = sig;
            JsonValue jtags = JsonValue::array();
            for (const auto& t : tags) jtags.as_array().emplace_back(t);
            meta["tags"] = std::move(jtags);
            meta["file_type"] = ftype;
            report.metadata["malwarebazaar"] = std::move(meta);

            std::string detail = "signature=" + sig;
            if (!tags.empty()) {
                detail += ", tags=" + join_strings(tags, ",", 5);
            }
            report.add(
                Severity::DANGER,
                "MB_KNOWN_MALWARE",
                "MalwareBazaar: hash matches a KNOWN malware sample",
                detail);
        } else if (qstatus == "hash_not_found") {
            JsonValue meta = JsonValue::object();
            meta["status"] = "not_found";
            report.metadata["malwarebazaar"] = std::move(meta);
            report.add(
                Severity::INFO,
                "MB_NOT_FOUND",
                "MalwareBazaar: hash not found in malware database");
        } else {
            JsonValue meta = JsonValue::object();
            meta["status"] = qstatus;
            report.metadata["malwarebazaar"] = std::move(meta);
            report.add(
                Severity::INFO,
                "MB_QUERY_STATUS",
                "MalwareBazaar returned status '" + qstatus + "'");
        }
    } else if (resp.status == 401 || resp.status == 403) {
        JsonValue meta = JsonValue::object();
        meta["status"] = "auth_required";
        meta["http_status"] = resp.status;
        report.metadata["malwarebazaar"] = std::move(meta);
        report.add(
            Severity::INFO,
            "MB_AUTH_REQUIRED",
            "MalwareBazaar requires Auth-Key (HTTP " + std::to_string(resp.status) +
                "); run 'warden --set-mb-key' to enable");
    } else {
        JsonValue meta = JsonValue::object();
        meta["status"] = "error";
        meta["http_status"] = resp.status;
        meta["error"] = resp.error;
        report.metadata["malwarebazaar"] = std::move(meta);
        report.add(
            Severity::WARN,
            "MB_LOOKUP_ERROR",
            "MalwareBazaar lookup failed (HTTP " + std::to_string(resp.status) + ": " +
                (resp.error.empty() ? std::string("unknown error") : resp.error) + ")");
    }
}

} // namespace warden
