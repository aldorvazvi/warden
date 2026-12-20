#include "core/models.hpp"

#include <algorithm>
#include <cmath>
#include <tuple>

namespace warden {

std::string severity_to_string(Severity s) {
    switch (s) {
        case Severity::INFO: return "INFO";
        case Severity::WARN: return "WARN";
        case Severity::DANGER: return "DANGER";
    }
    return "INFO";
}

std::string verdict_to_string(Verdict v) {
    switch (v) {
        case Verdict::GREEN: return "GREEN";
        case Verdict::YELLOW: return "YELLOW";
        case Verdict::RED: return "RED";
    }
    return "GREEN";
}

int verdict_exit_code(Verdict v) {
    switch (v) {
        case Verdict::GREEN: return 0;
        case Verdict::YELLOW: return 1;
        case Verdict::RED: return 2;
    }
    return 0;
}

JsonValue Finding::to_json() const {
    JsonValue obj = JsonValue::object();
    obj["severity"] = severity_to_string(severity);
    obj["code"] = code;
    obj["message"] = message;
    if (detail.has_value()) {
        obj["detail"] = *detail;
    }
    return obj;
}

void FileReport::add(Severity severity, std::string code, std::string message,
                     std::optional<std::string> detail) {
    findings.push_back(Finding{severity, std::move(code), std::move(message), std::move(detail)});
}

void FileReport::finalize() {
    virustotal_url = "https://www.virustotal.com/gui/file/" + sha256;

    auto sev_order = [](Severity s) -> int {
        switch (s) {
            case Severity::DANGER: return 0;
            case Severity::WARN: return 1;
            case Severity::INFO: return 2;
        }
        return 3;
    };

    std::sort(findings.begin(), findings.end(), [&](const Finding& a, const Finding& b) {
        int oa = sev_order(a.severity);
        int ob = sev_order(b.severity);
        const std::string& da = a.detail ? *a.detail : std::string();
        const std::string& db = b.detail ? *b.detail : std::string();
        return std::tie(oa, a.code, a.message, da) < std::tie(ob, b.code, b.message, db);
    });

    bool has_danger = false;
    bool has_warn = false;
    for (const auto& f : findings) {
        if (f.severity == Severity::DANGER) has_danger = true;
        else if (f.severity == Severity::WARN) has_warn = true;
    }

    if (has_danger) {
        verdict = Verdict::RED;
    } else if (has_warn) {
        verdict = allowlisted ? Verdict::GREEN : Verdict::YELLOW;
    } else {
        verdict = Verdict::GREEN;
    }
}

JsonValue FileReport::to_json() const {
    JsonValue obj = JsonValue::object();
    obj["path"] = path;
    obj["size"] = static_cast<int64_t>(size);
    obj["sha256"] = sha256;
    obj["detected_type"] = detected_type;
    obj["extension"] = extension;
    obj["entropy"] = std::round(entropy * 10000.0) / 10000.0;
    obj["verdict"] = verdict_to_string(verdict);
    obj["allowlisted"] = allowlisted;
    if (allowlist_reason.has_value()) {
        obj["allowlist_reason"] = *allowlist_reason;
    } else {
        obj["allowlist_reason"] = nullptr;
    }
    obj["virustotal_url"] = virustotal_url;
    if (quarantine.has_value()) {
        obj["quarantine"] = *quarantine;
    } else {
        obj["quarantine"] = nullptr;
    }

    JsonValue wf = JsonValue::array();
    for (const auto& u : where_from) wf.as_array().emplace_back(u);
    obj["where_from"] = std::move(wf);

    obj["resource_fork_size"] = static_cast<int64_t>(resource_fork_size);

    JsonValue flist = JsonValue::array();
    for (const auto& f : findings) flist.as_array().push_back(f.to_json());
    obj["findings"] = std::move(flist);

    obj["metadata"] = metadata;
    return obj;
}

} // namespace warden
