#pragma once

#include "util/json.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace warden {

enum class Severity {
    INFO,
    WARN,
    DANGER,
};

enum class Verdict {
    GREEN,
    YELLOW,
    RED,
};

std::string severity_to_string(Severity s);
std::string verdict_to_string(Verdict v);
int verdict_exit_code(Verdict v);

struct Finding {
    Severity severity = Severity::INFO;
    std::string code;
    std::string message;
    std::optional<std::string> detail;

    JsonValue to_json() const;
};

struct FileReport {
    std::string path;
    uint64_t size = 0;
    std::string sha256;
    std::string detected_type;
    std::string extension;
    double entropy = 0.0;
    Verdict verdict = Verdict::GREEN;
    std::string virustotal_url;
    std::optional<std::string> quarantine;
    std::vector<std::string> where_from;
    uint64_t resource_fork_size = 0;
    bool allowlisted = false;
    std::optional<std::string> allowlist_reason;
    std::vector<Finding> findings;
    JsonValue metadata = JsonValue::object();

    void add(Severity severity, std::string code, std::string message,
             std::optional<std::string> detail = std::nullopt);
    void finalize();
    JsonValue to_json() const;
};

} // namespace warden
