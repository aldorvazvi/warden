#include "core/engine.hpp"
#include "analyzers/epub_zip.hpp"
#include "analyzers/media.hpp"
#include "analyzers/pdf.hpp"
#include "analyzers/tarball.hpp"
#include "core/common.hpp"
#include "core/config.hpp"
#include "core/rules.hpp"

#include <algorithm>
#include <filesystem>
#include <set>

namespace warden {

FileReport scan_file(const std::string& path, const ScanOptions& opts) {
    namespace fs = std::filesystem;
    const auto& common = get_rules().common;

    std::string abs_path = fs::absolute(path).lexically_normal().string();
    FileHashStats stats = compute_sha256_and_entropy(abs_path);
    std::string detected_type = detect_magic(stats.header);
    std::string extension = get_extension(abs_path);

    FileReport report;
    report.path = abs_path;
    report.size = stats.size;
    report.sha256 = std::move(stats.sha256);
    report.detected_type = std::move(detected_type);
    report.extension = std::move(extension);
    report.entropy = stats.entropy;

    inspect_filename(abs_path, report);
    inspect_macos_metadata(abs_path, report);

    // Dispatch format-specific analyzer
    if (report.detected_type == "PDF") {
        analyze_pdf(abs_path, report);
    } else if (report.detected_type == "EPUB" || report.detected_type == "ZIP") {
        analyze_zip_or_epub(abs_path, report);
    } else if (common.tar_candidate_types.count(report.detected_type)) {
        analyze_tarball(abs_path, report);
    } else if (common.media_types.count(report.detected_type)) {
        analyze_media_or_image(abs_path, report);
    }

    // Check extension vs detected type AFTER archive analyzer (which may refine ZIP -> EPUB)
    inspect_extension_vs_magic(report);

    // Opt-in online hash reputation lookups (never uploads files)
    if (opts.check_vt) {
        VTOptions vt;
        vt.api_key = opts.vt_api_key;
        vt.timeout = opts.timeout;
        vt.use_cache = opts.use_cache;
        vt.wait_for_rate_limit = opts.wait_for_rate_limit;
        query_virustotal(report, vt);
    }
    if (opts.check_mb) {
        MBOptions mb;
        mb.api_key = opts.mb_api_key;
        mb.timeout = opts.timeout;
        query_malwarebazaar(report, mb);
    }

    // Apply local SHA-256 allowlist (only downgrades YELLOW -> GREEN; never overrides RED)
    if (auto al = allowlist_get(report.sha256)) {
        bool has_danger = false;
        for (const auto& f : report.findings) {
            if (f.severity == Severity::DANGER) {
                has_danger = true;
                break;
            }
        }
        std::string reason = al->reason.empty() ? "approved by user" : al->reason;
        if (has_danger) {
            report.add(
                Severity::INFO,
                "ALLOWLIST_IGNORED_ON_RED",
                "SHA-256 is in allowlist, but DANGER findings cannot be overridden",
                reason);
        } else {
            report.allowlisted = true;
            report.allowlist_reason = reason;
            report.add(
                Severity::INFO,
                "ALLOWLISTED",
                "SHA-256 approved in local allowlist (" + reason + ")");
        }
    }

    report.finalize();
    return report;
}

std::pair<std::vector<std::string>, std::vector<std::string>> collect_targets(
    const std::vector<std::string>& paths,
    bool recursive,
    bool include_hidden) {
    namespace fs = std::filesystem;
    std::set<std::string> files;
    std::vector<std::string> errors;

    for (const auto& p : paths) {
        std::error_code ec;
        if (!fs::exists(p, ec)) {
            errors.push_back("Path not found: " + p);
            continue;
        }
        if (fs::is_regular_file(p, ec)) {
            files.insert(fs::absolute(p).lexically_normal().string());
        } else if (fs::is_directory(p, ec)) {
            if (recursive) {
                std::vector<fs::path> stack = {fs::path(p)};
                while (!stack.empty()) {
                    fs::path cur = std::move(stack.back());
                    stack.pop_back();
                    std::vector<fs::path> subdirs;
                    for (const auto& entry : fs::directory_iterator(cur, ec)) {
                        std::string name = entry.path().filename().string();
                        if (!include_hidden && !name.empty() && name[0] == '.') continue;
                        if (entry.is_directory(ec)) {
                            subdirs.push_back(entry.path());
                        } else if (entry.is_regular_file(ec)) {
                            files.insert(fs::absolute(entry.path()).lexically_normal().string());
                        }
                    }
                    std::sort(subdirs.begin(), subdirs.end());
                    for (auto it = subdirs.rbegin(); it != subdirs.rend(); ++it) {
                        stack.push_back(*it);
                    }
                }
            } else {
                for (const auto& entry : fs::directory_iterator(p, ec)) {
                    std::string name = entry.path().filename().string();
                    if (!include_hidden && !name.empty() && name[0] == '.') continue;
                    if (entry.is_regular_file(ec)) {
                        files.insert(fs::absolute(entry.path()).lexically_normal().string());
                    }
                }
            }
        } else {
            errors.push_back("Unsupported path type: " + p);
        }
    }

    return {std::vector<std::string>(files.begin(), files.end()), std::move(errors)};
}

} // namespace warden
