#include "core/engine.hpp"
#include "analyzers/epub_zip.hpp"
#include "analyzers/media.hpp"
#include "analyzers/pdf.hpp"
#include "analyzers/tarball.hpp"
#include "analyzers/torrent.hpp"
#include "core/common.hpp"
#include "core/config.hpp"
#include "core/rules.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <filesystem>
#include <set>
#include <utility>

namespace warden {

namespace {

bool is_macos_app_bundle_name(const std::string& name) {
    std::string low = to_lower_ascii(name);
    return low.size() > 4 && low.compare(low.size() - 4, 4, ".app") == 0;
}

} // namespace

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
    bool is_markup_ext = (report.extension == ".svg" || report.extension == ".html" ||
                          report.extension == ".htm" || report.extension == ".xhtml" ||
                          report.extension == ".xml" || report.extension == ".rels");
    bool markup_scanned = false;
    if (report.detected_type == "PDF") {
        analyze_pdf(abs_path, report);
    } else if (report.detected_type == "EPUB" || report.detected_type == "ZIP") {
        analyze_zip_or_epub(abs_path, report);
    } else if (common.tar_candidate_types.count(report.detected_type)) {
        analyze_tarball(abs_path, report);
    } else if (common.media_types.count(report.detected_type)) {
        analyze_media_or_image(abs_path, report);
    } else if (report.detected_type == "TORRENT" ||
               (report.extension == ".torrent" &&
                (report.detected_type == "RAW_BINARY" || report.detected_type == "TEXT"))) {
        analyze_torrent(abs_path, report);
    } else if (report.detected_type == "XML_HTML" || is_markup_ext) {
        analyze_markup_file(abs_path, report);
        markup_scanned = true;
    }

    // Also inspect web-markup/XML extensions when disguised with a media/container magic header (e.g. GIF89a+HTML polyglot)
    if (!markup_scanned && is_markup_ext) {
        analyze_markup_file(abs_path, report);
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
    std::set<std::pair<dev_t, ino_t>> visited_dirs;

    auto mark_dir_visited = [&](const fs::path& dir_path, bool allow_symlink) -> bool {
        struct stat st{};
        if (allow_symlink) {
            if (stat(dir_path.c_str(), &st) != 0) return false;
            if (!S_ISDIR(st.st_mode)) return false;
        } else {
            if (lstat(dir_path.c_str(), &st) != 0) return false;
            if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) return false;
        }
        return visited_dirs.insert({st.st_dev, st.st_ino}).second;
    };

    auto walk_dir = [&](const fs::path& root, bool recurse_all) {
        std::vector<std::pair<fs::path, bool>> stack;
        if (mark_dir_visited(root, true)) {
            stack.emplace_back(root, recurse_all);
        }
        while (!stack.empty()) {
            auto [cur, cur_recurse] = std::move(stack.back());
            stack.pop_back();
            std::error_code ec;
            std::vector<std::pair<fs::path, bool>> subdirs;
            for (const auto& entry : fs::directory_iterator(cur, fs::directory_options::skip_permission_denied, ec)) {
                std::string name = entry.path().filename().string();
                if (!include_hidden && !name.empty() && name[0] == '.') continue;
                std::error_code st_ec;
                auto status = entry.symlink_status(st_ec);
                if (st_ec) continue;
                if (fs::is_symlink(status)) {
                    // Never follow symlinks during directory traversal (prevents symlink loops & escapes)
                    continue;
                }
                if (fs::is_directory(status)) {
                    bool is_app = is_macos_app_bundle_name(name);
                    if (cur_recurse || is_app) {
                        if (mark_dir_visited(entry.path(), false)) {
                            // Inside a .app bundle, descend fully (e.g. Contents/MacOS/<binary>)
                            subdirs.emplace_back(entry.path(), cur_recurse || is_app);
                        }
                    }
                } else if (fs::is_regular_file(status)) {
                    files.insert(fs::absolute(entry.path()).lexically_normal().string());
                }
            }
            std::sort(subdirs.begin(), subdirs.end(),
                      [](const auto& a, const auto& b) { return a.first < b.first; });
            for (auto it = subdirs.rbegin(); it != subdirs.rend(); ++it) {
                stack.push_back(*it);
            }
        }
    };

    for (const auto& p : paths) {
        std::error_code ec;
        if (!fs::exists(p, ec)) {
            errors.push_back("Path not found: " + p);
            continue;
        }
        if (fs::is_regular_file(p, ec)) {
            files.insert(fs::absolute(p).lexically_normal().string());
        } else if (fs::is_directory(p, ec)) {
            fs::path clean_p = fs::path(p).lexically_normal();
            std::string dir_name = clean_p.filename().string();
            if (dir_name.empty()) dir_name = clean_p.parent_path().filename().string();
            bool is_app = is_macos_app_bundle_name(dir_name);
            walk_dir(fs::path(p), recursive || is_app);
        } else {
            errors.push_back("Unsupported path type: " + p);
        }
    }

    return {std::vector<std::string>(files.begin(), files.end()), std::move(errors)};
}

} // namespace warden
