#include "analyzers/epub_zip.hpp"
#include "archive/zip.hpp"
#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"
#include "util/regex.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace warden {

namespace {

std::string path_ext_lower(const std::string& name) {
    size_t slash = name.rfind('/');
    size_t dot = name.rfind('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return "";
    return to_lower_ascii(name.substr(dot));
}

bool is_zip_traversal(const std::string& name) {
    if (name.empty()) return false;
    if (name[0] == '/' || name[0] == '\\') return true;
    if (name.find('\\') != std::string::npos) return true;
    size_t pos = 0;
    while (pos <= name.size()) {
        size_t next = name.find('/', pos);
        std::string_view part = (next == std::string::npos)
                                    ? std::string_view(name).substr(pos)
                                    : std::string_view(name).substr(pos, next - pos);
        if (part == "..") return true;
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return false;
}

std::pair<int64_t, std::vector<std::pair<size_t, std::string>>> check_image_trailing(
    const std::string& ext, const ByteVec& content) {
    const auto& markers = get_rules().media.image_eof_markers;
    auto it = markers.find(ext);
    if (it == markers.end()) return {0, {}};
    size_t idx = rfind_bytes(content, it->second.marker);
    if (idx == std::string::npos) return {-1, {}};
    size_t tail_start = idx + it->second.tail_offset;
    if (tail_start >= content.size()) return {0, {}};
    size_t tail_len = content.size() - tail_start;
    return {static_cast<int64_t>(tail_len),
            scan_embedded_exec_signatures(content.data() + tail_start, tail_len)};
}

struct ArchiveScanState {
    uint64_t bytes_read = 0;
    int nested_archives = 0;
    int max_depth_seen = 0;
    std::vector<std::string> traversal_entries;
    std::vector<std::string> exec_entries;
    std::vector<std::string> disguised_exec_entries;
    std::vector<std::string> img_trailing_warn;
    std::vector<std::string> img_trailing_danger;
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> danger_hits; // code -> [(entry, desc)]
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> warn_hits;
    std::set<std::string> external_urls;
    std::set<std::string> css_external_urls;
    bool nesting_limit_hit = false;
    bool budget_limit_hit = false;
    bool zip_bomb_hit = false;
};

struct ZipScanSummary {
    bool is_epub = false;
    size_t entry_count = 0;
    uint64_t total_uncomp = 0;
    double ratio = 0.0;
};

ZipScanSummary scan_zip_object(
    const ZipArchive& zf,
    bool is_epub_hint,
    FileReport& report,
    ArchiveScanState& state,
    int depth,
    const std::string& prefix) {
    const auto& rules = get_rules();
    const auto& common = rules.common;
    const auto& epub = rules.epub;
    const auto& media = rules.media;
    const auto& lim = rules.limits;

    state.max_depth_seen = std::max(state.max_depth_seen, depth);
    const auto& infos = zf.entries();

    uint64_t total_uncomp = 0;
    uint64_t total_comp = 0;
    for (const auto& i : infos) {
        total_uncomp += i.uncompressed_size;
        total_comp += i.compressed_size;
    }
    double ratio = static_cast<double>(total_uncomp) / static_cast<double>(std::max<uint64_t>(total_comp, 1));

    if (total_uncomp > lim.zip_bomb_min_uncomp_bytes && ratio > lim.zip_bomb_min_ratio) {
        state.zip_bomb_hit = true;
        char rbuf[32];
        std::snprintf(rbuf, sizeof(rbuf), "%.1f", ratio);
        report.add(
            Severity::DANGER,
            "ZIP_BOMB",
            "Potential zip bomb detected at '" + (prefix.empty() ? std::string("root") : prefix) +
                "' (uncompressed=" + format_with_commas(static_cast<int64_t>(total_uncomp)) +
                " bytes, ratio=" + std::string(rbuf) + "x)");
        return ZipScanSummary{is_epub_hint, infos.size(), total_uncomp, ratio};
    }

    bool is_epub = is_epub_hint;
    if (!is_epub) {
        for (const auto& i : infos) {
            if (i.filename == "META-INF/container.xml" || i.filename == "mimetype") {
                is_epub = true;
                break;
            }
        }
    }

    static const Regex kExtUrlRe(R"((?:https?|ftp|file)://[^\s"'<>)\]]+)", Regex::kCaseless);
    static const Regex kCssUrlRe(R"(url\s*\(([^)]+)\))", Regex::kCaseless);
    static const Regex kCssSchemeRe(R"(^(?:https?|ftp|file|javascript):)", Regex::kCaseless);

    for (size_t idx = 0; idx < infos.size(); ++idx) {
        const auto& info = infos[idx];
        const std::string& name = info.filename;
        std::string full_name = prefix.empty() ? name : (prefix + "!/" + name);
        if (info.is_directory()) continue;

        // 1. Zip Slip / Path traversal
        if (is_zip_traversal(name)) {
            state.traversal_entries.push_back(full_name);
        }

        std::string ext = path_ext_lower(name);
        std::string name_low = to_lower_ascii(name);
        if (common.executable_extensions.count(ext) || name_low.find(".app/") != std::string::npos) {
            state.exec_entries.push_back(full_name);
        }

        if (info.uncompressed_size > lim.zip_max_entry_size_bytes) {
            report.add(
                Severity::WARN,
                "ZIP_LARGE_ENTRY_SKIPPED",
                "Entry '" + full_name + "' exceeds " +
                    std::to_string(lim.zip_max_entry_size_bytes / (1024 * 1024)) +
                    " MB scan limit (" + format_with_commas(static_cast<int64_t>(info.uncompressed_size)) + " bytes)");
            continue;
        }

        if (state.bytes_read + info.uncompressed_size > lim.zip_max_total_uncomp_budget_bytes) {
            if (!state.budget_limit_hit) {
                state.budget_limit_hit = true;
                report.add(
                    Severity::WARN,
                    "ZIP_SCAN_BUDGET_REACHED",
                    "Stopped nested archive decompression after reaching " +
                        std::to_string(lim.zip_max_total_uncomp_budget_bytes / (1024 * 1024)) + " MB safety budget");
            }
            continue;
        }

        uint64_t entry_cap = std::min(lim.zip_max_entry_size_bytes,
                                      lim.zip_max_total_uncomp_budget_bytes - state.bytes_read);
        ZipReadResult rr = zf.read_entry(idx, entry_cap);
        if (rr.status == ZipReadStatus::Encrypted) {
            report.add(
                Severity::WARN,
                "ZIP_ENCRYPTED_ENTRY",
                "Password-protected entry '" + full_name + "' cannot be statically inspected");
            continue;
        }
        if (rr.status == ZipReadStatus::SizeLimitExceeded) {
            report.add(
                Severity::WARN,
                "ZIP_LARGE_ENTRY_SKIPPED",
                "Entry '" + full_name + "' exceeded decompression safety limit");
            continue;
        }
        if (rr.status != ZipReadStatus::Ok) {
            report.add(
                Severity::WARN,
                "ZIP_READ_ERROR",
                "Failed to read entry '" + full_name + "': " + rr.error);
            continue;
        }

        const ByteVec& content = rr.data;
        state.bytes_read += content.size();

        ByteVec header(content.begin(), content.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(content.size(), 4096)));
        std::string inner_magic = detect_magic(header);

        // 2. Nested ZIP / EPUB inspection
        if (inner_magic == "ZIP" || inner_magic == "EPUB") {
            state.nested_archives++;
            if (depth >= lim.zip_max_depth) {
                state.nesting_limit_hit = true;
            } else {
                std::string nested_err;
                auto nested_zf = ZipArchive::open_buffer(content, &nested_err);
                if (nested_zf.has_value()) {
                    scan_zip_object(
                        *nested_zf,
                        ext == ".epub" || inner_magic == "EPUB",
                        report,
                        state,
                        depth + 1,
                        full_name);
                } else {
                    report.add(
                        Severity::WARN,
                        "ZIP_NESTED_CORRUPT",
                        "Corrupted nested ZIP/EPUB archive '" + full_name + "'");
                }
            }
            continue;
        }

        // 3. Disguised executable inside archive
        if (common.executable_types.count(inner_magic) && !common.executable_extensions.count(ext)) {
            state.disguised_exec_entries.push_back(full_name + " (" + inner_magic + ")");
        }

        // 4. Embedded executable signatures inside non-executable entries
        if (!common.executable_extensions.count(ext)) {
            auto poly_hits = scan_embedded_exec_signatures(content);
            if (!poly_hits.empty()) {
                state.disguised_exec_entries.push_back(full_name + " (embedded " + poly_hits[0].second + ")");
            }
        }

        // 5. Image trailer checks (PNG / JPEG)
        if (media.image_eof_markers.count(ext)) {
            auto [extra_len, tail_exec] = check_image_trailing(ext, content);
            if (!tail_exec.empty()) {
                state.img_trailing_danger.push_back(full_name + " (" + tail_exec[0].second + ")");
            } else if (extra_len > 0) {
                state.img_trailing_warn.push_back(full_name + " (+" + std::to_string(extra_len) + "B)");
            }
        }

        // 6. Deep text/XML/HTML/SVG/CSS inspection for EPUBs
        if (is_epub && (epub.markup_extensions.count(ext) || inner_magic == "XML_HTML")) {
            for (const auto& rule : epub.dangerous_html_patterns) {
                if (rule.compiled.search(content.data(), content.size())) {
                    state.danger_hits[rule.code].emplace_back(full_name, rule.description);
                }
            }
            for (const auto& rule : epub.warn_html_patterns) {
                if (rule.compiled.search(content.data(), content.size())) {
                    state.warn_hits[rule.code].emplace_back(full_name, rule.description);
                }
            }

            std::string_view csv = bytes_to_sv(content);
            for (const auto& m : kExtUrlRe.find_all(content.data(), content.size())) {
                std::string_view raw_u = m.group(csv, 0);
                std::string u = decode_utf8_replace(reinterpret_cast<const uint8_t*>(raw_u.data()), raw_u.size());
                bool is_std = false;
                for (const auto& ns : epub.std_xml_namespaces) {
                    if (u.size() >= ns.size() && u.compare(0, ns.size(), ns) == 0) {
                        is_std = true;
                        break;
                    }
                }
                if (!is_std) state.external_urls.insert(std::move(u));
            }

            std::string low_content = to_lower_ascii(csv);
            if (ext == ".css" || low_content.find("url(") != std::string::npos) {
                for (const auto& cm : kCssUrlRe.find_all(content.data(), content.size())) {
                    std::string_view raw_val = cm.group(csv, 1);
                    std::string val = decode_utf8_replace(reinterpret_cast<const uint8_t*>(raw_val.data()), raw_val.size());
                    // strip whitespace and quotes
                    size_t s = 0, e = val.size();
                    while (s < e && (val[s] == ' ' || val[s] == '\'' || val[s] == '"' || val[s] == '\t')) ++s;
                    while (e > s && (val[e - 1] == ' ' || val[e - 1] == '\'' || val[e - 1] == '"' || val[e - 1] == '\t')) --e;
                    val = val.substr(s, e - s);
                    if (kCssSchemeRe.search(val)) {
                        state.css_external_urls.insert(val.substr(0, 120));
                    }
                }
            }
        }
    }

    return ZipScanSummary{is_epub, infos.size(), total_uncomp, ratio};
}

void emit_state_findings(const ArchiveScanState& state, bool is_epub, FileReport& report) {
    const auto& lim = get_rules().limits;
    if (state.nesting_limit_hit) {
        report.add(
            Severity::WARN,
            "ZIP_NESTING_LIMIT",
            "Nested archives exceeded maximum recursion depth (" + std::to_string(lim.zip_max_depth) + ")");
    }
    if (state.nested_archives > 0) {
        report.add(
            Severity::INFO,
            "ZIP_NESTED_INSPECTED",
            "Recursively inspected " + std::to_string(state.nested_archives) +
                " nested ZIP/EPUB archive(s) (max depth=" + std::to_string(state.max_depth_seen) + ")");
    }
    if (!state.traversal_entries.empty()) {
        report.add(
            Severity::DANGER,
            "ZIP_SLIP_PATH_TRAVERSAL",
            "Zip Slip / path traversal entry detected (" + std::to_string(state.traversal_entries.size()) + ")",
            join_strings(state.traversal_entries, ", ", 5));
    }
    if (!state.exec_entries.empty()) {
        report.add(
            is_epub ? Severity::DANGER : Severity::WARN,
            is_epub ? "EPUB_EXECUTABLE_ENTRY" : "ZIP_EXECUTABLE_ENTRY",
            "Archive contains " + std::to_string(state.exec_entries.size()) + " executable/script entry(ies)",
            join_strings(state.exec_entries, ", ", 5));
    }
    if (!state.disguised_exec_entries.empty()) {
        report.add(
            Severity::DANGER,
            "ZIP_DISGUISED_EXECUTABLE",
            "Disguised or embedded executable found inside archive (" +
                std::to_string(state.disguised_exec_entries.size()) + ")",
            join_strings(state.disguised_exec_entries, ", ", 5));
    }
    if (!state.img_trailing_danger.empty()) {
        report.add(
            Severity::DANGER,
            "ZIP_IMAGE_TRAILING_EXEC",
            "Executable signature appended after image EOF inside archive",
            join_strings(state.img_trailing_danger, ", ", 5));
    } else if (!state.img_trailing_warn.empty()) {
        report.add(
            Severity::WARN,
            "ZIP_IMAGE_TRAILING_DATA",
            "Trailing bytes appended after image EOF inside archive (" +
                std::to_string(state.img_trailing_warn.size()) + " image(s))",
            join_strings(state.img_trailing_warn, ", ", 5));
    }

    for (const auto& [code, items] : state.danger_hits) {
        std::vector<std::string> names;
        for (const auto& [entry, _] : items) names.push_back(entry);
        report.add(
            Severity::DANGER,
            code,
            items[0].second + " detected in " + std::to_string(items.size()) + " EPUB entry(ies)",
            join_strings(names, ", ", 5));
    }
    for (const auto& [code, items] : state.warn_hits) {
        std::vector<std::string> names;
        for (const auto& [entry, _] : items) names.push_back(entry);
        report.add(
            Severity::WARN,
            code,
            items[0].second + " detected in " + std::to_string(items.size()) + " EPUB entry(ies)",
            join_strings(names, ", ", 5));
    }
    if (!state.external_urls.empty()) {
        std::vector<std::string> urls(state.external_urls.begin(), state.external_urls.end());
        report.add(
            Severity::WARN,
            "EPUB_EXTERNAL_URLS",
            "EPUB references " + std::to_string(urls.size()) + " external URL(s) (potential tracking or remote fetch)",
            join_strings(urls, ", ", 3));
    }
    if (!state.css_external_urls.empty()) {
        std::vector<std::string> urls(state.css_external_urls.begin(), state.css_external_urls.end());
        report.add(
            Severity::WARN,
            "EPUB_CSS_EXTERNAL_URL",
            "EPUB CSS references " + std::to_string(urls.size()) + " external/special url()",
            join_strings(urls, ", ", 3));
    }
}

} // namespace

void analyze_zip_bytes(const ByteVec& data, const std::string& prefix,
                       FileReport& report, bool is_epub_hint) {
    ArchiveScanState state;
    std::string err;
    auto zf = ZipArchive::open_buffer(data, &err);
    if (!zf.has_value()) {
        report.add(Severity::WARN, "ZIP_NESTED_CORRUPT", "Corrupted nested ZIP/EPUB archive '" + prefix + "'");
        return;
    }
    auto summary = scan_zip_object(*zf, is_epub_hint, report, state, 1, prefix);
    emit_state_findings(state, summary.is_epub, report);
}

void analyze_zip_or_epub(const std::string& path, FileReport& report) {
    ByteVec raw = read_file_bytes(path);
    size_t size = raw.size();

    static const uint8_t kPkLocal[4] = {0x50, 0x4B, 0x03, 0x04};
    static const uint8_t kPkEocd[4] = {0x50, 0x4B, 0x05, 0x06};

    size_t pk_off = find_bytes(raw.data(), size, kPkLocal, 4);
    size_t eocd_off = rfind_bytes(raw.data(), size, kPkEocd, 4);

    if (pk_off != std::string::npos && pk_off > 0) {
        auto exec_hits = scan_embedded_exec_signatures(raw.data(), pk_off);
        if (!exec_hits.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "ZIP_LEADING_EXEC",
                "Executable signature found before ZIP header (" +
                    format_with_commas(static_cast<int64_t>(pk_off)) + " bytes)",
                join_strings(labels, ", ", 5));
        } else {
            report.add(
                Severity::WARN,
                "ZIP_LEADING_DATA",
                "Unexpected data (" + format_with_commas(static_cast<int64_t>(pk_off)) +
                    " bytes) before ZIP header (possible polyglot)");
        }
    }

    if (eocd_off != std::string::npos && eocd_off + 22 <= size) {
        uint16_t comment_len = read_le16(raw.data() + eocd_off + 20);
        size_t expected_end = eocd_off + 22 + comment_len;
        if (expected_end < size) {
            size_t tail_len = size - expected_end;
            auto exec_hits = scan_embedded_exec_signatures(raw.data() + expected_end, tail_len);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "ZIP_TRAILING_EXEC",
                    "Executable signature appended after ZIP EOCD (" +
                        format_with_commas(static_cast<int64_t>(tail_len)) + " bytes)",
                    join_strings(labels, ", ", 5));
            } else {
                report.add(
                    Severity::WARN,
                    "ZIP_TRAILING_DATA",
                    "Trailing data (" + format_with_commas(static_cast<int64_t>(tail_len)) +
                        " bytes) appended after ZIP EOCD");
            }
        }
    }

    std::string err;
    auto zf = ZipArchive::open_buffer(raw, &err);
    if (!zf.has_value()) {
        report.add(Severity::WARN, "ZIP_CORRUPT", "Invalid or corrupted ZIP/EPUB archive: " + err);
        return;
    }

    ArchiveScanState state;
    bool is_epub_hint = (report.extension == ".epub" || report.detected_type == "EPUB");
    auto summary = scan_zip_object(*zf, is_epub_hint, report, state, 0, "");

    if (summary.is_epub && report.detected_type == "ZIP") {
        report.detected_type = "EPUB";
    }

    emit_state_findings(state, summary.is_epub, report);

    JsonValue meta = JsonValue::object();
    meta["is_epub"] = summary.is_epub;
    meta["entries"] = static_cast<int64_t>(summary.entry_count);
    meta["nested_archives"] = state.nested_archives;
    meta["uncompressed_bytes"] = static_cast<int64_t>(summary.total_uncomp);
    meta["compression_ratio"] = std::round(summary.ratio * 100.0) / 100.0;
    meta["external_url_count"] = static_cast<int64_t>(state.external_urls.size());
    report.metadata["archive"] = std::move(meta);
}

} // namespace warden
