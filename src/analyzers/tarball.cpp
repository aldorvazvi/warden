#include "analyzers/tarball.hpp"
#include "analyzers/epub_zip.hpp"
#include "archive/tar.hpp"
#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

namespace warden {

namespace {

bool is_unsafe_path(const std::string& p) {
    if (p.empty()) return false;
    if (p[0] == '/' || p[0] == '\\') return true;
    if (p.find('\\') != std::string::npos) return true;
    size_t pos = 0;
    while (pos <= p.size()) {
        size_t next = p.find('/', pos);
        std::string_view part = (next == std::string::npos)
                                    ? std::string_view(p).substr(pos)
                                    : std::string_view(p).substr(pos, next - pos);
        if (part == "..") return true;
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return false;
}

std::string path_ext_lower(const std::string& name) {
    size_t slash = name.rfind('/');
    size_t dot = name.rfind('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return "";
    return to_lower_ascii(name.substr(dot));
}

} // namespace

bool analyze_tarball(const std::string& path, FileReport& report) {
    const auto& rules = get_rules();
    const auto& common = rules.common;
    const auto& lim = rules.limits;

    TarReadOptions opts;
    opts.max_entry_size_bytes = lim.tar_max_entry_size_bytes;
    opts.max_total_budget_bytes = lim.tar_max_total_budget_bytes;
    opts.compressed_file_size = report.size;
    opts.bomb_min_uncomp_bytes = lim.tar_bomb_min_uncomp_bytes;
    opts.bomb_min_ratio = lim.tar_bomb_min_ratio;

    TarReadResult tr = read_tar_archive(path, opts);
    if (!tr.is_tar) return false;

    if (tr.tar_bomb) {
        char rbuf[32];
        std::snprintf(rbuf, sizeof(rbuf), "%.1f", tr.compression_ratio);
        report.add(
            Severity::DANGER,
            "TAR_BOMB",
            "Potential tar bomb detected (uncompressed=" +
                format_with_commas(static_cast<int64_t>(tr.total_uncompressed_bytes)) +
                " bytes, ratio=" + std::string(rbuf) + "x)");
        return true;
    }

    if (tr.corrupt) {
        report.add(Severity::WARN, "TAR_CORRUPT", "Truncated or corrupted tar archive: " + tr.error);
        return true;
    }

    std::vector<std::string> traversal_entries;
    std::vector<std::string> dangerous_links;
    std::vector<std::string> special_files;
    std::vector<std::string> exec_entries;
    std::vector<std::string> disguised_execs;
    int nested_zips = 0;
    bool budget_hit = false;

    for (const auto& member : tr.entries) {
        const std::string& name = member.name;
        if (is_unsafe_path(name)) {
            traversal_entries.push_back(name);
        }

        if (member.type == TarEntryType::Symlink || member.type == TarEntryType::Hardlink) {
            if (is_unsafe_path(member.linkname)) {
                dangerous_links.push_back(name + " -> " + member.linkname);
            }
            continue;
        }

        if (member.type == TarEntryType::CharDevice ||
            member.type == TarEntryType::BlockDevice ||
            member.type == TarEntryType::Fifo) {
            special_files.push_back(name);
            continue;
        }

        if (member.type != TarEntryType::RegularFile) continue;

        std::string ext = path_ext_lower(name);
        std::string name_low = to_lower_ascii(name);
        if (common.executable_extensions.count(ext) || name_low.find(".app/") != std::string::npos) {
            exec_entries.push_back(name);
        }

        if (member.content_skipped_size) {
            report.add(
                Severity::WARN,
                "TAR_LARGE_ENTRY_SKIPPED",
                "Tar entry '" + name + "' exceeds " +
                    std::to_string(lim.tar_max_entry_size_bytes / (1024 * 1024)) + " MB scan limit");
            continue;
        }

        if (member.content_skipped_budget) {
            if (!budget_hit) {
                budget_hit = true;
                report.add(
                    Severity::WARN,
                    "TAR_SCAN_BUDGET_REACHED",
                    "Stopped tar member inspection after reaching " +
                        std::to_string(lim.tar_max_total_budget_bytes / (1024 * 1024)) + " MB safety budget");
            }
            continue;
        }

        const ByteVec& content = member.content;
        ByteVec header(content.begin(), content.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(content.size(), 4096)));
        std::string inner_magic = detect_magic(header);

        if (inner_magic == "ZIP" || inner_magic == "EPUB") {
            ++nested_zips;
            analyze_zip_bytes(content, name, report, ext == ".epub" || inner_magic == "EPUB");
            continue;
        }

        if (common.executable_types.count(inner_magic) && !common.executable_extensions.count(ext)) {
            disguised_execs.push_back(name + " (" + inner_magic + ")");
        } else if (!common.executable_extensions.count(ext)) {
            auto poly_hits = scan_embedded_exec_signatures(content);
            if (!poly_hits.empty()) {
                disguised_execs.push_back(name + " (embedded " + poly_hits[0].second + ")");
            }
        }
    }

    if (!traversal_entries.empty()) {
        report.add(
            Severity::DANGER,
            "TAR_SLIP_PATH_TRAVERSAL",
            "Tar Slip / path traversal entry detected (" + std::to_string(traversal_entries.size()) + ")",
            join_strings(traversal_entries, ", ", 5));
    }
    if (!dangerous_links.empty()) {
        report.add(
            Severity::DANGER,
            "TAR_DANGEROUS_LINK",
            "Symlink/hardlink pointing outside archive root (" + std::to_string(dangerous_links.size()) + ")",
            join_strings(dangerous_links, ", ", 5));
    }
    if (!special_files.empty()) {
        report.add(
            Severity::DANGER,
            "TAR_SPECIAL_FILE",
            "Archive contains special device/FIFO entries (" + std::to_string(special_files.size()) + ")",
            join_strings(special_files, ", ", 5));
    }
    if (!exec_entries.empty()) {
        report.add(
            Severity::WARN,
            "TAR_EXECUTABLE_ENTRY",
            "Tar archive contains " + std::to_string(exec_entries.size()) + " executable/script entry(ies)",
            join_strings(exec_entries, ", ", 5));
    }
    if (!disguised_execs.empty()) {
        report.add(
            Severity::DANGER,
            "TAR_DISGUISED_EXECUTABLE",
            "Disguised or embedded executable found inside tar archive (" +
                std::to_string(disguised_execs.size()) + ")",
            join_strings(disguised_execs, ", ", 5));
    }

    JsonValue meta = JsonValue::object();
    meta["entries"] = static_cast<int64_t>(tr.entries.size());
    meta["uncompressed_bytes"] = static_cast<int64_t>(tr.total_uncompressed_bytes);
    meta["compression_ratio"] = std::round(tr.compression_ratio * 100.0) / 100.0;
    meta["nested_zips"] = nested_zips;
    report.metadata["tar"] = std::move(meta);
    return true;
}

} // namespace warden
