#include "analyzers/tarball.hpp"
#include "analyzers/epub_zip.hpp"
#include "analyzers/pdf.hpp"
#include "analyzers/torrent.hpp"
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

void inspect_tar_result(const TarReadResult& tr, const std::string& prefix,
                        FileReport& report, int depth, bool emit_meta) {
    const auto& rules = get_rules();
    const auto& common = rules.common;
    const auto& lim = rules.limits;
    std::string pfx = prefix.empty() ? "" : (prefix + "!/");

    if (tr.tar_bomb) {
        char rbuf[32];
        std::snprintf(rbuf, sizeof(rbuf), "%.1f", tr.compression_ratio);
        report.add(
            Severity::DANGER,
            "TAR_BOMB",
            "Potential tar bomb detected (uncompressed=" +
                format_with_commas(static_cast<int64_t>(std::min<uint64_t>(tr.total_uncompressed_bytes, INT64_MAX))) +
                " bytes, ratio=" + std::string(rbuf) + "x)");
        return;
    }

    // Do NOT return early on tr.corrupt: still inspect all already-parsed entries so DANGER findings aren't masked!
    if (tr.corrupt) {
        report.add(Severity::WARN, "TAR_CORRUPT", "Truncated or corrupted tar archive: " + tr.error);
    }

    if (tr.post_eof_nonzero_bytes > 0) {
        auto tail_exec = scan_embedded_exec_signatures(tr.post_eof_nonzero_sample);
        if (!tail_exec.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : tail_exec) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "TAR_TRAILING_EXEC",
                "Executable signature hidden after TAR EOF zero blocks (" +
                    format_with_commas(static_cast<int64_t>(tr.post_eof_nonzero_bytes)) + " bytes)",
                join_strings(labels, ", ", 5));
        } else {
            report.add(
                Severity::WARN,
                "TAR_TRAILING_DATA",
                "Non-zero trailing data (" +
                    format_with_commas(static_cast<int64_t>(tr.post_eof_nonzero_bytes)) +
                    " bytes) found after TAR EOF zero blocks");
        }
    }

    if (tr.compressed_trailing_bytes > 0) {
        auto tail_exec = scan_embedded_exec_signatures(tr.compressed_trailing_sample);
        if (!tail_exec.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : tail_exec) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "TAR_TRAILING_EXEC",
                "Executable signature appended after compressed tar stream (" +
                    format_with_commas(static_cast<int64_t>(tr.compressed_trailing_bytes)) + " bytes)",
                join_strings(labels, ", ", 5));
        } else {
            report.add(
                Severity::WARN,
                "TAR_TRAILING_DATA",
                "Trailing data (" +
                    format_with_commas(static_cast<int64_t>(tr.compressed_trailing_bytes)) +
                    " bytes) appended after compressed tar stream");
        }
    }

    std::vector<std::string> traversal_entries;
    std::vector<std::string> dangerous_links;
    std::vector<std::string> special_files;
    std::vector<std::string> nul_byte_entries;
    std::vector<std::string> bidi_entries;
    std::vector<std::string> double_ext_entries;
    std::vector<std::string> exec_entries;
    std::vector<std::string> disguised_execs;
    int nested_zips = 0;
    uint64_t nested_zip_budget_used = 0;
    bool budget_hit = false;

    for (const auto& member : tr.entries) {
        const std::string& name = member.name;
        std::string full_name = pfx + name;

        auto inspect_name_risks = [&](const std::string& cand_name, const std::string& label) {
            if (cand_name.empty()) return;
            std::string eff = cand_name;
            size_t np = cand_name.find('\0');
            if (np != std::string::npos) {
                nul_byte_entries.push_back(label);
                eff = cand_name.substr(0, np);
            }
            if (is_unsafe_path(cand_name) || is_unsafe_path(eff)) {
                traversal_entries.push_back(label);
            }
            EntryFilenameRisks r1 = check_filename_risks(cand_name);
            EntryFilenameRisks r2 = (np != std::string::npos) ? check_filename_risks(eff) : r1;
            if (!r1.bidi_codes.empty() || !r2.bidi_codes.empty()) {
                bidi_entries.push_back(label);
            }
            if (r1.double_ext_exec || r2.double_ext_exec) {
                double_ext_entries.push_back(label);
            }
        };

        inspect_name_risks(name, full_name);
        for (const auto& an : member.alt_names) {
            inspect_name_risks(an, pfx + an);
        }
        bool link_has_nul = (member.linkname.find('\0') != std::string::npos);
        for (const auto& al : member.alt_linknames) {
            if (al.find('\0') != std::string::npos) link_has_nul = true;
        }
        if (link_has_nul) {
            nul_byte_entries.push_back(full_name);
        }

        if (member.type == TarEntryType::Symlink || member.type == TarEntryType::Hardlink) {
            auto check_link = [&](const std::string& lnk) {
                if (lnk.empty()) return;
                std::string eff_link = lnk;
                size_t lnul = eff_link.find('\0');
                if (lnul != std::string::npos) eff_link = eff_link.substr(0, lnul);
                if (is_unsafe_path(lnk) || is_unsafe_path(eff_link)) {
                    dangerous_links.push_back(full_name + " -> " + lnk);
                }
            };
            check_link(member.linkname);
            for (const auto& al : member.alt_linknames) check_link(al);
            continue;
        }

        if (member.type == TarEntryType::CharDevice ||
            member.type == TarEntryType::BlockDevice ||
            member.type == TarEntryType::Fifo) {
            special_files.push_back(full_name);
            continue;
        }

        std::string effective_name = name;
        if (size_t nul_pos = name.find('\0'); nul_pos != std::string::npos) {
            effective_name = name.substr(0, nul_pos);
        }
        std::string ext = path_ext_lower(name);
        std::string eff_ext = path_ext_lower(effective_name);
        std::string name_low = to_lower_ascii(name);
        bool alt_is_exec = false;
        for (const auto& an : member.alt_names) {
            std::string an_eff = an;
            if (size_t np = an.find('\0'); np != std::string::npos) an_eff = an.substr(0, np);
            if (common.executable_extensions.count(path_ext_lower(an)) ||
                common.executable_extensions.count(path_ext_lower(an_eff)) ||
                to_lower_ascii(an).find(".app/") != std::string::npos) {
                alt_is_exec = true;
                break;
            }
        }
        if (member.type != TarEntryType::Directory &&
            (common.executable_extensions.count(ext) || common.executable_extensions.count(eff_ext) ||
             alt_is_exec || name_low.find(".app/") != std::string::npos)) {
            exec_entries.push_back(full_name);
        }

        if (member.type != TarEntryType::RegularFile) continue;

        if (member.content_skipped_size) {
            report.add(
                Severity::WARN,
                "TAR_LARGE_ENTRY_SKIPPED",
                "Tar entry '" + full_name + "' exceeds " +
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
            if (depth >= lim.zip_max_depth) {
                report.add(Severity::WARN, "TAR_NESTING_LIMIT",
                           "Nested archive '" + full_name + "' exceeded maximum recursion depth");
            } else {
                analyze_zip_bytes(content, full_name, report, ext == ".epub" || inner_magic == "EPUB",
                                  depth + 1, &nested_zip_budget_used);
            }
            continue;
        }

        if (inner_magic == "PDF") {
            analyze_pdf_bytes(content, report, full_name);
            continue;
        }

        if (common.tar_candidate_types.count(inner_magic)) {
            if (depth >= lim.zip_max_depth) {
                report.add(Severity::WARN, "TAR_NESTING_LIMIT",
                           "Nested tar archive '" + full_name + "' exceeded maximum recursion depth");
            } else {
                analyze_tar_bytes(content, full_name, report, depth + 1);
            }
            continue;
        }

        if (inner_magic == "TORRENT" ||
            (ext == ".torrent" && (inner_magic == "RAW_BINARY" || inner_magic == "TEXT"))) {
            analyze_torrent_bytes(content, full_name, report, false);
            continue;
        }

        if (common.executable_types.count(inner_magic) && !common.executable_extensions.count(ext)) {
            disguised_execs.push_back(full_name + " (" + inner_magic + ")");
        } else if (!common.executable_extensions.count(ext)) {
            auto poly_hits = scan_embedded_exec_signatures(content);
            if (!poly_hits.empty()) {
                disguised_execs.push_back(full_name + " (embedded " + poly_hits[0].second + ")");
            }
        }

        bool is_active_web_ext = (ext == ".svg" || ext == ".html" || ext == ".htm" ||
                                  ext == ".xhtml" || ext == ".xml" || ext == ".rels");
        if (is_active_web_ext || inner_magic == "XML_HTML") {
            analyze_markup_bytes(content, full_name, report, false);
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
    if (!nul_byte_entries.empty()) {
        report.add(
            Severity::DANGER,
            "TAR_NUL_BYTE_FILENAME",
            "Tar entry filename/linkname contains embedded NUL byte (" +
                std::to_string(nul_byte_entries.size()) + ")",
            join_strings(nul_byte_entries, ", ", 5));
    }
    if (!bidi_entries.empty()) {
        report.add(
            Severity::DANGER,
            "TAR_FILENAME_BIDI_SPOOF",
            "Tar entry filename contains Unicode Bidi override characters (" +
                std::to_string(bidi_entries.size()) + ")",
            join_strings(bidi_entries, ", ", 5));
    }
    if (!double_ext_entries.empty()) {
        report.add(
            Severity::DANGER,
            "TAR_FILENAME_DOUBLE_EXT_EXEC",
            "Tar entry uses suspicious double-extension executable disguise (" +
                std::to_string(double_ext_entries.size()) + ")",
            join_strings(double_ext_entries, ", ", 5));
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

    if (emit_meta) {
        JsonValue meta = JsonValue::object();
        meta["entries"] = static_cast<int64_t>(tr.entries.size());
        meta["uncompressed_bytes"] = static_cast<int64_t>(std::min<uint64_t>(tr.total_uncompressed_bytes, INT64_MAX));
        meta["compression_ratio"] = std::round(tr.compression_ratio * 100.0) / 100.0;
        meta["nested_zips"] = nested_zips;
        report.metadata["tar"] = std::move(meta);
    }
}

void inspect_single_compressed_result(const CompressedReadResult& cr, const std::string& label,
                                      FileReport& report, int depth) {
    const auto& rules = get_rules();
    const auto& common = rules.common;
    const auto& lim = rules.limits;
    std::string pfx = label.empty() ? "decompressed" : label;

    // Do NOT return early on !cr.ok: still inspect trailing raw bytes and any already-decompressed
    // payload bytes so trailing fake magic / truncation cannot downgrade DANGER to WARN!
    if (!cr.ok) {
        if (cr.limit_hit) {
            report.add(Severity::WARN, "COMPRESSED_LARGE_SKIPPED",
                       "Compressed stream '" + pfx + "' exceeds " +
                           std::to_string(lim.tar_max_entry_size_bytes / (1024 * 1024)) + " MB scan limit");
        } else {
            report.add(Severity::WARN, "COMPRESSED_CORRUPT",
                       "Corrupted compressed stream '" + pfx + "': " + cr.error);
        }
    }

    if (cr.trailing_raw_bytes > 0) {
        auto tail_exec = scan_embedded_exec_signatures(cr.trailing_raw_sample);
        if (!tail_exec.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : tail_exec) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "COMPRESSED_TRAILING_EXEC",
                "Executable signature appended after compressed stream '" + pfx + "' (" +
                    format_with_commas(static_cast<int64_t>(cr.trailing_raw_bytes)) + " bytes)",
                join_strings(labels, ", ", 5));
        } else {
            report.add(
                Severity::WARN,
                "COMPRESSED_TRAILING_DATA",
                "Trailing data (" +
                    format_with_commas(static_cast<int64_t>(cr.trailing_raw_bytes)) +
                    " bytes) appended after compressed stream '" + pfx + "'");
        }
    }

    const ByteVec& payload = cr.data;
    if (payload.empty()) return;
    ByteVec hdr(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(payload.size(), 4096)));
    std::string inner_magic = detect_magic(hdr);

    if (common.executable_types.count(inner_magic)) {
        report.add(Severity::DANGER, "COMPRESSED_EXECUTABLE",
                   "Compressed file '" + pfx + "' contains executable/script payload (" + inner_magic + ")");
    } else if (inner_magic == "PDF") {
        analyze_pdf_bytes(payload, report, pfx);
    } else if (inner_magic == "ZIP" || inner_magic == "EPUB") {
        if (depth >= lim.zip_max_depth) {
            report.add(Severity::WARN, "TAR_NESTING_LIMIT",
                       "Nested compressed archive '" + pfx + "' exceeded maximum recursion depth");
        } else {
            analyze_zip_bytes(payload, pfx, report, inner_magic == "EPUB", depth + 1);
        }
    } else if (common.tar_candidate_types.count(inner_magic)) {
        if (depth >= lim.zip_max_depth) {
            report.add(Severity::WARN, "TAR_NESTING_LIMIT",
                       "Nested compressed layer '" + pfx + "' exceeded maximum recursion depth");
        } else {
            analyze_tar_bytes(payload, pfx, report, depth + 1);
        }
    } else if (inner_magic == "TORRENT") {
        analyze_torrent_bytes(payload, pfx, report, false);
    } else if (inner_magic == "XML_HTML") {
        analyze_markup_bytes(payload, pfx, report, false);
    } else {
        auto poly_hits = scan_embedded_exec_signatures(payload);
        if (!poly_hits.empty()) {
            report.add(Severity::DANGER, "COMPRESSED_EMBEDDED_EXEC",
                       "Executable signature found inside decompressed payload '" + pfx + "'",
                       poly_hits[0].second);
        }
    }
}

} // namespace

bool analyze_tar_bytes(const ByteVec& data, const std::string& prefix, FileReport& report, int depth) {
    const auto& lim = get_rules().limits;
    TarReadOptions opts;
    opts.max_entry_size_bytes = lim.tar_max_entry_size_bytes;
    opts.max_total_budget_bytes = lim.tar_max_total_budget_bytes;
    opts.compressed_file_size = data.size();
    opts.bomb_min_uncomp_bytes = lim.tar_bomb_min_uncomp_bytes;
    opts.bomb_min_ratio = lim.tar_bomb_min_ratio;

    TarReadResult tr = read_tar_buffer(data, opts);
    if (tr.is_tar) {
        inspect_tar_result(tr, prefix, report, depth, false);
        return true;
    }

    // Not a tar: inspect nested single-file .gz / .bz2 / .xz payload in memory
    CompressedReadResult cr = decompress_single_compressed_buffer(data, lim.tar_max_entry_size_bytes);
    if (!cr.is_compressed) return false;
    inspect_single_compressed_result(cr, prefix, report, depth);
    return true;
}

bool analyze_tarball(const std::string& path, FileReport& report) {
    const auto& lim = get_rules().limits;

    TarReadOptions opts;
    opts.max_entry_size_bytes = lim.tar_max_entry_size_bytes;
    opts.max_total_budget_bytes = lim.tar_max_total_budget_bytes;
    opts.compressed_file_size = report.size;
    opts.bomb_min_uncomp_bytes = lim.tar_bomb_min_uncomp_bytes;
    opts.bomb_min_ratio = lim.tar_bomb_min_ratio;

    TarReadResult tr = read_tar_archive(path, opts);
    if (tr.is_tar) {
        inspect_tar_result(tr, "", report, 0, true);
        return true;
    }

    // Not a tar archive: if single-file .gz / .bz2 / .xz, inspect the decompressed payload
    CompressedReadResult cr = decompress_single_compressed_file(path, lim.tar_max_entry_size_bytes);
    if (!cr.is_compressed) return false;
    inspect_single_compressed_result(cr, "decompressed", report, 0);
    return true;
}

} // namespace warden
