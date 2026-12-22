#include "analyzers/epub_zip.hpp"
#include "analyzers/media.hpp"
#include "analyzers/pdf.hpp"
#include "analyzers/tarball.hpp"
#include "analyzers/torrent.hpp"
#include "archive/zip.hpp"
#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"
#include "util/regex.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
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

bool is_std_xml_namespace_ci(std::string_view url) {
    std::string low = to_lower_ascii(url);
    for (const auto& ns : get_rules().epub.std_xml_namespaces) {
        std::string nlow = to_lower_ascii(ns);
        if (low.size() >= nlow.size() && low.compare(0, nlow.size(), nlow) == 0) {
            return true;
        }
    }
    return false;
}

bool has_nonstandard_external_doctype(std::string_view csv) {
    // Parse <!DOCTYPE ...> respecting quoted literals (handles '>' inside quotes,
    // both SYSTEM <syslit> and PUBLIC <publit> <syslit>, and local/protocol-relative/non-HTTP URIs).
    size_t i = 0;
    const size_t n = csv.size();
    while (i + 9 < n) {
        size_t lt = csv.find("<!", i);
        if (lt == std::string_view::npos || lt + 9 >= n) break;
        std::string head = to_lower_ascii(csv.substr(lt, 9));
        if (head != "<!doctype" || !(std::isspace(static_cast<unsigned char>(csv[lt + 9])) || csv[lt + 9] == '>')) {
            i = lt + 2;
            continue;
        }
        // Scan DOCTYPE body up to top-level '>' (or '[') respecting quotes
        size_t j = lt + 9;
        char q = 0;
        while (j < n) {
            char c = csv[j];
            if (q != 0) {
                if (c == q) q = 0;
            } else if (c == '"' || c == '\'') {
                q = c;
            } else if (c == '>' || c == '[') {
                break;
            }
            ++j;
        }
        std::string_view decl = csv.substr(lt + 9, j - (lt + 9));
        // Tokenize keywords and quoted literals outside quotes
        size_t p = 0;
        auto next_item = [&](bool& is_quoted) -> std::string_view {
            while (p < decl.size() && std::isspace(static_cast<unsigned char>(decl[p]))) ++p;
            if (p >= decl.size()) return {};
            if (decl[p] == '"' || decl[p] == '\'') {
                char qc = decl[p++];
                size_t st = p;
                while (p < decl.size() && decl[p] != qc) ++p;
                std::string_view lit = decl.substr(st, p - st);
                if (p < decl.size() && decl[p] == qc) ++p;
                is_quoted = true;
                return lit;
            }
            size_t st = p;
            while (p < decl.size() && !std::isspace(static_cast<unsigned char>(decl[p])) &&
                   decl[p] != '"' && decl[p] != '\'') {
                ++p;
            }
            is_quoted = false;
            return decl.substr(st, p - st);
        };

        while (p < decl.size()) {
            bool iq = false;
            std::string_view tok = next_item(iq);
            if (tok.empty()) break;
            if (iq) continue;
            std::string kw = to_lower_ascii(tok);
            if (kw == "system") {
                bool q1 = false;
                std::string_view syslit = next_item(q1);
                if (q1 && !syslit.empty() && !is_std_xml_namespace_ci(trim_ascii(syslit))) {
                    return true;
                }
            } else if (kw == "public") {
                bool q1 = false, q2 = false;
                (void)next_item(q1); // PubidLiteral
                std::string_view syslit = next_item(q2); // SystemLiteral
                if (q2 && !syslit.empty() && !is_std_xml_namespace_ci(trim_ascii(syslit))) {
                    return true;
                }
            }
        }
        i = (j < n) ? (j + 1) : n;
    }
    return false;
}

bool has_entity_bomb(std::string_view csv) {
    static const Regex kEntityDeclRe(R"(<!ENTITY\b)", Regex::kCaseless);
    return kEntityDeclRe.find_all(csv).size() >= 5;
}

std::pair<int64_t, std::vector<std::pair<size_t, std::string>>> check_image_trailing(
    const std::string& ext, const ByteVec& content) {
    std::optional<size_t> eof_off;
    if (ext == ".png") {
        eof_off = find_png_eof_offset(content);
    } else if (ext == ".jpg" || ext == ".jpeg") {
        eof_off = find_jpeg_eof_offset(content);
    } else {
        return {0, {}};
    }
    if (!eof_off.has_value()) return {-1, {}};
    if (*eof_off >= content.size()) return {0, {}};
    size_t tail_len = content.size() - *eof_off;
    return {static_cast<int64_t>(tail_len),
            scan_embedded_exec_signatures(content.data() + *eof_off, tail_len)};
}

struct ArchiveScanState {
    uint64_t bytes_read = 0;
    int nested_archives = 0;
    int max_depth_seen = 0;
    std::vector<std::string> traversal_entries;
    std::vector<std::string> dangerous_symlinks;
    std::vector<std::string> nul_byte_entries;
    std::vector<std::string> duplicate_entries;
    std::vector<std::string> header_mismatch_entries;
    std::vector<std::string> crc_mismatch_entries;
    std::vector<std::string> bidi_entries;
    std::vector<std::string> double_ext_entries;
    std::vector<std::string> exec_entries;
    std::vector<std::string> disguised_exec_entries;
    std::vector<std::string> img_trailing_warn;
    std::vector<std::string> img_trailing_danger;
    std::vector<std::string> ooxml_macros;
    std::vector<std::string> ooxml_ext_rels;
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

std::string strip_css_comments(std::string_view css) {
    if (css.find("/*") == std::string_view::npos) return std::string(css);
    std::string out;
    out.reserve(css.size());
    size_t i = 0;
    while (i < css.size()) {
        if (i + 1 < css.size() && css[i] == '/' && css[i + 1] == '*') {
            size_t end = css.find("*/", i + 2);
            if (end == std::string_view::npos) break;
            i = end + 2;
            continue;
        }
        out.push_back(css[i++]);
    }
    return out;
}

// Strip ASCII control chars (\t, \r, \n, NUL, C0, DEL) inside quoted HTML attribute values (="..." / ='...')
// matching the WHATWG URL standard (§4.3) so literal java\tscript: / da\tta:text/html cannot evade detection.
std::string strip_ctrl_in_quoted_attrs(std::string_view sv) {
    bool has_ctrl = false;
    for (unsigned char c : sv) {
        if (c < 0x20 || c == 0x7F) {
            has_ctrl = true;
            break;
        }
    }
    if (!has_ctrl) return {};
    std::string out;
    out.reserve(sv.size());
    size_t i = 0;
    const size_t n = sv.size();
    bool saw_eq = false;
    while (i < n) {
        char c = sv[i];
        if (c == '=') {
            saw_eq = true;
            out.push_back(c);
            ++i;
            continue;
        }
        if (saw_eq && (c == '"' || c == '\'')) {
            char q = c;
            saw_eq = false;
            out.push_back(q);
            ++i;
            while (i < n && sv[i] != q) {
                unsigned char uc = static_cast<unsigned char>(sv[i]);
                if (uc >= 0x20 && uc != 0x7F) {
                    out.push_back(sv[i]);
                }
                ++i;
            }
            if (i < n && sv[i] == q) {
                out.push_back(q);
                ++i;
            }
            continue;
        }
        if (!std::isspace(static_cast<unsigned char>(c))) {
            saw_eq = false;
        }
        out.push_back(c);
        ++i;
    }
    return out;
}

void inspect_markup_into_state(const ByteVec& content, const std::string& ext,
                               const std::string& full_name, bool check_external_urls,
                               ArchiveScanState& state) {
    const auto& epub = get_rules().epub;
    std::string utf16_dec = decode_utf16_bom_to_utf8(content);
    std::string_view csv = utf16_dec.empty() ? bytes_to_sv(content) : std::string_view(utf16_dec);

    std::string ent_dec;
    if (csv.find('&') != std::string_view::npos) {
        ent_dec = decode_html_entities_lenient(csv, /*drop_ctrl=*/true, /*allow_angle_brackets=*/false);
    }

    const std::string_view attr_base = ent_dec.empty() ? csv : std::string_view(ent_dec);
    std::string attr_compact = strip_ctrl_in_quoted_attrs(attr_base);

    // Prepare CSS-normalized view (comments stripped + CSS escapes decoded) whenever CSS context exists
    std::string css_dec;
    std::string low_content = to_lower_ascii(csv);
    const std::string_view css_base = ent_dec.empty() ? csv : std::string_view(ent_dec);
    bool has_css_context = (ext == ".css" || low_content.find("url") != std::string::npos ||
                            low_content.find("style") != std::string::npos ||
                            css_base.find('\\') != std::string_view::npos);
    if (has_css_context && (css_base.find('\\') != std::string_view::npos || css_base.find("/*") != std::string_view::npos)) {
        css_dec = strip_css_comments(decode_css_escapes_str(css_base));
    }

    for (const auto& rule : epub.dangerous_html_patterns) {
        bool hit = rule.compiled.search(csv);
        if (!hit && !ent_dec.empty()) hit = rule.compiled.search(ent_dec);
        if (!hit && !attr_compact.empty()) hit = rule.compiled.search(attr_compact);
        if (!hit && !css_dec.empty()) hit = rule.compiled.search(css_dec);
        if (hit) {
            state.danger_hits[rule.code].emplace_back(full_name, rule.description);
        }
    }
    if (has_nonstandard_external_doctype(csv)) {
        state.danger_hits["EPUB_EXTERNAL_DOCTYPE"].emplace_back(
            full_name, "External XML DOCTYPE DTD declaration (XXE/SSRF)");
    }
    if (has_entity_bomb(csv)) {
        state.danger_hits["EPUB_ENTITY_BOMB"].emplace_back(
            full_name, "Excessive XML ENTITY declarations (potential Billion Laughs DoS)");
    }

    static const Regex kCssUrlRe(R"(url\s*\(([^)]+)\))", Regex::kCaseless);
    static const Regex kCssActiveSchemeRe(R"(^(?:javascript|vbscript):|^data:\s*(?:text/html|application/xhtml\+xml|text/xml|application/xml|application/javascript|text/javascript|text/ecmascript|application/ecmascript|image/svg\+xml))", Regex::kCaseless);
    static const Regex kCssExtSchemeRe(R"(^(?:https?:|ftp:|file:|//|javascript:|vbscript:|data:))", Regex::kCaseless);

    auto normalize_css_url_arg = [](std::string_view raw_val) -> std::string {
        std::string val = decode_utf8_replace(reinterpret_cast<const uint8_t*>(raw_val.data()), raw_val.size());
        val = strip_css_comments(val);
        size_t s = 0, e = val.size();
        while (s < e && (std::isspace(static_cast<unsigned char>(val[s])) || val[s] == '\'' || val[s] == '"')) ++s;
        while (e > s && (std::isspace(static_cast<unsigned char>(val[e - 1])) || val[e - 1] == '\'' || val[e - 1] == '"')) --e;
        std::string trimmed = val.substr(s, e - s);
        std::string compact;
        compact.reserve(trimmed.size());
        for (unsigned char c : trimmed) {
            if (c <= 0x20 || c == 0x7F) continue;
            compact.push_back(static_cast<char>(c));
        }
        return compact;
    };

    auto scan_css_urls = [&](std::string_view src, bool collect_external) {
        for (const auto& cm : kCssUrlRe.find_all(src)) {
            std::string compact = normalize_css_url_arg(cm.group(src, 1));
            if (kCssActiveSchemeRe.search(compact)) {
                state.danger_hits["EPUB_JAVASCRIPT_URI"].emplace_back(full_name, "Active URI inside CSS url()");
            } else if (collect_external && kCssExtSchemeRe.search(compact)) {
                state.css_external_urls.insert(compact.substr(0, 120));
            }
        }
    };

    if (has_css_context) {
        scan_css_urls(csv, check_external_urls);
        if (!ent_dec.empty()) scan_css_urls(ent_dec, check_external_urls);
        if (!css_dec.empty()) scan_css_urls(css_dec, check_external_urls);
    }

    if (!check_external_urls) return;

    for (const auto& rule : epub.warn_html_patterns) {
        if (rule.compiled.search(csv) ||
            (!ent_dec.empty() && rule.compiled.search(ent_dec)) ||
            (!css_dec.empty() && rule.compiled.search(css_dec))) {
            state.warn_hits[rule.code].emplace_back(full_name, rule.description);
        }
    }

    static const Regex kExtUrlRe(R"((?:https?|ftp|file)://[^\s"'<>)\]]+)", Regex::kCaseless);
    auto scan_ext_urls = [&](std::string_view src) {
        for (const auto& m : kExtUrlRe.find_all(src)) {
            std::string_view raw_u = m.group(src, 0);
            std::string u = decode_utf8_replace(reinterpret_cast<const uint8_t*>(raw_u.data()), raw_u.size());
            if (!is_std_xml_namespace_ci(u)) {
                state.external_urls.insert(std::move(u));
            }
        }
    };
    scan_ext_urls(csv);
    if (!ent_dec.empty()) scan_ext_urls(ent_dec);
    if (!attr_compact.empty()) scan_ext_urls(attr_compact);
    if (!css_dec.empty()) scan_ext_urls(css_dec);
}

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

    // Scan trailing bytes after the validated EOCD for BOTH root and nested ZIP archives
    const ByteVec& raw_buf = zf.raw_buffer();
    size_t expected_end = zf.eocd_end_offset();
    if (expected_end > 0 && expected_end < raw_buf.size()) {
        size_t tail_len = raw_buf.size() - expected_end;
        std::string where = prefix.empty() ? "" : (" in '" + prefix + "'");
        auto exec_hits = scan_embedded_exec_signatures(raw_buf.data() + expected_end, tail_len);
        if (!exec_hits.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "ZIP_TRAILING_EXEC",
                "Executable signature appended after ZIP EOCD" + where + " (" +
                    format_with_commas(static_cast<int64_t>(tail_len)) + " bytes)",
                join_strings(labels, ", ", 5));
        } else {
            report.add(
                Severity::WARN,
                "ZIP_TRAILING_DATA",
                "Trailing data (" + format_with_commas(static_cast<int64_t>(tail_len)) +
                    " bytes) appended after ZIP EOCD" + where);
        }
    }

    uint64_t total_uncomp = 0;
    uint64_t total_comp = 0;
    for (const auto& i : infos) {
        total_uncomp = saturating_add_u64(total_uncomp, i.uncompressed_size);
        total_comp = saturating_add_u64(total_comp, i.compressed_size);
    }
    uint64_t archive_bytes = std::max<uint64_t>(raw_buf.size(), 1);
    // Use min(total_comp, archive_bytes) as denominator to catch overlapping-entry (zbsm) zip bombs
    uint64_t comp_denom = std::min<uint64_t>(std::max<uint64_t>(total_comp, 1), archive_bytes);
    double ratio = static_cast<double>(total_uncomp) / static_cast<double>(comp_denom);

    if (total_uncomp > lim.zip_bomb_min_uncomp_bytes && ratio > lim.zip_bomb_min_ratio) {
        state.zip_bomb_hit = true;
        char rbuf[32];
        std::snprintf(rbuf, sizeof(rbuf), "%.1f", ratio);
        report.add(
            Severity::DANGER,
            "ZIP_BOMB",
            "Potential zip bomb detected at '" + (prefix.empty() ? std::string("root") : prefix) +
                "' (uncompressed=" + format_with_commas(static_cast<int64_t>(std::min<uint64_t>(total_uncomp, INT64_MAX))) +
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

    static const Regex kExternalRelsRe(R"(TargetMode\s*=\s*["']External["'])", Regex::kCaseless);

    uint64_t actual_uncomp_this_zip = 0;
    std::set<std::string> seen_names_this_zip;

    for (size_t idx = 0; idx < infos.size(); ++idx) {
        const auto& info = infos[idx];
        const std::string& name = info.filename;
        std::string full_name = prefix.empty() ? name : (prefix + "!/" + name);

        if (!seen_names_this_zip.insert(name).second) {
            state.duplicate_entries.push_back(full_name);
        }

        // Run NUL-byte, traversal, bidi, double-ext checks BEFORE directory skip
        // (defeats "../../evil.sh\0/", "../../pwned/", and symlinked directory entries)
        std::string effective_name = name;
        size_t nul_pos = name.find('\0');
        if (nul_pos != std::string::npos) {
            state.nul_byte_entries.push_back(full_name);
            effective_name = name.substr(0, nul_pos);
        }

        if (is_zip_traversal(name) || is_zip_traversal(effective_name)) {
            state.traversal_entries.push_back(full_name);
        }
        EntryFilenameRisks fn_risks = check_filename_risks(name);
        EntryFilenameRisks fn_risks_eff = (nul_pos != std::string::npos) ? check_filename_risks(effective_name) : fn_risks;
        if (!fn_risks.bidi_codes.empty() || !fn_risks_eff.bidi_codes.empty()) {
            state.bidi_entries.push_back(full_name);
        }
        if (fn_risks.double_ext_exec || fn_risks_eff.double_ext_exec) {
            state.double_ext_entries.push_back(full_name);
        }

        std::string ext = path_ext_lower(name);
        std::string eff_ext = path_ext_lower(effective_name);
        std::string name_low = to_lower_ascii(name);
        if (name_low.find("vbaproject.bin") != std::string::npos) {
            state.ooxml_macros.push_back(full_name);
        }
        if (common.executable_extensions.count(ext) || common.executable_extensions.count(eff_ext) ||
            name_low.find(".app/") != std::string::npos) {
            state.exec_entries.push_back(full_name);
        }

        bool pure_empty_dir = info.is_directory() && !info.is_symlink() &&
                              info.compressed_size == 0 && info.uncompressed_size == 0 &&
                              nul_pos == std::string::npos;

        // Only pre-skip genuinely huge STORED entries; for deflated entries (and symlinks/dirs),
        // call read_entry() so LFH mismatches are checked and real decompressed size is enforced dynamically.
        if (!pure_empty_dir && info.compression_method == ZipWriter::kStored &&
            info.compressed_size > lim.zip_max_entry_size_bytes) {
            report.add(
                Severity::WARN,
                "ZIP_LARGE_ENTRY_SKIPPED",
                "Entry '" + full_name + "' exceeds " +
                    std::to_string(lim.zip_max_entry_size_bytes / (1024 * 1024)) +
                    " MB scan limit (" +
                    format_with_commas(static_cast<int64_t>(std::min<uint64_t>(info.compressed_size, INT64_MAX))) +
                    " bytes)");
            continue;
        }

        uint64_t remaining_budget = (state.bytes_read < lim.zip_max_total_uncomp_budget_bytes)
                                        ? (lim.zip_max_total_uncomp_budget_bytes - state.bytes_read)
                                        : 0;
        if (!pure_empty_dir && remaining_budget == 0) {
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

        uint64_t entry_cap = pure_empty_dir ? 0 : std::min(lim.zip_max_entry_size_bytes, remaining_budget);
        ZipReadResult rr = zf.read_entry(idx, entry_cap);
        if (rr.header_mismatch) {
            state.header_mismatch_entries.push_back(full_name + " (LFH='" + rr.lfh_filename + "')");
            std::string lfh_eff = rr.lfh_filename;
            if (size_t lp = lfh_eff.find('\0'); lp != std::string::npos) {
                state.nul_byte_entries.push_back(full_name + " (LFH)");
                lfh_eff = lfh_eff.substr(0, lp);
            }
            if (is_zip_traversal(rr.lfh_filename) || is_zip_traversal(lfh_eff)) {
                state.traversal_entries.push_back(rr.lfh_filename);
            }
        }
        if (pure_empty_dir && !rr.header_mismatch) continue;

        if (rr.status == ZipReadStatus::Encrypted) {
            report.add(
                Severity::WARN,
                "ZIP_ENCRYPTED_ENTRY",
                "Password-protected entry '" + full_name + "' cannot be statically inspected");
            continue;
        }
        if (rr.status == ZipReadStatus::SizeLimitExceeded) {
            double entry_ratio = static_cast<double>(entry_cap) / static_cast<double>(std::max<uint64_t>(info.compressed_size, 1));
            if (entry_ratio > lim.zip_bomb_min_ratio) {
                state.zip_bomb_hit = true;
                report.add(
                    Severity::DANGER,
                    "ZIP_BOMB",
                    "Spoofed-size zip bomb detected in entry '" + full_name + "'");
                return ZipScanSummary{is_epub, infos.size(), total_uncomp, entry_ratio};
            }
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
        if (rr.crc_mismatch) {
            state.crc_mismatch_entries.push_back(full_name);
        }

        const ByteVec& content = rr.data;
        state.bytes_read = saturating_add_u64(state.bytes_read, content.size());
        actual_uncomp_this_zip = saturating_add_u64(actual_uncomp_this_zip, content.size());

        // Dynamic bomb check for multi-entry spoofed-size bombs (reachable within the 100 MB safety budget)
        uint64_t dyn_thresh = std::min<uint64_t>(lim.zip_bomb_min_uncomp_bytes,
                                                 std::max<uint64_t>(lim.zip_max_total_uncomp_budget_bytes / 2, 1));
        double dyn_ratio = static_cast<double>(actual_uncomp_this_zip) / static_cast<double>(archive_bytes);
        if (actual_uncomp_this_zip >= dyn_thresh && dyn_ratio > lim.zip_bomb_min_ratio) {
            state.zip_bomb_hit = true;
            report.add(Severity::DANGER, "ZIP_BOMB",
                       "Zip bomb detected during decompression at '" +
                           (prefix.empty() ? std::string("root") : prefix) + "'");
            return ZipScanSummary{is_epub, infos.size(), actual_uncomp_this_zip, dyn_ratio};
        }

        // Check ZIP symlinks (UNIX/macOS external_attrs), including NUL-byte truncation in target
        if (info.is_symlink()) {
            std::string target = decode_utf8_replace(content.data(), std::min<size_t>(content.size(), 4096));
            std::string eff_target = target;
            if (size_t tnul = target.find('\0'); tnul != std::string::npos) {
                state.nul_byte_entries.push_back(full_name + " (symlink target)");
                eff_target = target.substr(0, tnul);
            }
            if (is_zip_traversal(target) || is_zip_traversal(eff_target)) {
                state.dangerous_symlinks.push_back(full_name + " -> " + target);
            } else if (is_epub) {
                state.warn_hits["EPUB_SYMLINK_ENTRY"].emplace_back(full_name, "Symlink entry inside EPUB");
            }
            continue;
        }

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

        // 2b. Nested PDF inspection
        if (inner_magic == "PDF") {
            analyze_pdf_bytes(content, report, full_name);
            continue;
        }

        // 2c. Nested TAR / compressed TAR inspection
        if (common.tar_candidate_types.count(inner_magic)) {
            if (depth >= lim.zip_max_depth) {
                state.nesting_limit_hit = true;
            } else {
                analyze_tar_bytes(content, full_name, report, depth + 1);
            }
            continue;
        }

        // 2d. Nested BitTorrent metainfo inspection
        if (inner_magic == "TORRENT" ||
            (ext == ".torrent" && (inner_magic == "RAW_BINARY" || inner_magic == "TEXT"))) {
            analyze_torrent_bytes(content, full_name, report, false);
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

        // 5. Image trailer checks (PNG / JPEG) using real chunk/segment parsing
        if (media.image_eof_markers.count(ext)) {
            auto [extra_len, tail_exec] = check_image_trailing(ext, content);
            if (!tail_exec.empty()) {
                state.img_trailing_danger.push_back(full_name + " (" + tail_exec[0].second + ")");
            } else if (extra_len > 0) {
                state.img_trailing_warn.push_back(full_name + " (+" + std::to_string(extra_len) + "B)");
            }
        }

        // 5b. Office Open XML external relationship detection (.rels)
        if (ext == ".rels" && kExternalRelsRe.search(content.data(), content.size())) {
            state.ooxml_ext_rels.push_back(full_name);
        }

        // 6. Deep text/XML/HTML/SVG/CSS inspection (full for EPUB; active threats + XXE for HTML/SVG/XML in plain ZIP)
        bool is_active_web_ext = (ext == ".svg" || ext == ".html" || ext == ".htm" ||
                                  ext == ".xhtml" || ext == ".xml" || ext == ".rels");
        if (is_epub && (epub.markup_extensions.count(ext) || inner_magic == "XML_HTML")) {
            inspect_markup_into_state(content, ext, full_name, true, state);
        } else if (!is_epub && (is_active_web_ext || inner_magic == "XML_HTML")) {
            inspect_markup_into_state(content, ext, full_name, false, state);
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
    if (!state.dangerous_symlinks.empty()) {
        report.add(
            Severity::DANGER,
            "ZIP_DANGEROUS_SYMLINK",
            "ZIP symlink pointing outside archive root (" + std::to_string(state.dangerous_symlinks.size()) + ")",
            join_strings(state.dangerous_symlinks, ", ", 5));
    }
    if (!state.nul_byte_entries.empty()) {
        report.add(
            Severity::DANGER,
            "ZIP_NUL_BYTE_FILENAME",
            "ZIP entry filename contains embedded NUL byte (" + std::to_string(state.nul_byte_entries.size()) + ")",
            join_strings(state.nul_byte_entries, ", ", 5));
    }
    if (!state.header_mismatch_entries.empty()) {
        report.add(
            Severity::WARN,
            "ZIP_HEADER_MISMATCH",
            "ZIP Local File Header does not match Central Directory (" +
                std::to_string(state.header_mismatch_entries.size()) + ")",
            join_strings(state.header_mismatch_entries, ", ", 5));
    }
    if (!state.crc_mismatch_entries.empty()) {
        report.add(
            Severity::WARN,
            "ZIP_CRC_MISMATCH",
            "ZIP entry CRC-32 checksum mismatch (" +
                std::to_string(state.crc_mismatch_entries.size()) + ")",
            join_strings(state.crc_mismatch_entries, ", ", 5));
    }
    if (!state.duplicate_entries.empty()) {
        report.add(
            Severity::WARN,
            "ZIP_DUPLICATE_ENTRY",
            "ZIP archive contains duplicate entry filename(s) (" +
                std::to_string(state.duplicate_entries.size()) + ")",
            join_strings(state.duplicate_entries, ", ", 5));
    }
    if (!state.bidi_entries.empty()) {
        report.add(
            Severity::DANGER,
            "ZIP_FILENAME_BIDI_SPOOF",
            "Archive entry filename contains Unicode Bidi override characters (" +
                std::to_string(state.bidi_entries.size()) + ")",
            join_strings(state.bidi_entries, ", ", 5));
    }
    if (!state.double_ext_entries.empty()) {
        report.add(
            Severity::DANGER,
            "ZIP_FILENAME_DOUBLE_EXT_EXEC",
            "Archive entry uses suspicious double-extension executable disguise (" +
                std::to_string(state.double_ext_entries.size()) + ")",
            join_strings(state.double_ext_entries, ", ", 5));
    }
    if (!state.ooxml_macros.empty()) {
        report.add(
            Severity::WARN,
            "OOXML_VBA_MACRO",
            "Office Open XML archive contains VBA macro project (" + std::to_string(state.ooxml_macros.size()) + ")",
            join_strings(state.ooxml_macros, ", ", 5));
    }
    if (!state.ooxml_ext_rels.empty()) {
        report.add(
            Severity::WARN,
            "OOXML_EXTERNAL_RELATIONSHIP",
            "Office Open XML archive references external relationship(s) (" +
                std::to_string(state.ooxml_ext_rels.size()) + ")",
            join_strings(state.ooxml_ext_rels, ", ", 5));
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
            items[0].second + " detected in " + std::to_string(items.size()) + " entry(ies)",
            join_strings(names, ", ", 5));
    }
    for (const auto& [code, items] : state.warn_hits) {
        std::vector<std::string> names;
        for (const auto& [entry, _] : items) names.push_back(entry);
        report.add(
            Severity::WARN,
            code,
            items[0].second + " detected in " + std::to_string(items.size()) + " entry(ies)",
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

void analyze_markup_bytes(const ByteVec& data, const std::string& label,
                          FileReport& report, bool check_external_urls) {
    ArchiveScanState state;
    std::string ext = path_ext_lower(label);
    inspect_markup_into_state(data, ext, label, check_external_urls, state);
    for (const auto& [code, items] : state.danger_hits) {
        std::string mapped = code;
        if (mapped.rfind("EPUB_", 0) == 0) mapped.replace(0, 5, "MARKUP_");
        report.add(Severity::DANGER, mapped, items[0].second + " detected in " + label);
    }
    for (const auto& [code, items] : state.warn_hits) {
        std::string mapped = code;
        if (mapped.rfind("EPUB_", 0) == 0) mapped.replace(0, 5, "MARKUP_");
        report.add(Severity::WARN, mapped, items[0].second + " detected in " + label);
    }
}

void analyze_markup_file(const std::string& path, FileReport& report) {
    ByteVec data = read_file_bytes(path);
    std::string label = std::filesystem::path(path).filename().string();
    analyze_markup_bytes(data, label, report, false);
    auto poly_hits = scan_embedded_exec_signatures(data);
    if (!poly_hits.empty()) {
        std::vector<std::string> labels;
        for (const auto& [_, lbl] : poly_hits) labels.push_back(lbl);
        report.add(Severity::DANGER, "MARKUP_EMBEDDED_EXEC",
                   "Executable signature embedded inside markup file",
                   join_strings(labels, ", ", 5));
    }
}

void analyze_zip_bytes(const ByteVec& data, const std::string& prefix,
                       FileReport& report, bool is_epub_hint,
                       int depth, uint64_t* shared_bytes_read) {
    ArchiveScanState state;
    if (shared_bytes_read) state.bytes_read = *shared_bytes_read;
    std::string err;
    auto zf = ZipArchive::open_buffer(data, &err);
    if (!zf.has_value()) {
        report.add(Severity::WARN, "ZIP_NESTED_CORRUPT", "Corrupted nested ZIP/EPUB archive '" + prefix + "'");
        return;
    }
    auto summary = scan_zip_object(*zf, is_epub_hint, report, state, depth, prefix);
    if (shared_bytes_read) *shared_bytes_read = state.bytes_read;
    emit_state_findings(state, summary.is_epub, report);
}

void analyze_zip_or_epub(const std::string& path, FileReport& report) {
    ByteVec raw = read_file_bytes(path);
    size_t size = raw.size();

    static const uint8_t kPkLocal[4] = {0x50, 0x4B, 0x03, 0x04};
    size_t pk_off = find_bytes(raw.data(), size, kPkLocal, 4);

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

    std::string err;
    auto zf = ZipArchive::open_buffer(std::move(raw), &err);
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
    meta["uncompressed_bytes"] = static_cast<int64_t>(std::min<uint64_t>(summary.total_uncomp, INT64_MAX));
    meta["compression_ratio"] = std::round(summary.ratio * 100.0) / 100.0;
    meta["external_url_count"] = static_cast<int64_t>(state.external_urls.size());
    report.metadata["archive"] = std::move(meta);
}

} // namespace warden
