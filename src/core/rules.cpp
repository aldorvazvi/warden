#include "core/rules.hpp"

#include "embedded_rules.hpp"
#include "util/toml.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <stdexcept>

namespace warden {

namespace {

const TomlValue& req_field(const TomlValue& tbl, const std::string& key, const std::string& ctx) {
    const TomlValue* v = tbl.get(key);
    if (!v) throw std::runtime_error("Missing required field '" + key + "' in " + ctx);
    return *v;
}

void check_allowed_keys(const TomlValue& tbl, const std::set<std::string>& allowed, const std::string& ctx) {
    if (!tbl.is_table()) throw std::runtime_error("Expected table in " + ctx);
    for (const auto& [k, _] : tbl.as_table()) {
        if (!allowed.count(k)) {
            throw std::runtime_error("Unknown field '" + k + "' in " + ctx);
        }
    }
}

std::vector<std::string> get_string_vec(const TomlValue& tbl, const std::string& key, const std::string& ctx) {
    const auto& v = req_field(tbl, key, ctx);
    if (!v.is_array()) throw std::runtime_error("Expected array for '" + key + "' in " + ctx);
    std::vector<std::string> out;
    out.reserve(v.as_array().size());
    for (const auto& item : v.as_array()) {
        if (!item.is_string()) throw std::runtime_error("Expected string item in '" + key + "'");
        out.push_back(item.as_string());
    }
    return out;
}

std::set<std::string> get_string_set(const TomlValue& tbl, const std::string& key, const std::string& ctx) {
    auto vec = get_string_vec(tbl, key, ctx);
    return std::set<std::string>(vec.begin(), vec.end());
}

ByteVec decode_sig_bytes(const TomlValue& entry,
                         const std::string& hex_key = "hex",
                         const std::string& ascii_key = "ascii") {
    if (const auto* hv = entry.get(hex_key); hv && hv->is_string() && !hv->as_string().empty()) {
        return decode_hex(hv->as_string());
    }
    if (const auto* av = entry.get(ascii_key); av && av->is_string()) {
        return ascii_to_bytes(av->as_string());
    }
    throw std::runtime_error("Signature entry must specify '" + hex_key + "' or '" + ascii_key + "'");
}

uint32_t utf8_first_codepoint(const std::string& s) {
    if (s.empty()) return 0;
    const auto* p = reinterpret_cast<const uint8_t*>(s.data());
    uint8_t c = p[0];
    if (c < 0x80) return c;
    if ((c & 0xE0) == 0xC0 && s.size() >= 2) {
        return ((c & 0x1Fu) << 6) | (p[1] & 0x3Fu);
    }
    if ((c & 0xF0) == 0xE0 && s.size() >= 3) {
        return ((c & 0x0Fu) << 12) | ((p[1] & 0x3Fu) << 6) | (p[2] & 0x3Fu);
    }
    if ((c & 0xF8) == 0xF0 && s.size() >= 4) {
        return ((c & 0x07u) << 18) | ((p[1] & 0x3Fu) << 12) | ((p[2] & 0x3Fu) << 6) | (p[3] & 0x3Fu);
    }
    return 0;
}

RegexRule compile_regex_rule(const TomlValue& entry, bool require_code) {
    check_allowed_keys(entry, {"pattern", "code", "description", "case_insensitive"}, "regex rule");
    RegexRule r;
    r.pattern_str = req_field(entry, "pattern", "regex rule").as_string();
    if (const auto* c = entry.get("code")) r.code = c->as_string();
    else if (require_code) throw std::runtime_error("Missing 'code' in HTML regex rule");
    if (const auto* d = entry.get("description")) r.description = d->as_string();
    if (const auto* ci = entry.get("case_insensitive")) r.case_insensitive = ci->as_bool();
    r.compiled = Regex(r.pattern_str, r.case_insensitive ? Regex::kCaseless : Regex::kNone);
    return r;
}

uint64_t req_nonneg_u64(const TomlValue& tbl, const std::string& key, const std::string& ctx) {
    int64_t v = req_field(tbl, key, ctx).as_int();
    if (v < 0) throw std::runtime_error("Negative integer not allowed for '" + key + "' in " + ctx);
    return static_cast<uint64_t>(v);
}

size_t opt_nonneg_size(const TomlValue& tbl, const std::string& key, const std::string& ctx, size_t def = 0) {
    if (const auto* v = tbl.get(key)) {
        int64_t iv = v->as_int();
        if (iv < 0) throw std::runtime_error("Negative integer not allowed for '" + key + "' in " + ctx);
        return static_cast<size_t>(iv);
    }
    return def;
}

MagicSignature parse_magic_signature(const TomlValue& entry) {
    check_allowed_keys(
        entry,
        {"type", "offset", "ascii", "hex", "mask_hex", "min_length",
         "contains_ascii", "contains_hex", "contains_window",
         "secondary_offset", "secondary_ascii", "secondary_hex"},
        "common.magic_signatures");

    MagicSignature sig;
    sig.file_type = req_field(entry, "type", "magic_signature").as_string();
    sig.offset = opt_nonneg_size(entry, "offset", "magic_signature", 0);
    sig.data = decode_sig_bytes(entry);
    sig.min_length = opt_nonneg_size(entry, "min_length", "magic_signature", 0);
    if (const auto* mh = entry.get("mask_hex"); mh && mh->is_string() && !mh->as_string().empty()) {
        sig.mask = decode_hex(mh->as_string());
        if (sig.mask->size() != sig.data.size()) {
            throw std::runtime_error("mask_hex length mismatch in magic signature for " + sig.file_type);
        }
    }
    if (entry.get("secondary_hex") || entry.get("secondary_ascii")) {
        sig.secondary_data = decode_sig_bytes(entry, "secondary_hex", "secondary_ascii");
        sig.secondary_offset = opt_nonneg_size(entry, "secondary_offset", "magic_signature", 0);
    }
    if (entry.get("contains_hex") || entry.get("contains_ascii")) {
        sig.contains_data = decode_sig_bytes(entry, "contains_hex", "contains_ascii");
    }
    sig.contains_window = opt_nonneg_size(entry, "contains_window", "magic_signature", 0);
    return sig;
}

TorrentRules parse_torrent_rules(const TomlValue& t) {
    check_allowed_keys(t, {
        "max_file_bytes", "max_bencode_depth", "max_bencode_nodes", "top_level_keys",
        "tracker_schemes", "web_seed_schemes", "risky_extensions", "shortcut_extensions",
        "metadata_script_markers", "media_bait_name_patterns"
    }, "torrent");

    TorrentRules tr;
    tr.max_file_bytes = req_nonneg_u64(t, "max_file_bytes", "torrent");
    tr.max_bencode_depth = static_cast<size_t>(req_nonneg_u64(t, "max_bencode_depth", "torrent"));
    tr.max_bencode_nodes = static_cast<size_t>(req_nonneg_u64(t, "max_bencode_nodes", "torrent"));
    if (tr.max_bencode_depth == 0 || tr.max_bencode_depth > 1024) {
        throw std::runtime_error("torrent.max_bencode_depth must be in range 1..1024");
    }
    if (tr.max_bencode_nodes == 0) {
        throw std::runtime_error("torrent.max_bencode_nodes must be positive");
    }
    tr.top_level_keys = get_string_set(t, "top_level_keys", "torrent");
    for (const auto& s : get_string_vec(t, "tracker_schemes", "torrent")) tr.tracker_schemes.push_back(to_lower_ascii(s));
    for (const auto& s : get_string_vec(t, "web_seed_schemes", "torrent")) tr.web_seed_schemes.push_back(to_lower_ascii(s));
    for (const auto& s : get_string_vec(t, "risky_extensions", "torrent")) tr.risky_extensions.insert(to_lower_ascii(s));
    for (const auto& s : get_string_vec(t, "shortcut_extensions", "torrent")) tr.shortcut_extensions.insert(to_lower_ascii(s));
    for (const auto& s : get_string_vec(t, "metadata_script_markers", "torrent")) {
        tr.metadata_script_markers.push_back(to_lower_ascii(s));
    }
    for (const auto& item : req_field(t, "media_bait_name_patterns", "torrent").as_array()) {
        tr.media_bait_name_patterns.push_back(compile_regex_rule(item, true));
    }
    return tr;
}

} // namespace

bool MagicSignature::matches(const ByteVec& header) const {
    if (header.size() < min_length) return false;
    if (!range_in_bounds(offset, data.size(), header.size())) return false;

    if (mask.has_value()) {
        for (size_t i = 0; i < data.size(); ++i) {
            if ((header[offset + i] & (*mask)[i]) != data[i]) return false;
        }
    } else {
        for (size_t i = 0; i < data.size(); ++i) {
            if (header[offset + i] != data[i]) return false;
        }
    }

    if (secondary_data.has_value() && secondary_offset.has_value()) {
        size_t off = *secondary_offset;
        const auto& sd = *secondary_data;
        if (!range_in_bounds(off, sd.size(), header.size())) return false;
        for (size_t i = 0; i < sd.size(); ++i) {
            if (header[off + i] != sd[i]) return false;
        }
    }

    if (contains_data.has_value()) {
        size_t win = (contains_window > 0) ? std::min(contains_window, header.size()) : header.size();
        if (find_bytes(header.data(), win, contains_data->data(), contains_data->size()) == std::string::npos) {
            return false;
        }
    }
    return true;
}

Rules parse_rules_toml(std::string_view toml_text) {
    TomlValue root = TomlValue::parse(toml_text);
    check_allowed_keys(root, {"schema_version", "common", "pdf", "epub", "media", "limits", "torrent"}, "root");

    Rules r;
    r.schema_version = static_cast<int>(req_field(root, "schema_version", "root").as_int());
    if (r.schema_version != kSupportedSchemaVersion) {
        throw std::runtime_error("Unsupported rules schema_version=" + std::to_string(r.schema_version));
    }

    // [common]
    const auto& c = req_field(root, "common", "root");
    check_allowed_keys(c, {
        "bidi_chars", "executable_extensions", "non_exec_document_or_media_exts",
        "executable_types", "media_types", "tar_candidate_types", "expected_types",
        "polyglot_exec_signatures", "magic_signatures", "xml_html_prefixes", "macos_xattrs"
    }, "common");

    for (const auto& ch : get_string_vec(c, "bidi_chars", "common")) {
        uint32_t cp = utf8_first_codepoint(ch);
        if (cp != 0) r.common.bidi_codepoints.insert(cp);
    }
    r.common.executable_extensions = get_string_set(c, "executable_extensions", "common");
    r.common.non_exec_document_or_media_exts = get_string_set(c, "non_exec_document_or_media_exts", "common");
    r.common.executable_types = get_string_set(c, "executable_types", "common");
    r.common.media_types = get_string_set(c, "media_types", "common");
    r.common.tar_candidate_types = get_string_set(c, "tar_candidate_types", "common");
    r.common.xml_html_prefixes = get_string_vec(c, "xml_html_prefixes", "common");

    const auto& et = req_field(c, "expected_types", "common");
    for (const auto& [ext, arr] : et.as_table()) {
        std::set<std::string> vals;
        for (const auto& item : arr.as_array()) vals.insert(item.as_string());
        r.common.expected_types[ext] = std::move(vals);
    }

    for (const auto& item : req_field(c, "polyglot_exec_signatures", "common").as_array()) {
        check_allowed_keys(item, {"hex", "ascii", "label"}, "common.polyglot_exec_signatures");
        r.common.polyglot_exec_sigs.emplace_back(
            decode_sig_bytes(item),
            req_field(item, "label", "polyglot_exec_signatures").as_string());
    }

    for (const auto& item : req_field(c, "magic_signatures", "common").as_array()) {
        r.common.magic_signatures.push_back(parse_magic_signature(item));
    }

    const auto& mx = req_field(c, "macos_xattrs", "common");
    check_allowed_keys(mx, {"quarantine", "where_from"}, "common.macos_xattrs");
    r.common.macos_xattr_quarantine = req_field(mx, "quarantine", "common.macos_xattrs").as_string();
    r.common.macos_xattr_where_from = req_field(mx, "where_from", "common.macos_xattrs").as_string();

    // [pdf]
    const auto& p = req_field(root, "pdf", "root");
    check_allowed_keys(p, {
        "dangerous_names", "hex_obfuscated_dangerous_names", "openaction_dangerous_tokens",
        "js_flag_context_tokens", "stream_malicious_patterns", "uri_schemes"
    }, "pdf");

    r.pdf.dangerous_names = get_string_vec(p, "dangerous_names", "pdf");
    for (const auto& s : get_string_vec(p, "hex_obfuscated_dangerous_names", "pdf")) {
        r.pdf.hex_obfuscated_dangerous_names.insert(to_lower_ascii(s));
    }
    r.pdf.openaction_dangerous_tokens = get_string_vec(p, "openaction_dangerous_tokens", "pdf");
    r.pdf.js_flag_context_tokens = get_string_vec(p, "js_flag_context_tokens", "pdf");
    for (const auto& item : req_field(p, "stream_malicious_patterns", "pdf").as_array()) {
        r.pdf.stream_malicious_patterns.push_back(compile_regex_rule(item, false));
    }
    const auto& us = req_field(p, "uri_schemes", "pdf");
    check_allowed_keys(us, {"suspicious_active", "local_file", "external_web"}, "pdf.uri_schemes");
    r.pdf.uri_suspicious_active_schemes = get_string_vec(us, "suspicious_active", "pdf.uri_schemes");
    r.pdf.uri_local_file_schemes = get_string_vec(us, "local_file", "pdf.uri_schemes");
    r.pdf.uri_external_web_schemes = get_string_vec(us, "external_web", "pdf.uri_schemes");

    // [epub]
    const auto& e = req_field(root, "epub", "root");
    check_allowed_keys(e, {
        "markup_extensions", "std_xml_namespaces", "event_handler_names",
        "dangerous_html_patterns", "warn_html_patterns", "sanitize"
    }, "epub");

    r.epub.markup_extensions = get_string_set(e, "markup_extensions", "epub");
    r.epub.std_xml_namespaces = get_string_vec(e, "std_xml_namespaces", "epub");
    r.epub.event_handler_names = get_string_vec(e, "event_handler_names", "epub");
    for (const auto& item : req_field(e, "dangerous_html_patterns", "epub").as_array()) {
        r.epub.dangerous_html_patterns.push_back(compile_regex_rule(item, true));
    }
    for (const auto& item : req_field(e, "warn_html_patterns", "epub").as_array()) {
        r.epub.warn_html_patterns.push_back(compile_regex_rule(item, true));
    }
    const auto& es = req_field(e, "sanitize", "epub");
    check_allowed_keys(es, {"strip_paired_tags", "strip_void_tags"}, "epub.sanitize");
    r.epub.sanitize_strip_paired_tags = get_string_vec(es, "strip_paired_tags", "epub.sanitize");
    r.epub.sanitize_strip_void_tags = get_string_vec(es, "strip_void_tags", "epub.sanitize");

    // [media]
    const auto& m = req_field(root, "media", "root");
    check_allowed_keys(m, {
        "metadata_script_markers", "riff_inspected_chunks", "mkv_top_level_element_ids",
        "flac_inspected_block_types", "flac_text_block_types", "image_eof_markers"
    }, "media");

    for (const auto& s : get_string_vec(m, "metadata_script_markers", "media")) {
        r.media.metadata_script_markers.push_back(to_lower_ascii(s));
    }
    r.media.riff_inspected_chunks = get_string_set(m, "riff_inspected_chunks", "media");
    for (const auto& v : req_field(m, "mkv_top_level_element_ids", "media").as_array()) {
        r.media.mkv_top_level_element_ids.insert(static_cast<uint32_t>(v.as_int()));
    }
    for (const auto& v : req_field(m, "flac_inspected_block_types", "media").as_array()) {
        r.media.flac_inspected_block_types.insert(static_cast<int>(v.as_int()));
    }
    for (const auto& v : req_field(m, "flac_text_block_types", "media").as_array()) {
        r.media.flac_text_block_types.insert(static_cast<int>(v.as_int()));
    }
    for (const auto& [ext, spec] : req_field(m, "image_eof_markers", "media").as_table()) {
        check_allowed_keys(spec, {"ascii", "hex", "tail_offset"}, "media.image_eof_markers");
        ImageEofMarker mk;
        mk.marker = decode_sig_bytes(spec);
        mk.tail_offset = static_cast<size_t>(req_nonneg_u64(spec, "tail_offset", "image_eof_markers"));
        r.media.image_eof_markers[ext] = std::move(mk);
    }

    // [limits]
    const auto& lim = req_field(root, "limits", "root");
    check_allowed_keys(lim, {
        "zip_max_entry_size_bytes", "zip_max_total_uncomp_budget_bytes", "zip_max_depth",
        "zip_bomb_min_uncomp_bytes", "zip_bomb_min_ratio",
        "tar_max_entry_size_bytes", "tar_max_total_budget_bytes",
        "tar_bomb_min_uncomp_bytes", "tar_bomb_min_ratio"
    }, "limits");

    r.limits.zip_max_entry_size_bytes = req_nonneg_u64(lim, "zip_max_entry_size_bytes", "limits");
    r.limits.zip_max_total_uncomp_budget_bytes = req_nonneg_u64(lim, "zip_max_total_uncomp_budget_bytes", "limits");
    r.limits.zip_max_depth = static_cast<int>(req_nonneg_u64(lim, "zip_max_depth", "limits"));
    r.limits.zip_bomb_min_uncomp_bytes = req_nonneg_u64(lim, "zip_bomb_min_uncomp_bytes", "limits");
    r.limits.zip_bomb_min_ratio = req_field(lim, "zip_bomb_min_ratio", "limits").as_float();
    r.limits.tar_max_entry_size_bytes = req_nonneg_u64(lim, "tar_max_entry_size_bytes", "limits");
    r.limits.tar_max_total_budget_bytes = req_nonneg_u64(lim, "tar_max_total_budget_bytes", "limits");
    r.limits.tar_bomb_min_uncomp_bytes = req_nonneg_u64(lim, "tar_bomb_min_uncomp_bytes", "limits");
    r.limits.tar_bomb_min_ratio = req_field(lim, "tar_bomb_min_ratio", "limits").as_float();

    // [torrent] (added in v1.1.0; optional so v1.0.0 custom rule files keep loading —
    // when absent, fall back to the embedded defaults)
    if (const TomlValue* t = root.get("torrent")) {
        r.torrent = parse_torrent_rules(*t);
    } else {
        TomlValue embedded = TomlValue::parse(kEmbeddedRulesToml);
        const TomlValue* et_sec = embedded.get("torrent");
        if (!et_sec) throw std::runtime_error("Embedded rules are missing the [torrent] section");
        r.torrent = parse_torrent_rules(*et_sec);
    }

    return r;
}

Rules load_rules_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) throw std::runtime_error("Cannot open rules file: " + path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return parse_rules_toml(oss.str());
}

const Rules& get_rules() {
    static std::once_flag once;
    static Rules cached;
    std::call_once(once, []() {
        // Only allow explicit opt-in via WARDEN_RULES_PATH; never auto-load relative CWD files
        if (const char* env_p = std::getenv("WARDEN_RULES_PATH"); env_p && *env_p) {
            cached = load_rules_file(env_p);
            return;
        }
        cached = parse_rules_toml(kEmbeddedRulesToml);
    });
    return cached;
}

} // namespace warden
