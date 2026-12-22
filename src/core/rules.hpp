#pragma once

#include "util/bytes.hpp"
#include "util/regex.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace warden {

inline constexpr int kSupportedSchemaVersion = 1;

struct MagicSignature {
    std::string file_type;
    size_t offset = 0;
    ByteVec data;
    size_t min_length = 0;
    std::optional<ByteVec> mask;
    std::optional<size_t> secondary_offset;
    std::optional<ByteVec> secondary_data;
    std::optional<ByteVec> contains_data;
    size_t contains_window = 0;

    bool matches(const ByteVec& header) const;
};

struct RegexRule {
    std::string pattern_str;
    Regex compiled;
    std::string code;
    std::string description;
    bool case_insensitive = true;
};

struct ImageEofMarker {
    ByteVec marker;
    size_t tail_offset = 0;
};

struct CommonRules {
    std::set<uint32_t> bidi_codepoints;
    std::set<std::string> executable_extensions;
    std::set<std::string> non_exec_document_or_media_exts;
    std::set<std::string> executable_types;
    std::set<std::string> media_types;
    std::set<std::string> tar_candidate_types;
    std::map<std::string, std::set<std::string>> expected_types;
    std::vector<std::pair<ByteVec, std::string>> polyglot_exec_sigs;
    std::vector<MagicSignature> magic_signatures;
    std::vector<std::string> xml_html_prefixes;
    std::string macos_xattr_quarantine;
    std::string macos_xattr_where_from;
};

struct PdfRules {
    std::vector<std::string> dangerous_names;
    std::set<std::string> hex_obfuscated_dangerous_names; // lowercase
    std::vector<std::string> openaction_dangerous_tokens;
    std::vector<std::string> js_flag_context_tokens;
    std::vector<RegexRule> stream_malicious_patterns;
    std::vector<std::string> uri_suspicious_active_schemes;
    std::vector<std::string> uri_local_file_schemes;
    std::vector<std::string> uri_external_web_schemes;
};

struct EpubRules {
    std::set<std::string> markup_extensions;
    std::vector<std::string> std_xml_namespaces;
    std::vector<std::string> event_handler_names;
    std::vector<RegexRule> dangerous_html_patterns;
    std::vector<RegexRule> warn_html_patterns;
    std::vector<std::string> sanitize_strip_paired_tags;
    std::vector<std::string> sanitize_strip_void_tags;
};

struct MediaRules {
    std::vector<std::string> metadata_script_markers; // lowercase
    std::set<std::string> riff_inspected_chunks;
    std::set<uint32_t> mkv_top_level_element_ids;
    std::set<int> flac_inspected_block_types;
    std::set<int> flac_text_block_types;
    std::map<std::string, ImageEofMarker> image_eof_markers;
};

struct LimitsRules {
    uint64_t zip_max_entry_size_bytes = 26214400;
    uint64_t zip_max_total_uncomp_budget_bytes = 104857600;
    int zip_max_depth = 3;
    uint64_t zip_bomb_min_uncomp_bytes = 524288000;
    double zip_bomb_min_ratio = 100.0;
    uint64_t tar_max_entry_size_bytes = 26214400;
    uint64_t tar_max_total_budget_bytes = 104857600;
    uint64_t tar_bomb_min_uncomp_bytes = 524288000;
    double tar_bomb_min_ratio = 100.0;
};

struct TorrentRules {
    uint64_t max_file_bytes = 67108864;
    size_t max_bencode_depth = 128;
    size_t max_bencode_nodes = 1000000;
    std::set<std::string> top_level_keys;
    std::vector<std::string> tracker_schemes;           // lowercase, e.g. "udp://"
    std::vector<std::string> web_seed_schemes;          // lowercase
    std::set<std::string> risky_extensions;             // treated like executables inside torrents
    std::set<std::string> shortcut_extensions;          // .url / .webloc style shortcuts
    std::vector<std::string> metadata_script_markers;   // lowercase
    std::vector<RegexRule> media_bait_name_patterns;    // torrent names that advertise media/documents
};

struct Rules {
    int schema_version = 1;
    CommonRules common;
    PdfRules pdf;
    EpubRules epub;
    MediaRules media;
    LimitsRules limits;
    TorrentRules torrent;
};

Rules parse_rules_toml(std::string_view toml_text);
Rules load_rules_file(const std::string& path);
const Rules& get_rules();

} // namespace warden
