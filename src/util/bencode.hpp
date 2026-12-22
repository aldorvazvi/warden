#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace warden {

// Bounded, strict Bencode (BEP 3) parser.
//
// Byte strings are kept as std::string_view slices into the caller-owned input buffer,
// so the buffer MUST outlive the parsed tree. Every node records its exact [begin, end)
// byte range so callers can hash raw sub-structures (e.g. the torrent `info` dictionary).

enum class BType { Int, Bytes, List, Dict };

struct BNode {
    BType type = BType::Int;
    int64_t integer = 0;
    std::string_view bytes;
    std::vector<BNode> items;                                 // List
    std::vector<std::pair<std::string_view, BNode>> entries;  // Dict (source order, duplicates kept)
    size_t begin = 0;
    size_t end = 0;

    bool is_int() const { return type == BType::Int; }
    bool is_bytes() const { return type == BType::Bytes; }
    bool is_list() const { return type == BType::List; }
    bool is_dict() const { return type == BType::Dict; }

    // First value for `key` in a dictionary (nullptr if absent or not a dict).
    const BNode* get(std::string_view key) const;
    // All values for `key` (duplicate keys are a parser-differential evasion vector).
    std::vector<const BNode*> get_all(std::string_view key) const;
};

enum class BencodeAnomalyKind {
    DuplicateKey,     // same key appears more than once in one dictionary
    UnsortedKeys,     // dictionary keys not in raw-byte lexicographic order
    NonCanonicalInt,  // leading zeros or "-0" in integer
    NonCanonicalLen,  // leading zeros in a byte-string length prefix
};

struct BencodeAnomaly {
    BencodeAnomalyKind kind;
    size_t offset = 0;
    std::string detail;
};

struct BencodeLimits {
    size_t max_depth = 128;
    size_t max_nodes = 1000000;
};

struct BencodeParseResult {
    bool ok = false;
    bool limit_hit = false;  // depth / node budget exceeded (fail-closed: caller must not report GREEN)
    std::string error;
    size_t error_offset = 0;
    BNode root;
    size_t consumed = 0;  // end offset of the root value (bytes after this are trailing data)
    size_t node_count = 0;
    std::vector<BencodeAnomaly> anomalies;
};

BencodeParseResult parse_bencode(const uint8_t* data, size_t len, const BencodeLimits& limits = {});

// Lightweight prefix validator used for magic detection on a truncated header:
// returns true if `data` starts with a syntactically valid Bencode dictionary prefix
// (truncation at the end of the buffer is tolerated). On success, `first_key` receives
// the first dictionary key (if the header was long enough to contain it).
bool bencode_dict_prefix_valid(const uint8_t* data, size_t len, std::string* first_key = nullptr);

} // namespace warden
