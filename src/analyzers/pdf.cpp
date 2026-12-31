#include "analyzers/pdf.hpp"
#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"
#include "util/regex.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <deque>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace warden {

namespace {

constexpr uint64_t kMaxSinglePdfStreamBytes = 64ULL * 1024 * 1024;
constexpr uint64_t kMaxTotalPdfDecompressBytes = 128ULL * 1024 * 1024;
constexpr size_t kMaxPdfDirectObjects = 250000;
constexpr size_t kMaxObjStmPairs = 50000;
constexpr size_t kMaxPdfUris = 2048;

bool is_pdf_ws(char c) {
    return c == '\0' || std::isspace(static_cast<unsigned char>(c)) != 0;
}

bool is_pdf_delim_or_ws(char c) {
    return is_pdf_ws(c) ||
           c == '[' || c == ']' || c == '(' || c == ')' ||
           c == '<' || c == '>' || c == '/' || c == '{' || c == '}' || c == '%';
}

bool is_all_ascii_digits(std::string_view sv) {
    if (sv.empty()) return false;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

std::optional<int> parse_int_safe(std::string_view sv) {
    if (sv.empty() || sv.size() > 11) return std::nullopt;
    size_t start = (sv[0] == '-') ? 1 : 0;
    if (!is_all_ascii_digits(sv.substr(start))) return std::nullopt;
    try {
        size_t idx = 0;
        std::string s(sv);
        long long v = std::stoll(s, &idx);
        if (idx != s.size() || v < std::numeric_limits<int>::min() || v > std::numeric_limits<int>::max()) {
            return std::nullopt;
        }
        return static_cast<int>(v);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<size_t> parse_size_safe(std::string_view sv) {
    if (!is_all_ascii_digits(sv) || sv.size() > 20) return std::nullopt;
    try {
        size_t idx = 0;
        std::string s(sv);
        unsigned long long v = std::stoull(s, &idx);
        if (idx != s.size() || v > std::numeric_limits<size_t>::max()) return std::nullopt;
        return static_cast<size_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

// Compute sorted indices of unmatched '(' in sv[from..min(to, sv.size())) in a single O(N) pass.
std::vector<size_t> find_unmatched_open_parens(std::string_view sv, size_t from = 0,
                                               size_t to = std::string_view::npos) {
    std::vector<size_t> stack;
    const size_t n = std::min(sv.size(), to);
    size_t i = from;
    while (i < n) {
        char c = sv[i];
        if (stack.empty() && c == '%') {
            while (i < n && sv[i] != '\n' && sv[i] != '\r') ++i;
            continue;
        }
        if (!stack.empty() && c == '\\' && i + 1 < n) {
            i += 2;
            continue;
        }
        if (c == '(') {
            stack.push_back(i);
        } else if (c == ')' && !stack.empty()) {
            stack.pop_back();
        }
        ++i;
    }
    return stack;
}

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::string decode_hex_escapes_in_name(std::string_view token) {
    std::string out;
    out.reserve(token.size());
    for (size_t i = 0; i < token.size(); ++i) {
        if (token[i] == '#' && i + 2 < token.size()) {
            int hi = hex_val(token[i + 1]);
            int lo = hex_val(token[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(token[i]);
    }
    return out;
}

// Normalize a PDF header/dictionary in O(N):
// - Preserves balanced literal strings (...) verbatim (no #xx corruption inside URLs)
// - Strips %...EOL comments -> ' ' (defeats /Type%c\n/ObjStm, /OpenAction%c\n, /Filter%c\n)
// - Normalizes NUL (0x00, ISO 32000-1 Table 1 whitespace) -> ' '
// - Decodes #xx hex escapes inside PDF Name tokens (/Name)
std::string decode_pdf_names(std::string_view blob) {
    std::vector<size_t> unmatched;
    if (blob.find('(') != std::string_view::npos) {
        unmatched = find_unmatched_open_parens(blob, 0);
    }
    size_t um_idx = 0;
    std::string out;
    out.reserve(blob.size());
    const size_t n = blob.size();
    size_t i = 0;
    while (i < n) {
        char c = blob[i];
        if (c == '%') {
            while (i < n && blob[i] != '\n' && blob[i] != '\r') ++i;
            out.push_back(' ');
            continue;
        }
        if (c == '\0') {
            out.push_back(' ');
            ++i;
            continue;
        }
        if (c == '(') {
            while (um_idx < unmatched.size() && unmatched[um_idx] < i) ++um_idx;
            if (um_idx < unmatched.size() && unmatched[um_idx] == i) {
                out.push_back('(');
                ++i;
                continue;
            }
            size_t start = i;
            int depth = 1;
            ++i;
            while (i < n && depth > 0) {
                if (blob[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                if (blob[i] == '(') ++depth;
                else if (blob[i] == ')') --depth;
                ++i;
            }
            out.append(blob.substr(start, i - start));
            continue;
        }
        if (c == '/') {
            size_t start = i++;
            while (i < n && !is_pdf_delim_or_ws(blob[i])) ++i;
            out.append(decode_hex_escapes_in_name(blob.substr(start, i - start)));
            continue;
        }
        out.push_back(c);
        ++i;
    }
    return out;
}

// Replace balanced literal string contents (...) with "()" and strip %...EOL comments
// for safe keyword / Length / hex-obfuscation scanning (matches find_unmatched_open_parens comment rules).
std::string strip_pdf_literal_strings(std::string_view blob) {
    if (blob.find('(') == std::string_view::npos && blob.find('%') == std::string_view::npos) {
        return std::string(blob);
    }
    std::vector<size_t> unmatched;
    if (blob.find('(') != std::string_view::npos) {
        unmatched = find_unmatched_open_parens(blob, 0);
    }
    size_t um_idx = 0;
    std::string out;
    out.reserve(blob.size());
    const size_t n = blob.size();
    size_t i = 0;
    while (i < n) {
        if (blob[i] == '%') {
            while (i < n && blob[i] != '\n' && blob[i] != '\r') ++i;
            out.push_back(' ');
            continue;
        }
        if (blob[i] == '(') {
            while (um_idx < unmatched.size() && unmatched[um_idx] < i) ++um_idx;
            if (um_idx < unmatched.size() && unmatched[um_idx] == i) {
                out.push_back('(');
                ++i;
                continue;
            }
            int depth = 1;
            ++i;
            while (i < n && depth > 0) {
                if (blob[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                if (blob[i] == '(') ++depth;
                else if (blob[i] == ')') --depth;
                ++i;
            }
            out.append("()");
            continue;
        }
        out.push_back(blob[i++]);
    }
    return out;
}

std::vector<std::pair<std::string, std::string>> find_hex_obfuscated_dangerous_names(std::string_view header_blob) {
    static const Regex kObfRe(R"(/[^\x00\s\[\]\(\)<>/{}%]*#[0-9a-fA-F]{2}[^\x00\s\[\]\(\)<>/{}%]*)");
    const auto& dangerous_lower = get_rules().pdf.hex_obfuscated_dangerous_names;
    std::string stripped = strip_pdf_literal_strings(header_blob);
    std::vector<std::pair<std::string, std::string>> hits;
    for (const auto& m : kObfRe.find_all(stripped)) {
        std::string_view raw_tok = m.group(stripped, 0);
        std::string dec_tok = decode_hex_escapes_in_name(raw_tok);
        if (dangerous_lower.count(to_lower_ascii(dec_tok))) {
            hits.emplace_back(
                decode_latin1_to_utf8(reinterpret_cast<const uint8_t*>(raw_tok.data()), raw_tok.size()),
                decode_latin1_to_utf8(reinterpret_cast<const uint8_t*>(dec_tok.data()), dec_tok.size()));
        }
    }
    return hits;
}

std::string decode_pdf_string_bytes(const ByteVec& raw) {
    std::string u16 = decode_utf16_bom_to_utf8(raw);
    if (!u16.empty()) return u16;
    return decode_latin1_to_utf8(raw.data(), raw.size());
}

std::string decode_pdf_literal_string(std::string_view blob, size_t start_after_open_paren,
                                      size_t max_out_bytes = 4096) {
    size_t i = start_after_open_paren;
    size_t scan_lim = std::min(blob.size(), start_after_open_paren + max_out_bytes * 2);
    int depth = 1;
    ByteVec raw;
    raw.reserve(std::min<size_t>(256, max_out_bytes));
    while (i < scan_lim && depth > 0 && raw.size() < max_out_bytes) {
        unsigned char c = static_cast<unsigned char>(blob[i]);
        if (c == 0x5C && i + 1 < scan_lim) {
            unsigned char nxt = static_cast<unsigned char>(blob[i + 1]);
            if (nxt == 0x0D || nxt == 0x0A) {
                i += 2;
                if (nxt == 0x0D && i < scan_lim && static_cast<unsigned char>(blob[i]) == 0x0A) {
                    ++i;
                }
                continue;
            }
            if (nxt >= '0' && nxt <= '7') {
                uint32_t val = static_cast<uint32_t>(nxt - '0');
                i += 2;
                for (int d = 0; d < 2 && i < scan_lim; ++d) {
                    unsigned char oc = static_cast<unsigned char>(blob[i]);
                    if (oc < '0' || oc > '7') break;
                    val = (val << 3) | static_cast<uint32_t>(oc - '0');
                    ++i;
                }
                raw.push_back(static_cast<uint8_t>(val & 0xFFu));
                continue;
            }
            switch (nxt) {
                case 'n': raw.push_back('\n'); break;
                case 'r': raw.push_back('\r'); break;
                case 't': raw.push_back('\t'); break;
                case 'b': raw.push_back('\b'); break;
                case 'f': raw.push_back('\f'); break;
                case '(': raw.push_back('('); break;
                case ')': raw.push_back(')'); break;
                case '\\': raw.push_back('\\'); break;
                default: raw.push_back(nxt); break;
            }
            i += 2;
            continue;
        } else if (c == 0x28) {
            ++depth;
        } else if (c == 0x29) {
            --depth;
            if (depth == 0) break;
        }
        raw.push_back(c);
        ++i;
    }
    return decode_pdf_string_bytes(raw);
}

std::optional<std::string> decode_pdf_hex_string(std::string_view hex_inner, size_t max_out_bytes = 4096) {
    try {
        std::string clean;
        clean.reserve(std::min<size_t>(hex_inner.size() + 1, max_out_bytes * 2 + 2));
        for (char c : hex_inner) {
            if (!is_pdf_ws(c)) {
                clean.push_back(c);
                if (clean.size() >= max_out_bytes * 2) break;
            }
        }
        if (clean.empty()) return std::nullopt;
        if (clean.size() % 2 != 0) clean.push_back('0');
        ByteVec b = decode_hex(clean);
        return decode_pdf_string_bytes(b);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::string> extract_pdf_string_value(std::string_view obj_body) {
    size_t i = 0;
    while (i < obj_body.size() && is_pdf_ws(obj_body[i])) ++i;
    if (i >= obj_body.size()) return std::nullopt;
    if (obj_body[i] == '(') {
        return decode_pdf_literal_string(obj_body, i + 1);
    }
    if (obj_body[i] == '<' && (i + 1 >= obj_body.size() || obj_body[i + 1] != '<')) {
        size_t close = obj_body.find('>', i + 1);
        if (close != std::string_view::npos) {
            return decode_pdf_hex_string(obj_body.substr(i + 1, close - (i + 1)));
        }
    }
    return std::nullopt;
}

std::vector<std::string> extract_uri_strings(std::string_view blob, size_t remaining_cap) {
    static const Regex kUriParenRe(R"(/URI\s*\()");
    std::vector<std::string> uris;
    if (remaining_cap == 0) return uris;

    for (const auto& m : kUriParenRe.find_all(blob)) {
        if (uris.size() >= remaining_cap) return uris;
        uris.push_back(decode_pdf_literal_string(blob, m.end, 4096));
    }

    // Manual bounded scanner for /URI <hex...> (handles arbitrary whitespace padding inside <...>)
    size_t pos = 0;
    const size_t n = blob.size();
    while (uris.size() < remaining_cap && (pos = blob.find("/URI", pos)) != std::string_view::npos) {
        size_t p = pos + 4;
        if (p < n && !is_pdf_delim_or_ws(blob[p])) {
            pos = p;
            continue;
        }
        while (p < n && is_pdf_ws(blob[p])) ++p;
        if (p < n && blob[p] == '<' && (p + 1 >= n || blob[p + 1] != '<')) {
            size_t scan_start = p + 1;
            size_t scan_lim = std::min<size_t>(n, scan_start + 65536);
            size_t close = blob.find('>', scan_start);
            if (close != std::string_view::npos && close <= scan_lim) {
                if (auto s = decode_pdf_hex_string(blob.substr(scan_start, close - scan_start), 4096)) {
                    uris.push_back(std::move(*s));
                }
                pos = close + 1;
                continue;
            }
        }
        pos = p;
    }
    return uris;
}

std::optional<ByteVec> zlib_decompress_wbits(const uint8_t* src, size_t len, int wbits,
                                             uint64_t max_out, bool& limit_hit) {
    limit_hit = false;
    if (len == 0 || max_out == 0) return std::nullopt;
    z_stream zs{};
    if (inflateInit2(&zs, wbits) != Z_OK) return std::nullopt;

    ByteVec out;
    uint8_t chunk[32768];
    size_t in_pos = 0;
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        if (zs.avail_in == 0 && in_pos < len) {
            size_t feed = std::min<size_t>(len - in_pos, 1ULL << 30);
            zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src + in_pos));
            zs.avail_in = static_cast<uInt>(feed);
            in_pos += feed;
        }
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            return std::nullopt;
        }
        size_t got = sizeof(chunk) - zs.avail_out;
        if (got > max_out || out.size() > max_out - got) {
            inflateEnd(&zs);
            limit_hit = true;
            return std::nullopt;
        }
        out.insert(out.end(), chunk, chunk + got);
        if (rc == Z_OK && zs.avail_in == 0 && in_pos >= len && got == 0) {
            inflateEnd(&zs);
            return std::nullopt;
        }
    }
    inflateEnd(&zs);
    return out;
}

std::optional<ByteVec> decompress_flate(std::string_view raw_stream, std::optional<size_t> declared_len,
                                        uint64_t remaining_budget, bool& budget_hit) {
    budget_hit = false;
    uint64_t cap = std::min<uint64_t>(kMaxSinglePdfStreamBytes, remaining_budget);
    if (cap == 0) {
        budget_hit = true;
        return std::nullopt;
    }

    std::string_view s = raw_stream;
    if (s.size() >= 2 && s[0] == '\r' && s[1] == '\n') {
        s.remove_prefix(2);
    } else if (!s.empty() && (s[0] == '\n' || s[0] == '\r')) {
        s.remove_prefix(1);
    }

    std::vector<std::string_view> candidates;
    if (declared_len.has_value() && *declared_len > 0 && *declared_len <= s.size()) {
        candidates.push_back(s.substr(0, *declared_len));
    }
    std::string_view rstripped = s;
    while (!rstripped.empty() && (rstripped.back() == '\r' || rstripped.back() == '\n')) {
        rstripped.remove_suffix(1);
    }
    candidates.push_back(rstripped);
    candidates.push_back(s);

    static constexpr int kWbits[] = {15, -15, 47};
    for (auto cand : candidates) {
        for (int wb : kWbits) {
            bool lim = false;
            if (auto dec = zlib_decompress_wbits(
                    reinterpret_cast<const uint8_t*>(cand.data()), cand.size(), wb, cap, lim)) {
                return dec;
            }
            if (lim) {
                budget_hit = true;
                return std::nullopt;
            }
        }
    }
    return std::nullopt;
}

std::optional<ByteVec> decode_ascii_hex_stream(std::string_view raw_stream, uint64_t max_out) {
    ByteVec out;
    int hi = -1;
    for (char c : raw_stream) {
        if (c == '>') break;
        if (std::isspace(static_cast<unsigned char>(c))) continue;
        int v = hex_val(c);
        if (v < 0) return std::nullopt;
        if (hi < 0) {
            hi = v;
        } else {
            if (out.size() >= max_out) return std::nullopt;
            out.push_back(static_cast<uint8_t>((hi << 4) | v));
            hi = -1;
        }
    }
    if (hi >= 0 && out.size() < max_out) {
        out.push_back(static_cast<uint8_t>(hi << 4));
    }
    return out;
}

std::optional<ByteVec> decode_ascii85_stream(std::string_view raw_stream, uint64_t max_out) {
    ByteVec out;
    uint32_t tuple = 0;
    int count = 0;
    size_t i = 0;
    while (i < raw_stream.size()) {
        char c = raw_stream[i++];
        if (std::isspace(static_cast<unsigned char>(c))) continue;
        if (c == '~') {
            if (i < raw_stream.size() && raw_stream[i] == '>') break;
            return std::nullopt;
        }
        if (c == 'z') {
            if (count != 0) return std::nullopt;
            if (out.size() + 4 > max_out) return std::nullopt;
            out.insert(out.end(), 4, 0);
            continue;
        }
        if (c < '!' || c > 'u') return std::nullopt;
        uint64_t next = static_cast<uint64_t>(tuple) * 85ULL + static_cast<uint64_t>(c - '!');
        if (next > 0xFFFFFFFFULL) return std::nullopt;
        tuple = static_cast<uint32_t>(next);
        ++count;
        if (count == 5) {
            if (out.size() + 4 > max_out) return std::nullopt;
            out.push_back(static_cast<uint8_t>((tuple >> 24) & 0xFFu));
            out.push_back(static_cast<uint8_t>((tuple >> 16) & 0xFFu));
            out.push_back(static_cast<uint8_t>((tuple >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(tuple & 0xFFu));
            tuple = 0;
            count = 0;
        }
    }
    if (count == 1) return std::nullopt;
    if (count > 1) {
        for (int k = count; k < 5; ++k) {
            uint64_t next = static_cast<uint64_t>(tuple) * 85ULL + 84ULL;
            if (next > 0xFFFFFFFFULL) return std::nullopt;
            tuple = static_cast<uint32_t>(next);
        }
        int emit = count - 1;
        if (out.size() + static_cast<size_t>(emit) > max_out) return std::nullopt;
        for (int k = 0; k < emit; ++k) {
            out.push_back(static_cast<uint8_t>((tuple >> (24 - k * 8)) & 0xFFu));
        }
    }
    return out;
}

bool is_token_present(std::string_view blob, std::string_view token) {
    size_t pos = 0;
    while ((pos = blob.find(token, pos)) != std::string_view::npos) {
        size_t after = pos + token.size();
        if (after == blob.size() || is_pdf_delim_or_ws(blob[after])) {
            return true;
        }
        pos = after;
    }
    return false;
}

bool check_js_token(std::string_view header_dec) {
    static const Regex kIndRefAfterJsRe(R"(^[01]\s+\d+\s+R\b)");
    const auto& flag_tokens = get_rules().pdf.js_flag_context_tokens;
    size_t pos = 0;
    while ((pos = header_dec.find("/JS", pos)) != std::string_view::npos) {
        size_t end = pos + 3;
        if (end < header_dec.size() && !is_pdf_delim_or_ws(header_dec[end])) {
            pos = end;
            continue;
        }
        std::string_view after = header_dec.substr(end, std::min<size_t>(40, header_dec.size() - end));
        size_t ws = 0;
        while (ws < after.size() && is_pdf_ws(after[ws])) ++ws;
        after.remove_prefix(ws);

        bool is_bool_flag = false;
        if (!after.empty() && (after[0] == '0' || after[0] == '1') &&
            !kIndRefAfterJsRe.search(after)) {
            if (after.size() == 1 || is_pdf_ws(after[1]) ||
                after[1] == '/' || after[1] == ']' || after[1] == '>') {
                for (const auto& tok : flag_tokens) {
                    if (header_dec.find(tok) != std::string_view::npos) {
                        is_bool_flag = true;
                        break;
                    }
                }
            }
        }
        if (is_bool_flag) {
            pos = end;
            continue;
        }
        return true;
    }
    return false;
}

std::optional<size_t> resolve_int_key(std::string_view hdr_dec, std::string_view key,
                                      const std::map<int, int64_t>& int_objs) {
    std::string clean = strip_pdf_literal_strings(hdr_dec);
    const size_t n = clean.size();
    size_t pos = 0;
    while ((pos = clean.find(key, pos)) != std::string::npos) {
        size_t p = pos + key.size();
        if (p < n && !is_pdf_delim_or_ws(clean[p])) {
            pos = p;
            continue;
        }
        while (p < n && is_pdf_ws(clean[p])) ++p;
        size_t d1_s = p;
        while (p < n && std::isdigit(static_cast<unsigned char>(clean[p]))) ++p;
        if (p == d1_s || (p < n && !is_pdf_delim_or_ws(clean[p]))) {
            pos = p;
            continue;
        }
        std::string_view tok1(clean.data() + d1_s, p - d1_s);

        // Check if followed by "<gen> R" (indirect reference)
        size_t q = p;
        while (q < n && is_pdf_ws(clean[q])) ++q;
        size_t d2_s = q;
        while (q < n && std::isdigit(static_cast<unsigned char>(clean[q]))) ++q;
        if (q > d2_s && q < n && is_pdf_ws(clean[q])) {
            size_t rpos = q;
            while (rpos < n && is_pdf_ws(clean[rpos])) ++rpos;
            if (rpos < n && clean[rpos] == 'R' && (rpos + 1 == n || is_pdf_delim_or_ws(clean[rpos + 1]))) {
                auto ref = parse_int_safe(tok1);
                if (!ref) return std::nullopt;
                auto it = int_objs.find(*ref);
                if (it != int_objs.end() && it->second >= 0) return static_cast<size_t>(it->second);
                return std::nullopt;
            }
        }
        return parse_size_safe(tok1);
    }
    return std::nullopt;
}

std::optional<size_t> resolve_length(std::string_view hdr_dec, const std::map<int, int64_t>& int_objs) {
    static const Regex kIndLenRe(R"(/Length\s+(\d+)\s+\d+\s+R\b)");
    static const Regex kDirLenRe(R"(/Length\s+(\d+)\b)");
    std::string clean = strip_pdf_literal_strings(hdr_dec);
    RegexMatch m;
    if (kIndLenRe.search(clean, &m)) {
        auto ref = parse_int_safe(m.group(clean, 1));
        if (!ref) return std::nullopt;
        auto it = int_objs.find(*ref);
        if (it != int_objs.end() && it->second >= 0) return static_cast<size_t>(it->second);
        return std::nullopt;
    }
    if (kDirLenRe.search(clean, &m)) {
        return parse_size_safe(m.group(clean, 1));
    }
    return std::nullopt;
}

bool starts_with_any_ci(const std::string& s, const std::vector<std::string>& prefixes) {
    std::string low = to_lower_ascii(s);
    for (const auto& p : prefixes) {
        std::string plow = to_lower_ascii(p);
        if (low.size() >= plow.size() && low.compare(0, plow.size(), plow) == 0) return true;
    }
    return false;
}

// Find a PDF keyword outside of comments %...\n (and optionally balanced literal strings (...)) within [start, limit).
// Note: a keyword can NEVER be preceded by '/' (which makes it a PDF Name object, e.g. /endobj or /stream).
// Unterminated literal strings rewind instead of swallowing the rest of the file.
size_t find_pdf_keyword_outside_strings(std::string_view sv, std::string_view kw,
                                        size_t start = 0, size_t limit = std::string_view::npos,
                                        bool skip_strings = true) {
    size_t end_lim = std::min(sv.size(), limit);
    size_t i = start;
    if (!skip_strings) {
        std::string_view sub = sv.substr(0, end_lim);
        size_t line_floor = start;
        while (i < end_lim) {
            size_t cand = sub.find(kw, i);
            if (cand == std::string_view::npos) return std::string_view::npos;
            bool left_ok = (cand == 0) || (is_pdf_delim_or_ws(sv[cand - 1]) && sv[cand - 1] != '/');
            bool right_ok = (cand + kw.size() == end_lim) || is_pdf_delim_or_ws(sv[cand + kw.size()]);
            if (left_ok && right_ok) {
                bool in_comment = false;
                size_t b = cand;
                while (b > line_floor && sv[b - 1] != '\n' && sv[b - 1] != '\r') {
                    --b;
                    if (sv[b] == '%') {
                        in_comment = true;
                        break;
                    }
                }
                if (!in_comment) return cand;
                // Skip the rest of the commented line so no byte is rescanned (strict O(N))
                i = cand + kw.size();
                while (i < end_lim && sv[i] != '\n' && sv[i] != '\r') ++i;
                line_floor = i;
                continue;
            }
            i = cand + 1;
        }
        return std::string_view::npos;
    }
    while (i < end_lim) {
        char c = sv[i];
        if (c == '%') {
            // Skip PDF comment to end of line
            while (i < end_lim && sv[i] != '\n' && sv[i] != '\r') ++i;
            continue;
        }
        if (skip_strings && c == '(') {
            size_t open_p = i;
            int depth = 1;
            ++i;
            while (i < end_lim && depth > 0) {
                if (sv[i] == '\\' && i + 1 < end_lim) {
                    i += 2;
                    continue;
                }
                if (sv[i] == '(') ++depth;
                else if (sv[i] == ')') --depth;
                ++i;
            }
            if (depth > 0) {
                // Unterminated '(' — rewind so an unclosed paren cannot blind subsequent tokens
                i = open_p + 1;
            }
            continue;
        }
        if (i + kw.size() <= end_lim && sv.compare(i, kw.size(), kw) == 0) {
            bool left_ok = (i == 0) || (is_pdf_delim_or_ws(sv[i - 1]) && sv[i - 1] != '/');
            bool right_ok = (i + kw.size() == end_lim) || is_pdf_delim_or_ws(sv[i + kw.size()]);
            if (left_ok && right_ok) {
                return i;
            }
        }
        ++i;
    }
    return std::string_view::npos;
}

struct ParsedPdfObj {
    int onum = 0;
    size_t file_offset = 0;
    std::string_view header;
    std::optional<std::string_view> raw_stream;
    std::string_view full_body;
};

// Try to match a top-level "N G obj" header starting at pos (must be at a valid token boundary).
// Supports ISO 32000-1 whitespace (including NUL 0x00) and comments between tokens.
bool match_obj_header_at(std::string_view sv, size_t pos, int& onum_out, size_t& body_start_out) {
    if (pos > 0 && !(is_pdf_delim_or_ws(sv[pos - 1]) && sv[pos - 1] != '/')) return false;
    auto skip_ws_and_comments = [&](size_t& p) -> bool {
        size_t s = p;
        while (p < sv.size()) {
            if (is_pdf_ws(sv[p])) {
                ++p;
            } else if (sv[p] == '%') {
                while (p < sv.size() && sv[p] != '\n' && sv[p] != '\r') ++p;
            } else {
                break;
            }
        }
        return p > s;
    };
    size_t i = pos;
    if (i >= sv.size() || !std::isdigit(static_cast<unsigned char>(sv[i]))) return false;
    size_t n_start = i;
    while (i < sv.size() && std::isdigit(static_cast<unsigned char>(sv[i]))) ++i;
    size_t n_end = i;
    if (!skip_ws_and_comments(i)) return false;
    if (i >= sv.size() || !std::isdigit(static_cast<unsigned char>(sv[i]))) return false;
    while (i < sv.size() && std::isdigit(static_cast<unsigned char>(sv[i]))) ++i;
    if (!skip_ws_and_comments(i)) return false;
    if (i + 3 > sv.size() || sv.compare(i, 3, "obj") != 0) return false;
    size_t after = i + 3;
    if (after < sv.size() && !is_pdf_delim_or_ws(sv[after])) return false;

    auto onum = parse_int_safe(sv.substr(n_start, n_end - n_start));
    if (!onum.has_value()) return false;
    onum_out = *onum;
    body_start_out = after;
    return true;
}

// Guaranteed O(N) single-pass state-machine parser for PDF direct objects.
// - Lazily computes unmatched '(' positions on first unterminated string (strict O(N), never O(N^2))
// - Never breaks an object on %%EOF comments (ISO 32000-1 §7.2.3)
// - Validates stream endstream markers against following endobj/xref/trailer/next-obj (defeats "endstream (" dead-zones)
std::vector<ParsedPdfObj> parse_pdf_direct_objects(std::string_view sv, bool& truncated_out) {
    static const Regex kDirectLenRe(R"(/Length\s+(\d+)\b(?!\s+\d+\s+R\b))");
    std::vector<ParsedPdfObj> out;
    truncated_out = false;
    size_t i = 0;
    const size_t n = sv.size();
    const size_t last_endstream = sv.rfind("endstream");

    size_t unmatched_scope_end = 0;
    std::vector<size_t> unmatched_opens;
    size_t um_cursor = 0;

    auto skip_comment = [&](size_t& p) -> bool {
        if (sv[p] == '%') {
            while (p < n && sv[p] != '\n' && sv[p] != '\r') ++p;
            return true;
        }
        return false;
    };

    auto match_kw_at = [&](size_t p, std::string_view kw) -> bool {
        if (p + kw.size() > n || sv.compare(p, kw.size(), kw) != 0) return false;
        bool left_ok = (p == 0) || (is_pdf_delim_or_ws(sv[p - 1]) && sv[p - 1] != '/');
        bool right_ok = (p + kw.size() == n) || is_pdf_delim_or_ws(sv[p + kw.size()]);
        return left_ok && right_ok;
    };

    auto is_valid_post_endobj = [&](size_t q) -> bool {
        while (q < n) {
            if (is_pdf_ws(sv[q])) {
                ++q;
            } else if (sv[q] == '%') {
                if (q + 5 <= n && sv.compare(q, 5, "%%EOF") == 0) return true;
                while (q < n && sv[q] != '\n' && sv[q] != '\r') ++q;
            } else {
                break;
            }
        }
        if (q >= n) return true;
        if ((sv[q] == 'x' && match_kw_at(q, "xref")) ||
            (sv[q] == 't' && match_kw_at(q, "trailer"))) {
            return true;
        }
        if (std::isdigit(static_cast<unsigned char>(sv[q]))) {
            int dummy_o = 0;
            size_t dummy_b = 0;
            if (match_obj_header_at(sv, q, dummy_o, dummy_b)) return true;
        }
        return false;
    };

    // Bounded O(N) literal string skipper: never lets an unclosed '(' swallow a real object boundary
    // (endobj, >> next-obj, >> xref/trailer, or >> stream) even if a stray ')' exists later in the file!
    auto skip_balanced_string = [&](size_t& p, bool can_hit_stream) -> bool {
        if (sv[p] != '(') return false;
        if (p < unmatched_scope_end) {
            while (um_cursor < unmatched_opens.size() && unmatched_opens[um_cursor] < p) ++um_cursor;
            if (um_cursor < unmatched_opens.size() && unmatched_opens[um_cursor] == p) {
                ++p;
                return true;
            }
        }
        size_t open_p = p;
        int depth = 1;
        bool hit_boundary = false;
        size_t boundary_pos = n;
        ++p;
        while (p < n && depth > 0) {
            if (sv[p] == '\\' && p + 1 < n) {
                p += 2;
                continue;
            }
            if (sv[p] == '(') {
                ++depth;
                ++p;
                continue;
            }
            if (sv[p] == ')') {
                --depth;
                ++p;
                continue;
            }
            // Check real structural object boundaries so an unclosed '(' cannot cross into the next object/stream
            if (sv[p] == 'e' && match_kw_at(p, "endobj") && is_valid_post_endobj(p + 6)) {
                hit_boundary = true;
                boundary_pos = p;
                break;
            }
            // Line-leading "N G obj" boundary catches missing-endobj non-dict objects without breaking
            // mid-line benign strings like "/Author (nested 77 0 obj string)"
            if (sv[p] == '\n' || sv[p] == '\r') {
                size_t q = p + 1;
                while (q < n && (sv[q] == ' ' || sv[q] == '\t' || sv[q] == '\r' || sv[q] == '\n')) ++q;
                if (q < n && std::isdigit(static_cast<unsigned char>(sv[q]))) {
                    int dummy_o = 0;
                    size_t dummy_b = 0;
                    if (match_obj_header_at(sv, q, dummy_o, dummy_b)) {
                        hit_boundary = true;
                        boundary_pos = q;
                        break;
                    }
                }
                ++p;
                continue;
            }
            if (sv[p] == '>' && p + 1 < n && sv[p + 1] == '>') {
                size_t q = p + 2;
                while (q < n) {
                    if (is_pdf_ws(sv[q])) {
                        ++q;
                    } else if (sv[q] == '%') {
                        while (q < n && sv[q] != '\n' && sv[q] != '\r') ++q;
                    } else {
                        break;
                    }
                }
                if (q < n) {
                    bool is_struct_next = false;
                    if (sv[q] == 'e' && match_kw_at(q, "endobj") && is_valid_post_endobj(q + 6)) {
                        is_struct_next = true;
                    } else if ((sv[q] == 'x' && match_kw_at(q, "xref")) ||
                               (sv[q] == 't' && match_kw_at(q, "trailer"))) {
                        is_struct_next = true;
                    } else if (std::isdigit(static_cast<unsigned char>(sv[q]))) {
                        int dummy_o = 0;
                        size_t dummy_b = 0;
                        if (match_obj_header_at(sv, q, dummy_o, dummy_b)) is_struct_next = true;
                    } else if (can_hit_stream && sv[q] == 's' && match_kw_at(q, "stream") &&
                               q + 6 < n && (sv[q + 6] == '\n' || sv[q + 6] == '\r') &&
                               last_endstream != std::string_view::npos && q < last_endstream) {
                        is_struct_next = true;
                    }
                    if (is_struct_next) {
                        hit_boundary = true;
                        boundary_pos = q;
                        break;
                    }
                }
                p += 2;
                continue;
            }
            ++p;
        }
        if (depth > 0) {
            // Precompute all unmatched '(' in [open_p+1, scope_end) ONCE -> strict O(N) total across entire file
            size_t scope_end = hit_boundary ? boundary_pos : n;
            unmatched_opens = find_unmatched_open_parens(sv, open_p + 1, scope_end);
            unmatched_scope_end = scope_end;
            um_cursor = 0;
            p = open_p + 1;
        }
        return true;
    };

    // Check whether an 'endstream' candidate at es_pos is legitimately followed (after ws/comments)
    // by endobj / xref / trailer / next N G obj / EOF, and if so return the resume position.
    auto check_post_endstream = [&](size_t es_pos, size_t& endobj_out, size_t& resume_out) -> bool {
        size_t q = es_pos + 9;
        if (q < n && !is_pdf_delim_or_ws(sv[q])) return false;
        while (q < n) {
            if (is_pdf_ws(sv[q])) {
                ++q;
            } else if (sv[q] == '%') {
                while (q < n && sv[q] != '\n' && sv[q] != '\r') ++q;
            } else {
                break;
            }
        }
        if (q >= n) {
            endobj_out = n;
            resume_out = n;
            return true;
        }
        if (sv[q] == 'e' && match_kw_at(q, "endobj")) {
            endobj_out = q;
            resume_out = q + 6;
            return true;
        }
        if ((sv[q] == 'x' && match_kw_at(q, "xref")) || (sv[q] == 't' && match_kw_at(q, "trailer"))) {
            endobj_out = q;
            resume_out = q;
            return true;
        }
        if (std::isdigit(static_cast<unsigned char>(sv[q]))) {
            int dummy_o = 0;
            size_t dummy_b = 0;
            if (match_obj_header_at(sv, q, dummy_o, dummy_b)) {
                endobj_out = q;
                resume_out = q;
                return true;
            }
        }
        return false;
    };

    while (i < n && out.size() < kMaxPdfDirectObjects) {
        // At top level (outside obj...endobj), only skip comments — NEVER bare '('
        if (skip_comment(i)) continue;

        int onum = 0;
        size_t body_start = 0;
        if (std::isdigit(static_cast<unsigned char>(sv[i])) && match_obj_header_at(sv, i, onum, body_start)) {
            size_t obj_file_off = i;
            size_t p = body_start;
            std::optional<size_t> stream_kw_pos;
            std::optional<size_t> endstream_pos;
            size_t endobj_pos = n;
            size_t resume_pos = n;

            while (p < n) {
                if (sv[p] == '%') {
                    // Never break object on %%EOF — per ISO 32000-1 §7.2.3 it is just a comment inside objects
                    skip_comment(p);
                    continue;
                }
                if (sv[p] == '(') {
                    skip_balanced_string(p, !stream_kw_pos.has_value());
                    continue;
                }
                if (!stream_kw_pos.has_value() && sv[p] == 's' && match_kw_at(p, "stream")) {
                    stream_kw_pos = p;
                    size_t sdata_start = p + 6;
                    size_t payload_start = sdata_start;
                    if (payload_start + 1 < n && sv[payload_start] == '\r' && sv[payload_start + 1] == '\n') {
                        payload_start += 2;
                    } else if (payload_start < n && (sv[payload_start] == '\n' || sv[payload_start] == '\r')) {
                        payload_start += 1;
                    }

                    // Check direct /Length N on normalized header (comments stripped, names decoded, strings stripped)
                    size_t es = std::string_view::npos;
                    size_t post_endobj = n;
                    size_t post_resume = n;
                    if (p - body_start <= 1024ULL * 1024) {
                        std::string hdr_norm = strip_pdf_literal_strings(decode_pdf_names(sv.substr(body_start, p - body_start)));
                        RegexMatch lm;
                        if (kDirectLenRe.search(hdr_norm, &lm)) {
                            if (auto dlen = parse_size_safe(lm.group(hdr_norm, 1))) {
                                if (range_in_bounds(payload_start, *dlen, n)) {
                                    size_t after_len = payload_start + *dlen;
                                    size_t ws = after_len;
                                    while (ws < n && ws - after_len < 16 && is_pdf_ws(sv[ws])) ++ws;
                                    if (ws + 9 <= n && sv.compare(ws, 9, "endstream") == 0 &&
                                        check_post_endstream(ws, post_endobj, post_resume)) {
                                        es = ws;
                                    }
                                }
                            }
                        }
                    }

                    // Otherwise scan forward for an 'endstream' actually followed by endobj/xref/trailer/next-obj/EOF
                    if (es == std::string_view::npos) {
                        size_t first_any_es = std::string_view::npos;
                        size_t search_pos = sdata_start;
                        while (search_pos < n) {
                            size_t cand = sv.find("endstream", search_pos);
                            if (cand == std::string_view::npos) break;
                            if (first_any_es == std::string_view::npos) first_any_es = cand;
                            if (check_post_endstream(cand, post_endobj, post_resume)) {
                                es = cand;
                                break;
                            }
                            search_pos = cand + 9;
                        }
                        if (es == std::string_view::npos && first_any_es != std::string_view::npos) {
                            // Malformed stream without valid endobj after endstream: terminate at endstream
                            // directly so we NEVER invoke skip_balanced_string in a dead zone after endstream
                            es = first_any_es;
                            post_endobj = es + 9;
                            post_resume = es + 9;
                        }
                    }

                    if (es == std::string_view::npos) {
                        endobj_pos = n;
                        resume_pos = n;
                        break;
                    }
                    endstream_pos = es;
                    endobj_pos = post_endobj;
                    resume_pos = post_resume;
                    break;
                }
                if (sv[p] == 'e' && match_kw_at(p, "endobj")) {
                    endobj_pos = p;
                    resume_pos = p + 6;
                    break;
                }
                // Recovery for objects missing 'endobj': stop at next real top-level obj / xref / trailer
                if ((sv[p] == 'x' && match_kw_at(p, "xref")) ||
                    (sv[p] == 't' && match_kw_at(p, "trailer"))) {
                    endobj_pos = p;
                    resume_pos = p;
                    break;
                }
                if (std::isdigit(static_cast<unsigned char>(sv[p]))) {
                    int next_onum = 0;
                    size_t next_body = 0;
                    if (match_obj_header_at(sv, p, next_onum, next_body)) {
                        endobj_pos = p;
                        resume_pos = p;
                        break;
                    }
                }
                ++p;
            }

            ParsedPdfObj obj;
            obj.onum = onum;
            obj.file_offset = obj_file_off;
            obj.full_body = sv.substr(body_start, endobj_pos - body_start);
            if (stream_kw_pos.has_value() && *stream_kw_pos < endobj_pos) {
                obj.header = sv.substr(body_start, *stream_kw_pos - body_start);
                size_t sdata_start = *stream_kw_pos + 6;
                size_t sdata_end = (endstream_pos.has_value() && *endstream_pos >= sdata_start && *endstream_pos <= endobj_pos)
                                       ? *endstream_pos
                                       : endobj_pos;
                obj.raw_stream = sv.substr(sdata_start, sdata_end - sdata_start);
            } else {
                obj.header = obj.full_body;
            }
            out.push_back(obj);
            i = resume_pos;
            continue;
        }
        ++i;
    }
    if (i < n && out.size() >= kMaxPdfDirectObjects) {
        truncated_out = true;
    }
    return out;
}

struct FilterPipelineResult {
    bool ok = false;
    bool saw_flate = false;
    bool flate_failed = false;
    bool budget_hit = false;
    ByteVec data;
};

FilterPipelineResult decode_pdf_filter_pipeline(
    std::string_view raw_stream,
    const std::vector<std::string>& filters,
    std::optional<size_t> decl_len,
    uint64_t& total_decompressed) {
    FilterPipelineResult res;
    ByteVec current;
    bool have_buf = false;

    for (size_t fi = 0; fi < filters.size(); ++fi) {
        const std::string& fname = filters[fi];
        uint64_t rem_budget = (total_decompressed < kMaxTotalPdfDecompressBytes)
                                  ? (kMaxTotalPdfDecompressBytes - total_decompressed)
                                  : 0;
        if (rem_budget == 0) {
            res.budget_hit = true;
            return res;
        }
        std::string_view input_sv = have_buf ? bytes_to_sv(current) : raw_stream;
        std::optional<size_t> step_decl = (fi == 0) ? decl_len : std::nullopt;

        if (fname == "FlateDecode" || fname == "Fl") {
            res.saw_flate = true;
            bool lim = false;
            auto dec = decompress_flate(input_sv, step_decl, rem_budget, lim);
            if (lim) {
                res.budget_hit = true;
                return res;
            }
            if (!dec.has_value()) {
                res.flate_failed = true;
                return res;
            }
            total_decompressed = saturating_add_u64(total_decompressed, dec->size());
            current = std::move(*dec);
            have_buf = true;
        } else if (fname == "ASCIIHexDecode" || fname == "AHx") {
            auto dec = decode_ascii_hex_stream(input_sv, std::min<uint64_t>(rem_budget, 16ULL * 1024 * 1024));
            if (!dec.has_value()) return res;
            total_decompressed = saturating_add_u64(total_decompressed, dec->size());
            current = std::move(*dec);
            have_buf = true;
        } else if (fname == "ASCII85Decode" || fname == "A85") {
            auto dec = decode_ascii85_stream(input_sv, std::min<uint64_t>(rem_budget, 16ULL * 1024 * 1024));
            if (!dec.has_value()) return res;
            total_decompressed = saturating_add_u64(total_decompressed, dec->size());
            current = std::move(*dec);
            have_buf = true;
        } else {
            return res;
        }
    }

    res.ok = have_buf;
    res.data = std::move(current);
    return res;
}

// Extract ordered filter list from /Filter /Name, /Filter [ /Name1 /Name2 ... ], or indirect /Filter N G R
template <typename ObjResolver>
std::vector<std::string> extract_pdf_filters(std::string_view hdr_dec, const ObjResolver& resolve_obj) {
    static const Regex kFilterArrayRe(R"(/Filter\s*\[([^\]]*)\])");
    static const Regex kFilterSingleRe(R"(/Filter\s*/([A-Za-z0-9_]+))");
    static const Regex kFilterRefRe(R"(/Filter\s+(\d+)\s+\d+\s+R\b)");
    static const Regex kBracketRe(R"(\[([^\]]*)\])");
    static const Regex kNameTokRe(R"(/([A-Za-z0-9_]+))");
    std::vector<std::string> filters;
    RegexMatch m;
    if (kFilterArrayRe.search(hdr_dec, &m)) {
        std::string_view inside = m.group(hdr_dec, 1);
        for (const auto& nm : kNameTokRe.find_all(inside)) {
            filters.emplace_back(nm.group(inside, 1));
            if (filters.size() >= 8) break;
        }
    } else if (kFilterSingleRe.search(hdr_dec, &m)) {
        filters.emplace_back(m.group(hdr_dec, 1));
    } else if (kFilterRefRe.search(hdr_dec, &m)) {
        if (auto ref = parse_int_safe(m.group(hdr_dec, 1))) {
            std::string ref_dec = decode_pdf_names(resolve_obj(*ref));
            RegexMatch bm;
            if (kBracketRe.search(ref_dec, &bm)) {
                std::string_view inside = bm.group(ref_dec, 1);
                for (const auto& nm : kNameTokRe.find_all(inside)) {
                    filters.emplace_back(nm.group(inside, 1));
                    if (filters.size() >= 8) break;
                }
            } else if (kNameTokRe.search(ref_dec, &bm)) {
                filters.emplace_back(bm.group(ref_dec, 1));
            }
        }
    }
    return filters;
}

// Extract all PDF trailer << ... >> dictionaries in guaranteed O(N) (lazily tracks unmatched '(')
std::vector<std::string_view> extract_trailer_dicts(std::string_view sv) {
    std::vector<std::string_view> trailers;
    bool have_unmatched = false;
    std::vector<size_t> unmatched_opens;
    size_t um_cursor = 0;

    size_t pos = 0;
    while ((pos = find_pdf_keyword_outside_strings(sv, "trailer", pos, std::string_view::npos, false)) !=
           std::string_view::npos) {
        size_t i = pos + 7;
        while (i < sv.size() && (is_pdf_ws(sv[i]) || sv[i] == '%')) {
            if (sv[i] == '%') {
                while (i < sv.size() && sv[i] != '\n' && sv[i] != '\r') ++i;
            } else {
                ++i;
            }
        }
        if (i + 1 < sv.size() && sv[i] == '<' && sv[i + 1] == '<') {
            size_t start = i;
            int depth = 0;
            while (i < sv.size()) {
                if (sv[i] == '%') {
                    while (i < sv.size() && sv[i] != '\n' && sv[i] != '\r') ++i;
                    continue;
                }
                if (sv[i] == '(') {
                    if (have_unmatched) {
                        while (um_cursor < unmatched_opens.size() && unmatched_opens[um_cursor] < i) ++um_cursor;
                        if (um_cursor < unmatched_opens.size() && unmatched_opens[um_cursor] == i) {
                            ++i;
                            continue;
                        }
                    }
                    size_t open_p = i;
                    int pdepth = 1;
                    ++i;
                    while (i < sv.size() && pdepth > 0) {
                        if (sv[i] == '\\' && i + 1 < sv.size()) {
                            i += 2;
                            continue;
                        }
                        if (sv[i] == '(') ++pdepth;
                        else if (sv[i] == ')') --pdepth;
                        ++i;
                    }
                    if (pdepth > 0) {
                        if (!have_unmatched) {
                            unmatched_opens = find_unmatched_open_parens(sv, open_p);
                            have_unmatched = true;
                            um_cursor = 0;
                        }
                        i = open_p + 1;
                    }
                    continue;
                }
                if (i + 1 < sv.size() && sv[i] == '<' && sv[i + 1] == '<') {
                    ++depth;
                    i += 2;
                } else if (i + 1 < sv.size() && sv[i] == '>' && sv[i + 1] == '>') {
                    --depth;
                    i += 2;
                    if (depth <= 0) break;
                } else {
                    ++i;
                }
            }
            trailers.push_back(sv.substr(start, i - start));
            pos = i;
        } else {
            pos += 7;
        }
    }
    return trailers;
}

} // namespace

void analyze_pdf_view(std::string_view sv, FileReport& report, const std::string& context_prefix) {
    const auto& pdf_rules = get_rules().pdf;
    std::string pfx = context_prefix.empty() ? "" : (context_prefix + ": ");

    // 1. Header offset check
    size_t hdr_pos = sv.find("%PDF-");
    if (hdr_pos == std::string_view::npos) {
        report.add(Severity::DANGER, "PDF_MISSING_HEADER", pfx + "Missing %PDF- header");
        return;
    }
    if (hdr_pos > 0) {
        auto lead_exec = scan_embedded_exec_signatures(reinterpret_cast<const uint8_t*>(sv.data()), hdr_pos);
        if (!lead_exec.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : lead_exec) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "PDF_LEADING_EXEC",
                pfx + "Executable signature before %PDF- header (" + std::to_string(hdr_pos) + " bytes)",
                join_strings(labels, ", ", 5));
        } else {
            report.add(
                Severity::WARN,
                "PDF_LEADING_DATA",
                pfx + "Unexpected data (" + std::to_string(hdr_pos) + " bytes) before %PDF- header");
        }
    }

    // 2. %%EOF and incremental updates check (O(1) memory, zero-copy trailing check)
    size_t eof_count = 0;
    size_t first_eof = std::string_view::npos;
    size_t last_eof = std::string_view::npos;
    size_t epos = 0;
    while ((epos = sv.find("%%EOF", epos)) != std::string_view::npos) {
        if (eof_count == 0) first_eof = epos;
        last_eof = epos;
        ++eof_count;
        epos += 5;
    }

    if (eof_count == 0) {
        report.add(Severity::WARN, "PDF_MISSING_EOF", pfx + "No %%EOF marker found");
    } else {
        std::string_view trailing = sv.substr(last_eof + 5);
        std::string_view stripped_trailing = trim_ascii_sv(trailing);
        if (!stripped_trailing.empty()) {
            auto exec_hits = scan_embedded_exec_signatures(
                reinterpret_cast<const uint8_t*>(trailing.data()), trailing.size());
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "PDF_TRAILING_EXEC",
                    pfx + "Executable signature appended after last %%EOF (" +
                        format_with_commas(static_cast<int64_t>(trailing.size())) + " bytes)",
                    join_strings(labels, ", ", 5));
            } else {
                report.add(
                    Severity::WARN,
                    "PDF_TRAILING_DATA",
                    pfx + "Non-whitespace data (" +
                        format_with_commas(static_cast<int64_t>(stripped_trailing.size())) +
                        " bytes) appended after last %%EOF");
            }
        }

        // Also scan content after the FIRST %%EOF (catches fake trailing %%EOF hiding appended execs)
        if (eof_count > 1) {
            size_t inc_count = eof_count - 1;
            std::string_view inc_slice = sv.substr(first_eof + 5);
            auto inc_exec_hits = scan_embedded_exec_signatures(
                reinterpret_cast<const uint8_t*>(inc_slice.data()), inc_slice.size());
            if (!inc_exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : inc_exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "PDF_TRAILING_EXEC",
                    pfx + "Executable signature hidden between/after %%EOF markers",
                    join_strings(labels, ", ", 5));
            }

            if (inc_count == 1 && inc_slice.find("%BeginExifToolUpdate") != std::string_view::npos) {
                report.add(
                    Severity::INFO,
                    "PDF_INCREMENTAL_METADATA",
                    pfx + "1 incremental update detected (ExifTool metadata update)");
            } else {
                report.add(
                    Severity::INFO,
                    "PDF_INCREMENTAL_UPDATES",
                    pfx + std::to_string(inc_count) + " incremental update(s) detected (" +
                        std::to_string(eof_count) + " %%EOF markers)");
            }
        }
    }

    // 3. Parse all direct objects (preserving all versions across incremental updates)
    bool direct_objs_truncated = false;
    auto parsed_objs = parse_pdf_direct_objects(sv, direct_objs_truncated);
    if (direct_objs_truncated) {
        report.add(
            Severity::WARN,
            "PDF_OBJECT_LIMIT_REACHED",
            pfx + "PDF exceeded direct object scan limit (" + std::to_string(kMaxPdfDirectObjects) +
                " objects); remaining file could not be fully parsed");
    }

    // Track (file_offset, header_view) so direct vs /ObjStm precedence follows real file order
    std::map<int, std::pair<size_t, std::string_view>> latest_obj_by_order;
    std::map<int, int64_t> int_objs;
    struct StreamInfo {
        int onum;
        size_t file_offset;
        std::string_view hdr;
        std::string_view raw_stream;
    };
    std::vector<StreamInfo> streams_info;

    for (const auto& obj : parsed_objs) {
        auto it = latest_obj_by_order.find(obj.onum);
        if (it == latest_obj_by_order.end() || obj.file_offset >= it->second.first) {
            latest_obj_by_order[obj.onum] = {obj.file_offset, obj.header};
        }
        if (obj.raw_stream.has_value()) {
            streams_info.push_back(StreamInfo{obj.onum, obj.file_offset, obj.header, *obj.raw_stream});
        } else {
            std::string_view stripped = trim_ascii_sv(obj.full_body);
            if (is_all_ascii_digits(stripped) && stripped.size() <= 18) {
                try {
                    int_objs[obj.onum] = std::stoll(std::string(stripped));
                } catch (...) {
                }
            }
        }
    }

    // 4. Unpack all /ObjStm compressed object streams (zero-copy views, O(dec_size) RAM/CPU)
    static const Regex kObjStmRe(R"(/Type\s*/ObjStm\b)");
    static const Regex kCorruptHexRe(R"(/[^\x00\s\[\]\(\)<>/{}%]*#[0-9A-Fa-f]{2})");

    uint64_t total_decompressed = 0;
    bool decompress_budget_hit = false;

    // Deque keeps decompressed /ObjStm buffers alive at stable addresses so string_views never dangle
    std::deque<ByteVec> objstm_buffers;
    std::vector<std::pair<int, std::string_view>> objstm_all_views;
    int objstm_count = 0;
    int objstm_failed = 0;
    std::vector<int> corrupted_objstm_objs;

    auto resolve_latest_obj = [&](int num) -> std::string_view {
        auto it = latest_obj_by_order.find(num);
        return (it == latest_obj_by_order.end()) ? std::string_view{} : it->second.second;
    };

    for (const auto& sinfo : streams_info) {
        std::string hdr_dec = decode_pdf_names(sinfo.hdr);
        if (!kObjStmRe.search(hdr_dec)) continue;
        ++objstm_count;
        auto decl_len = resolve_length(hdr_dec, int_objs);
        auto filters = extract_pdf_filters(hdr_dec, resolve_latest_obj);
        std::optional<ByteVec> dec;
        if (filters.empty() && !is_token_present(hdr_dec, "/Filter")) {
            // ISO 32000-1 §7.5.7 allows uncompressed /ObjStm without /Filter
            std::string_view s = sinfo.raw_stream;
            if (s.size() >= 2 && s[0] == '\r' && s[1] == '\n') s.remove_prefix(2);
            else if (!s.empty() && (s[0] == '\n' || s[0] == '\r')) s.remove_prefix(1);
            if (decl_len.has_value() && *decl_len <= s.size()) s = s.substr(0, *decl_len);
            if (s.size() > kMaxSinglePdfStreamBytes) {
                decompress_budget_hit = true;
                break;
            }
            dec = ByteVec(reinterpret_cast<const uint8_t*>(s.data()),
                          reinterpret_cast<const uint8_t*>(s.data()) + s.size());
        } else {
            if (filters.empty()) filters.push_back("FlateDecode");
            auto pipe_res = decode_pdf_filter_pipeline(sinfo.raw_stream, filters, decl_len, total_decompressed);
            if (pipe_res.budget_hit) {
                decompress_budget_hit = true;
                break;
            }
            if (!pipe_res.ok) {
                ++objstm_failed;
                continue;
            }
            dec = std::move(pipe_res.data);
        }

        auto first_opt = resolve_int_key(hdr_dec, "/First", int_objs);
        auto n_opt = resolve_int_key(hdr_dec, "/N", int_objs);
        if (!first_opt || !n_opt || *first_opt > dec->size()) {
            ++objstm_failed;
            continue;
        }
        size_t first = *first_opt;
        size_t max_pairs = std::min<size_t>(*n_opt, kMaxObjStmPairs);

        // Zero-copy integer pair parsing directly from dec[0..first) (prevents vector<string> OOM)
        std::string_view idx_sv(reinterpret_cast<const char*>(dec->data()), first);
        auto next_tok = [&](size_t& pos) -> std::string_view {
            while (pos < idx_sv.size() && is_pdf_ws(idx_sv[pos])) ++pos;
            size_t st = pos;
            while (pos < idx_sv.size() && !is_pdf_ws(idx_sv[pos])) ++pos;
            return idx_sv.substr(st, pos - st);
        };

        std::vector<std::pair<int, size_t>> pairs;
        pairs.reserve(std::min<size_t>(max_pairs, 4096));
        size_t tpos = 0;
        bool bad_index = false;
        while (pairs.size() < max_pairs) {
            std::string_view t1 = next_tok(tpos);
            if (t1.empty()) break;
            std::string_view t2 = next_tok(tpos);
            if (t2.empty()) {
                bad_index = true;
                break;
            }
            auto num_o = parse_int_safe(t1);
            auto off_o = parse_size_safe(t2);
            if (!num_o || !off_o) {
                bad_index = true;
                break;
            }
            pairs.emplace_back(*num_o, *off_o);
        }
        if (bad_index && pairs.empty()) {
            ++objstm_failed;
            continue;
        }

        // Move buffer into stable deque and slice non-overlapping unique spans using sorted offsets
        // (eliminates overlapping-offset OOM bombs while scanning every unique object slice once)
        objstm_buffers.push_back(std::move(*dec));
        const ByteVec& buf = objstm_buffers.back();
        const size_t body_len = buf.size() - first;

        std::vector<size_t> sorted_offs;
        sorted_offs.reserve(pairs.size() + 1);
        for (const auto& [_, off] : pairs) {
            if (off <= body_len) sorted_offs.push_back(off);
        }
        sorted_offs.push_back(body_len);
        std::sort(sorted_offs.begin(), sorted_offs.end());
        sorted_offs.erase(std::unique(sorted_offs.begin(), sorted_offs.end()), sorted_offs.end());

        std::set<std::pair<size_t, size_t>> seen_spans;
        for (const auto& [inner_num, rel_off] : pairs) {
            if (rel_off > body_len) continue;
            auto next_it = std::upper_bound(sorted_offs.begin(), sorted_offs.end(), rel_off);
            size_t next_rel = (next_it != sorted_offs.end()) ? *next_it : body_len;
            size_t start = first + rel_off;
            size_t end = first + next_rel;
            if (end < start || end > buf.size()) continue;
            std::string_view slice(reinterpret_cast<const char*>(buf.data() + start), end - start);

            auto oit = latest_obj_by_order.find(inner_num);
            if (oit == latest_obj_by_order.end() || sinfo.file_offset >= oit->second.first) {
                latest_obj_by_order[inner_num] = {sinfo.file_offset, slice};
                std::string_view stripped_inner = trim_ascii_sv(slice);
                if (is_all_ascii_digits(stripped_inner) && stripped_inner.size() <= 18) {
                    try {
                        int_objs[inner_num] = std::stoll(std::string(stripped_inner));
                    } catch (...) {
                    }
                }
            }
            if (seen_spans.insert({start, end}).second) {
                if (kCorruptHexRe.find_all(slice).size() >= 5) {
                    corrupted_objstm_objs.push_back(inner_num);
                }
                objstm_all_views.emplace_back(inner_num, slice);
            }
        }
    }

    if (objstm_failed > 0) {
        report.add(
            Severity::WARN,
            "PDF_OBJSTM_DECOMPRESS_FAIL",
            pfx + "Failed to decompress/parse " + std::to_string(objstm_failed) + " of " +
                std::to_string(objstm_count) + " /ObjStm object streams");
    } else if (objstm_count > 0) {
        report.add(
            Severity::INFO,
            "PDF_OBJSTM_INSPECTED",
            pfx + "Unpacked and scanned " + std::to_string(objstm_count) + " /ObjStm stream(s) (" +
                std::to_string(objstm_all_views.size()) + " hidden objects)");
    }

    if (!corrupted_objstm_objs.empty()) {
        std::vector<std::string> nums;
        for (int num : corrupted_objstm_objs) nums.push_back(std::to_string(num));
        report.add(
            Severity::WARN,
            "PDF_CORRUPTED_OBJSTM_OBJECT",
            pfx + "Corrupted/malformed object structure inside /ObjStm (obj " + join_strings(nums, ", ", 5) + ")");
    }

    auto get_obj_header = resolve_latest_obj;

    // 5. Inspect EVERY object header (all direct versions + all unique unpacked /ObjStm objects + trailer dicts)
    std::vector<std::pair<int, std::string_view>> all_headers;
    all_headers.reserve(parsed_objs.size() + objstm_all_views.size() + 4);
    for (const auto& obj : parsed_objs) {
        all_headers.emplace_back(obj.onum, obj.header);
    }
    for (const auto& [onum, body] : objstm_all_views) {
        all_headers.emplace_back(onum, body);
    }
    for (std::string_view tr_dict : extract_trailer_dicts(sv)) {
        all_headers.emplace_back(-1, tr_dict);
    }

    static const Regex kOpenActionRefRe(R"(/OpenAction\s+(\d+)\s+\d+\s+R\b)");
    static const Regex kOpenActionInlineRe(R"(/OpenAction\s*<<)");
    static const Regex kAcroFormRefRe(R"(/AcroForm\s+(\d+)\s+\d+\s+R\b)");
    static const Regex kGoToRe(R"(/S\s*/GoTo\b)");
    static const Regex kEmptyFieldsRe(R"(/Fields\s*\[\s*\])");

    std::map<std::string, int> dangerous_counts;
    std::vector<std::tuple<int, std::string, std::string>> obfuscated_hits;
    std::vector<std::string> openaction_refs;
    std::vector<int> aa_objs;
    std::set<int> acroform_refs;
    bool encrypt_found = false;
    std::set<std::string> all_uris;

    for (const auto& [onum, hdr] : all_headers) {
        for (const auto& [raw_tok, dec_tok] : find_hex_obfuscated_dangerous_names(hdr)) {
            obfuscated_hits.emplace_back(onum, raw_tok, dec_tok);
        }

        std::string hdr_dec = decode_pdf_names(hdr);

        for (const auto& kw : pdf_rules.dangerous_names) {
            if (is_token_present(hdr_dec, kw)) {
                dangerous_counts[kw]++;
            }
        }

        if (check_js_token(hdr_dec)) {
            dangerous_counts["/JS"]++;
        }

        if (is_token_present(hdr_dec, "/Encrypt")) {
            encrypt_found = true;
        }

        // /OpenAction inspection (strip literal strings first so /Title (/OpenAction ...) and (>>) cannot spoof)
        std::string hdr_no_str = strip_pdf_literal_strings(hdr_dec);
        RegexMatch oa_m;
        if (kOpenActionRefRe.search(hdr_no_str, &oa_m)) {
            if (auto ref = parse_int_safe(oa_m.group(hdr_no_str, 1))) {
                openaction_refs.push_back(decode_pdf_names(get_obj_header(*ref)));
            }
        } else if (kOpenActionInlineRe.search(hdr_no_str, &oa_m)) {
            size_t p = oa_m.start;
            // Slice up to balanced << ... >> on literal-string-stripped dict (bounded at 4096 bytes)
            size_t end_slice = std::min<size_t>(hdr_no_str.size(), p + 4096);
            size_t scan = oa_m.end - 2;
            int d = 0;
            while (scan + 1 < end_slice) {
                if (hdr_no_str[scan] == '<' && hdr_no_str[scan + 1] == '<') {
                    ++d;
                    scan += 2;
                } else if (hdr_no_str[scan] == '>' && hdr_no_str[scan + 1] == '>') {
                    --d;
                    scan += 2;
                    if (d <= 0) {
                        end_slice = scan;
                        break;
                    }
                } else {
                    ++scan;
                }
            }
            openaction_refs.push_back(hdr_no_str.substr(p, end_slice - p));
        }

        if (is_token_present(hdr_dec, "/AA")) {
            aa_objs.push_back(onum);
        }

        RegexMatch af_m;
        if (kAcroFormRefRe.search(hdr_no_str, &af_m)) {
            if (auto ref = parse_int_safe(af_m.group(hdr_no_str, 1))) {
                acroform_refs.insert(*ref);
            }
        } else if (is_token_present(hdr_no_str, "/AcroForm")) {
            acroform_refs.insert(onum);
        }

        if (all_uris.size() < kMaxPdfUris) {
            for (auto& u : extract_uri_strings(hdr_dec, kMaxPdfUris - all_uris.size())) {
                all_uris.insert(std::move(u));
            }
        }
        static const Regex kUriRefRe(R"(/URI\s+(\d+)\s+\d+\s+R\b)");
        if (all_uris.size() < kMaxPdfUris) {
            for (const auto& um : kUriRefRe.find_all(hdr_dec)) {
                if (all_uris.size() >= kMaxPdfUris) break;
                if (auto ref = parse_int_safe(um.group(hdr_dec, 1))) {
                    if (auto resolved = extract_pdf_string_value(get_obj_header(*ref))) {
                        all_uris.insert(std::move(*resolved));
                    }
                }
            }
        }
    }

    if (!obfuscated_hits.empty()) {
        std::vector<std::string> samples;
        for (size_t i = 0; i < std::min<size_t>(5, obfuscated_hits.size()); ++i) {
            const auto& [o, r, d] = obfuscated_hits[i];
            std::string where = (o >= 0) ? ("obj " + std::to_string(o)) : "trailer";
            samples.push_back(where + ": " + r + "->" + d);
        }
        report.add(
            Severity::DANGER,
            "PDF_HEX_OBFUSCATED_KEYWORD",
            pfx + "Hex-obfuscated dangerous PDF keyword(s) detected (" + std::to_string(obfuscated_hits.size()) + ")",
            join_strings(samples, ", "));
    }

    for (const auto& [kw_str, cnt] : dangerous_counts) {
        std::string stripped = kw_str;
        while (!stripped.empty() && stripped.front() == '/') stripped.erase(stripped.begin());
        report.add(
            Severity::DANGER,
            "PDF_" + to_upper_ascii(stripped),
            pfx + "Dangerous PDF feature " + kw_str + " found (" + std::to_string(cnt) + " occurrence(s))");
    }

    if (encrypt_found) {
        report.add(
            Severity::WARN,
            "PDF_ENCRYPTED",
            pfx + "PDF uses /Encrypt dictionary (encrypted content may hide payloads from static scan)");
    }

    for (const auto& oa_target : openaction_refs) {
        bool has_danger_tok = false;
        for (const auto& tok : pdf_rules.openaction_dangerous_tokens) {
            if (is_token_present(oa_target, tok)) {
                has_danger_tok = true;
                break;
            }
        }
        if (kGoToRe.search(oa_target) && !has_danger_tok) {
            report.add(
                Severity::INFO,
                "PDF_OPENACTION_GOTO",
                pfx + "Benign /OpenAction detected (internal /GoTo page navigation only)");
        } else {
            std::string trimmed = trim_ascii(oa_target);
            if (trimmed.size() > 200) trimmed.resize(200);
            report.add(
                Severity::DANGER,
                "PDF_OPENACTION_ACTIVE",
                pfx + "Non-GoTo /OpenAction triggers automatic action on document open",
                decode_latin1_to_utf8(reinterpret_cast<const uint8_t*>(trimmed.data()), trimmed.size()));
        }
    }

    if (!aa_objs.empty()) {
        report.add(
            Severity::DANGER,
            "PDF_ADDITIONAL_ACTIONS",
            pfx + "/AA (Additional Actions) automatic trigger found in " + std::to_string(aa_objs.size()) + " object(s)");
    }

    for (int af_id : acroform_refs) {
        std::string af_body = decode_pdf_names(get_obj_header(af_id));
        if (kEmptyFieldsRe.search(af_body) && !is_token_present(af_body, "/XFA")) {
            report.add(
                Severity::INFO,
                "PDF_ACROFORM_EMPTY",
                pfx + "Empty /AcroForm dictionary (/Fields[]) in obj " + std::to_string(af_id));
        } else {
            report.add(
                Severity::WARN,
                "PDF_ACROFORM_ACTIVE",
                pfx + "Populated /AcroForm found in obj " + std::to_string(af_id));
        }
    }

    // 6. Inspect streams (FlateDecode, ASCIIHexDecode, and uncompressed non-image streams)
    static const Regex kImageRe(R"(/Subtype\s*/Image\b)");
    int flate_ok = 0;
    int flate_fail = 0;
    std::vector<std::string> stream_exec_hits;
    std::vector<std::string> stream_script_hits;

    auto scan_stream_payload = [&](int onum, const uint8_t* ptr, size_t len) {
        for (const auto& [_, lbl] : scan_embedded_exec_signatures(ptr, len)) {
            stream_exec_hits.push_back("obj " + std::to_string(onum) + " (" + lbl + ")");
        }
        for (const auto& rule : pdf_rules.stream_malicious_patterns) {
            if (rule.compiled.search(ptr, len)) {
                stream_script_hits.push_back("obj " + std::to_string(onum) + " (" + rule.description + ")");
            }
        }
    };

    for (const auto& sinfo : streams_info) {
        std::string hdr_dec = decode_pdf_names(sinfo.hdr);
        bool is_real_image = kImageRe.search(hdr_dec) &&
                             is_token_present(hdr_dec, "/Width") &&
                             is_token_present(hdr_dec, "/Height") &&
                             (is_token_present(hdr_dec, "/BitsPerComponent") || is_token_present(hdr_dec, "/ColorSpace")) &&
                             !is_token_present(hdr_dec, "/EmbeddedFile") &&
                             !is_token_present(hdr_dec, "/JavaScript") &&
                             !check_js_token(hdr_dec);
        bool is_objstm = kObjStmRe.search(hdr_dec);
        if (is_objstm) continue;

        auto filters = extract_pdf_filters(hdr_dec, get_obj_header);
        if (filters.empty()) {
            if (!is_token_present(hdr_dec, "/Filter")) {
                if (!is_real_image && !sinfo.raw_stream.empty()) {
                    size_t scan_len = std::min<size_t>(sinfo.raw_stream.size(), 16ULL * 1024 * 1024);
                    scan_stream_payload(sinfo.onum, reinterpret_cast<const uint8_t*>(sinfo.raw_stream.data()), scan_len);
                }
            } else if (!is_real_image) {
                ++flate_fail;
            }
            continue;
        }

        // Skip pixel decompression for genuine image XObjects BEFORE burning global decompression budget
        if (is_real_image) continue;

        // Skip DCT/CCITT image compression chains
        bool has_image_codec = false;
        for (const auto& f : filters) {
            if (f == "DCTDecode" || f == "CCITTFaxDecode") {
                has_image_codec = true;
                break;
            }
        }
        if (has_image_codec) continue;

        if (decompress_budget_hit) continue;
        auto decl_len = resolve_length(hdr_dec, int_objs);
        auto pipe_res = decode_pdf_filter_pipeline(sinfo.raw_stream, filters, decl_len, total_decompressed);
        if (pipe_res.budget_hit) {
            decompress_budget_hit = true;
        } else if (!pipe_res.ok) {
            ++flate_fail;
        } else {
            if (pipe_res.saw_flate) ++flate_ok;
            scan_stream_payload(sinfo.onum, pipe_res.data.data(), pipe_res.data.size());
        }
    }

    if (decompress_budget_hit) {
        report.add(
            Severity::WARN,
            "PDF_DECOMPRESS_BUDGET_REACHED",
            pfx + "Stopped PDF stream decompression after reaching 128 MB safety budget");
    }
    if (flate_fail > 0) {
        report.add(
            Severity::WARN,
            "PDF_STREAM_DECOMPRESS_FAIL",
            pfx + "Could not decompress/decode " + std::to_string(flate_fail) + " stream(s)");
    }
    if (!stream_exec_hits.empty()) {
        report.add(
            Severity::DANGER,
            "PDF_EMBEDDED_EXEC_IN_STREAM",
            pfx + "Executable/script signature found inside PDF stream(s)",
            join_strings(stream_exec_hits, ", ", 5));
    }
    if (!stream_script_hits.empty()) {
        report.add(
            Severity::DANGER,
            "PDF_SUSPICIOUS_SCRIPT_IN_STREAM",
            pfx + "Suspicious script/command pattern found inside PDF stream(s)",
            join_strings(stream_script_hits, ", ", 5));
    }

    // 7. Audit /URI links
    std::vector<std::string> js_uris, file_uris, web_uris;
    for (const auto& u : all_uris) {
        if (starts_with_any_ci(u, pdf_rules.uri_suspicious_active_schemes)) js_uris.push_back(u);
        if (starts_with_any_ci(u, pdf_rules.uri_local_file_schemes)) file_uris.push_back(u);
        if (starts_with_any_ci(u, pdf_rules.uri_external_web_schemes)) web_uris.push_back(u);
    }

    if (!js_uris.empty()) {
        report.add(
            Severity::WARN,
            "PDF_JS_URI_LINKS",
            pfx + "Found " + std::to_string(js_uris.size()) + " clickable /URI link(s) using javascript:/data: scheme",
            js_uris[0].substr(0, 140));
    }
    if (!file_uris.empty()) {
        report.add(
            Severity::WARN,
            "PDF_LOCAL_FILE_URIS",
            pfx + "Found " + std::to_string(file_uris.size()) + " /URI link(s) referencing local file:// or UNC paths",
            file_uris[0].substr(0, 140));
    }
    if (!web_uris.empty()) {
        report.add(
            Severity::INFO,
            "PDF_EXTERNAL_URIS",
            pfx + "Found " + std::to_string(web_uris.size()) + " external HTTP(S) /URI link(s)");
    }

    if (context_prefix.empty()) {
        JsonValue meta = JsonValue::object();
        meta["direct_objects"] = static_cast<int64_t>(parsed_objs.size());
        meta["streams"] = static_cast<int64_t>(streams_info.size());
        meta["flate_decompressed"] = flate_ok;
        meta["objstm_count"] = objstm_count;
        meta["objstm_objects"] = static_cast<int64_t>(objstm_all_views.size());
        meta["eof_markers"] = static_cast<int64_t>(eof_count);
        meta["external_uri_count"] = static_cast<int64_t>(web_uris.size());
        meta["js_uri_count"] = static_cast<int64_t>(js_uris.size());
        report.metadata["pdf"] = std::move(meta);
    }
}

void analyze_pdf_bytes(const ByteVec& data, FileReport& report, const std::string& context_prefix) {
    analyze_pdf_view(bytes_to_sv(data), report, context_prefix);
}

void analyze_pdf(const std::string& path, FileReport& report) {
    MappedFile mapped = MappedFile::open(path);
    analyze_pdf_view(mapped.view(), report);
}

} // namespace warden
