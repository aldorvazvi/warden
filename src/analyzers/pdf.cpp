#include "analyzers/pdf.hpp"
#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"
#include "util/regex.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

namespace warden {

namespace {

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

std::string decode_pdf_names(std::string_view blob) {
    static const Regex kNameRe(R"(/[^\s\[\]\(\)<>/{}%]+)");
    auto [res, _] = kNameRe.replace_all(blob, [](const RegexMatch& m, std::string_view input) {
        return decode_hex_escapes_in_name(m.group(input, 0));
    });
    return res;
}

std::vector<std::pair<std::string, std::string>> find_hex_obfuscated_dangerous_names(std::string_view header_blob) {
    static const Regex kObfRe(R"(/[^\s\[\]\(\)<>/{}%]*#[0-9a-fA-F]{2}[^\s\[\]\(\)<>/{}%]*)");
    const auto& dangerous_lower = get_rules().pdf.hex_obfuscated_dangerous_names;
    std::vector<std::pair<std::string, std::string>> hits;
    for (const auto& m : kObfRe.find_all(header_blob)) {
        std::string_view raw_tok = m.group(header_blob, 0);
        std::string dec_tok = decode_hex_escapes_in_name(raw_tok);
        if (dangerous_lower.count(to_lower_ascii(dec_tok))) {
            hits.emplace_back(
                decode_latin1_to_utf8(reinterpret_cast<const uint8_t*>(raw_tok.data()), raw_tok.size()),
                decode_latin1_to_utf8(reinterpret_cast<const uint8_t*>(dec_tok.data()), dec_tok.size()));
        }
    }
    return hits;
}

std::vector<std::string> extract_uri_strings(std::string_view blob) {
    static const Regex kUriParenRe(R"(/URI\s*\()");
    static const Regex kUriHexRe(R"(/URI\s*<([0-9a-fA-F\s]+)>)");
    std::vector<std::string> uris;

    for (const auto& m : kUriParenRe.find_all(blob)) {
        size_t i = m.end;
        int depth = 1;
        std::string raw;
        while (i < blob.size() && depth > 0) {
            unsigned char c = static_cast<unsigned char>(blob[i]);
            if (c == 0x5C && i + 1 < blob.size()) {
                unsigned char nxt = static_cast<unsigned char>(blob[i + 1]);
                if (nxt == 0x0D || nxt == 0x0A) {
                    i += 2;
                    if (nxt == 0x0D && i < blob.size() && static_cast<unsigned char>(blob[i]) == 0x0A) {
                        ++i;
                    }
                    continue;
                }
                raw.push_back(static_cast<char>(c));
                raw.push_back(static_cast<char>(nxt));
                i += 2;
                continue;
            } else if (c == 0x28) {
                ++depth;
            } else if (c == 0x29) {
                --depth;
                if (depth == 0) break;
            }
            raw.push_back(static_cast<char>(c));
            ++i;
        }
        std::string decoded = decode_latin1_to_utf8(reinterpret_cast<const uint8_t*>(raw.data()), raw.size());
        // Unescape \(, \), \\ matching Python order
        auto replace_sub = [](std::string& s, std::string_view from, std::string_view to) {
            size_t pos = 0;
            while ((pos = s.find(from, pos)) != std::string::npos) {
                s.replace(pos, from.size(), to);
                pos += to.size();
            }
        };
        replace_sub(decoded, "\\(", "(");
        replace_sub(decoded, "\\)", ")");
        replace_sub(decoded, "\\\\", "\\");
        uris.push_back(std::move(decoded));
    }

    for (const auto& m : kUriHexRe.find_all(blob)) {
        try {
            ByteVec b = decode_hex(m.group(blob, 1));
            uris.push_back(decode_latin1_to_utf8(b.data(), b.size()));
        } catch (...) {
        }
    }
    return uris;
}

std::optional<ByteVec> zlib_decompress_wbits(const uint8_t* src, size_t len, int wbits) {
    if (len == 0) return std::nullopt;
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
    zs.avail_in = static_cast<uInt>(len);
    if (inflateInit2(&zs, wbits) != Z_OK) return std::nullopt;

    ByteVec out;
    uint8_t chunk[32768];
    constexpr size_t kMaxStreamOut = 64ULL * 1024 * 1024;
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            return std::nullopt;
        }
        size_t got = sizeof(chunk) - zs.avail_out;
        if (out.size() + got > kMaxStreamOut) {
            inflateEnd(&zs);
            return std::nullopt;
        }
        out.insert(out.end(), chunk, chunk + got);
        if (rc == Z_OK && zs.avail_in == 0 && got == 0) {
            inflateEnd(&zs);
            return std::nullopt;
        }
    }
    inflateEnd(&zs);
    return out;
}

std::optional<ByteVec> decompress_flate(std::string_view raw_stream, std::optional<size_t> declared_len) {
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
            if (auto dec = zlib_decompress_wbits(reinterpret_cast<const uint8_t*>(cand.data()), cand.size(), wb)) {
                return dec;
            }
        }
    }
    return std::nullopt;
}

bool is_pdf_delim_or_ws(char c) {
    return std::isspace(static_cast<unsigned char>(c)) ||
           c == '[' || c == ']' || c == '(' || c == ')' ||
           c == '<' || c == '>' || c == '/' || c == '{' || c == '}' || c == '%';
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
        while (ws < after.size() && std::isspace(static_cast<unsigned char>(after[ws]))) ++ws;
        after.remove_prefix(ws);

        bool is_bool_flag = false;
        if (!after.empty() && (after[0] == '0' || after[0] == '1')) {
            if (after.size() == 1 || std::isspace(static_cast<unsigned char>(after[1])) ||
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

std::optional<size_t> resolve_length(std::string_view hdr_dec, const std::map<int, int64_t>& int_objs) {
    static const Regex kIndLenRe(R"(/Length\s+(\d+)\s+0\s+R\b)");
    static const Regex kDirLenRe(R"(/Length\s+(\d+)\b)");
    RegexMatch m;
    if (kIndLenRe.search(hdr_dec, &m)) {
        int ref = std::stoi(std::string(m.group(hdr_dec, 1)));
        auto it = int_objs.find(ref);
        if (it != int_objs.end() && it->second >= 0) return static_cast<size_t>(it->second);
        return std::nullopt;
    }
    if (kDirLenRe.search(hdr_dec, &m)) {
        return static_cast<size_t>(std::stoull(std::string(m.group(hdr_dec, 1))));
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

} // namespace

void analyze_pdf(const std::string& path, FileReport& report) {
    const auto& pdf_rules = get_rules().pdf;
    ByteVec data = read_file_bytes(path);
    std::string_view sv = bytes_to_sv(data);

    // 1. Header offset check
    size_t hdr_pos = sv.find("%PDF-");
    if (hdr_pos == std::string_view::npos) {
        report.add(Severity::DANGER, "PDF_MISSING_HEADER", "Missing %PDF- header");
        return;
    }
    if (hdr_pos > 0) {
        report.add(
            Severity::WARN,
            "PDF_LEADING_DATA",
            "Unexpected data (" + std::to_string(hdr_pos) + " bytes) before %PDF- header");
    }

    // 2. %%EOF and incremental updates check
    std::vector<size_t> eof_positions;
    size_t epos = 0;
    while ((epos = sv.find("%%EOF", epos)) != std::string_view::npos) {
        eof_positions.push_back(epos);
        epos += 5;
    }

    if (eof_positions.empty()) {
        report.add(Severity::WARN, "PDF_MISSING_EOF", "No %%EOF marker found");
    } else {
        size_t last_eof = eof_positions.back();
        std::string_view trailing = sv.substr(last_eof + 5);
        std::string stripped_trailing = trim_ascii(trailing);
        if (!stripped_trailing.empty()) {
            auto exec_hits = scan_embedded_exec_signatures(
                reinterpret_cast<const uint8_t*>(trailing.data()), trailing.size());
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "PDF_TRAILING_EXEC",
                    "Executable signature appended after last %%EOF (" +
                        format_with_commas(static_cast<int64_t>(trailing.size())) + " bytes)",
                    join_strings(labels, ", ", 5));
            } else {
                report.add(
                    Severity::WARN,
                    "PDF_TRAILING_DATA",
                    "Non-whitespace data (" +
                        format_with_commas(static_cast<int64_t>(stripped_trailing.size())) +
                        " bytes) appended after last %%EOF");
            }
        }

        if (eof_positions.size() > 1) {
            size_t inc_count = eof_positions.size() - 1;
            std::string_view inc_slice = sv.substr(eof_positions.front());
            if (inc_count == 1 && inc_slice.find("%BeginExifToolUpdate") != std::string_view::npos) {
                report.add(
                    Severity::INFO,
                    "PDF_INCREMENTAL_METADATA",
                    "1 incremental update detected (ExifTool metadata update)");
            } else {
                report.add(
                    Severity::INFO,
                    "PDF_INCREMENTAL_UPDATES",
                    std::to_string(inc_count) + " incremental update(s) detected (" +
                        std::to_string(eof_positions.size()) + " %%EOF markers)");
            }
        }
    }

    // 3. Parse all direct objects
    static const Regex kObjRe(R"((?:^|[\r\n])(\d+)\s+(\d+)\s+obj\b(.*?)endobj)", Regex::kDotAll);
    std::map<int, std::string_view> direct_objs;
    std::map<int, int64_t> int_objs;
    struct StreamInfo {
        int onum;
        std::string_view hdr;
        std::string_view raw_stream;
    };
    std::vector<StreamInfo> streams_info;

    for (const auto& m : kObjRe.find_all(sv)) {
        int onum = std::stoi(std::string(m.group(sv, 1)));
        std::string_view body = m.group(sv, 3);
        direct_objs[onum] = body;
        std::string stripped = trim_ascii(body);
        if (!stripped.empty() &&
            std::all_of(stripped.begin(), stripped.end(), [](unsigned char ch) { return std::isdigit(ch) != 0; })) {
            try {
                int_objs[onum] = std::stoll(stripped);
            } catch (...) {
            }
        }
        size_t si = body.find("stream");
        if (si != std::string_view::npos) {
            size_t ei = body.rfind("endstream");
            std::string_view hdr = body.substr(0, si);
            std::string_view raw_stream = (ei != std::string_view::npos && ei >= si + 6)
                                              ? body.substr(si + 6, ei - (si + 6))
                                              : body.substr(si + 6);
            streams_info.push_back(StreamInfo{onum, hdr, raw_stream});
        }
    }

    // 4. Unpack all /ObjStm compressed object streams
    static const Regex kObjStmRe(R"(/Type\s*/ObjStm\b)");
    static const Regex kFirstRe(R"(/First\s+(\d+))");
    static const Regex kNRe(R"(/N\s+(\d+))");
    static const Regex kCorruptHexRe(R"(/[^\s\[\]\(\)<>/{}%]*#[0-9A-Fa-f]{2})");

    std::map<int, std::string> objstm_objs;
    int objstm_count = 0;
    int objstm_failed = 0;
    std::vector<int> corrupted_objstm_objs;

    for (const auto& sinfo : streams_info) {
        std::string hdr_dec = decode_pdf_names(sinfo.hdr);
        if (!kObjStmRe.search(hdr_dec)) continue;
        ++objstm_count;
        auto decl_len = resolve_length(hdr_dec, int_objs);
        auto dec = decompress_flate(sinfo.raw_stream, decl_len);
        if (!dec.has_value()) {
            ++objstm_failed;
            continue;
        }
        RegexMatch fm, nm;
        if (!kFirstRe.search(hdr_dec, &fm) || !kNRe.search(hdr_dec, &nm)) {
            ++objstm_failed;
            continue;
        }
        size_t first = std::stoull(std::string(fm.group(hdr_dec, 1)));
        size_t n = std::stoull(std::string(nm.group(hdr_dec, 1)));
        if (first > dec->size()) {
            ++objstm_failed;
            continue;
        }

        std::vector<std::pair<int, size_t>> pairs;
        try {
            std::istringstream iss(std::string(reinterpret_cast<const char*>(dec->data()), first));
            std::vector<std::string> toks;
            std::string tok;
            while (iss >> tok) toks.push_back(tok);
            size_t lim = std::min(toks.size(), n * 2);
            for (size_t i = 0; i + 1 < lim; i += 2) {
                pairs.emplace_back(std::stoi(toks[i]), std::stoull(toks[i + 1]));
            }
        } catch (...) {
            ++objstm_failed;
            continue;
        }

        for (size_t idx = 0; idx < pairs.size(); ++idx) {
            int inner_num = pairs[idx].first;
            size_t start = first + pairs[idx].second;
            size_t end = (idx + 1 < pairs.size()) ? (first + pairs[idx + 1].second) : dec->size();
            if (start > dec->size()) continue;
            end = std::min(end, dec->size());
            if (end < start) continue;
            std::string chunk(reinterpret_cast<const char*>(dec->data() + start), end - start);
            if (kCorruptHexRe.find_all(chunk).size() >= 5) {
                corrupted_objstm_objs.push_back(inner_num);
            }
            objstm_objs[inner_num] = std::move(chunk);
        }
    }

    if (objstm_failed > 0) {
        report.add(
            Severity::WARN,
            "PDF_OBJSTM_DECOMPRESS_FAIL",
            "Failed to decompress/parse " + std::to_string(objstm_failed) + " of " +
                std::to_string(objstm_count) + " /ObjStm object streams");
    } else if (objstm_count > 0) {
        report.add(
            Severity::INFO,
            "PDF_OBJSTM_INSPECTED",
            "Unpacked and scanned " + std::to_string(objstm_count) + " /ObjStm stream(s) (" +
                std::to_string(objstm_objs.size()) + " hidden objects)");
    }

    if (!corrupted_objstm_objs.empty()) {
        std::vector<std::string> nums;
        for (int num : corrupted_objstm_objs) nums.push_back(std::to_string(num));
        report.add(
            Severity::WARN,
            "PDF_CORRUPTED_OBJSTM_OBJECT",
            "Corrupted/malformed object structure inside /ObjStm (obj " + join_strings(nums, ", ", 5) + ")");
    }

    auto get_obj_header = [&](int num) -> std::string_view {
        auto oit = objstm_objs.find(num);
        if (oit != objstm_objs.end()) return oit->second;
        auto dit = direct_objs.find(num);
        if (dit == direct_objs.end()) return {};
        size_t si = dit->second.find("stream");
        return si != std::string_view::npos ? dit->second.substr(0, si) : dit->second;
    };

    // 5. Inspect EVERY object header (direct + unpacked from /ObjStm)
    std::vector<std::pair<int, std::string_view>> all_headers;
    all_headers.reserve(direct_objs.size() + objstm_objs.size());
    for (const auto& [onum, body] : direct_objs) {
        size_t si = body.find("stream");
        all_headers.emplace_back(onum, si != std::string_view::npos ? body.substr(0, si) : body);
    }
    for (const auto& [onum, body] : objstm_objs) {
        all_headers.emplace_back(onum, std::string_view(body));
    }

    static const Regex kOpenActionRefRe(R"(/OpenAction\s+(\d+)\s+0\s+R)");
    static const Regex kOpenActionInlineRe(R"(/OpenAction\s*<<)");
    static const Regex kAcroFormRefRe(R"(/AcroForm\s+(\d+)\s+0\s+R)");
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

        // /OpenAction inspection
        RegexMatch oa_m;
        if (kOpenActionRefRe.search(hdr_dec, &oa_m)) {
            int ref = std::stoi(std::string(oa_m.group(hdr_dec, 1)));
            openaction_refs.push_back(decode_pdf_names(get_obj_header(ref)));
        } else if (kOpenActionInlineRe.search(hdr_dec)) {
            size_t p = hdr_dec.find("/OpenAction");
            if (p != std::string::npos) {
                openaction_refs.push_back(hdr_dec.substr(p, std::min<size_t>(300, hdr_dec.size() - p)));
            }
        }

        if (is_token_present(hdr_dec, "/AA")) {
            aa_objs.push_back(onum);
        }

        RegexMatch af_m;
        if (kAcroFormRefRe.search(hdr_dec, &af_m)) {
            acroform_refs.insert(std::stoi(std::string(af_m.group(hdr_dec, 1))));
        } else if (is_token_present(hdr_dec, "/AcroForm")) {
            acroform_refs.insert(onum);
        }

        for (auto& u : extract_uri_strings(hdr_dec)) {
            all_uris.insert(std::move(u));
        }
    }

    if (!obfuscated_hits.empty()) {
        std::vector<std::string> samples;
        for (size_t i = 0; i < std::min<size_t>(5, obfuscated_hits.size()); ++i) {
            const auto& [o, r, d] = obfuscated_hits[i];
            samples.push_back("obj " + std::to_string(o) + ": " + r + "->" + d);
        }
        report.add(
            Severity::DANGER,
            "PDF_HEX_OBFUSCATED_KEYWORD",
            "Hex-obfuscated dangerous PDF keyword(s) detected (" + std::to_string(obfuscated_hits.size()) + ")",
            join_strings(samples, ", "));
    }

    for (const auto& [kw_str, cnt] : dangerous_counts) {
        std::string stripped = kw_str;
        while (!stripped.empty() && stripped.front() == '/') stripped.erase(stripped.begin());
        report.add(
            Severity::DANGER,
            "PDF_" + to_upper_ascii(stripped),
            "Dangerous PDF feature " + kw_str + " found (" + std::to_string(cnt) + " occurrence(s))");
    }

    if (encrypt_found) {
        report.add(
            Severity::WARN,
            "PDF_ENCRYPTED",
            "PDF uses /Encrypt dictionary (encrypted content may hide payloads from static scan)");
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
                "Benign /OpenAction detected (internal /GoTo page navigation only)");
        } else {
            std::string trimmed = trim_ascii(oa_target);
            if (trimmed.size() > 200) trimmed.resize(200);
            report.add(
                Severity::DANGER,
                "PDF_OPENACTION_ACTIVE",
                "Non-GoTo /OpenAction triggers automatic action on document open",
                decode_latin1_to_utf8(reinterpret_cast<const uint8_t*>(trimmed.data()), trimmed.size()));
        }
    }

    if (!aa_objs.empty()) {
        report.add(
            Severity::DANGER,
            "PDF_ADDITIONAL_ACTIONS",
            "/AA (Additional Actions) automatic trigger found in " + std::to_string(aa_objs.size()) + " object(s)");
    }

    for (int af_id : acroform_refs) {
        std::string af_body = decode_pdf_names(get_obj_header(af_id));
        if (kEmptyFieldsRe.search(af_body) && !is_token_present(af_body, "/XFA")) {
            report.add(
                Severity::INFO,
                "PDF_ACROFORM_EMPTY",
                "Empty /AcroForm dictionary (/Fields[]) in obj " + std::to_string(af_id));
        } else {
            report.add(
                Severity::WARN,
                "PDF_ACROFORM_ACTIVE",
                "Populated /AcroForm found in obj " + std::to_string(af_id));
        }
    }

    // 6. Decompress & scan all non-image FlateDecode streams
    static const Regex kImageRe(R"(/Subtype\s*/Image\b)");
    int flate_ok = 0;
    int flate_fail = 0;
    std::vector<std::string> stream_exec_hits;
    std::vector<std::string> stream_script_hits;

    for (const auto& sinfo : streams_info) {
        std::string hdr_dec = decode_pdf_names(sinfo.hdr);
        bool is_image = kImageRe.search(hdr_dec);
        bool is_objstm = kObjStmRe.search(hdr_dec);
        if (is_objstm) continue;

        if (hdr_dec.find("FlateDecode") != std::string::npos &&
            hdr_dec.find("DCTDecode") == std::string::npos &&
            hdr_dec.find("CCITTFaxDecode") == std::string::npos) {
            auto decl_len = resolve_length(hdr_dec, int_objs);
            auto dec = decompress_flate(sinfo.raw_stream, decl_len);
            if (!dec.has_value()) {
                ++flate_fail;
                continue;
            }
            ++flate_ok;
            if (!is_image) {
                for (const auto& [_, lbl] : scan_embedded_exec_signatures(*dec)) {
                    stream_exec_hits.push_back("obj " + std::to_string(sinfo.onum) + " (" + lbl + ")");
                }
                for (const auto& rule : pdf_rules.stream_malicious_patterns) {
                    if (rule.compiled.search(dec->data(), dec->size())) {
                        stream_script_hits.push_back("obj " + std::to_string(sinfo.onum) + " (" + rule.description + ")");
                    }
                }
            }
        }
    }

    if (flate_fail > 0) {
        report.add(
            Severity::WARN,
            "PDF_STREAM_DECOMPRESS_FAIL",
            "Could not decompress " + std::to_string(flate_fail) + " FlateDecode stream(s)");
    }
    if (!stream_exec_hits.empty()) {
        report.add(
            Severity::DANGER,
            "PDF_EMBEDDED_EXEC_IN_STREAM",
            "Executable/script signature found inside decompressed PDF stream(s)",
            join_strings(stream_exec_hits, ", ", 5));
    }
    if (!stream_script_hits.empty()) {
        report.add(
            Severity::DANGER,
            "PDF_SUSPICIOUS_SCRIPT_IN_STREAM",
            "Suspicious script/command pattern found inside decompressed PDF stream(s)",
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
            "Found " + std::to_string(js_uris.size()) + " clickable /URI link(s) using javascript:/data: scheme",
            js_uris[0].substr(0, 140));
    }
    if (!file_uris.empty()) {
        report.add(
            Severity::WARN,
            "PDF_LOCAL_FILE_URIS",
            "Found " + std::to_string(file_uris.size()) + " /URI link(s) referencing local file:// or UNC paths",
            file_uris[0].substr(0, 140));
    }
    if (!web_uris.empty()) {
        report.add(
            Severity::INFO,
            "PDF_EXTERNAL_URIS",
            "Found " + std::to_string(web_uris.size()) + " external HTTP(S) /URI link(s)");
    }

    JsonValue meta = JsonValue::object();
    meta["direct_objects"] = static_cast<int64_t>(direct_objs.size());
    meta["streams"] = static_cast<int64_t>(streams_info.size());
    meta["flate_decompressed"] = flate_ok;
    meta["objstm_count"] = objstm_count;
    meta["objstm_objects"] = static_cast<int64_t>(objstm_objs.size());
    meta["eof_markers"] = static_cast<int64_t>(eof_positions.size());
    meta["external_uri_count"] = static_cast<int64_t>(web_uris.size());
    meta["js_uri_count"] = static_cast<int64_t>(js_uris.size());
    report.metadata["pdf"] = std::move(meta);
}

} // namespace warden
