#include "core/sanitize.hpp"
#include "analyzers/media.hpp"
#include "archive/zip.hpp"
#include "core/common.hpp"
#include "core/engine.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"
#include "util/regex.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace warden {

namespace {

constexpr int kSubprocessTimeoutSeconds = 30;
constexpr size_t kSubprocessMaxOutputBytes = 64 * 1024;

std::string path_ext_lower(const std::string& name) {
    size_t slash = name.rfind('/');
    size_t dot = name.rfind('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return "";
    return to_lower_ascii(name.substr(dot));
}

bool is_std_namespace(std::string_view url) {
    std::string low = to_lower_ascii(url);
    for (const auto& ns : get_rules().epub.std_xml_namespaces) {
        std::string nlow = to_lower_ascii(ns);
        if (low.size() >= nlow.size() && low.compare(0, nlow.size(), nlow) == 0) return true;
    }
    return false;
}

struct ImageSanitizeStats {
    size_t trailing_trimmed = 0;
    size_t metadata_stripped = 0;
};

std::pair<ByteVec, ImageSanitizeStats> sanitize_image_bytes(const std::string& ext, const ByteVec& content) {
    ImageSanitizeStats st;
    if (ext == ".png") {
        static const uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
        if (content.size() < 8 || std::memcmp(content.data(), kPngSig, 8) != 0) {
            return {content, st};
        }
        // Allowlist of standard critical + rendering/color/APNG chunks (drops tEXt/zTXt/iTXt and custom smuggling chunks)
        static const std::set<std::string> kSafePngChunks = {
            "IHDR", "PLTE", "IDAT", "IEND",
            "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "sBIT", "bKGD", "hIST", "pHYs", "sPLT", "tIME",
            "acTL", "fcTL", "fdAT", "cICP", "mDCv", "cLLi",
        };
        ByteVec out(content.begin(), content.begin() + 8);
        size_t pos = 8;
        int chunks = 0;
        std::optional<size_t> iend_end;
        while (range_in_bounds(pos, 12, content.size()) && chunks < 100000) {
            uint32_t clen = read_be32(content.data() + pos);
            std::string ctype(reinterpret_cast<const char*>(content.data() + pos + 4), 4);
            uint64_t total_chunk = 12ULL + clen;
            if (!range_in_bounds(pos, total_chunk, content.size())) break;
            ++chunks;
            if (!kSafePngChunks.count(ctype)) {
                st.metadata_stripped++;
            } else if (ctype == "IEND" && clen != 0) {
                // Replace non-empty malformed IEND with canonical 12-byte empty IEND chunk
                static const uint8_t kCanonicalIend[12] = {
                    0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82
                };
                out.insert(out.end(), kCanonicalIend, kCanonicalIend + 12);
                st.metadata_stripped++;
            } else {
                out.insert(out.end(), content.begin() + static_cast<std::ptrdiff_t>(pos),
                           content.begin() + static_cast<std::ptrdiff_t>(pos + total_chunk));
            }
            pos += static_cast<size_t>(total_chunk);
            if (ctype == "IEND") {
                iend_end = pos;
                break;
            }
        }
        if (iend_end.has_value()) {
            if (*iend_end < content.size()) st.trailing_trimmed = content.size() - *iend_end;
            return {std::move(out), st};
        }
        return {content, st};
    }

    if (ext == ".jpg" || ext == ".jpeg") {
        if (content.size() < 4 || content[0] != 0xFF || content[1] != 0xD8) {
            return {content, st};
        }
        ByteVec out = {0xFF, 0xD8};
        size_t pos = 2;
        int segments = 0;
        std::optional<size_t> eoi_end;
        bool stripped_interseg = false;
        while (pos + 1 < content.size() && segments < 100000) {
            if (content[pos] != 0xFF) {
                stripped_interseg = true;
                ++pos;
                continue;
            }
            size_t marker_start = pos;
            while (pos < content.size() && content[pos] == 0xFF) ++pos;
            if (pos >= content.size()) break;
            uint8_t marker = content[pos++];
            ++segments;

            if (marker == 0xD9) {
                out.push_back(0xFF);
                out.push_back(0xD9);
                eoi_end = pos;
                break;
            }
            if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD8) || marker == 0x01) {
                out.push_back(0xFF);
                out.push_back(marker);
                continue;
            }
            if (pos + 2 > content.size()) break;
            uint16_t seg_len = read_be16(content.data() + pos);
            if (seg_len < 2 || !range_in_bounds(pos, seg_len, content.size())) break;

            const uint8_t* seg_payload = content.data() + pos + 2;
            size_t seg_plen = static_cast<size_t>(seg_len - 2);
            auto seg_payload_clean = [&]() -> bool {
                if (!scan_embedded_exec_signatures(seg_payload, seg_plen).empty()) return false;
                std::string low = to_lower_ascii(std::string_view(reinterpret_cast<const char*>(seg_payload), seg_plen));
                for (const auto& mk : get_rules().media.metadata_script_markers) {
                    if (low.find(mk) != std::string::npos) return false;
                }
                return true;
            };
            bool is_safe_jfif_app0 = (marker == 0xE0 && seg_len == 16 &&
                                      std::memcmp(seg_payload, "JFIF\0", 5) == 0 &&
                                      seg_payload[5] == 1 && seg_payload[12] == 0 && seg_payload[13] == 0 &&
                                      seg_payload_clean());
            bool is_safe_adobe_app14 = (marker == 0xEE && seg_len == 14 &&
                                        std::memcmp(seg_payload, "Adobe", 5) == 0 &&
                                        seg_payload_clean());
            bool is_metadata_seg = !is_safe_jfif_app0 && !is_safe_adobe_app14 &&
                                   (marker == 0xFE || (marker >= 0xE0 && marker <= 0xEF));
            size_t seg_end = pos + seg_len;
            if (is_metadata_seg) {
                st.metadata_stripped++;
            } else {
                out.insert(out.end(), content.begin() + static_cast<std::ptrdiff_t>(marker_start),
                           content.begin() + static_cast<std::ptrdiff_t>(seg_end));
            }
            pos = seg_end;

            if (marker == 0xDA) {
                size_t scan_start = pos;
                while (pos + 1 < content.size()) {
                    if (content[pos] == 0xFF) {
                        uint8_t nxt = content[pos + 1];
                        if (nxt == 0x00 || (nxt >= 0xD0 && nxt <= 0xD7)) {
                            pos += 2;
                            continue;
                        }
                        if (nxt == 0xFF) {
                            ++pos;
                            continue;
                        }
                        break;
                    }
                    ++pos;
                }
                out.insert(out.end(), content.begin() + static_cast<std::ptrdiff_t>(scan_start),
                           content.begin() + static_cast<std::ptrdiff_t>(pos));
            }
        }
        if (eoi_end.has_value()) {
            if (stripped_interseg) st.metadata_stripped++;
            if (*eoi_end < content.size()) st.trailing_trimmed = content.size() - *eoi_end;
            return {std::move(out), st};
        }
        return {content, st};
    }

    return {content, st};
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

// Decode numeric/common HTML entities for URL scheme & attribute inspection (handles leading zeros & semicolon-less HTML5 entities)
std::string decode_html_entities_for_scheme(std::string_view raw) {
    return decode_html_entities_lenient(raw, /*drop_ctrl=*/false, /*allow_angle_brackets=*/true);
}

std::string normalize_uri_for_check(std::string_view raw) {
    std::string dec = decode_html_entities_for_scheme(raw);
    std::string compact;
    compact.reserve(dec.size());
    for (unsigned char c : dec) {
        // Strip ASCII control chars & whitespace that browsers ignore inside schemes (e.g. java\tscript:)
        if (c <= 0x20 || c == 0x7F) continue;
        compact.push_back(static_cast<char>(std::tolower(c)));
    }
    return compact;
}

bool is_active_uri_value(std::string_view raw) {
    std::string norm = normalize_uri_for_check(raw);
    if (norm.rfind("javascript:", 0) == 0 || norm.rfind("vbscript:", 0) == 0) return true;
    if (norm.rfind("data:text/html", 0) == 0 ||
        norm.rfind("data:application/xhtml+xml", 0) == 0 ||
        norm.rfind("data:text/xml", 0) == 0 ||
        norm.rfind("data:application/xml", 0) == 0 ||
        norm.rfind("data:application/javascript", 0) == 0 ||
        norm.rfind("data:text/javascript", 0) == 0 ||
        norm.rfind("data:text/ecmascript", 0) == 0 ||
        norm.rfind("data:application/ecmascript", 0) == 0 ||
        norm.rfind("data:image/svg+xml", 0) == 0) {
        return true;
    }
    return false;
}

bool is_external_uri_value(std::string_view raw) {
    std::string dec = trim_ascii(decode_html_entities_for_scheme(raw));
    std::string norm = normalize_uri_for_check(raw);
    if (norm.rfind("http://", 0) == 0 || norm.rfind("https://", 0) == 0 ||
        norm.rfind("ftp://", 0) == 0 || norm.rfind("file://", 0) == 0 ||
        norm.rfind("//", 0) == 0) {
        return !is_std_namespace(dec) && !is_std_namespace(norm);
    }
    return false;
}

std::string escape_attr_quotes(std::string_view val, char quote) {
    std::string out;
    out.reserve(val.size());
    for (char c : val) {
        if (c == quote) {
            out.append(quote == '"' ? "&quot;" : "&#39;");
        } else if (c == '<') {
            out.append("&lt;");
        } else if (c == '>') {
            out.append("&gt;");
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool is_valid_attr_name(std::string_view name) {
    if (name.empty()) return false;
    unsigned char first = static_cast<unsigned char>(name[0]);
    if (!(std::isalpha(first) || first == '_' || first == ':')) return false;
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == ':' || c == '.')) return false;
    }
    return true;
}

std::string strip_xml_ns_prefix(std::string_view name) {
    std::string low = to_lower_ascii(name);
    size_t colon = low.rfind(':');
    return (colon == std::string::npos) ? low : low.substr(colon + 1);
}

bool is_event_handler_attr(std::string_view attr_name_low) {
    if (attr_name_low.size() < 4 || attr_name_low.compare(0, 2, "on") != 0) return false;
    for (size_t i = 2; i < attr_name_low.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(attr_name_low[i]);
        if (c < 'a' || c > 'z') return false;
    }
    return true;
}

bool is_url_attr(std::string_view attr_name_low) {
    std::string local = strip_xml_ns_prefix(attr_name_low);
    return local == "href" || local == "src" || local == "action" || local == "formaction" ||
           local == "poster" || local == "background" || local == "codebase" || local == "data" ||
           local == "xlink:href" || attr_name_low == "xlink:href";
}

// Parse HTML5 srcset candidates (WHATWG §4.8.4.3.6): commas inside data: URLs do not split candidates.
struct SrcsetCandidate {
    std::string url;
    std::string full;
};

std::vector<SrcsetCandidate> parse_srcset_candidates(std::string_view raw) {
    std::string dec = decode_html_entities_for_scheme(raw);
    std::vector<SrcsetCandidate> out;
    size_t pos = 0;
    const size_t n = dec.size();
    while (pos < n) {
        while (pos < n && (std::isspace(static_cast<unsigned char>(dec[pos])) || dec[pos] == ',')) ++pos;
        if (pos >= n) break;
        size_t cand_start = pos;
        size_t url_start = pos;
        while (pos < n && !std::isspace(static_cast<unsigned char>(dec[pos]))) ++pos;
        size_t url_end = pos;
        bool comma_terminated = false;
        while (url_end > url_start && dec[url_end - 1] == ',') {
            --url_end;
            comma_terminated = true;
        }
        std::string url = dec.substr(url_start, url_end - url_start);
        size_t cand_end = url_end;
        if (!comma_terminated) {
            int paren_depth = 0;
            while (pos < n) {
                char c = dec[pos];
                if (c == '(') {
                    ++paren_depth;
                } else if (c == ')') {
                    if (paren_depth > 0) --paren_depth;
                } else if (c == ',' && paren_depth == 0) {
                    break;
                }
                ++pos;
            }
            cand_end = pos;
            if (pos < n && dec[pos] == ',') ++pos;
        }
        if (!url.empty()) {
            out.push_back(SrcsetCandidate{std::move(url), trim_ascii(std::string_view(dec).substr(cand_start, cand_end - cand_start))});
        }
    }
    return out;
}

bool has_external_srcset(std::string_view raw) {
    for (const auto& c : parse_srcset_candidates(raw)) {
        if (is_external_uri_value(c.url)) return true;
        if (normalize_uri_for_check(c.url).rfind("data:", 0) != 0) {
            size_t cp = c.url.find(',');
            while (cp != std::string::npos) {
                if (is_external_uri_value(std::string_view(c.url).substr(cp + 1))) return true;
                cp = c.url.find(',', cp + 1);
            }
        }
    }
    return false;
}

bool is_valid_srcset_descriptor(std::string_view desc) {
    if (desc.empty()) return true;
    static const Regex kValidDescRe(R"(^(?:\d+w|\d+(?:\.\d+)?x)$)", Regex::kCaseless);
    return kValidDescRe.search(desc);
}

std::string sanitize_srcset_value(std::string_view raw, bool strip_external_urls,
                                  std::map<std::string, size_t>& stats) {
    std::vector<std::string> kept;
    for (auto& c : parse_srcset_candidates(raw)) {
        bool active = is_active_uri_value(c.url) || is_active_uri_value(c.full);
        bool external = strip_external_urls && (is_external_uri_value(c.url) || is_external_uri_value(c.full));
        if (!active && normalize_uri_for_check(c.url).rfind("data:", 0) != 0) {
            size_t cp = c.url.find(',');
            while (cp != std::string::npos) {
                std::string_view tail = std::string_view(c.url).substr(cp + 1);
                if (is_active_uri_value(tail)) {
                    active = true;
                    break;
                }
                if (strip_external_urls && is_external_uri_value(tail)) {
                    external = true;
                }
                cp = c.url.find(',', cp + 1);
            }
        }
        if (active) {
            stats["active_uris_neutralized"]++;
        } else if (external) {
            stats["external_urls_removed"]++;
        } else {
            // Preserve only validated width/density descriptors (e.g. 2x, 800w); strip smuggled text in descriptors
            std::string desc = (c.full.size() > c.url.size())
                                   ? trim_ascii(std::string_view(c.full).substr(c.url.size()))
                                   : std::string();
            if (desc.empty()) {
                kept.push_back(std::move(c.url));
            } else if (is_valid_srcset_descriptor(desc)) {
                kept.push_back(c.url + " " + desc);
            } else {
                stats["active_tags_removed"]++;
                kept.push_back(std::move(c.url));
            }
        }
    }
    return join_strings(kept, ", ");
}

std::string strip_css_comments_san(std::string_view css) {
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

std::string sanitize_css_fragment(std::string css, bool strip_external_urls, std::map<std::string, size_t>& stats) {
    // Strip CSS comments and normalize CSS hex escapes first so /*x*/ and \75rl(...) / \68ttp:// are caught
    std::string decoded = strip_css_comments_san(decode_css_escapes_str(css));
    static const Regex kCssImportRe(R"(@import\b[^;}]+;?)", Regex::kCaseless);
    static const Regex kCssExprRe(R"(\bexpression\s*\([^)]*\))", Regex::kCaseless);
    static const Regex kCssUrlRe(R"(url\s*\(([^)]+)\))", Regex::kCaseless);
    static const Regex kCssActiveSchemeRe(R"(^(?:javascript|vbscript|data):)", Regex::kCaseless);
    static const Regex kCssExtSchemeRe(R"(^(?:https?:|ftp:|file:|//|javascript:|vbscript:|data:))", Regex::kCaseless);

    std::string dec_low = to_lower_ascii(decoded);
    if (dec_low.find("@import") == std::string::npos &&
        dec_low.find("url") == std::string::npos &&
        dec_low.find("expression") == std::string::npos) {
        return css;
    }

    auto [t1, n1] = kCssImportRe.replace_all_literal(decoded, "");
    decoded = std::move(t1);
    stats["css_imports_removed"] += n1;

    auto [te, ne] = kCssExprRe.replace_all_literal(decoded, "");
    decoded = std::move(te);
    stats["active_tags_removed"] += ne;

    auto [t2, _] = kCssUrlRe.replace_all(decoded, [&](const RegexMatch& m, std::string_view input) {
        std::string inner = strip_css_comments_san(m.group(input, 1));
        size_t s = 0, e = inner.size();
        while (s < e && (std::isspace(static_cast<unsigned char>(inner[s])) || inner[s] == '\'' || inner[s] == '"')) ++s;
        while (e > s && (std::isspace(static_cast<unsigned char>(inner[e - 1])) || inner[e - 1] == '\'' || inner[e - 1] == '"')) --e;
        inner = inner.substr(s, e - s);
        std::string norm = normalize_uri_for_check(inner);
        const Regex& scheme_re = strip_external_urls ? kCssExtSchemeRe : kCssActiveSchemeRe;
        if (scheme_re.search(norm)) {
            stats["external_urls_removed"]++;
            return std::string("url()");
        }
        return std::string(m.group(input, 0));
    });
    return t2;
}

// Allocation-free case-insensitive search for closing tag </[ns:]local_tag ...>
// Accepts HTML5 closing tag attributes/slashes (e.g. </script foo>, </style/>) up to '>'.
size_t find_closing_tag_end(std::string_view text, size_t start, std::string_view local_tag_low) {
    const size_t n = text.size();
    size_t p = start;
    while (p + 2 < n) {
        size_t lt = text.find("</", p);
        if (lt == std::string_view::npos) return std::string_view::npos;
        size_t j = lt + 2;
        size_t name_start = j;
        while (j < n && (std::isalnum(static_cast<unsigned char>(text[j])) ||
                         text[j] == ':' || text[j] == '-' || text[j] == '_' || text[j] == '.')) {
            ++j;
        }
        std::string found_local = strip_xml_ns_prefix(text.substr(name_start, j - name_start));
        if (found_local == local_tag_low && j < n &&
            (text[j] == '>' || std::isspace(static_cast<unsigned char>(text[j])) || text[j] == '/')) {
            size_t gt = text.find('>', j);
            if (gt != std::string_view::npos) return gt + 1;
            return n;
        }
        p = lt + 2;
    }
    return std::string_view::npos;
}

struct ParsedAttr {
    std::string name;
    std::string value;
    bool has_value = false;
    char quote = '"';
};

// Token-level single pass of HTML/XHTML/SVG/XML markup sanitization
std::string sanitize_markup_pass(std::string_view text, const std::string& ext,
                                 bool strip_external_urls, std::map<std::string, size_t>& stats) {
    const auto& epub = get_rules().epub;
    std::set<std::string> paired_strip = {"foreignobject", "animate", "set"};
    for (const auto& t : epub.sanitize_strip_paired_tags) paired_strip.insert(to_lower_ascii(t));
    std::set<std::string> void_strip = {"base"};
    for (const auto& t : epub.sanitize_strip_void_tags) void_strip.insert(to_lower_ascii(t));

    std::string out;
    out.reserve(text.size());

    size_t i = 0;
    const size_t n = text.size();

    while (i < n) {
        size_t lt = text.find('<', i);
        if (lt == std::string_view::npos) {
            out.append(text.substr(i));
            break;
        }
        out.append(text.substr(i, lt - i));
        i = lt;

        // Comment <!-- ... --> — strip comments during CDR to eliminate HTML5 abrupt-closing
        // differentials (<!-->, <!--->, --!>, and unclosed <!--)
        if (i + 4 <= n && text.compare(i, 4, "<!--") == 0) {
            if (i + 4 < n && text[i + 4] == '>') {
                // HTML5 abrupt closing of empty comment: <!-->
                i += 5;
                continue;
            }
            if (i + 5 < n && text[i + 4] == '-' && text[i + 5] == '>') {
                // HTML5 abrupt closing of empty comment: <!--->
                i += 6;
                continue;
            }
            size_t end_norm = text.find("-->", i + 4);
            size_t end_bang = text.find("--!>", i + 4);
            if (end_bang != std::string_view::npos &&
                (end_norm == std::string_view::npos || end_bang < end_norm)) {
                i = end_bang + 4;
                continue;
            }
            if (end_norm != std::string_view::npos) {
                i = end_norm + 3;
                continue;
            }
            // Unclosed comment -> drop to EOF
            break;
        }

        // CDATA <![CDATA[ ... ]]> — eliminate HTML5 bogus-comment differential (<![CDATA[><img onerror=1>]]>):
        // In HTML (.html/.htm) or whenever '>' or '<' appears inside CDATA, drop up to the first '>'
        // so any smuggled tags after '>' are sanitized by the main loop!
        if (i + 9 <= n && text.compare(i, 9, "<![CDATA[") == 0) {
            size_t end = text.find("]]>", i + 9);
            size_t first_gt = text.find('>', i + 9);
            bool is_html_ext = (ext == ".html" || ext == ".htm");
            bool premature_gt = (first_gt != std::string_view::npos &&
                                 (end == std::string_view::npos || first_gt < end + 2));
            if (is_html_ext || premature_gt || end == std::string_view::npos) {
                stats["active_tags_removed"]++;
                i = (first_gt != std::string_view::npos) ? (first_gt + 1) : n;
                continue;
            }
            std::string_view inner = text.substr(i + 9, end - (i + 9));
            std::string inner_low = to_lower_ascii(inner);
            if (inner.find('<') != std::string_view::npos ||
                inner_low.find("javascript:") != std::string::npos ||
                inner_low.find("vbscript:") != std::string::npos) {
                stats["active_tags_removed"]++;
                i = end + 3;
                continue;
            }
            out.append(text.substr(i, (end + 3) - i));
            i = end + 3;
            continue;
        }

        // XML processing instruction <? ... ?> — ONLY allow clean <?xml ...?> prologs with no '<' or premature '>'
        // (eliminates <?xml-stylesheet?> XSLT/SSRF AND HTML5 bogus-comment <?xml ><script>...?> differentials)
        if (i + 2 <= n && text[i + 1] == '?') {
            size_t end = text.find("?>", i + 2);
            size_t first_gt = text.find('>', i + 2);
            bool premature_gt = (first_gt != std::string_view::npos &&
                                 (end == std::string_view::npos || first_gt < end + 1));
            if (end == std::string_view::npos || premature_gt) {
                stats["active_tags_removed"]++;
                i = (first_gt != std::string_view::npos) ? (first_gt + 1) : n;
                continue;
            }
            std::string_view pi = text.substr(i, (end + 2) - i);
            std::string_view body = text.substr(i + 2, end - (i + 2));
            std::string pi_low = to_lower_ascii(pi);
            bool is_clean_xml_prolog = (pi_low.rfind("<?xml", 0) == 0 &&
                                        pi_low.size() >= 7 &&
                                        std::isspace(static_cast<unsigned char>(pi_low[5])) &&
                                        body.find('<') == std::string_view::npos &&
                                        body.find('>') == std::string_view::npos);
            if (!is_clean_xml_prolog) {
                stats["active_tags_removed"]++;
                i = end + 2;
                continue;
            }
            out.append(pi);
            i = end + 2;
            continue;
        }

        // Declarations: <!ENTITY ...>, <!DOCTYPE ...>, bogus HTML5 <!...> comments.
        // Only clean <!DOCTYPE ...> without '[', nested '<', unclosed quotes, or non-standard external DTDs
        // may pass through; anything else is stripped to eliminate HTML5/XML parser differentials.
        if (i + 2 <= n && text[i + 1] == '!') {
            std::string_view head9 = text.substr(i, std::min<size_t>(10, n - i));
            std::string head9_low = to_lower_ascii(head9);
            bool is_doctype = (head9_low.rfind("<!doctype", 0) == 0 &&
                               (head9_low.size() == 9 ||
                                std::isspace(static_cast<unsigned char>(head9_low[9])) ||
                                head9_low[9] == '>'));

            if (!is_doctype) {
                // Non-DOCTYPE declaration (<!ENTITY>, <!ELEMENT>, bogus HTML5 <!foo>):
                // stop at the first '>' so HTML5 bogus comments like <!foo [><script>...] cannot smuggle tags
                size_t first_gt = text.find('>', i + 2);
                size_t decl_end = (first_gt != std::string_view::npos) ? (first_gt + 1) : n;
                stats["xxe_removed"]++;
                i = decl_end;
                continue;
            }

            size_t j = i + 2;
            int bracket_depth = 0;
            char q = 0;
            bool saw_bracket = false;
            bool saw_inner_lt = false;
            while (j < n) {
                char c = text[j];
                if (c == '<') saw_inner_lt = true;
                if (q != 0) {
                    if (c == q) q = 0;
                } else if (c == '"' || c == '\'') {
                    q = c;
                } else if (c == '[') {
                    saw_bracket = true;
                    ++bracket_depth;
                } else if (c == ']') {
                    if (bracket_depth > 0) --bracket_depth;
                } else if (c == '>' && bracket_depth == 0) {
                    break;
                }
                ++j;
            }

            // If unbalanced '[' or unclosed quote reached EOF, drop only up to the first '>'
            // so subsequent markup is still sanitized normally by the main loop
            if (j >= n || bracket_depth > 0 || q != 0) {
                size_t first_gt = text.find('>', i + 2);
                stats["xxe_removed"]++;
                i = (first_gt != std::string_view::npos) ? (first_gt + 1) : n;
                continue;
            }

            size_t decl_end = j + 1;
            std::string_view decl = text.substr(i, decl_end - i);
            std::string decl_low = to_lower_ascii(decl);

            bool has_entity = decl_low.find("<!entity") != std::string::npos;
            bool has_ext_dtd = false;
            {
                // Explicitly parse SYSTEM <syslit> and PUBLIC <publit> <syslit> tokens;
                // reject ANY SystemLiteral not matching standard XML namespaces (including local paths, //, gopher://)
                std::string_view inner_decl = decl.substr(9, decl.size() >= 10 ? decl.size() - 10 : 0);
                size_t dp = 0;
                auto next_dtok = [&](bool& is_quoted) -> std::string_view {
                    while (dp < inner_decl.size() && std::isspace(static_cast<unsigned char>(inner_decl[dp]))) ++dp;
                    if (dp >= inner_decl.size()) return {};
                    if (inner_decl[dp] == '"' || inner_decl[dp] == '\'') {
                        char qc = inner_decl[dp++];
                        size_t st = dp;
                        while (dp < inner_decl.size() && inner_decl[dp] != qc) ++dp;
                        std::string_view lit = inner_decl.substr(st, dp - st);
                        if (dp < inner_decl.size() && inner_decl[dp] == qc) ++dp;
                        is_quoted = true;
                        return lit;
                    }
                    size_t st = dp;
                    while (dp < inner_decl.size() && !std::isspace(static_cast<unsigned char>(inner_decl[dp])) &&
                           inner_decl[dp] != '"' && inner_decl[dp] != '\'') {
                        ++dp;
                    }
                    is_quoted = false;
                    return inner_decl.substr(st, dp - st);
                };
                while (dp < inner_decl.size()) {
                    bool iq = false;
                    std::string_view tok = next_dtok(iq);
                    if (tok.empty()) break;
                    if (iq) continue;
                    std::string kw = to_lower_ascii(tok);
                    if (kw == "system") {
                        bool q1 = false;
                        std::string_view syslit = next_dtok(q1);
                        if (!q1 || syslit.empty() || !is_std_namespace(trim_ascii(syslit))) {
                            has_ext_dtd = true;
                            break;
                        }
                    } else if (kw == "public") {
                        bool q1 = false, q2 = false;
                        (void)next_dtok(q1);
                        std::string_view syslit = next_dtok(q2);
                        if (!q1 || !q2 || syslit.empty() || !is_std_namespace(trim_ascii(syslit))) {
                            has_ext_dtd = true;
                            break;
                        }
                    }
                }
            }
            if (saw_bracket || saw_inner_lt || has_entity || has_ext_dtd) {
                stats["xxe_removed"]++;
                i = decl_end;
                continue;
            }
            out.append(decl);
            i = decl_end;
            continue;
        }

        // Parse opening or closing tag <[/]name ... [/]>
        size_t j = i + 1;
        bool is_closing = false;
        if (j < n && text[j] == '/') {
            is_closing = true;
            ++j;
        }
        size_t name_start = j;
        while (j < n && (std::isalnum(static_cast<unsigned char>(text[j])) ||
                         text[j] == ':' || text[j] == '-' || text[j] == '_' || text[j] == '.')) {
            ++j;
        }
        if (j == name_start) {
            // Bare '<' in text
            out.push_back('<');
            ++i;
            continue;
        }
        std::string raw_tag_name(text.substr(name_start, j - name_start));
        std::string local_tag = strip_xml_ns_prefix(raw_tag_name);

        // Find end of tag '>' entering quote state ONLY immediately after '=' (+ optional ws),
        // preventing stray quotes in attribute names (<div ' > <iframe ...> '>) from swallowing tags.
        // Only abort on nested '<' when followed by a real tag-start char (alpha / '/' / '!' / '?'),
        // escaping the aborted outer '<' as "&lt;" so malformed prefixes (<scr<script>) can never reassemble.
        size_t tag_content_start = j;
        char q = 0;
        bool after_eq = false;
        bool hit_nested_lt = false;
        while (j < n) {
            char c = text[j];
            if (q != 0) {
                if (c == q) {
                    q = 0;
                    after_eq = false;
                }
            } else if (after_eq && (c == '"' || c == '\'')) {
                q = c;
                after_eq = false;
            } else if (c == '=') {
                after_eq = true;
            } else if (std::isspace(static_cast<unsigned char>(c))) {
                // preserve after_eq across spaces following '='
            } else if (c == '<') {
                if (j + 1 < n && (std::isalpha(static_cast<unsigned char>(text[j + 1])) ||
                                  text[j + 1] == '/' || text[j + 1] == '!' || text[j + 1] == '?')) {
                    hit_nested_lt = true;
                    break;
                }
                after_eq = false;
            } else if (c == '>') {
                break;
            } else {
                after_eq = false;
            }
            ++j;
        }
        if (hit_nested_lt) {
            // Escape the aborted leading '<' so unclosed prefix can never form a tag in HTML5
            out.append("&lt;");
            out.append(text.substr(i + 1, j - (i + 1)));
            i = j;
            continue;
        }
        size_t tag_end = (j < n) ? (j + 1) : n;
        std::string_view attr_slice = text.substr(tag_content_start, (j < n ? j : n) - tag_content_start);
        bool self_closing = false;
        {
            size_t trim_end = attr_slice.size();
            while (trim_end > 0 && std::isspace(static_cast<unsigned char>(attr_slice[trim_end - 1]))) --trim_end;
            if (!is_closing && trim_end > 0 && attr_slice[trim_end - 1] == '/') {
                self_closing = true;
                attr_slice = attr_slice.substr(0, trim_end - 1);
            }
        }

        // 1. Strip paired dangerous tags (including namespaced & unclosed <script>)
        if (paired_strip.count(local_tag)) {
            stats["active_tags_removed"]++;
            if (is_closing || self_closing) {
                i = tag_end;
                continue;
            }
            // Skip everything until matching closing tag </[ns:]tag> (or EOF if unclosed!)
            size_t close_end = find_closing_tag_end(text, tag_end, local_tag);
            i = (close_end != std::string_view::npos) ? close_end : n;
            continue;
        }

        // 2. Strip void dangerous tags (<embed>, <base>)
        if (void_strip.count(local_tag)) {
            stats["active_tags_removed"]++;
            i = tag_end;
            continue;
        }

        // 3. Neutralize <form> / </form> -> <div> / </div>
        if (local_tag == "form") {
            if (!is_closing) {
                stats["forms_neutralized"]++;
                out.append("<div>");
            } else {
                out.append("</div>");
            }
            i = tag_end;
            continue;
        }

        // 3b. Sanitize CSS body inside <style>...</style> explicitly (avoiding global CSS escape decoding on HTML prose)
        // Escape '<' inside <style> so XHTML/SVG parsers cannot interpret embedded <script> tags
        if (local_tag == "style" && !is_closing && !self_closing) {
            size_t close_end = find_closing_tag_end(text, tag_end, "style");
            size_t close_start = n;
            if (close_end != std::string_view::npos) {
                close_start = text.rfind("</", close_end - 1);
                if (close_start == std::string_view::npos || close_start < tag_end) close_start = tag_end;
            }
            std::string css_body(text.substr(tag_end, close_start - tag_end));
            std::string clean_css = sanitize_css_fragment(std::move(css_body), strip_external_urls, stats);
            std::string safe_css;
            safe_css.reserve(clean_css.size());
            bool stripped_lt = false;
            for (char c : clean_css) {
                if (c == '<') {
                    safe_css.append("&lt;");
                    stripped_lt = true;
                } else {
                    safe_css.push_back(c);
                }
            }
            if (stripped_lt) stats["active_tags_removed"]++;
            out.append("<style>");
            out.append(safe_css);
            out.append("</style>");
            i = (close_end != std::string_view::npos) ? close_end : n;
            continue;
        }

        // Emit canonical closing tags for benign elements (strips any smuggled attributes on </tag ...>)
        if (is_closing) {
            if (!trim_ascii(attr_slice).empty()) {
                stats["active_tags_removed"]++;
            }
            out.append("</");
            out.append(raw_tag_name);
            out.push_back('>');
            i = tag_end;
            continue;
        }

        // Parse attributes cleanly (handles no-space attributes like src="x"onerror=1 and /onerror=1)
        std::vector<ParsedAttr> attrs;
        size_t ap = 0;
        while (ap < attr_slice.size()) {
            while (ap < attr_slice.size() &&
                   (std::isspace(static_cast<unsigned char>(attr_slice[ap])) || attr_slice[ap] == '/')) {
                ++ap;
            }
            if (ap >= attr_slice.size()) break;
            size_t an_start = ap;
            while (ap < attr_slice.size() &&
                   !std::isspace(static_cast<unsigned char>(attr_slice[ap])) &&
                   attr_slice[ap] != '=' && attr_slice[ap] != '/') {
                ++ap;
            }
            if (ap == an_start) {
                ++ap;
                continue;
            }
            ParsedAttr pa;
            pa.name = std::string(attr_slice.substr(an_start, ap - an_start));
            while (ap < attr_slice.size() && std::isspace(static_cast<unsigned char>(attr_slice[ap]))) ++ap;
            if (ap < attr_slice.size() && attr_slice[ap] == '=') {
                ++ap;
                pa.has_value = true;
                while (ap < attr_slice.size() && std::isspace(static_cast<unsigned char>(attr_slice[ap]))) ++ap;
                if (ap < attr_slice.size() && (attr_slice[ap] == '"' || attr_slice[ap] == '\'')) {
                    pa.quote = attr_slice[ap++];
                    size_t vs = ap;
                    while (ap < attr_slice.size() && attr_slice[ap] != pa.quote) ++ap;
                    pa.value = std::string(attr_slice.substr(vs, ap - vs));
                    if (ap < attr_slice.size() && attr_slice[ap] == pa.quote) ++ap;
                } else {
                    size_t vs = ap;
                    while (ap < attr_slice.size() && !std::isspace(static_cast<unsigned char>(attr_slice[ap]))) ++ap;
                    pa.value = std::string(attr_slice.substr(vs, ap - vs));
                    pa.quote = '"';
                }
            }
            attrs.push_back(std::move(pa));
        }

        // Check <meta http-equiv="refresh" ...> (entity-decoded so &#x72;efresh cannot bypass)
        if (local_tag == "meta") {
            bool is_refresh = false;
            for (const auto& a : attrs) {
                if (to_lower_ascii(a.name) == "http-equiv" && normalize_uri_for_check(a.value) == "refresh") {
                    is_refresh = true;
                    break;
                }
            }
            if (is_refresh) {
                stats["active_tags_removed"]++;
                i = tag_end;
                continue;
            }
        }

        // Check remote tracking <img src/srcset="http(s)://...">
        if (strip_external_urls && local_tag == "img") {
            bool is_remote_img = false;
            for (const auto& a : attrs) {
                std::string aname = to_lower_ascii(a.name);
                if ((aname == "src" && is_external_uri_value(a.value)) ||
                    (aname == "srcset" && has_external_srcset(a.value))) {
                    is_remote_img = true;
                    break;
                }
            }
            if (is_remote_img) {
                stats["remote_imgs_removed"]++;
                i = tag_end;
                continue;
            }
        }

        // Filter & sanitize attributes on benign tag
        std::string rebuilt = "<" + raw_tag_name;
        for (auto& a : attrs) {
            if (!is_valid_attr_name(a.name)) {
                stats["active_tags_removed"]++;
                continue;
            }
            std::string alow = to_lower_ascii(a.name);
            if (is_event_handler_attr(alow)) {
                stats["handlers_removed"]++;
                continue;
            }
            if (alow == "srcdoc" || alow == "ping") {
                stats["active_tags_removed"]++;
                continue;
            }
            if (a.has_value && alow == "style") {
                std::string dec_style = decode_html_entities_for_scheme(a.value);
                a.value = sanitize_css_fragment(std::move(dec_style), strip_external_urls, stats);
            } else if (a.has_value && (alow == "srcset" || alow == "imagesrcset")) {
                a.value = sanitize_srcset_value(a.value, strip_external_urls, stats);
            } else if (a.has_value && is_url_attr(alow)) {
                if (is_active_uri_value(a.value)) {
                    a.value = "#";
                    stats["active_uris_neutralized"]++;
                } else if (strip_external_urls && is_external_uri_value(a.value)) {
                    a.value = "#";
                    stats["external_urls_removed"]++;
                }
            }
            rebuilt.push_back(' ');
            rebuilt.append(a.name);
            if (a.has_value) {
                rebuilt.push_back('=');
                rebuilt.push_back(a.quote);
                rebuilt.append(escape_attr_quotes(a.value, a.quote));
                rebuilt.push_back(a.quote);
            }
        }
        if (self_closing) rebuilt.append("/>");
        else rebuilt.push_back('>');
        out.append(rebuilt);
        i = tag_end;
    }

    // Apply CSS sanitizer at top level ONLY for .css files (inline style="..." and <style>...</style> are handled above)
    if (ext == ".css") {
        out = sanitize_css_fragment(std::move(out), strip_external_urls, stats);
    }

    // Neutralize any remaining non-namespace external URLs (EPUB privacy CDR)
    if (strip_external_urls) {
        static const Regex kBareUrlRe(R"((?:https?|ftp|file)://[^\s"'<>)\]]+)", Regex::kCaseless);
        auto [t, _] = kBareUrlRe.replace_all(out, [&](const RegexMatch& m, std::string_view input) {
            std::string url(m.group(input, 0));
            if (is_std_namespace(url)) return url;
            stats["external_urls_removed"]++;
            return std::string("[external-url-removed]");
        });
        out = std::move(t);
    }

    return out;
}

std::string sanitize_epub_markup(std::string text, const std::string& ext,
                                 bool strip_external_urls, std::map<std::string, size_t>& stats) {
    // Run up to 16 passes until fixpoint to defeat deeply nested obfuscation (<scr<scr...>>);
    // if still not converged after 16 passes, escape all remaining '<' to guarantee safety.
    bool converged = false;
    for (int pass = 0; pass < 16; ++pass) {
        std::string next = sanitize_markup_pass(text, ext, strip_external_urls, stats);
        if (next == text) {
            converged = true;
            break;
        }
        text = std::move(next);
    }
    if (!converged) {
        std::string escaped;
        escaped.reserve(text.size());
        for (char c : text) {
            if (c == '<') escaped.append("&lt;");
            else escaped.push_back(c);
        }
        stats["active_tags_removed"]++;
        return escaped;
    }
    return text;
}

std::string decode_markup_bytes_to_utf8(const ByteVec& data) {
    std::string u16 = decode_utf16_bom_to_utf8(data);
    if (!u16.empty()) {
        // Normalize XML prolog encoding="UTF-16..." -> encoding="UTF-8" since output is UTF-8
        static const Regex kXmlUtf16EncRe(R"(encoding\s*=\s*["']utf-16[^"']*["'])", Regex::kCaseless);
        size_t pi_end = u16.find("?>");
        if (pi_end != std::string::npos && pi_end < 256) {
            auto [fixed_head, _] = kXmlUtf16EncRe.replace_all_literal(
                std::string_view(u16.data(), pi_end + 2), R"(encoding="UTF-8")");
            return fixed_head + u16.substr(pi_end + 2);
        }
        return u16;
    }
    return decode_utf8_replace(data.data(), data.size());
}

mode_t resolve_sanitized_mode(const std::string& source_path) {
    struct stat st{};
    if (!source_path.empty() && stat(source_path.c_str(), &st) == 0) {
        mode_t m = static_cast<mode_t>(st.st_mode & 0666);
        return (m & 0600) ? m : static_cast<mode_t>(m | 0600);
    }
    return 0600;
}

void write_bytes_atomic(const std::string& out_path, const uint8_t* data, size_t len,
                        const std::string& source_path = "",
                        const uint8_t* suffix = nullptr, size_t suffix_len = 0) {
    namespace fs = std::filesystem;
    fs::path dir = fs::path(out_path).parent_path();
    if (dir.empty()) dir = ".";
    std::string tmpl = (dir / "warden_cdr_XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = mkstemp(buf.data());
    if (fd < 0) {
        throw std::runtime_error("Cannot create temp file for sanitized output: " + out_path);
    }
    std::string tmp_path(buf.data());
    fchmod(fd, resolve_sanitized_mode(source_path));

    auto write_all = [&](const uint8_t* ptr, size_t total) {
        size_t written = 0;
        while (written < total) {
            size_t chunk = std::min<size_t>(total - written, 16ULL * 1024 * 1024);
            ssize_t n = write(fd, ptr + written, chunk);
            if (n < 0) {
                if (errno == EINTR) continue;
                close(fd);
                unlink(tmp_path.c_str());
                throw std::runtime_error("Failed writing sanitized output: " + out_path);
            }
            written += static_cast<size_t>(n);
        }
    };
    write_all(data, len);
    if (suffix && suffix_len > 0) write_all(suffix, suffix_len);
    (void)fsync(fd);
    if (close(fd) != 0) {
        unlink(tmp_path.c_str());
        throw std::runtime_error("Failed closing sanitized output: " + out_path);
    }
    if (rename(tmp_path.c_str(), out_path.c_str()) != 0) {
        unlink(tmp_path.c_str());
        throw std::runtime_error("Failed committing sanitized output to: " + out_path);
    }
}

void write_bytes_atomic(const std::string& out_path, const ByteVec& data, const std::string& source_path = "") {
    write_bytes_atomic(out_path, data.data(), data.size(), source_path);
}

bool sanitize_epub_or_zip(const std::string& source_path, const std::string& out_path,
                          bool is_epub, SanitizeResult& result) {
    const auto& rules = get_rules();
    const auto& lim = rules.limits;
    std::map<std::string, size_t> stats;

    std::string err;
    auto zin = ZipArchive::open_file(source_path, &err);
    if (!zin.has_value()) {
        result.notes.push_back("Could not open archive: " + err);
        return false;
    }

    // Per EPUB spec, 'mimetype' must be the very first entry and uncompressed (STORED)
    std::vector<size_t> order;
    order.reserve(zin->entries().size());
    bool saw_mimetype = false;
    for (size_t i = 0; i < zin->entries().size(); ++i) {
        if (zin->entries()[i].filename == "mimetype") {
            if (!saw_mimetype) {
                saw_mimetype = true;
                order.insert(order.begin(), i);
            }
        } else {
            order.push_back(i);
        }
    }

    ZipWriter zout;
    uint64_t total_uncomp_read = 0;
    std::set<std::string> emitted_names;

    for (size_t idx : order) {
        const auto& info = zin->entries()[idx];
        const std::string& name = info.filename;
        if (info.is_directory()) continue;
        if (is_zip_traversal(name) || info.is_symlink() || name.find('\0') != std::string::npos) {
            stats["skipped_traversal"]++;
            continue;
        }
        EntryFilenameRisks fn_risks = check_filename_risks(name);
        if (!fn_risks.bidi_codes.empty() || fn_risks.double_ext_exec) {
            stats["skipped_exec"]++;
            continue;
        }
        if (!emitted_names.insert(name).second) {
            continue; // deduplicate repeated filenames
        }

        std::string ext = path_ext_lower(name);
        std::string name_low = to_lower_ascii(name);
        if (is_epub && (rules.common.executable_extensions.count(ext) || name_low.find(".app/") != std::string::npos)) {
            stats["skipped_exec"]++;
            continue;
        }

        uint64_t rem_budget = (total_uncomp_read < lim.zip_max_total_uncomp_budget_bytes)
                                  ? (lim.zip_max_total_uncomp_budget_bytes - total_uncomp_read)
                                  : 0;
        if (info.uncompressed_size > lim.zip_max_entry_size_bytes || info.uncompressed_size > rem_budget) {
            result.notes.push_back("Skipped oversized entry '" + name + "' (exceeds CDR safety budget)");
            continue;
        }

        uint64_t entry_cap = std::min(lim.zip_max_entry_size_bytes, rem_budget);
        ZipReadResult rr = zin->read_entry(idx, entry_cap);
        if (rr.status != ZipReadStatus::Ok || rr.crc_mismatch) {
            result.notes.push_back("Skipped unreadable/corrupted entry '" + name + "': " + rr.error);
            continue;
        }
        total_uncomp_read = saturating_add_u64(total_uncomp_read, rr.data.size());

        ByteVec content = std::move(rr.data);
        ByteVec hdr(content.begin(), content.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(content.size(), 4096)));
        std::string inner_magic = detect_magic(hdr);

        if (rules.common.executable_types.count(inner_magic) && !rules.common.executable_extensions.count(ext)) {
            stats["skipped_exec"]++;
            continue;
        }

        bool is_active_web_ext = (ext == ".svg" || ext == ".html" || ext == ".htm" ||
                                  ext == ".xhtml" || ext == ".xml" || ext == ".rels");
        if (inner_magic == "PNG" || inner_magic == "JPEG") {
            std::string img_ext = (inner_magic == "PNG") ? ".png" : ".jpg";
            auto [cleaned, istats] = sanitize_image_bytes(img_ext, content);
            content = std::move(cleaned);
            stats["img_trailing_bytes_trimmed"] += istats.trailing_trimmed;
            stats["img_metadata_stripped"] += istats.metadata_stripped;
        } else if (is_epub && (rules.epub.markup_extensions.count(ext) || inner_magic == "XML_HTML")) {
            std::string text = decode_markup_bytes_to_utf8(content);
            std::string cleaned = sanitize_epub_markup(std::move(text), ext, true, stats);
            content.assign(reinterpret_cast<const uint8_t*>(cleaned.data()),
                           reinterpret_cast<const uint8_t*>(cleaned.data()) + cleaned.size());
        } else if (!is_epub && (is_active_web_ext || inner_magic == "XML_HTML")) {
            std::string text = decode_markup_bytes_to_utf8(content);
            std::string cleaned = sanitize_epub_markup(std::move(text), ext, false, stats);
            content.assign(reinterpret_cast<const uint8_t*>(cleaned.data()),
                           reinterpret_cast<const uint8_t*>(cleaned.data()) + cleaned.size());
        }

        if (!rules.common.executable_extensions.count(ext) &&
            !scan_embedded_exec_signatures(content).empty()) {
            stats["skipped_exec"]++;
            continue;
        }

        uint16_t method = (name == "mimetype") ? ZipWriter::kStored : ZipWriter::kDeflated;
        zout.add_entry(name, content, method);
    }

    ByteVec out_zip = zout.finish_to_buffer();
    write_bytes_atomic(out_path, out_zip, source_path);

    if (stats["skipped_traversal"])
        result.actions.push_back("Removed " + std::to_string(stats["skipped_traversal"]) + " path-traversal/symlink entry(ies)");
    if (stats["skipped_exec"])
        result.actions.push_back("Removed " + std::to_string(stats["skipped_exec"]) + " executable/disguised entry(ies)");
    if (stats["active_tags_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["active_tags_removed"]) + " active HTML/SVG tag(s)");
    if (stats["xxe_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["xxe_removed"]) + " external XML ENTITY/DOCTYPE declaration(s)");
    if (stats["handlers_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["handlers_removed"]) + " inline DOM event handler(s)");
    if (stats["remote_imgs_removed"])
        result.actions.push_back("Removed " + std::to_string(stats["remote_imgs_removed"]) + " remote tracking <img> tag(s)");
    if (stats["forms_neutralized"])
        result.actions.push_back("Neutralized " + std::to_string(stats["forms_neutralized"]) + " <form> tag(s)");
    if (stats["css_imports_removed"])
        result.actions.push_back("Removed " + std::to_string(stats["css_imports_removed"]) + " CSS @import rule(s)");
    if (stats["active_uris_neutralized"])
        result.actions.push_back("Neutralized " + std::to_string(stats["active_uris_neutralized"]) + " active javascript:/vbscript:/data: URI(s)");
    if (stats["external_urls_removed"])
        result.actions.push_back("Neutralized " + std::to_string(stats["external_urls_removed"]) +
                                 " external URL(s) (preserved standard XML namespaces)");
    if (stats["img_trailing_bytes_trimmed"])
        result.actions.push_back("Trimmed " + format_with_commas(static_cast<int64_t>(stats["img_trailing_bytes_trimmed"])) +
                                 " trailing bytes from inner image(s)");
    if (stats["img_metadata_stripped"])
        result.actions.push_back("Stripped " + std::to_string(stats["img_metadata_stripped"]) +
                                 " metadata chunk(s)/segment(s) from inner image(s)");
    if (result.actions.empty())
        result.actions.push_back("Rebuilt clean ZIP/EPUB container without trailing EOCD data");

    return true;
}

bool sanitize_image(const std::string& source_path, const std::string& out_path,
                    const std::string& ext, SanitizeResult& result) {
    ByteVec data = read_file_bytes(source_path);
    auto [cleaned, istats] = sanitize_image_bytes(ext, data);
    write_bytes_atomic(out_path, cleaned, source_path);
    if (istats.trailing_trimmed > 0) {
        result.actions.push_back("Trimmed " + format_with_commas(static_cast<int64_t>(istats.trailing_trimmed)) +
                                 " trailing bytes appended after image EOF");
    }
    if (istats.metadata_stripped > 0) {
        result.actions.push_back("Stripped " + std::to_string(istats.metadata_stripped) +
                                 " image metadata chunk(s)/segment(s)");
    }
    if (result.actions.empty()) {
        result.actions.push_back("Copied clean image (no trailing bytes or metadata found)");
    }
    return true;
}

bool sanitize_markup_standalone(const std::string& source_path, const std::string& out_path,
                                const std::string& ext, SanitizeResult& result) {
    ByteVec data = read_file_bytes(source_path);
    std::string text = decode_markup_bytes_to_utf8(data);
    std::map<std::string, size_t> stats;
    std::string cleaned = sanitize_epub_markup(std::move(text), ext, false, stats);
    write_bytes_atomic(out_path, reinterpret_cast<const uint8_t*>(cleaned.data()), cleaned.size(), source_path);

    if (stats["active_tags_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["active_tags_removed"]) + " active HTML/SVG tag(s)");
    if (stats["xxe_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["xxe_removed"]) + " external XML ENTITY/DOCTYPE declaration(s)");
    if (stats["handlers_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["handlers_removed"]) + " inline DOM event handler(s)");
    if (stats["active_uris_neutralized"])
        result.actions.push_back("Neutralized " + std::to_string(stats["active_uris_neutralized"]) + " active URI(s)");
    if (result.actions.empty())
        result.actions.push_back("Copied clean markup file (no active content found)");
    return true;
}

std::string find_executable_in_path(const std::string& name) {
    const char* path_env = std::getenv("PATH");
    if (!path_env) return "";
    std::istringstream iss(path_env);
    std::string dir;
    while (std::getline(iss, dir, ':')) {
        // Ignore empty or relative PATH components (prevents untrusted CWD execution)
        if (dir.empty() || dir[0] != '/') continue;
        std::string full = dir + "/" + name;
        struct stat st{};
        if (stat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode) && access(full.c_str(), X_OK) == 0) {
            return full;
        }
    }
    return "";
}

std::pair<int, std::string> run_subprocess(const std::vector<std::string>& argv,
                                           int timeout_sec = kSubprocessTimeoutSeconds) {
    if (argv.empty()) return {-1, "Empty argv"};
    // Build argv pointer array BEFORE fork() so the child calls only async-signal-safe operations
    std::vector<char*> cargv;
    cargv.reserve(argv.size() + 1);
    for (const auto& s : argv) cargv.push_back(const_cast<char*>(s.c_str()));
    cargv.push_back(nullptr);

    int pipefd[2];
    if (pipe(pipefd) != 0) return {-1, "pipe() failed"};

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return {-1, "fork() failed"};
    }
    if (pid == 0) {
        setpgid(0, 0);
        if (pipefd[0] > 2) close(pipefd[0]);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }
        dup2(pipefd[1], STDERR_FILENO);
        dup2(pipefd[1], STDOUT_FILENO);
        if (pipefd[1] > 2) close(pipefd[1]);

        // Close any other inherited file descriptors
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 1024;
        for (int fd = 3; fd < static_cast<int>(max_fd); ++fd) {
            close(fd);
        }

        // Apply CPU limit to untrusted PDF processing subprocess
        struct rlimit cpu_lim{};
        cpu_lim.rlim_cur = static_cast<rlim_t>(timeout_sec);
        cpu_lim.rlim_max = static_cast<rlim_t>(timeout_sec + 5);
        setrlimit(RLIMIT_CPU, &cpu_lim);

        execv(argv[0].c_str(), cargv.data());
        _exit(127);
    }

    close(pipefd[1]);
    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

    std::string output;
    char buf[1024];
    bool timed_out = false;
    bool pipe_open = true;
    bool exited = false;
    int status = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);

    while (!exited) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            break;
        }
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

        if (pipe_open) {
            struct pollfd pfd{};
            pfd.fd = pipefd[0];
            pfd.events = POLLIN;
            int prc = poll(&pfd, 1, std::min(rem_ms, 200));
            if (prc < 0) {
                if (errno == EINTR) continue;
                close(pipefd[0]);
                pipe_open = false;
            } else if (prc > 0) {
                if (pfd.revents & (POLLERR | POLLNVAL)) {
                    close(pipefd[0]);
                    pipe_open = false;
                } else if (pfd.revents & (POLLIN | POLLHUP)) {
                    ssize_t n = read(pipefd[0], buf, sizeof(buf));
                    if (n > 0) {
                        if (output.size() < kSubprocessMaxOutputBytes) {
                            size_t take = std::min<size_t>(static_cast<size_t>(n), kSubprocessMaxOutputBytes - output.size());
                            output.append(buf, take);
                        }
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        close(pipefd[0]);
                        pipe_open = false;
                    }
                }
            }
        } else {
            // Child closed stdout/stderr early; still enforce wall-clock deadline while waiting for exit
            poll(nullptr, 0, std::min(rem_ms, 50));
        }

        pid_t wr = waitpid(pid, &status, WNOHANG);
        if (wr == pid) {
            exited = true;
        } else if (wr < 0 && errno != EINTR) {
            break;
        }
    }
    if (pipe_open) close(pipefd[0]);

    if (!exited) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
    }
    if (timed_out) {
        return {-1, "Subprocess timed out after " + std::to_string(timeout_sec) + "s"};
    }
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return {code, output};
}

std::string create_safe_temp_pdf_path(const std::string& out_path, const std::string& source_path) {
    namespace fs = std::filesystem;
    fs::path dir = fs::path(out_path).parent_path();
    if (dir.empty()) dir = ".";
    std::string tmpl = (dir / "warden_cdr_XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = mkstemp(buf.data());
    if (fd < 0) return "";
    fchmod(fd, resolve_sanitized_mode(source_path));
    close(fd);
    return std::string(buf.data());
}

std::string escape_gs_percent(const std::string& path) {
    std::string out;
    out.reserve(path.size());
    for (char c : path) {
        if (c == '%') out.append("%%");
        else out.push_back(c);
    }
    return out;
}

bool sanitize_pdf(const std::string& source_path, const std::string& out_path,
                  const FileReport& before, SanitizeResult& result) {
    namespace fs = std::filesystem;

    std::string gs = find_executable_in_path("gs");
    if (!gs.empty()) {
        std::string tmp_out = create_safe_temp_pdf_path(out_path, source_path);
        if (!tmp_out.empty()) {
            // Double '%' in -sOutputFile= so Ghostscript never expands printf specifiers in parent dir names
            auto [rc, out] = run_subprocess({
                gs, "-dSAFER", "-dBATCH", "-dNOPAUSE", "-q",
                "-sDEVICE=pdfwrite", "-dPDFSETTINGS=/prepress",
                "-sOutputFile=" + escape_gs_percent(tmp_out), "--", source_path
            });
            std::error_code ec;
            if (rc == 0 && fs::exists(tmp_out, ec) && !ec) {
                auto sz = fs::file_size(tmp_out, ec);
                if (!ec && sz > 0) {
                    fs::rename(tmp_out, out_path, ec);
                    if (!ec) {
                        result.actions.push_back("Reconstructed PDF cleanly via Ghostscript (CDR pdfwrite -dSAFER)");
                        return true;
                    }
                }
            }
            fs::remove(tmp_out, ec);
            result.notes.push_back("Ghostscript rebuild failed: " + trim_ascii(out).substr(0, 200));
        }
    }

    // qpdf --linearize only rebuilds structure; it does NOT strip active threats (JS/Launch/OpenAction)
    if (before.verdict != Verdict::RED) {
        std::string qpdf = find_executable_in_path("qpdf");
        if (!qpdf.empty()) {
            std::string tmp_out = create_safe_temp_pdf_path(out_path, source_path);
            if (!tmp_out.empty()) {
                auto [rc, out] = run_subprocess({qpdf, "--linearize", "--", source_path, tmp_out});
                std::error_code ec;
                if ((rc == 0 || rc == 3) && fs::exists(tmp_out, ec) && !ec) {
                    auto sz = fs::file_size(tmp_out, ec);
                    if (!ec && sz > 0) {
                        fs::rename(tmp_out, out_path, ec);
                        if (!ec) {
                            result.actions.push_back("Rebuilt PDF object/xref structure cleanly via qpdf");
                            return true;
                        }
                    }
                }
                fs::remove(tmp_out, ec);
            }
        }
    }

    // Pure fallback: strip trailing data after last %%EOF (only when that is the sole issue or gs is absent)
    MappedFile mapped = MappedFile::open(source_path);
    static const uint8_t kEof[5] = {'%', '%', 'E', 'O', 'F'};
    size_t idx = rfind_bytes(mapped.data(), mapped.size(), kEof, 5);
    if (idx != std::string::npos && mapped.size() > idx + 7) {
        static const uint8_t kNl[1] = {'\n'};
        size_t keep_len = idx + 5;
        size_t trimmed = mapped.size() - (keep_len + 1);
        write_bytes_atomic(out_path, mapped.data(), keep_len, source_path, kNl, 1);
        result.actions.push_back("Trimmed " + format_with_commas(static_cast<int64_t>(trimmed)) +
                                 " trailing bytes after last %%EOF");
        result.notes.push_back(
            "For full PDF CDR reconstruction (removing JS/URIs/corrupted ObjStms), install Ghostscript: brew install ghostscript");
        return true;
    }

    result.notes.push_back(
        "Full PDF CDR reconstruction requires Ghostscript (install with: brew install ghostscript). "
        "Alternatively, if you already audited a YELLOW PDF, use 'warden --allow <file> --reason ...'.");
    return false;
}

} // namespace

JsonValue SanitizeResult::to_json() const {
    JsonValue o = JsonValue::object();
    o["source_path"] = source_path;
    o["output_path"] = output_path.has_value() ? JsonValue(*output_path) : JsonValue(nullptr);
    o["success"] = success;

    JsonValue jacts = JsonValue::array();
    for (const auto& a : actions) jacts.as_array().emplace_back(a);
    o["actions"] = std::move(jacts);

    JsonValue jnotes = JsonValue::array();
    for (const auto& n : notes) jnotes.as_array().emplace_back(n);
    o["notes"] = std::move(jnotes);

    o["before_verdict"] = before_report.has_value() ? JsonValue(verdict_to_string(before_report->verdict)) : JsonValue(nullptr);
    o["after_verdict"] = after_report.has_value() ? JsonValue(verdict_to_string(after_report->verdict)) : JsonValue(nullptr);
    o["after_report"] = after_report.has_value() ? after_report->to_json() : JsonValue(nullptr);
    return o;
}

std::string default_clean_path(const std::string& path) {
    namespace fs = std::filesystem;
    fs::path abs_p = fs::absolute(path).lexically_normal();
    fs::path dir = abs_p.parent_path();
    std::string stem = abs_p.stem().string();
    std::string ext = abs_p.extension().string();
    constexpr std::string_view kSuffix = ".clean";
    if (stem.size() >= kSuffix.size() && stem.compare(stem.size() - kSuffix.size(), kSuffix.size(), kSuffix) == 0) {
        return (dir / (stem + ".2" + ext)).string();
    }
    return (dir / (stem + ".clean" + ext)).string();
}

SanitizeResult sanitize_file(const std::string& source_path, const std::optional<std::string>& out_path) {
    namespace fs = std::filesystem;
    std::string abs_src = fs::absolute(source_path).lexically_normal().string();
    std::string target = out_path.has_value()
                             ? fs::absolute(*out_path).lexically_normal().string()
                             : default_clean_path(abs_src);

    std::error_code ec;
    if (fs::is_symlink(target, ec)) {
        SanitizeResult r;
        r.source_path = abs_src;
        r.success = false;
        r.notes.push_back("Refusing to write sanitized output through a symlink: " + target);
        return r;
    }

    if (target == abs_src || (fs::exists(target, ec) && !ec && fs::equivalent(abs_src, target, ec) && !ec)) {
        SanitizeResult r;
        r.source_path = abs_src;
        r.success = false;
        r.notes.push_back("Refusing to overwrite original file in place; choose a different --out path.");
        return r;
    }

    FileReport before = scan_file(abs_src);
    SanitizeResult res;
    res.source_path = abs_src;
    res.output_path = target;
    res.success = false;
    res.before_report = before;

    bool ok = false;
    const std::string& dtype = before.detected_type;
    if (dtype == "EPUB") {
        ok = sanitize_epub_or_zip(abs_src, target, true, res);
    } else if (dtype == "ZIP") {
        ok = sanitize_epub_or_zip(abs_src, target, false, res);
    } else if (dtype == "PNG") {
        ok = sanitize_image(abs_src, target, ".png", res);
    } else if (dtype == "JPEG") {
        ok = sanitize_image(abs_src, target, ".jpg", res);
    } else if (dtype == "PDF") {
        ok = sanitize_pdf(abs_src, target, before, res);
    } else if (dtype == "XML_HTML" || before.extension == ".svg" || before.extension == ".html" ||
               before.extension == ".htm" || before.extension == ".xhtml" ||
               before.extension == ".xml" || before.extension == ".rels") {
        ok = sanitize_markup_standalone(abs_src, target, before.extension, res);
    } else {
        res.notes.push_back("CDR sanitization is not supported for file type '" + dtype + "'.");
    }

    if (!ok) {
        res.output_path = std::nullopt;
        return res;
    }

    res.success = true;
    res.after_report = scan_file(target);
    return res;
}

} // namespace warden
