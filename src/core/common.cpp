#include "core/common.hpp"
#include "core/rules.hpp"

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <sys/xattr.h>
#endif

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <stdexcept>

namespace warden {

namespace {

bool is_valid_utf8(const uint8_t* data, size_t len, std::vector<uint32_t>& codepoints) {
    codepoints.clear();
    size_t i = 0;
    while (i < len) {
        uint8_t c = data[i];
        if (c < 0x80) {
            codepoints.push_back(c);
            ++i;
        } else if ((c & 0xE0) == 0xC0) {
            if (i + 1 >= len || (data[i + 1] & 0xC0) != 0x80) return false;
            uint32_t cp = ((c & 0x1Fu) << 6) | (data[i + 1] & 0x3Fu);
            if (cp < 0x80) return false;
            codepoints.push_back(cp);
            i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            if (i + 2 >= len || (data[i + 1] & 0xC0) != 0x80 || (data[i + 2] & 0xC0) != 0x80) return false;
            uint32_t cp = ((c & 0x0Fu) << 12) | ((data[i + 1] & 0x3Fu) << 6) | (data[i + 2] & 0x3Fu);
            if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
            codepoints.push_back(cp);
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            if (i + 3 >= len || (data[i + 1] & 0xC0) != 0x80 ||
                (data[i + 2] & 0xC0) != 0x80 || (data[i + 3] & 0xC0) != 0x80) return false;
            uint32_t cp = ((c & 0x07u) << 18) | ((data[i + 1] & 0x3Fu) << 12) |
                          ((data[i + 2] & 0x3Fu) << 6) | (data[i + 3] & 0x3Fu);
            if (cp < 0x10000 || cp > 0x10FFFF) return false;
            codepoints.push_back(cp);
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

std::vector<uint32_t> decode_utf8_codepoints_lenient(std::string_view s) {
    std::vector<uint32_t> cps;
    const auto* data = reinterpret_cast<const uint8_t*>(s.data());
    size_t len = s.size();
    size_t i = 0;
    while (i < len) {
        uint8_t c = data[i];
        if (c < 0x80) {
            cps.push_back(c);
            ++i;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < len && (data[i + 1] & 0xC0) == 0x80) {
            cps.push_back(((c & 0x1Fu) << 6) | (data[i + 1] & 0x3Fu));
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < len &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80) {
            cps.push_back(((c & 0x0Fu) << 12) | ((data[i + 1] & 0x3Fu) << 6) | (data[i + 2] & 0x3Fu));
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < len &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80 &&
                   (data[i + 3] & 0xC0) == 0x80) {
            cps.push_back(((c & 0x07u) << 18) | ((data[i + 1] & 0x3Fu) << 12) |
                          ((data[i + 2] & 0x3Fu) << 6) | (data[i + 3] & 0x3Fu));
            i += 4;
        } else {
            ++i;
        }
    }
    return cps;
}

#ifdef __APPLE__
std::optional<ByteVec> get_xattr_bytes(const std::string& path, const std::string& attr_name) {
    ssize_t sz = getxattr(path.c_str(), attr_name.c_str(), nullptr, 0, 0, 0);
    if (sz <= 0) return std::nullopt;
    ByteVec buf(static_cast<size_t>(sz));
    ssize_t got = getxattr(path.c_str(), attr_name.c_str(), buf.data(), buf.size(), 0, 0);
    if (got <= 0) return std::nullopt;
    buf.resize(static_cast<size_t>(got));
    return buf;
}

std::vector<std::string> parse_plist_string_array(const ByteVec& data) {
    std::vector<std::string> out;
    CFDataRef cf_data = CFDataCreateWithBytesNoCopy(
        kCFAllocatorDefault, data.data(), static_cast<CFIndex>(data.size()), kCFAllocatorNull);
    if (!cf_data) return out;

    CFPropertyListRef plist = CFPropertyListCreateWithData(
        kCFAllocatorDefault, cf_data, kCFPropertyListImmutable, nullptr, nullptr);
    CFRelease(cf_data);
    if (!plist) return out;

    if (CFGetTypeID(plist) == CFArrayGetTypeID()) {
        CFArrayRef arr = static_cast<CFArrayRef>(plist);
        CFIndex cnt = CFArrayGetCount(arr);
        for (CFIndex i = 0; i < cnt; ++i) {
            CFTypeRef elem = CFArrayGetValueAtIndex(arr, i);
            if (elem && CFGetTypeID(elem) == CFStringGetTypeID()) {
                CFStringRef str = static_cast<CFStringRef>(elem);
                CFIndex max_sz = CFStringGetMaximumSizeForEncoding(CFStringGetLength(str), kCFStringEncodingUTF8) + 1;
                std::string s(static_cast<size_t>(max_sz), '\0');
                if (CFStringGetCString(str, s.data(), max_sz, kCFStringEncodingUTF8)) {
                    s.resize(std::strlen(s.c_str()));
                    if (!s.empty()) out.push_back(std::move(s));
                }
            }
        }
    }
    CFRelease(plist);
    return out;
}
#endif

} // namespace

FileHashStats compute_sha256_and_entropy(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Cannot open file: " + path);
    }

    FileHashStats stats;
    std::array<uint64_t, 256> counts{};
    uint8_t chunk[65536];

#ifdef __APPLE__
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
#endif

    while (ifs) {
        ifs.read(reinterpret_cast<char*>(chunk), sizeof(chunk));
        auto got = static_cast<size_t>(ifs.gcount());
        if (got == 0) break;
        if (stats.header.empty()) {
            size_t hlen = std::min<size_t>(got, 4096);
            stats.header.assign(chunk, chunk + hlen);
        }
#ifdef __APPLE__
        CC_SHA256_Update(&ctx, chunk, static_cast<CC_LONG>(got));
#endif
        stats.size += got;
        for (size_t i = 0; i < got; ++i) {
            counts[chunk[i]]++;
        }
    }

#ifdef __APPLE__
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    stats.sha256 = encode_hex(digest, sizeof(digest));
#endif

    if (stats.size > 0) {
        double ent = 0.0;
        double total_d = static_cast<double>(stats.size);
        for (uint64_t c : counts) {
            if (c > 0) {
                double p = static_cast<double>(c) / total_d;
                ent -= p * std::log2(p);
            }
        }
        stats.entropy = ent;
    }

    return stats;
}

std::string detect_magic(const ByteVec& header) {
    if (header.empty()) return "EMPTY";
    const auto& common = get_rules().common;
    for (const auto& sig : common.magic_signatures) {
        if (sig.matches(header)) {
            return sig.file_type;
        }
    }

    // Check if valid UTF-8 / printable text
    size_t sample_len = std::min<size_t>(header.size(), 1024);
    bool has_nul = false;
    for (size_t i = 0; i < sample_len; ++i) {
        if (header[i] == 0) {
            has_nul = true;
            break;
        }
    }
    if (!has_nul) {
        std::vector<uint32_t> cps;
        if (is_valid_utf8(header.data(), sample_len, cps)) {
            size_t ctrl = 0;
            for (uint32_t cp : cps) {
                if (cp < 32 && cp != '\r' && cp != '\n' && cp != '\t') ++ctrl;
            }
            if (static_cast<double>(ctrl) / static_cast<double>(std::max<size_t>(cps.size(), 1)) < 0.05) {
                std::string_view text(reinterpret_cast<const char*>(header.data()), sample_len);
                size_t pos = 0;
                while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos]))) ++pos;
                auto stripped = text.substr(pos);
                for (const auto& prefix : common.xml_html_prefixes) {
                    if (stripped.size() >= prefix.size() &&
                        stripped.substr(0, prefix.size()) == prefix) {
                        return "XML_HTML";
                    }
                }
                return "TEXT";
            }
        }
    }

    return "RAW_BINARY";
}

std::string get_extension(const std::string& path) {
    namespace fs = std::filesystem;
    std::string base = fs::path(path).filename().string();
    if (!base.empty() && base[0] == '.' && std::count(base.begin(), base.end(), '.') == 1) {
        return "";
    }
    size_t dot = base.rfind('.');
    if (dot == std::string::npos || dot == 0) return "";
    return to_lower_ascii(base.substr(dot));
}

void inspect_filename(const std::string& path, FileReport& report) {
    namespace fs = std::filesystem;
    const auto& common = get_rules().common;
    std::string base = fs::path(path).filename().string();

    // 1. Unicode Bidi override spoofing (e.g. U+202E)
    std::set<std::string> found_bidi;
    for (uint32_t cp : decode_utf8_codepoints_lenient(base)) {
        if (common.bidi_codepoints.count(cp)) {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "U+%04X", cp);
            found_bidi.insert(buf);
        }
    }
    if (!found_bidi.empty()) {
        std::vector<std::string> sorted_bidi(found_bidi.begin(), found_bidi.end());
        report.add(
            Severity::DANGER,
            "FILENAME_BIDI_SPOOF",
            "Filename contains Unicode directional override characters (" + join_strings(sorted_bidi, ", ") + ")",
            "'" + base + "'");
    }

    // 2. Double extension executable disguise (e.g. book.pdf.command, song.mp3.app)
    std::string low = to_lower_ascii(base);
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t dot = low.find('.', start);
        if (dot == std::string::npos) {
            parts.push_back(low.substr(start));
            break;
        }
        parts.push_back(low.substr(start, dot - start));
        start = dot + 1;
    }
    if (parts.size() >= 3) {
        std::string last_ext = "." + parts[parts.size() - 1];
        std::string prev_ext = "." + parts[parts.size() - 2];
        if (common.executable_extensions.count(last_ext) &&
            common.non_exec_document_or_media_exts.count(prev_ext)) {
            report.add(
                Severity::DANGER,
                "FILENAME_DOUBLE_EXT_EXEC",
                "Suspicious double extension disguising executable '" + last_ext + "' as '" + prev_ext + "'",
                base);
        }
    }
}

void inspect_extension_vs_magic(FileReport& report) {
    const auto& common = get_rules().common;
    const std::string& ext = report.extension;
    const std::string& dtype = report.detected_type;

    if (dtype == "EMPTY") {
        report.add(Severity::INFO, "FILE_EMPTY", "File is empty (0 bytes)");
        return;
    }

    // Executable disguised with document/media/archive extension -> DANGER
    if (common.executable_types.count(dtype) && common.non_exec_document_or_media_exts.count(ext)) {
        report.add(
            Severity::DANGER,
            "EXTENSION_SPOOF_EXEC",
            "Executable/script (" + dtype + ") disguised with '" + ext + "' extension");
        return;
    }

    // Standalone executable/script -> WARN
    if (common.executable_types.count(dtype) || common.executable_extensions.count(ext)) {
        report.add(
            Severity::WARN,
            "EXECUTABLE_FILE",
            "File is an executable or script (type=" + dtype + ", ext=" +
                (ext.empty() ? std::string("none") : ext) + ") — do not run unless trusted");
        return;
    }

    // Non-executable mismatch
    auto it = common.expected_types.find(ext);
    if (it != common.expected_types.end() && !it->second.count(dtype)) {
        report.add(
            Severity::WARN,
            "EXTENSION_MISMATCH",
            "Extension '" + ext + "' does not match detected file type '" + dtype + "'");
    }
}

void inspect_macos_metadata(const std::string& path, FileReport& report) {
#ifdef __APPLE__
    namespace fs = std::filesystem;
    const auto& common = get_rules().common;

    // Resource fork
    std::string rsrc_path = path + "/..namedfork/rsrc";
    std::error_code ec;
    if (fs::exists(rsrc_path, ec)) {
        auto sz = fs::file_size(rsrc_path, ec);
        if (!ec) {
            report.resource_fork_size = sz;
            if (sz > 0) {
                report.add(
                    Severity::WARN,
                    "MACOS_RESOURCE_FORK",
                    "Non-empty macOS resource fork detected (" + format_with_commas(static_cast<int64_t>(sz)) + " bytes)");
            }
        }
    }

    // Quarantine attribute
    if (auto q = get_xattr_bytes(path, common.macos_xattr_quarantine)) {
        std::string s = decode_utf8_replace(q->data(), q->size());
        while (!s.empty() && s.back() == '\0') s.pop_back();
        if (!s.empty()) report.quarantine = std::move(s);
    }

    // WhereFroms attribute (binary plist of URLs)
    if (auto wf = get_xattr_bytes(path, common.macos_xattr_where_from)) {
        report.where_from = parse_plist_string_array(*wf);
    }
#else
    (void)path;
    (void)report;
#endif
}

std::vector<std::pair<size_t, std::string>> scan_embedded_exec_signatures(
    const uint8_t* data, size_t len, size_t start_offset) {
    std::vector<std::pair<size_t, std::string>> hits;
    if (!data || start_offset >= len) return hits;

    const auto& sigs = get_rules().common.polyglot_exec_sigs;
    for (const auto& [sig, label] : sigs) {
        size_t pos = find_bytes(data, len, sig.data(), sig.size(), start_offset);
        while (pos != std::string::npos) {
            hits.emplace_back(pos, label);
            if (hits.size() >= 20) return hits;
            pos = find_bytes(data, len, sig.data(), sig.size(), pos + sig.size());
        }
    }
    return hits;
}

} // namespace warden
