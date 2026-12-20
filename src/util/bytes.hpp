#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace warden {

using ByteVec = std::vector<uint8_t>;

inline uint16_t read_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t read_le64(const uint8_t* p) {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

inline uint16_t read_be16(const uint8_t* p) {
    return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
}

inline uint32_t read_be24(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 16) |
           (static_cast<uint32_t>(p[1]) << 8) |
           static_cast<uint32_t>(p[2]);
}

inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline uint64_t read_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(read_be32(p)) << 32) |
           static_cast<uint64_t>(read_be32(p + 4));
}

inline void write_le16(ByteVec& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

inline void write_le32(ByteVec& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

inline std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

inline std::string to_upper_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return out;
}

inline std::string trim_ascii(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return std::string(s.substr(start, end - start));
}

inline std::string format_with_commas(int64_t value) {
    bool neg = value < 0;
    uint64_t abs_v = neg ? static_cast<uint64_t>(-value) : static_cast<uint64_t>(value);
    std::string s = std::to_string(abs_v);
    std::string out;
    out.reserve(s.size() + s.size() / 3 + (neg ? 1 : 0));
    if (neg) out.push_back('-');
    size_t rem = s.size() % 3;
    for (size_t i = 0; i < s.size(); ++i) {
        if (i > 0 && (i % 3 == rem)) out.push_back(',');
        out.push_back(s[i]);
    }
    return out;
}

inline ByteVec decode_hex(std::string_view hex) {
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if (!std::isspace(static_cast<unsigned char>(c))) clean.push_back(c);
    }
    if (clean.size() % 2 != 0) {
        throw std::runtime_error("Invalid odd-length hex string");
    }
    ByteVec out;
    out.reserve(clean.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < clean.size(); i += 2) {
        int hi = nib(clean[i]);
        int lo = nib(clean[i + 1]);
        if (hi < 0 || lo < 0) throw std::runtime_error("Invalid hex character");
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

inline std::string encode_hex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

inline ByteVec ascii_to_bytes(std::string_view s) {
    return ByteVec(reinterpret_cast<const uint8_t*>(s.data()),
                   reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

inline std::string bytes_to_string(const ByteVec& b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

inline std::string bytes_to_string(const uint8_t* data, size_t len) {
    return std::string(reinterpret_cast<const char*>(data), len);
}

inline std::string_view bytes_to_sv(const ByteVec& b) {
    return std::string_view(reinterpret_cast<const char*>(b.data()), b.size());
}

inline size_t find_bytes(const uint8_t* haystack, size_t hlen,
                         const uint8_t* needle, size_t nlen, size_t start = 0) {
    if (nlen == 0) return start <= hlen ? start : std::string::npos;
    if (start + nlen > hlen) return std::string::npos;
    std::string_view h(reinterpret_cast<const char*>(haystack), hlen);
    std::string_view n(reinterpret_cast<const char*>(needle), nlen);
    return h.find(n, start);
}

inline size_t rfind_bytes(const uint8_t* haystack, size_t hlen,
                          const uint8_t* needle, size_t nlen) {
    if (nlen == 0) return hlen;
    if (nlen > hlen) return std::string::npos;
    std::string_view h(reinterpret_cast<const char*>(haystack), hlen);
    std::string_view n(reinterpret_cast<const char*>(needle), nlen);
    return h.rfind(n);
}

inline size_t find_bytes(const ByteVec& haystack, const ByteVec& needle, size_t start = 0) {
    return find_bytes(haystack.data(), haystack.size(), needle.data(), needle.size(), start);
}

inline size_t rfind_bytes(const ByteVec& haystack, const ByteVec& needle) {
    return rfind_bytes(haystack.data(), haystack.size(), needle.data(), needle.size());
}

inline ByteVec read_file_bytes(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) throw std::runtime_error("Cannot open file: " + path);
    auto sz = ifs.tellg();
    if (sz < 0) throw std::runtime_error("Cannot stat file: " + path);
    ByteVec buf(static_cast<size_t>(sz));
    ifs.seekg(0);
    if (sz > 0 && !ifs.read(reinterpret_cast<char*>(buf.data()), sz)) {
        throw std::runtime_error("Failed reading file: " + path);
    }
    return buf;
}

inline void write_file_bytes(const std::string& path, const uint8_t* data, size_t len) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) throw std::runtime_error("Cannot open file for writing: " + path);
    if (len > 0 && !ofs.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len))) {
        throw std::runtime_error("Failed writing file: " + path);
    }
}

inline void write_file_bytes(const std::string& path, const ByteVec& data) {
    write_file_bytes(path, data.data(), data.size());
}

inline std::string join_strings(const std::vector<std::string>& items, std::string_view sep, size_t limit = 0) {
    std::string out;
    size_t n = (limit > 0 && limit < items.size()) ? limit : items.size();
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) out.append(sep);
        out.append(items[i]);
    }
    return out;
}

inline void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        // Replacement char U+FFFD
        out.append("\xEF\xBF\xBD");
    }
}

// Sanitize arbitrary bytes to valid UTF-8 (replacing invalid sequences with U+FFFD),
// matching Python's .decode("utf-8", errors="replace").
inline std::string decode_utf8_replace(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(len);
    size_t i = 0;
    while (i < len) {
        uint8_t c = data[i];
        if (c < 0x80) {
            out.push_back(static_cast<char>(c));
            ++i;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < len && (data[i + 1] & 0xC0) == 0x80) {
            uint32_t cp = ((c & 0x1F) << 6) | (data[i + 1] & 0x3F);
            if (cp >= 0x80) {
                out.push_back(static_cast<char>(data[i]));
                out.push_back(static_cast<char>(data[i + 1]));
                i += 2;
            } else {
                out.append("\xEF\xBF\xBD");
                ++i;
            }
        } else if ((c & 0xF0) == 0xE0 && i + 2 < len &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80) {
            uint32_t cp = ((c & 0x0F) << 12) | ((data[i + 1] & 0x3F) << 6) | (data[i + 2] & 0x3F);
            if (cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF)) {
                out.append(reinterpret_cast<const char*>(data + i), 3);
                i += 3;
            } else {
                out.append("\xEF\xBF\xBD");
                ++i;
            }
        } else if ((c & 0xF8) == 0xF0 && i + 3 < len &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80 &&
                   (data[i + 3] & 0xC0) == 0x80) {
            uint32_t cp = ((c & 0x07) << 18) | ((data[i + 1] & 0x3F) << 12) |
                          ((data[i + 2] & 0x3F) << 6) | (data[i + 3] & 0x3F);
            if (cp >= 0x10000 && cp <= 0x10FFFF) {
                out.append(reinterpret_cast<const char*>(data + i), 4);
                i += 4;
            } else {
                out.append("\xEF\xBF\xBD");
                ++i;
            }
        } else {
            out.append("\xEF\xBF\xBD");
            ++i;
        }
    }
    return out;
}

// Decode latin-1 bytes to UTF-8 string.
inline std::string decode_latin1_to_utf8(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        append_utf8(out, data[i]);
    }
    return out;
}

} // namespace warden
