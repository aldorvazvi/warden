#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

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

inline std::string_view trim_ascii_sv(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

inline std::string trim_ascii(std::string_view s) {
    return std::string(trim_ascii_sv(s));
}

inline bool add_overflows_u64(uint64_t a, uint64_t b) {
    return b > (UINT64_MAX - a);
}

inline uint64_t saturating_add_u64(uint64_t a, uint64_t b) {
    return add_overflows_u64(a, b) ? UINT64_MAX : (a + b);
}

inline bool range_in_bounds(uint64_t offset, uint64_t length, uint64_t total) {
    return offset <= total && length <= (total - offset);
}

inline std::string sanitize_terminal_string(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == 0x1B) {
            // Strip ANSI CSI (\x1b[...cmd) or OSC (\x1b]...BEL/ST) or 2-byte ESC sequences
            ++i;
            if (i < s.size() && s[i] == '[') {
                ++i;
                while (i < s.size()) {
                    unsigned char b = static_cast<unsigned char>(s[i++]);
                    if (b >= 0x40 && b <= 0x7E) break;
                }
            } else if (i < s.size() && s[i] == ']') {
                ++i;
                while (i < s.size()) {
                    unsigned char b = static_cast<unsigned char>(s[i++]);
                    if (b == 0x07) break;
                    if (b == 0x1B && i < s.size() && s[i] == '\\') {
                        ++i;
                        break;
                    }
                }
            } else if (i < s.size()) {
                ++i;
            }
            continue;
        }
        // Strip C0 control chars (except space) and DEL
        if (c < 0x20 || c == 0x7F) {
            out.push_back('?');
            ++i;
            continue;
        }
        // Strip UTF-8 encoded C1 controls (U+0080..U+009F -> C2 80..C2 9F)
        if (c == 0xC2 && i + 1 < s.size()) {
            unsigned char nxt = static_cast<unsigned char>(s[i + 1]);
            if (nxt >= 0x80 && nxt <= 0x9F) {
                out.push_back('?');
                i += 2;
                continue;
            }
        }
        // Strip UTF-8 Unicode Bidi override / isolate controls (U+200E..200F, U+202A..202E, U+2066..2069)
        if (c == 0xE2 && i + 2 < s.size()) {
            unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
            unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
            bool is_bidi = (b1 == 0x80 && (b2 == 0x8E || b2 == 0x8F || (b2 >= 0xAA && b2 <= 0xAE))) ||
                           (b1 == 0x81 && (b2 >= 0xA6 && b2 <= 0xA9));
            if (is_bidi) {
                out.push_back('?');
                i += 3;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
        ++i;
    }
    return out;
}

inline std::string format_with_commas(int64_t value) {
    bool neg = value < 0;
    uint64_t abs_v = neg ? (0ULL - static_cast<uint64_t>(value)) : static_cast<uint64_t>(value);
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
    if (start > hlen || nlen > hlen - start) return std::string::npos;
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

inline constexpr uint64_t kDefaultMaxReadBytes = 512ULL * 1024 * 1024;

inline ByteVec read_file_bytes(const std::string& path, uint64_t max_bytes = kDefaultMaxReadBytes) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) throw std::runtime_error("Cannot open file: " + path);
    auto sz = ifs.tellg();
    if (sz < 0) throw std::runtime_error("Cannot stat file: " + path);
    uint64_t usz = static_cast<uint64_t>(sz);
    if (max_bytes > 0 && usz > max_bytes) {
        throw std::runtime_error("File exceeds maximum in-memory read limit (" +
                                 format_with_commas(static_cast<int64_t>(max_bytes)) + " bytes): " + path);
    }
    ByteVec buf(static_cast<size_t>(usz));
    ifs.seekg(0);
    if (usz > 0 && !ifs.read(reinterpret_cast<char*>(buf.data()), sz)) {
        throw std::runtime_error("Failed reading file: " + path);
    }
    return buf;
}

// Read-only memory-mapped view of a regular file (zero heap allocation for multi-GB files).
class MappedFile {
public:
    MappedFile() = default;
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    MappedFile(MappedFile&& other) noexcept
        : data_(other.data_),
          size_(other.size_),
          mapped_(other.mapped_),
          fallback_(std::move(other.fallback_)) {
        other.data_ = nullptr;
        other.size_ = 0;
        other.mapped_ = false;
    }

    MappedFile& operator=(MappedFile&& other) noexcept {
        if (this != &other) {
            close_mapping();
            data_ = other.data_;
            size_ = other.size_;
            mapped_ = other.mapped_;
            fallback_ = std::move(other.fallback_);
            other.data_ = nullptr;
            other.size_ = 0;
            other.mapped_ = false;
        }
        return *this;
    }

    ~MappedFile() { close_mapping(); }

    static MappedFile open(const std::string& path) {
        MappedFile mf;
#if defined(__unix__) || defined(__APPLE__)
        int flags = O_RDONLY;
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        int fd = ::open(path.c_str(), flags);
        if (fd < 0) {
            throw std::runtime_error("Cannot open file: " + path);
        }
        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            ::close(fd);
            throw std::runtime_error("Cannot stat file: " + path);
        }
        if (!S_ISREG(st.st_mode)) {
            ::close(fd);
            throw std::runtime_error("Not a regular file: " + path);
        }
        if (st.st_size < 0) {
            ::close(fd);
            throw std::runtime_error("Invalid file size: " + path);
        }
        uint64_t usz = static_cast<uint64_t>(st.st_size);
        if (usz == 0) {
            ::close(fd);
            return mf;
        }
        if (usz > std::numeric_limits<size_t>::max()) {
            ::close(fd);
            throw std::runtime_error("File exceeds virtual address space limit: " + path);
        }
        size_t len = static_cast<size_t>(usz);
        void* ptr = ::mmap(nullptr, len, PROT_READ, MAP_PRIVATE, fd, 0);
        ::close(fd);
        if (ptr != MAP_FAILED) {
#ifdef MADV_SEQUENTIAL
            (void)::madvise(ptr, len, MADV_SEQUENTIAL);
#endif
            mf.data_ = static_cast<const uint8_t*>(ptr);
            mf.size_ = len;
            mf.mapped_ = true;
            return mf;
        }
        if (usz <= kDefaultMaxReadBytes) {
            mf.fallback_ = read_file_bytes(path, kDefaultMaxReadBytes);
            mf.data_ = mf.fallback_.data();
            mf.size_ = mf.fallback_.size();
            return mf;
        }
        throw std::runtime_error("Failed to memory-map file: " + path);
#else
        mf.fallback_ = read_file_bytes(path, kDefaultMaxReadBytes);
        mf.data_ = mf.fallback_.data();
        mf.size_ = mf.fallback_.size();
        return mf;
#endif
    }

    const uint8_t* data() const noexcept { return data_; }
    size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }
    std::string_view view() const noexcept {
        return data_ ? std::string_view(reinterpret_cast<const char*>(data_), size_) : std::string_view{};
    }

private:
    void close_mapping() noexcept {
#if defined(__unix__) || defined(__APPLE__)
        if (mapped_ && data_ != nullptr && size_ > 0) {
            (void)::munmap(const_cast<uint8_t*>(data_), size_);
        }
#endif
        data_ = nullptr;
        size_ = 0;
        mapped_ = false;
    }

    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
    bool mapped_ = false;
    ByteVec fallback_;
};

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
    if (cp >= 0xD800 && cp <= 0xDFFF) {
        // Reject UTF-16 surrogates; emit U+FFFD replacement character
        out.append("\xEF\xBF\xBD");
        return;
    }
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

// Decode UTF-16 LE/BE bytes with BOM (FF FE / FE FF) to UTF-8. Returns empty if no UTF-16 BOM.
inline std::string decode_utf16_bom_to_utf8(const uint8_t* data, size_t len) {
    if (!data || len < 2) return {};
    if (!((data[0] == 0xFF && data[1] == 0xFE) || (data[0] == 0xFE && data[1] == 0xFF))) {
        return {};
    }
    bool le = (data[0] == 0xFF);
    std::string out;
    out.reserve(len / 2);
    size_t i = 2;
    while (i + 1 < len) {
        uint16_t u = le ? read_le16(data + i) : read_be16(data + i);
        i += 2;
        uint32_t cp = u;
        if (u >= 0xD800 && u <= 0xDBFF && i + 1 < len) {
            uint16_t lo = le ? read_le16(data + i) : read_be16(data + i);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000u + ((static_cast<uint32_t>(u - 0xD800u) << 10) | static_cast<uint32_t>(lo - 0xDC00u));
                i += 2;
            }
        }
        append_utf8(out, cp);
    }
    return out;
}

inline std::string decode_utf16_bom_to_utf8(const ByteVec& data) {
    return decode_utf16_bom_to_utf8(data.data(), data.size());
}

// Decode HTML5 numeric entities (including arbitrary leading zeros and optional ';')
// plus common scheme-obfuscating named entities (&colon;, &tab;, &newline;).
// If allow_angle_brackets is false, '<' (0x3C) and '>' (0x3E) are left untouched to avoid
// false positives on escaped prose like "&lt;script&gt;" / "&#60;script&#62;".
inline std::string decode_html_entities_lenient(std::string_view raw,
                                                bool drop_ctrl = true,
                                                bool allow_angle_brackets = false) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    const size_t n = raw.size();
    while (i < n) {
        if (raw[i] == '&' && i + 2 < n) {
            if (raw[i + 1] == '#') {
                size_t j = i + 2;
                bool is_hex = false;
                if (j < n && (raw[j] == 'x' || raw[j] == 'X')) {
                    is_hex = true;
                    ++j;
                }
                size_t dig_start = j;
                uint32_t cp = 0;
                constexpr uint32_t kCap = 0x110000u;
                while (j < n) {
                    char c = raw[j];
                    int v = -1;
                    if (c >= '0' && c <= '9') v = c - '0';
                    else if (is_hex && c >= 'a' && c <= 'f') v = 10 + (c - 'a');
                    else if (is_hex && c >= 'A' && c <= 'F') v = 10 + (c - 'A');
                    else break;
                    if (cp < kCap) {
                        cp = is_hex ? ((cp << 4) | static_cast<uint32_t>(v))
                                    : (cp * 10u + static_cast<uint32_t>(v));
                        if (cp > kCap) cp = kCap;
                    }
                    ++j;
                }
                if (j > dig_start) {
                    if (j < n && raw[j] == ';') ++j;
                    if (cp > 0 && cp < 0x80) {
                        if (!allow_angle_brackets && (cp == '<' || cp == '>')) {
                            out.append(raw.substr(i, j - i));
                        } else if (drop_ctrl && (cp < 0x20 || cp == 0x7F)) {
                            // drop ASCII control characters that split URI schemes (e.g. java&#x09;script:)
                        } else {
                            out.push_back(static_cast<char>(cp));
                        }
                        i = j;
                        continue;
                    }
                }
            } else {
                size_t j = i + 1;
                while (j < n && j - (i + 1) < 12 &&
                       std::isalpha(static_cast<unsigned char>(raw[j]))) {
                    ++j;
                }
                if (j > i + 1 && j < n && raw[j] == ';') {
                    std::string ent = to_lower_ascii(raw.substr(i + 1, j - (i + 1)));
                    if (ent == "colon") {
                        out.push_back(':');
                        i = j + 1;
                        continue;
                    }
                    if (ent == "sol") {
                        out.push_back('/');
                        i = j + 1;
                        continue;
                    }
                    if (ent == "plus") {
                        out.push_back('+');
                        i = j + 1;
                        continue;
                    }
                    if (ent == "quot") {
                        out.push_back('"');
                        i = j + 1;
                        continue;
                    }
                    if (ent == "apos") {
                        out.push_back('\'');
                        i = j + 1;
                        continue;
                    }
                    if (ent == "comma") {
                        out.push_back(',');
                        i = j + 1;
                        continue;
                    }
                    if (ent == "tab" || ent == "newline") {
                        if (!drop_ctrl) out.push_back(ent == "tab" ? '\t' : '\n');
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        out.push_back(raw[i++]);
    }
    return out;
}

inline std::string decode_css_escapes_str(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    while (i < raw.size()) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            size_t j = i + 1;
            uint32_t cp = 0;
            int digits = 0;
            while (j < raw.size() && digits < 6) {
                char c = raw[j];
                int v = -1;
                if (c >= '0' && c <= '9') v = c - '0';
                else if (c >= 'a' && c <= 'f') v = 10 + (c - 'a');
                else if (c >= 'A' && c <= 'F') v = 10 + (c - 'A');
                else break;
                cp = (cp << 4) | static_cast<uint32_t>(v);
                ++j;
                ++digits;
            }
            if (digits > 0) {
                if (j < raw.size() && std::isspace(static_cast<unsigned char>(raw[j]))) ++j;
                if (cp > 0 && cp <= 0x10FFFFu) append_utf8(out, cp);
                i = j;
                continue;
            }
            out.push_back(raw[i + 1]);
            i += 2;
            continue;
        }
        out.push_back(raw[i++]);
    }
    return out;
}

} // namespace warden
