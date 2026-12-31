#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bencode.hpp"

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <sys/xattr.h>
#endif

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <stdexcept>

namespace warden {

namespace {

// Portable FIPS 180-4 SHA-256 implementation (used on non-Apple platforms and available for unit testing)
class PortableSha256 {
public:
    PortableSha256() { reset(); }

    void reset() {
        h_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
              0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        buf_len_ = 0;
        total_bits_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        total_bits_ += static_cast<uint64_t>(len) * 8ULL;
        size_t i = 0;
        if (buf_len_ > 0) {
            size_t take = std::min(len, 64 - buf_len_);
            std::memcpy(buf_ + buf_len_, data, take);
            buf_len_ += take;
            i += take;
            if (buf_len_ == 64) {
                compress(buf_);
                buf_len_ = 0;
            }
        }
        while (i + 64 <= len) {
            compress(data + i);
            i += 64;
        }
        if (i < len) {
            buf_len_ = len - i;
            std::memcpy(buf_, data + i, buf_len_);
        }
    }

    void final(uint8_t digest[32]) {
        buf_[buf_len_++] = 0x80;
        if (buf_len_ > 56) {
            std::memset(buf_ + buf_len_, 0, 64 - buf_len_);
            compress(buf_);
            buf_len_ = 0;
        }
        std::memset(buf_ + buf_len_, 0, 56 - buf_len_);
        for (int i = 0; i < 8; ++i) {
            buf_[56 + i] = static_cast<uint8_t>((total_bits_ >> (56 - i * 8)) & 0xFFu);
        }
        compress(buf_);
        for (int i = 0; i < 8; ++i) {
            digest[i * 4 + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xFFu);
            digest[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xFFu);
            digest[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xFFu);
            digest[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xFFu);
        }
    }

private:
    static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void compress(const uint8_t block[64]) {
        static constexpr uint32_t kK[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };

        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = read_be32(block + i * 4);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + kK[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }

    std::array<uint32_t, 8> h_{};
    uint8_t buf_[64]{};
    size_t buf_len_ = 0;
    uint64_t total_bits_ = 0;
};

// Portable FIPS 180-4 SHA-1 (used only for BitTorrent v1 infohash identification, never for integrity decisions)
class PortableSha1 {
public:
    void update(const uint8_t* data, size_t len) {
        total_bits_ += static_cast<uint64_t>(len) * 8ULL;
        for (size_t i = 0; i < len; ++i) {
            buf_[buf_len_++] = data[i];
            if (buf_len_ == 64) {
                compress(buf_);
                buf_len_ = 0;
            }
        }
    }

    void final(uint8_t digest[20]) {
        uint64_t bits = total_bits_;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (buf_len_ != 56) update(&zero, 1);
        uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) len_be[i] = static_cast<uint8_t>((bits >> (56 - i * 8)) & 0xFFu);
        update(len_be, 8);
        for (int i = 0; i < 5; ++i) {
            digest[i * 4 + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xFFu);
            digest[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xFFu);
            digest[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xFFu);
            digest[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xFFu);
        }
    }

private:
    static inline uint32_t rotl(uint32_t x, uint32_t n) { return (x << n) | (x >> (32 - n)); }

    void compress(const uint8_t block[64]) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = read_be32(block + i * 4);
        for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            uint32_t temp = rotl(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl(b, 30);
            b = a;
            a = temp;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e;
    }

    std::array<uint32_t, 5> h_{0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint8_t buf_[64]{};
    size_t buf_len_ = 0;
    uint64_t total_bits_ = 0;
};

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
    constexpr ssize_t kMaxXattrBytes = 1024 * 1024; // 1 MiB safety cap
    ssize_t sz = getxattr(path.c_str(), attr_name.c_str(), nullptr, 0, 0, 0);
    if (sz <= 0 || sz > kMaxXattrBytes) return std::nullopt;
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

std::string sha256_hex_bytes(const uint8_t* data, size_t len) {
    PortableSha256 sha;
    if (data && len > 0) sha.update(data, len);
    uint8_t digest[32];
    sha.final(digest);
    return encode_hex(digest, sizeof(digest));
}

std::string sha1_hex_bytes(const uint8_t* data, size_t len) {
    PortableSha1 sha;
    if (data && len > 0) sha.update(data, len);
    uint8_t digest[20];
    sha.final(digest);
    return encode_hex(digest, sizeof(digest));
}

std::vector<std::string> find_bidi_codepoints(std::string_view text) {
    const auto& common = get_rules().common;
    std::set<std::string> found;
    for (uint32_t cp : decode_utf8_codepoints_lenient(text)) {
        if (common.bidi_codepoints.count(cp)) {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "U+%04X", cp);
            found.insert(buf);
        }
    }
    return std::vector<std::string>(found.begin(), found.end());
}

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
#else
    PortableSha256 ctx;
#endif

    while (ifs) {
        ifs.read(reinterpret_cast<char*>(chunk), sizeof(chunk));
        auto got = static_cast<size_t>(ifs.gcount());
        if (got == 0) break;
        if (stats.header.size() < 4096) {
            size_t take = std::min<size_t>(got, 4096 - stats.header.size());
            stats.header.insert(stats.header.end(), chunk, chunk + take);
        }
#ifdef __APPLE__
        CC_SHA256_Update(&ctx, chunk, static_cast<CC_LONG>(got));
#else
        ctx.update(chunk, got);
#endif
        stats.size += got;
        for (size_t i = 0; i < got; ++i) {
            counts[chunk[i]]++;
        }
    }
    if (ifs.bad()) {
        throw std::runtime_error("I/O error reading file: " + path);
    }

#ifdef __APPLE__
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    stats.sha256 = encode_hex(digest, sizeof(digest));
#else
    uint8_t digest[32];
    ctx.final(digest);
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

    auto matches_xml_html_prefix = [&](std::string_view text_sv) -> bool {
        size_t pos = 0;
        while (pos < text_sv.size()) {
            while (pos < text_sv.size() && std::isspace(static_cast<unsigned char>(text_sv[pos]))) ++pos;
            // Skip leading HTML/XML comments before root declaration/tag
            if (pos + 4 <= text_sv.size() && text_sv.compare(pos, 4, "<!--") == 0) {
                size_t end_c = text_sv.find("-->", pos + 4);
                if (end_c == std::string_view::npos) break;
                pos = end_c + 3;
                continue;
            }
            break;
        }
        std::string stripped_low = to_lower_ascii(text_sv.substr(pos));
        for (const auto& prefix : common.xml_html_prefixes) {
            std::string plow = to_lower_ascii(prefix);
            if (stripped_low.size() >= plow.size() &&
                stripped_low.compare(0, plow.size(), plow) == 0) {
                return true;
            }
        }
        return false;
    };

    // Detect UTF-16 BOM text before raw MP3 0xFFE0 sync check (0xFF 0xFE collides with MP3 mask).
    // Validate UTF-16 structure across up to 512 bytes (supports non-ASCII CJK/Cyrillic UTF-16 documents too).
    if (header.size() >= 4 &&
        ((header[0] == 0xFF && header[1] == 0xFE) || (header[0] == 0xFE && header[1] == 0xFF))) {
        bool le = (header[0] == 0xFF);
        size_t dec_len = std::min<size_t>(header.size(), 512) & ~size_t(1);
        size_t total_units = 0;
        size_t bad_units = 0;
        for (size_t i = 2; i + 1 < dec_len; i += 2) {
            uint16_t u = le ? read_le16(header.data() + i) : read_be16(header.data() + i);
            ++total_units;
            if (u == 0 || (u < 0x20 && u != '\r' && u != '\n' && u != '\t')) {
                ++bad_units;
            } else if (u >= 0xD800 && u <= 0xDBFF) {
                if (i + 3 < dec_len) {
                    uint16_t lo = le ? read_le16(header.data() + i + 2) : read_be16(header.data() + i + 2);
                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                        i += 2;
                    } else {
                        ++bad_units;
                    }
                }
            } else if (u >= 0xDC00 && u <= 0xDFFF) {
                ++bad_units;
            }
        }
        if (total_units > 0 && bad_units * 20 <= total_units) {
            std::string u8 = decode_utf16_bom_to_utf8(header.data(), dec_len);
            if (matches_xml_html_prefix(u8)) return "XML_HTML";
            return "TEXT";
        }
    }

    auto valid_mpeg_frame_header = [](const uint8_t* h, size_t avail, size_t& frame_len_out) -> bool {
        if (avail < 4 || h[0] != 0xFF || (h[1] & 0xE0u) != 0xE0u) return false;
        uint8_t ver = (h[1] >> 3) & 0x03u;   // 0=2.5, 1=reserved, 2=2, 3=1
        uint8_t layer = (h[1] >> 1) & 0x03u; // 0=reserved, 1=L3, 2=L2, 3=L1
        uint8_t br_idx = (h[2] >> 4) & 0x0Fu;
        uint8_t sr_idx = (h[2] >> 2) & 0x03u;
        uint8_t pad = (h[2] >> 1) & 0x01u;
        if (ver == 1 || layer == 0 || br_idx == 0 || br_idx == 15 || sr_idx == 3) return false;
        static constexpr int kSrMpeg1[3] = {44100, 48000, 32000};
        static constexpr int kSrMpeg2[3] = {22050, 24000, 16000};
        static constexpr int kSrMpeg25[3] = {11025, 12000, 8000};
        int sr = (ver == 3) ? kSrMpeg1[sr_idx] : (ver == 2 ? kSrMpeg2[sr_idx] : kSrMpeg25[sr_idx]);
        static constexpr int kBrV1L1[16] = {0,32,64,96,128,160,192,224,256,288,320,352,384,416,448,0};
        static constexpr int kBrV1L2[16] = {0,32,48,56,64,80,96,112,128,160,192,224,256,320,384,0};
        static constexpr int kBrV1L3[16] = {0,32,40,48,56,64,80,96,112,128,160,192,224,256,320,0};
        static constexpr int kBrV2L1[16] = {0,32,48,56,64,80,96,112,128,144,160,176,192,224,256,0};
        static constexpr int kBrV2L23[16] = {0,8,16,24,32,40,48,56,64,80,96,112,128,144,160,0};
        int kbps = 0;
        if (ver == 3) kbps = (layer == 3) ? kBrV1L1[br_idx] : (layer == 2 ? kBrV1L2[br_idx] : kBrV1L3[br_idx]);
        else kbps = (layer == 3) ? kBrV2L1[br_idx] : kBrV2L23[br_idx];
        if (kbps <= 0 || sr <= 0) return false;
        if (layer == 3) {
            frame_len_out = static_cast<size_t>((12ULL * static_cast<uint64_t>(kbps) * 1000ULL / sr + pad) * 4ULL);
        } else {
            uint64_t coeff = (ver == 3 || layer == 2) ? 144ULL : 72ULL;
            frame_len_out = static_cast<size_t>(coeff * static_cast<uint64_t>(kbps) * 1000ULL / sr + pad);
        }
        return frame_len_out >= 24;
    };

    for (const auto& sig : common.magic_signatures) {
        if (sig.matches(header)) {
            // Extra validation for raw MPEG frame sync (0xFFE0 mask) to prevent false positives
            if (sig.file_type == "MP3" && sig.mask.has_value()) {
                size_t flen = 0;
                if (!valid_mpeg_frame_header(header.data(), header.size(), flen)) continue;
                if (header.size() >= flen + 4) {
                    size_t flen2 = 0;
                    if (!valid_mpeg_frame_header(header.data() + flen, header.size() - flen, flen2)) continue;
                } else if (header[1] == 0xFE) {
                    // Never classify short FF FE buffer as raw MP3 without a verified second frame
                    continue;
                }
            }
            return sig.file_type;
        }
    }

    // Detect BitTorrent metainfo (.torrent) via strict Bencode dictionary prefix validation
    // (checked before the offset-1024 %PDF- scan and UTF-8 TEXT fallback so torrents with
    // "%PDF-" in comments or pure-ASCII headers are still classified as TORRENT)
    if (!header.empty() && header[0] == 'd') {
        std::string first_key;
        if (bencode_dict_prefix_valid(header.data(), header.size(), &first_key)) {
            static const uint8_t kInfoDict[7] = {'4', ':', 'i', 'n', 'f', 'o', 'd'};
            const auto& tor_keys = get_rules().torrent.top_level_keys;
            if (tor_keys.count(first_key) ||
                find_bytes(header.data(), header.size(), kInfoDict, sizeof(kInfoDict)) != std::string::npos) {
                return "TORRENT";
            }
        }
    }

    // Per ISO 32000-1, %PDF- header may appear anywhere within the first 1,024 bytes
    {
        static const uint8_t kPdfMagic[5] = {'%', 'P', 'D', 'F', '-'};
        size_t pdf_win = std::min<size_t>(header.size(), 1024);
        if (find_bytes(header.data(), pdf_win, kPdfMagic, 5) != std::string::npos) {
            return "PDF";
        }
    }

    // Check if valid UTF-8 / printable text (trim incomplete multi-byte UTF-8 sequence at 4096-byte sample boundary)
    size_t sample_len = std::min<size_t>(header.size(), 4096);
    if (sample_len < header.size() && sample_len > 0) {
        size_t back = 0;
        while (back < 3 && back < sample_len && (header[sample_len - 1 - back] & 0xC0u) == 0x80u) {
            ++back;
        }
        if (back < sample_len) {
            uint8_t lead = header[sample_len - 1 - back];
            size_t expected_seq = 1;
            if ((lead & 0xE0u) == 0xC0u) expected_seq = 2;
            else if ((lead & 0xF0u) == 0xE0u) expected_seq = 3;
            else if ((lead & 0xF8u) == 0xF0u) expected_seq = 4;
            if (expected_seq > back + 1) {
                sample_len -= (back + 1);
            }
        }
    }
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
                // Strip UTF-8 BOM (EF BB BF) if present
                if (text.size() >= 3 &&
                    static_cast<unsigned char>(text[0]) == 0xEF &&
                    static_cast<unsigned char>(text[1]) == 0xBB &&
                    static_cast<unsigned char>(text[2]) == 0xBF) {
                    text.remove_prefix(3);
                }
                if (matches_xml_html_prefix(text)) {
                    return "XML_HTML";
                }
                return "TEXT";
            }
        }
    }

    // Recognize valid V7 UNIX tar archives (lacking "ustar" at offset 257) via header checksum
    if (header.size() >= 512 && header[0] >= 0x20 && header[0] < 0x7F) {
        bool valid_oct = true;
        uint64_t stored_ck = 0;
        bool any_ck = false;
        for (size_t i = 148; i < 156; ++i) {
            uint8_t ch = header[i];
            if (ch == ' ' || ch == '\0') {
                if (any_ck) break;
                continue;
            }
            if (ch < '0' || ch > '7') {
                valid_oct = false;
                break;
            }
            stored_ck = (stored_ck << 3) | static_cast<uint64_t>(ch - '0');
            any_ck = true;
        }
        if (valid_oct && any_ck) {
            uint64_t usum = 0;
            int64_t ssum = 0;
            for (int i = 0; i < 512; ++i) {
                uint8_t b = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : header[i];
                usum += b;
                ssum += static_cast<int8_t>(b);
            }
            if (stored_ck == usum || static_cast<int64_t>(stored_ck) == ssum) {
                return "TAR";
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

EntryFilenameRisks check_filename_risks(const std::string& filename) {
    namespace fs = std::filesystem;
    const auto& common = get_rules().common;
    std::string base = fs::path(filename).filename().string();
    EntryFilenameRisks risks;

    // 1. Unicode Bidi override spoofing (e.g. U+202E)
    risks.bidi_codes = find_bidi_codepoints(base);

    // 2. Double extension executable disguise (e.g. book.pdf.command, book.pdf..command, song.mp3.app)
    std::string low = to_lower_ascii(base);
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t dot = low.find('.', start);
        std::string seg = trim_ascii((dot == std::string::npos)
                                         ? std::string_view(low).substr(start)
                                         : std::string_view(low).substr(start, dot - start));
        if (!seg.empty()) parts.push_back(std::move(seg));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    if (parts.size() >= 3) {
        std::string last_ext = "." + parts[parts.size() - 1];
        std::string prev_ext = "." + parts[parts.size() - 2];
        if (common.executable_extensions.count(last_ext) &&
            common.non_exec_document_or_media_exts.count(prev_ext)) {
            risks.double_ext_exec = true;
            risks.double_ext_desc = "'" + last_ext + "' as '" + prev_ext + "'";
        }
    }
    return risks;
}

void inspect_filename(const std::string& path, FileReport& report) {
    namespace fs = std::filesystem;
    std::string base = fs::path(path).filename().string();
    EntryFilenameRisks risks = check_filename_risks(base);

    if (!risks.bidi_codes.empty()) {
        report.add(
            Severity::DANGER,
            "FILENAME_BIDI_SPOOF",
            "Filename contains Unicode directional override characters (" + join_strings(risks.bidi_codes, ", ") + ")",
            "'" + base + "'");
    }

    if (risks.double_ext_exec) {
        report.add(
            Severity::DANGER,
            "FILENAME_DOUBLE_EXT_EXEC",
            "Suspicious double extension disguising executable " + risks.double_ext_desc,
            base);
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

namespace {

bool is_valid_macho_cputype(uint32_t cputype, bool expect_64, bool allow_both = false) {
    uint32_t mask = cputype & 0xFF000000u;
    uint32_t base = cputype & 0x00FFFFFFu;
    bool base_ok = (base == 6 || base == 7 || base == 10 || base == 11 ||
                    base == 12 || base == 14 || base == 15 || base == 18);
    if (!base_ok) return false;
    if (allow_both) {
        return mask == 0u || mask == 0x01000000u || mask == 0x02000000u;
    }
    if (expect_64) {
        return mask == 0x01000000u || mask == 0x02000000u;
    }
    return mask == 0u;
}

bool validate_elf_header(const uint8_t* p, size_t avail) {
    if (avail < 24) return false;
    uint8_t ei_class = p[4];
    uint8_t ei_data = p[5];
    uint8_t ei_version = p[6];
    if ((ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) || ei_version != 1) {
        return false;
    }
    uint16_t e_type = (ei_data == 1) ? read_le16(p + 16) : read_be16(p + 16);
    uint16_t e_machine = (ei_data == 1) ? read_le16(p + 18) : read_be16(p + 18);
    uint32_t e_version = (ei_data == 1) ? read_le32(p + 20) : read_be32(p + 20);
    return (e_type >= 1 && e_type <= 4) && (e_machine >= 1 && e_machine <= 300) && e_version == 1;
}

bool validate_macho_header(const uint8_t* p, size_t avail, bool is_64, bool is_be) {
    size_t hdr_len = is_64 ? 32 : 28;
    if (avail < hdr_len) return false;
    auto rd32 = [&](size_t off) -> uint32_t {
        return is_be ? read_be32(p + off) : read_le32(p + off);
    };
    uint32_t cputype = rd32(4);
    uint32_t filetype = rd32(12);
    uint32_t ncmds = rd32(16);
    uint32_t sizeofcmds = rd32(20);
    if (!is_valid_macho_cputype(cputype, is_64)) return false;
    if (filetype < 1 || filetype > 12) return false;
    if (ncmds > 4096 || sizeofcmds > 64ULL * 1024 * 1024) return false;
    if (is_64 && rd32(28) != 0) return false;
    return true;
}

bool validate_fat_or_java_header(const uint8_t* p, size_t avail) {
    // 1. Mach-O Universal / Fat header (fat_header + first fat_arch = 28 bytes)
    if (avail >= 28) {
        uint32_t nfat_arch = read_be32(p + 4);
        uint32_t first_cputype = read_be32(p + 8);
        uint32_t first_align = read_be32(p + 24);
        if (nfat_arch >= 1 && nfat_arch <= 32 &&
            is_valid_macho_cputype(first_cputype, false, /*allow_both=*/true) &&
            first_align <= 30) {
            return true;
        }
    }
    // 2. Java ClassFile header (magic + minor + major + constant_pool_count = 10 bytes)
    if (avail >= 10) {
        uint16_t minor = read_be16(p + 4);
        uint16_t major = read_be16(p + 6);
        uint16_t cp_count = read_be16(p + 8);
        if ((minor == 0 || minor == 0xFFFFu || minor <= 3) &&
            major >= 45 && major <= 72 && cp_count >= 1) {
            return true;
        }
    }
    return false;
}

bool validate_embedded_exec_match(const ByteVec& sig, const uint8_t* p, size_t avail) {
    if (sig.size() == 4) {
        uint32_t m = read_be32(sig.data());
        if (m == 0x7F454C46u) return validate_elf_header(p, avail);
        if (m == 0xCFFAEDFEu) return validate_macho_header(p, avail, /*is_64=*/true, /*is_be=*/false);
        if (m == 0xFEEDFACFu) return validate_macho_header(p, avail, /*is_64=*/true, /*is_be=*/true);
        if (m == 0xCEFAEDFEu) return validate_macho_header(p, avail, /*is_64=*/false, /*is_be=*/false);
        if (m == 0xCAFEBABEu) return validate_fat_or_java_header(p, avail);
    }
    return true;
}

} // namespace

std::vector<std::pair<size_t, std::string>> scan_embedded_exec_signatures(
    const uint8_t* data, size_t len, size_t start_offset) {
    std::vector<std::pair<size_t, std::string>> hits;
    if (!data || start_offset >= len) return hits;

    const auto& sigs = get_rules().common.polyglot_exec_sigs;
    for (const auto& [sig, label] : sigs) {
        if (sig.empty()) continue;
        size_t pos = find_bytes(data, len, sig.data(), sig.size(), start_offset);
        while (pos != std::string::npos) {
            if (validate_embedded_exec_match(sig, data + pos, len - pos)) {
                hits.emplace_back(pos, label);
                if (hits.size() >= 20) return hits;
                pos = find_bytes(data, len, sig.data(), sig.size(), pos + sig.size());
            } else {
                pos = find_bytes(data, len, sig.data(), sig.size(), pos + 1);
            }
        }
    }
    return hits;
}

} // namespace warden
