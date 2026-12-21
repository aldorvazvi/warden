#include "archive/tar.hpp"

#include <bzlib.h>
#include <zlib.h>
#ifdef WARDEN_HAS_LZMA
#include <lzma.h>
#endif

#include <algorithm>
#include <cstring>
#include <fstream>
#include <memory>

namespace warden {

namespace {

constexpr uint64_t kXzDecoderMemLimit = 128ULL * 1024 * 1024; // 128 MiB
constexpr size_t kMaxTarEntries = 200000;

class InputSource {
public:
    virtual ~InputSource() = default;
    // Returns bytes read (0 = EOF, -1 = error)
    virtual ssize_t read_raw(uint8_t* dst, size_t n) = 0;
};

class FileInputSource : public InputSource {
public:
    explicit FileInputSource(std::ifstream ifs) : ifs_(std::move(ifs)) {}
    ssize_t read_raw(uint8_t* dst, size_t n) override {
        ifs_.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
        auto got = ifs_.gcount();
        if (got > 0) return static_cast<ssize_t>(got);
        if (ifs_.eof()) return 0;
        return -1;
    }

private:
    std::ifstream ifs_;
};

class MemoryInputSource : public InputSource {
public:
    MemoryInputSource(const uint8_t* data, size_t len) : data_(data), len_(len) {}
    ssize_t read_raw(uint8_t* dst, size_t n) override {
        if (pos_ >= len_) return 0;
        size_t take = std::min(n, len_ - pos_);
        std::memcpy(dst, data_ + pos_, take);
        pos_ += take;
        return static_cast<ssize_t>(take);
    }

private:
    const uint8_t* data_;
    size_t len_;
    size_t pos_ = 0;
};

class ByteStream {
public:
    virtual ~ByteStream() = default;
    // Returns bytes read (0 = EOF, -1 = error)
    virtual ssize_t read(uint8_t* dst, size_t n) = 0;
    virtual std::string last_error() const { return err_; }
    const ByteVec& trailing_raw_sample() const { return trailing_raw_sample_; }
    uint64_t trailing_raw_bytes() const { return trailing_raw_bytes_; }

protected:
    static constexpr size_t kMaxTrailingRawCapture = 1024 * 1024;

    void capture_trailing_raw(InputSource& src, const uint8_t* initial, size_t initial_len) {
        auto absorb = [&](const uint8_t* buf, size_t len) {
            if (len == 0) return;
            bool any_nz = false;
            for (size_t i = 0; i < len; ++i) {
                if (buf[i] != 0) {
                    any_nz = true;
                    break;
                }
            }
            if (!any_nz && trailing_raw_bytes_ == 0) return;
            trailing_raw_bytes_ += len;
            if (trailing_raw_sample_.size() < kMaxTrailingRawCapture) {
                size_t take = std::min<size_t>(len, kMaxTrailingRawCapture - trailing_raw_sample_.size());
                trailing_raw_sample_.insert(trailing_raw_sample_.end(), buf, buf + take);
            }
        };
        absorb(initial, initial_len);
        uint8_t tmp[16384];
        size_t drained = initial_len;
        while (drained < kMaxTrailingRawCapture) {
            size_t want = std::min<size_t>(sizeof(tmp), kMaxTrailingRawCapture - drained);
            ssize_t got = src.read_raw(tmp, want);
            if (got <= 0) break;
            drained += static_cast<size_t>(got);
            absorb(tmp, static_cast<size_t>(got));
        }
    }

    std::string err_;
    ByteVec trailing_raw_sample_;
    uint64_t trailing_raw_bytes_ = 0;
};

class RawSourceStream : public ByteStream {
public:
    explicit RawSourceStream(std::unique_ptr<InputSource> src) : src_(std::move(src)) {}
    ssize_t read(uint8_t* dst, size_t n) override {
        ssize_t got = src_->read_raw(dst, n);
        if (got < 0) err_ = "File read error";
        return got;
    }

private:
    std::unique_ptr<InputSource> src_;
};

class GzipStream : public ByteStream {
public:
    explicit GzipStream(std::unique_ptr<InputSource> src) : src_(std::move(src)) {
        if (inflateInit2(&zs_, 16 + MAX_WBITS) == Z_OK) {
            ok_ = true;
        } else {
            err_ = "Failed to initialize gzip decoder";
        }
    }
    ~GzipStream() override {
        if (ok_) inflateEnd(&zs_);
    }

    ssize_t read(uint8_t* dst, size_t n) override {
        if (!ok_ || failed_) return -1;
        if (eof_) return 0;
        size_t req = std::min<size_t>(n, 1ULL << 30);
        zs_.next_out = dst;
        zs_.avail_out = static_cast<uInt>(req);
        auto fail_or_flush = [&]() -> ssize_t {
            failed_ = true;
            size_t produced = req - zs_.avail_out;
            return produced > 0 ? static_cast<ssize_t>(produced) : -1;
        };
        while (zs_.avail_out > 0) {
            if (zs_.avail_in == 0) {
                ssize_t got = src_->read_raw(inbuf_, sizeof(inbuf_));
                if (got < 0) {
                    err_ = "Read error on gzip stream";
                    return fail_or_flush();
                }
                if (got == 0) {
                    if (at_member_boundary_) {
                        eof_ = true;
                        break;
                    }
                    err_ = "Truncated gzip stream";
                    return fail_or_flush();
                }
                zs_.next_in = inbuf_;
                zs_.avail_in = static_cast<uInt>(got);
            }
            bool was_member_boundary = at_member_boundary_;
            const uint8_t* boundary_ptr = zs_.next_in;
            size_t boundary_len = zs_.avail_in;
            at_member_boundary_ = false;
            int rc = inflate(&zs_, Z_NO_FLUSH);
            if (rc == Z_STREAM_END) {
                // Support concatenated gzip members (RFC 1952), including across 32 KiB buffer boundaries
                if (zs_.avail_in < 2) {
                    size_t carry = zs_.avail_in;
                    if (carry > 0 && zs_.next_in != inbuf_) {
                        std::memmove(inbuf_, zs_.next_in, carry);
                    }
                    while (carry < 2) {
                        ssize_t got = src_->read_raw(inbuf_ + carry, sizeof(inbuf_) - carry);
                        if (got < 0) {
                            err_ = "Read error on gzip stream";
                            return fail_or_flush();
                        }
                        if (got == 0) break;
                        carry += static_cast<size_t>(got);
                    }
                    zs_.next_in = inbuf_;
                    zs_.avail_in = static_cast<uInt>(carry);
                }
                // Check if remaining bytes start another gzip member (0x1F 0x8B)
                if (zs_.avail_in >= 2 && zs_.next_in[0] == 0x1F && zs_.next_in[1] == 0x8B) {
                    if (inflateReset2(&zs_, 16 + MAX_WBITS) != Z_OK) {
                        err_ = "Failed resetting gzip decoder for concatenated member";
                        return fail_or_flush();
                    }
                    at_member_boundary_ = true;
                    continue;
                }
                if (zs_.avail_in > 0) {
                    capture_trailing_raw(*src_, zs_.next_in, zs_.avail_in);
                }
                eof_ = true;
                break;
            }
            if (rc != Z_OK) {
                if (was_member_boundary && boundary_len > 0) {
                    // Fake trailing 0x1F 0x8B followed by non-gzip payload: capture for trailing-exec scan
                    capture_trailing_raw(*src_, boundary_ptr, boundary_len);
                }
                err_ = "Corrupted gzip stream";
                return fail_or_flush();
            }
        }
        return static_cast<ssize_t>(req - zs_.avail_out);
    }

private:
    std::unique_ptr<InputSource> src_;
    z_stream zs_{};
    uint8_t inbuf_[32768]{};
    bool ok_ = false;
    bool eof_ = false;
    bool failed_ = false;
    bool at_member_boundary_ = false;
};

class Bzip2Stream : public ByteStream {
public:
    explicit Bzip2Stream(std::unique_ptr<InputSource> src) : src_(std::move(src)) {
        if (BZ2_bzDecompressInit(&bz_, 0, 0) == BZ_OK) {
            ok_ = true;
        } else {
            err_ = "Failed to initialize bzip2 decoder";
        }
    }
    ~Bzip2Stream() override {
        if (ok_) BZ2_bzDecompressEnd(&bz_);
    }

    ssize_t read(uint8_t* dst, size_t n) override {
        if (!ok_ || failed_) return -1;
        if (eof_) return 0;
        size_t req = std::min<size_t>(n, 1ULL << 30);
        bz_.next_out = reinterpret_cast<char*>(dst);
        bz_.avail_out = static_cast<unsigned int>(req);
        auto fail_or_flush = [&]() -> ssize_t {
            failed_ = true;
            size_t produced = req - bz_.avail_out;
            return produced > 0 ? static_cast<ssize_t>(produced) : -1;
        };
        while (bz_.avail_out > 0) {
            if (bz_.avail_in == 0) {
                ssize_t got = src_->read_raw(inbuf_, sizeof(inbuf_));
                if (got < 0) {
                    err_ = "Read error on bzip2 stream";
                    return fail_or_flush();
                }
                if (got == 0) {
                    if (at_member_boundary_) {
                        eof_ = true;
                        break;
                    }
                    err_ = "Truncated bzip2 stream";
                    return fail_or_flush();
                }
                bz_.next_in = reinterpret_cast<char*>(inbuf_);
                bz_.avail_in = static_cast<unsigned int>(got);
            }
            bool was_member_boundary = at_member_boundary_;
            const uint8_t* boundary_ptr = reinterpret_cast<const uint8_t*>(bz_.next_in);
            size_t boundary_len = bz_.avail_in;
            at_member_boundary_ = false;
            int rc = BZ2_bzDecompress(&bz_);
            if (rc == BZ_STREAM_END) {
                // Support concatenated bzip2 streams, including across 32 KiB buffer boundaries
                size_t carry = bz_.avail_in;
                uint8_t leftover[32768];
                if (carry > 0) {
                    std::memcpy(leftover, bz_.next_in, carry);
                }
                while (carry < 3) {
                    ssize_t got = src_->read_raw(leftover + carry, sizeof(leftover) - carry);
                    if (got < 0) {
                        err_ = "Read error on bzip2 stream";
                        return fail_or_flush();
                    }
                    if (got == 0) break;
                    carry += static_cast<size_t>(got);
                }
                if (carry >= 3 && leftover[0] == 'B' && leftover[1] == 'Z' && leftover[2] == 'h') {
                    unsigned int rem_out = bz_.avail_out;
                    BZ2_bzDecompressEnd(&bz_);
                    std::memset(&bz_, 0, sizeof(bz_));
                    if (BZ2_bzDecompressInit(&bz_, 0, 0) != BZ_OK) {
                        ok_ = false;
                        err_ = "Failed resetting bzip2 decoder for concatenated stream";
                        return fail_or_flush();
                    }
                    std::memcpy(inbuf_, leftover, carry);
                    bz_.next_in = reinterpret_cast<char*>(inbuf_);
                    bz_.avail_in = static_cast<unsigned int>(carry);
                    bz_.next_out = reinterpret_cast<char*>(dst + (req - rem_out));
                    bz_.avail_out = rem_out;
                    at_member_boundary_ = true;
                    continue;
                }
                if (carry > 0) {
                    capture_trailing_raw(*src_, leftover, carry);
                }
                eof_ = true;
                break;
            }
            if (rc != BZ_OK) {
                if (was_member_boundary && boundary_len > 0) {
                    capture_trailing_raw(*src_, boundary_ptr, boundary_len);
                }
                err_ = "Corrupted bzip2 stream";
                return fail_or_flush();
            }
        }
        return static_cast<ssize_t>(req - bz_.avail_out);
    }

private:
    std::unique_ptr<InputSource> src_;
    bz_stream bz_{};
    uint8_t inbuf_[32768]{};
    bool ok_ = false;
    bool eof_ = false;
    bool failed_ = false;
    bool at_member_boundary_ = false;
};

#ifdef WARDEN_HAS_LZMA
class XzStream : public ByteStream {
public:
    explicit XzStream(std::unique_ptr<InputSource> src) : src_(std::move(src)) {
        // Use single-stream mode (flags=0) so liblzma stops at the exact XZ footer without consuming
        // trailing polyglot magic bytes; concatenated XZ streams are handled explicitly at LZMA_STREAM_END.
        if (lzma_stream_decoder(&ls_, kXzDecoderMemLimit, 0) == LZMA_OK) {
            ok_ = true;
        } else {
            err_ = "Failed to initialize xz decoder";
        }
    }
    ~XzStream() override {
        if (ok_) lzma_end(&ls_);
    }

    ssize_t read(uint8_t* dst, size_t n) override {
        if (!ok_ || failed_) return -1;
        if (eof_) return 0;
        ls_.next_out = dst;
        ls_.avail_out = n;
        auto fail_or_flush = [&]() -> ssize_t {
            failed_ = true;
            size_t produced = n - ls_.avail_out;
            return produced > 0 ? static_cast<ssize_t>(produced) : -1;
        };
        while (ls_.avail_out > 0) {
            lzma_action action = LZMA_RUN;
            if (ls_.avail_in == 0) {
                ssize_t got = src_->read_raw(inbuf_, sizeof(inbuf_));
                if (got < 0) {
                    err_ = "Read error on xz stream";
                    return fail_or_flush();
                }
                if (got == 0) {
                    action = LZMA_FINISH;
                } else {
                    ls_.next_in = inbuf_;
                    ls_.avail_in = static_cast<size_t>(got);
                }
            }
            bool was_member_boundary = at_member_boundary_;
            const uint8_t* boundary_ptr = ls_.next_in;
            size_t boundary_len = ls_.avail_in;
            at_member_boundary_ = false;
            lzma_ret rc = lzma_code(&ls_, action);
            if (rc == LZMA_STREAM_END) {
                // Manually handle optional 4-byte-aligned 0x00 stream padding, concatenated XZ members,
                // and untouched trailing non-XZ polyglot payloads!
                size_t carry = ls_.avail_in;
                uint8_t leftover[32768];
                if (carry > 0) {
                    std::memcpy(leftover, ls_.next_in, carry);
                }
                bool excess_zero_pad = false;
                auto skip_zero_padding = [&]() -> bool {
                    size_t skipped = 0;
                    while (skipped < 1024 * 1024) {
                        size_t z = 0;
                        while (z < carry && leftover[z] == 0) ++z;
                        if (z > 0) {
                            skipped += z;
                            carry -= z;
                            if (carry > 0) std::memmove(leftover, leftover + z, carry);
                        }
                        if (carry > 0) break;
                        ssize_t got = src_->read_raw(leftover, sizeof(leftover));
                        if (got < 0) {
                            err_ = "Read error on xz stream";
                            return false;
                        }
                        if (got == 0) break;
                        carry = static_cast<size_t>(got);
                    }
                    if (carry == 0 && skipped >= 1024 * 1024) {
                        excess_zero_pad = true;
                    }
                    return true;
                };
                if (!skip_zero_padding()) return fail_or_flush();
                if (excess_zero_pad) {
                    capture_trailing_raw(*src_, nullptr, 0);
                    err_ = "Excessive zero padding (>1 MiB) after XZ stream";
                    return fail_or_flush();
                }

                while (carry > 0 && carry < 6) {
                    ssize_t got = src_->read_raw(leftover + carry, sizeof(leftover) - carry);
                    if (got < 0) {
                        err_ = "Read error on xz stream";
                        return fail_or_flush();
                    }
                    if (got == 0) break;
                    carry += static_cast<size_t>(got);
                }

                static const uint8_t kXzMagic[6] = {0xFD, '7', 'z', 'X', 'Z', 0x00};
                if (carry >= 6 && std::memcmp(leftover, kXzMagic, 6) == 0) {
                    size_t rem_out = ls_.avail_out;
                    lzma_end(&ls_);
                    ls_ = LZMA_STREAM_INIT;
                    if (lzma_stream_decoder(&ls_, kXzDecoderMemLimit, 0) != LZMA_OK) {
                        ok_ = false;
                        err_ = "Failed resetting xz decoder for concatenated stream";
                        return fail_or_flush();
                    }
                    std::memcpy(inbuf_, leftover, carry);
                    ls_.next_in = inbuf_;
                    ls_.avail_in = carry;
                    ls_.next_out = dst + (n - rem_out);
                    ls_.avail_out = rem_out;
                    at_member_boundary_ = true;
                    continue;
                }
                if (carry > 0) {
                    capture_trailing_raw(*src_, leftover, carry);
                }
                eof_ = true;
                break;
            }
            if (rc == LZMA_MEMLIMIT_ERROR) {
                err_ = "XZ stream exceeds decoder memory safety limit (128 MiB)";
                return fail_or_flush();
            }
            if (rc != LZMA_OK) {
                if (was_member_boundary && boundary_len > 0) {
                    capture_trailing_raw(*src_, boundary_ptr, boundary_len);
                }
                err_ = "Corrupted xz stream";
                return fail_or_flush();
            }
        }
        return static_cast<ssize_t>(n - ls_.avail_out);
    }

private:
    std::unique_ptr<InputSource> src_;
    lzma_stream ls_ = LZMA_STREAM_INIT;
    uint8_t inbuf_[32768]{};
    bool ok_ = false;
    bool eof_ = false;
    bool failed_ = false;
    bool at_member_boundary_ = false;
};
#endif

ssize_t read_exact(ByteStream& stream, uint8_t* dst, size_t n) {
    size_t total = 0;
    while (total < n) {
        ssize_t got = stream.read(dst + total, n - total);
        if (got < 0) return -1;
        if (got == 0) break;
        total += static_cast<size_t>(got);
    }
    return static_cast<ssize_t>(total);
}

bool skip_exact(ByteStream& stream, uint64_t n) {
    uint8_t sink[16384];
    uint64_t rem = n;
    while (rem > 0) {
        size_t chunk = static_cast<size_t>(std::min<uint64_t>(rem, sizeof(sink)));
        ssize_t got = read_exact(stream, sink, chunk);
        if (got != static_cast<ssize_t>(chunk)) return false;
        rem -= static_cast<uint64_t>(got);
    }
    return true;
}

bool is_zero_block(const uint8_t blk[512]) {
    for (int i = 0; i < 512; ++i) {
        if (blk[i] != 0) return false;
    }
    return true;
}

bool parse_octal(const uint8_t* field, size_t len, uint64_t& out) {
    // Handle GNU base-256 encoding (high bit set on first byte)
    if (len > 0 && (field[0] & 0x80u) != 0) {
        // Reject negative base-256 values (0xFF sign bit)
        if ((field[0] & 0x40u) != 0) return false;
        uint64_t v = field[0] & 0x3Fu;
        for (size_t i = 1; i < len; ++i) {
            if (v > (UINT64_MAX >> 8)) return false;
            v = (v << 8) | field[i];
        }
        out = v;
        return true;
    }
    size_t i = 0;
    while (i < len && (field[i] == ' ' || field[i] == '\0')) ++i;
    uint64_t v = 0;
    bool any = false;
    for (; i < len; ++i) {
        if (field[i] == '\0' || field[i] == ' ') break;
        if (field[i] < '0' || field[i] > '7') return false;
        if (v > (UINT64_MAX >> 3)) return false;
        v = (v << 3) | static_cast<uint64_t>(field[i] - '0');
        any = true;
    }
    out = any ? v : 0;
    return true;
}

bool verify_tar_checksum(const uint8_t blk[512]) {
    uint64_t stored = 0;
    if (!parse_octal(blk + 148, 8, stored)) return false;
    uint64_t unsigned_sum = 0;
    int64_t signed_sum = 0;
    for (int i = 0; i < 512; ++i) {
        uint8_t b = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : blk[i];
        unsigned_sum += b;
        signed_sum += static_cast<int8_t>(b);
    }
    return stored == unsigned_sum || static_cast<int64_t>(stored) == signed_sum;
}

std::string read_cstr(const uint8_t* p, size_t max_len) {
    size_t n = 0;
    while (n < max_len && p[n] != '\0') ++n;
    return std::string(reinterpret_cast<const char*>(p), n);
}

bool parse_strict_u64(std::string_view sv, uint64_t& out) {
    if (sv.empty() || sv.size() > 20) return false;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
    }
    try {
        size_t idx = 0;
        std::string s(sv);
        unsigned long long v = std::stoull(s, &idx);
        if (idx != s.size()) return false;
        out = static_cast<uint64_t>(v);
        return true;
    } catch (...) {
        return false;
    }
}

struct PaxState {
    std::string path;
    std::string linkpath;
    bool has_size = false;
    uint64_t size = 0;
    // Set on per-file 'x' records when an empty value cancels an active global 'g' override (POSIX.1-2001)
    bool clear_path = false;
    bool clear_linkpath = false;
    bool clear_size = false;
};

void parse_pax_records(const ByteVec& data, PaxState& st, bool is_global = false) {
    size_t pos = 0;
    while (pos < data.size()) {
        size_t sp = pos;
        while (sp < data.size() && data[sp] != ' ') ++sp;
        if (sp == pos || sp >= data.size()) break;
        uint64_t rec_len_u64 = 0;
        if (!parse_strict_u64(
                std::string_view(reinterpret_cast<const char*>(data.data() + pos), sp - pos),
                rec_len_u64)) {
            break;
        }
        size_t header_prefix = (sp - pos) + 1;
        // Overflow-safe and underflow-safe bounds check
        if (rec_len_u64 <= header_prefix || rec_len_u64 > data.size() - pos) break;
        size_t rec_len = static_cast<size_t>(rec_len_u64);
        size_t kv_len = rec_len - header_prefix;
        std::string_view kv(reinterpret_cast<const char*>(data.data() + sp + 1), kv_len);
        if (!kv.empty() && kv.back() == '\n') kv.remove_suffix(1);
        size_t eq = kv.find('=');
        if (eq != std::string_view::npos) {
            auto k = kv.substr(0, eq);
            auto v = kv.substr(eq + 1);
            if (k == "path") {
                if (v.empty()) {
                    st.path.clear();
                    if (!is_global) st.clear_path = true;
                } else {
                    st.path = std::string(v);
                    st.clear_path = false;
                }
            } else if (k == "linkpath") {
                if (v.empty()) {
                    st.linkpath.clear();
                    if (!is_global) st.clear_linkpath = true;
                } else {
                    st.linkpath = std::string(v);
                    st.clear_linkpath = false;
                }
            } else if (k == "size") {
                if (v.empty()) {
                    st.has_size = false;
                    st.size = 0;
                    if (!is_global) st.clear_size = true;
                } else {
                    uint64_t sz = 0;
                    if (parse_strict_u64(v, sz)) {
                        st.size = sz;
                        st.has_size = true;
                        st.clear_size = false;
                    }
                }
            }
        }
        pos += rec_len;
    }
}

std::unique_ptr<ByteStream> make_decompressed_stream(
    const uint8_t* magic, size_t magic_len, std::unique_ptr<InputSource> src, bool& is_compressed) {
    is_compressed = false;
    if (magic_len >= 2 && magic[0] == 0x1F && magic[1] == 0x8B) {
        is_compressed = true;
        return std::make_unique<GzipStream>(std::move(src));
    }
    if (magic_len >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h') {
        is_compressed = true;
        return std::make_unique<Bzip2Stream>(std::move(src));
    }
    if (magic_len >= 6 && magic[0] == 0xFD && magic[1] == '7' && magic[2] == 'z' &&
        magic[3] == 'X' && magic[4] == 'Z' && magic[5] == 0x00) {
        is_compressed = true;
#ifdef WARDEN_HAS_LZMA
        return std::make_unique<XzStream>(std::move(src));
#else
        return nullptr;
#endif
    }
    return std::make_unique<RawSourceStream>(std::move(src));
}

TarReadResult read_tar_from_stream(ByteStream& stream, bool is_compressed, const TarReadOptions& opts) {
    TarReadResult res;

    uint8_t hdr[512];
    ssize_t first_got = read_exact(stream, hdr, 512);
    if (first_got < 512) {
        // Not a complete 512-byte TAR header (including truncated/corrupt compressed single-file payloads);
        // leave is_tar=false so analyze_tarball falls through to decompress_single_compressed_* and inspects
        // any partially decompressed bytes + reports COMPRESSED_CORRUPT.
        return res;
    }
    if (!is_zero_block(hdr) && !verify_tar_checksum(hdr)) {
        return res;
    }
    res.is_tar = true;

    std::string next_long_name;
    std::string next_long_link;
    PaxState global_pax;
    PaxState local_pax;

    uint64_t bytes_stored = 0;
    uint64_t denom = std::max<uint64_t>(opts.compressed_file_size, 1);

    auto check_bomb = [&](uint64_t add_bytes) -> bool {
        res.total_uncompressed_bytes = saturating_add_u64(res.total_uncompressed_bytes, add_bytes);
        res.compression_ratio = static_cast<double>(res.total_uncompressed_bytes) / static_cast<double>(denom);
        if (res.total_uncompressed_bytes > opts.bomb_min_uncomp_bytes &&
            res.compression_ratio > opts.bomb_min_ratio) {
            res.tar_bomb = true;
            return true;
        }
        return false;
    };

    bool have_hdr = true;
    size_t total_headers = 0;
    while (have_hdr) {
        if (is_zero_block(hdr)) {
            // Check bounded remainder after EOF zero block(s) for hidden polyglot / post-EOF payloads.
            // On compressed streams, continue draining zero blocks (bounded by check_bomb) so the
            // decompressor reaches stream EOF and captures any trailing raw polyglot payload.
            constexpr size_t kMaxPostEofSample = 1024 * 1024;
            uint8_t tail_buf[16384];
            uint64_t scanned = 0;
            while (is_compressed || scanned < kMaxPostEofSample) {
                size_t want = is_compressed
                                  ? sizeof(tail_buf)
                                  : static_cast<size_t>(std::min<uint64_t>(sizeof(tail_buf), kMaxPostEofSample - scanned));
                ssize_t got = stream.read(tail_buf, want);
                if (got < 0) {
                    res.corrupt = true;
                    res.error = stream.last_error().empty() ? "Decompression error after TAR EOF blocks"
                                                            : stream.last_error();
                    break;
                }
                if (got == 0) break;
                scanned += static_cast<uint64_t>(got);
                if (is_compressed && check_bomb(static_cast<uint64_t>(got))) {
                    return res;
                }
                bool any_nz = false;
                for (ssize_t k = 0; k < got; ++k) {
                    if (tail_buf[k] != 0) {
                        any_nz = true;
                        break;
                    }
                }
                if (any_nz) {
                    res.post_eof_nonzero_bytes += static_cast<uint64_t>(got);
                    if (res.post_eof_nonzero_sample.size() < kMaxPostEofSample) {
                        size_t take = std::min<size_t>(
                            static_cast<size_t>(got), kMaxPostEofSample - res.post_eof_nonzero_sample.size());
                        res.post_eof_nonzero_sample.insert(
                            res.post_eof_nonzero_sample.end(), tail_buf, tail_buf + take);
                    }
                }
            }
            break;
        }
        if (!verify_tar_checksum(hdr)) {
            res.corrupt = true;
            res.error = "Invalid tar header checksum";
            break;
        }
        if (++total_headers > kMaxTarEntries * 2 || res.entries.size() >= kMaxTarEntries) {
            res.corrupt = true;
            res.error = "Tar archive exceeds maximum entry/header count limit";
            break;
        }

        uint64_t fsize = 0;
        if (!parse_octal(hdr + 124, 12, fsize)) {
            res.corrupt = true;
            res.error = "Invalid tar entry size field";
            break;
        }

        char typeflag = static_cast<char>(hdr[156]);
        bool is_meta_hdr = (typeflag == 'L' || typeflag == 'K' || typeflag == 'x' || typeflag == 'g');
        // Per POSIX.1-2001, PAX 'size' overrides apply ONLY to actual file headers, never metadata headers
        if (!is_meta_hdr) {
            if (local_pax.has_size) {
                fsize = local_pax.size;
            } else if (!local_pax.clear_size && global_pax.has_size) {
                fsize = global_pax.size;
            }
        }
        if (fsize > UINT64_MAX - 511ULL) {
            res.corrupt = true;
            res.error = "Tar entry size overflow";
            break;
        }
        uint64_t padded = (fsize + 511ULL) & ~511ULL;

        // GNU long name / link or PAX header
        if (is_meta_hdr) {
            if (fsize > 1024 * 1024) {
                res.corrupt = true;
                res.error = "Oversized tar metadata header";
                break;
            }
            // Count metadata header payload toward tar bomb budget (prevents metadata-only tar bombs)
            if (check_bomb(512ULL + padded)) return res;
            ByteVec meta(static_cast<size_t>(fsize));
            if (fsize > 0 && read_exact(stream, meta.data(), meta.size()) != static_cast<ssize_t>(fsize)) {
                res.corrupt = true;
                res.error = "Truncated tar metadata header";
                break;
            }
            if (padded > fsize && !skip_exact(stream, padded - fsize)) {
                res.corrupt = true;
                res.error = "Truncated tar metadata padding";
                break;
            }
            if (typeflag == 'L') {
                next_long_name = read_cstr(meta.data(), meta.size());
            } else if (typeflag == 'K') {
                next_long_link = read_cstr(meta.data(), meta.size());
            } else if (typeflag == 'x') {
                parse_pax_records(meta, local_pax, false);
            } else if (typeflag == 'g') {
                parse_pax_records(meta, global_pax, true);
            }
        } else {
            TarEntry entry;
            std::string name = read_cstr(hdr, 100);
            std::string prefix = read_cstr(hdr + 345, 155);
            // POSIX ustar uses "ustar\0"; GNU oldgnu uses "ustar  \0" where offset 345 is atime, not prefix
            if (!prefix.empty() && std::memcmp(hdr + 257, "ustar\0", 6) == 0) {
                name = prefix + "/" + name;
            }
            std::string linkname = read_cstr(hdr + 157, 100);

            std::vector<std::string> alt_names;
            std::vector<std::string> alt_links;
            auto record_alt = [](std::vector<std::string>& alts, const std::string& prev, const std::string& next) {
                if (!prev.empty() && prev != next &&
                    std::find(alts.begin(), alts.end(), prev) == alts.end()) {
                    alts.push_back(prev);
                }
            };

            if (!local_pax.clear_path && !global_pax.path.empty()) {
                record_alt(alt_names, name, global_pax.path);
                name = global_pax.path;
            }
            if (!local_pax.clear_linkpath && !global_pax.linkpath.empty()) {
                record_alt(alt_links, linkname, global_pax.linkpath);
                linkname = global_pax.linkpath;
            }
            if (!next_long_name.empty()) {
                record_alt(alt_names, name, next_long_name);
                name = std::move(next_long_name);
            }
            if (!next_long_link.empty()) {
                record_alt(alt_links, linkname, next_long_link);
                linkname = std::move(next_long_link);
            }
            if (!local_pax.path.empty()) {
                record_alt(alt_names, name, local_pax.path);
                name = std::move(local_pax.path);
            }
            if (!local_pax.linkpath.empty()) {
                record_alt(alt_links, linkname, local_pax.linkpath);
                linkname = std::move(local_pax.linkpath);
            }
            // Remove any alt identical to final canonical name/linkname
            alt_names.erase(std::remove(alt_names.begin(), alt_names.end(), name), alt_names.end());
            alt_links.erase(std::remove(alt_links.begin(), alt_links.end(), linkname), alt_links.end());

            next_long_name.clear();
            next_long_link.clear();
            local_pax = PaxState{};

            entry.name = std::move(name);
            entry.alt_names = std::move(alt_names);
            entry.linkname = std::move(linkname);
            entry.alt_linknames = std::move(alt_links);
            entry.size = fsize;

            switch (typeflag) {
                case '0':
                case '\0':
                case '7': // POSIX CONTTYPE (contiguous file — extracted as regular file by bsdtar/GNU tar)
                    entry.type = (!entry.name.empty() && entry.name.back() == '/')
                                     ? TarEntryType::Directory
                                     : TarEntryType::RegularFile;
                    break;
                case '1': entry.type = TarEntryType::Hardlink; break;
                case '2': entry.type = TarEntryType::Symlink; break;
                case '3': entry.type = TarEntryType::CharDevice; break;
                case '4': entry.type = TarEntryType::BlockDevice; break;
                case '5': entry.type = TarEntryType::Directory; break;
                case '6': entry.type = TarEntryType::Fifo; break;
                default: entry.type = TarEntryType::Other; break;
            }

            if (entry.type == TarEntryType::RegularFile) {
                if (check_bomb(fsize)) return res;

                if (fsize > opts.max_entry_size_bytes) {
                    entry.content_skipped_size = true;
                    if (padded > 0 && !skip_exact(stream, padded)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member data";
                        break;
                    }
                } else if (fsize > opts.max_total_budget_bytes - std::min(bytes_stored, opts.max_total_budget_bytes)) {
                    entry.content_skipped_budget = true;
                    if (padded > 0 && !skip_exact(stream, padded)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member data";
                        break;
                    }
                } else {
                    entry.content.resize(static_cast<size_t>(fsize));
                    if (fsize > 0 && read_exact(stream, entry.content.data(), entry.content.size()) !=
                                         static_cast<ssize_t>(fsize)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member data";
                        break;
                    }
                    if (padded > fsize && !skip_exact(stream, padded - fsize)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member padding";
                        break;
                    }
                    bytes_stored += fsize;
                }
            } else if (padded > 0) {
                // Count non-regular payload toward bomb limits before skipping
                if (check_bomb(padded)) return res;
                if (!skip_exact(stream, padded)) {
                    res.corrupt = true;
                    res.error = "Truncated tar entry payload";
                    break;
                }
            }

            res.entries.push_back(std::move(entry));
        }

        ssize_t got = read_exact(stream, hdr, 512);
        if (got == 0) {
            have_hdr = false;
        } else if (got < 512) {
            res.corrupt = true;
            res.error = stream.last_error().empty() ? "Unexpected EOF in tar archive" : stream.last_error();
            have_hdr = false;
        }
    }

    res.compressed_trailing_sample = stream.trailing_raw_sample();
    res.compressed_trailing_bytes = stream.trailing_raw_bytes();
    res.compression_ratio = static_cast<double>(res.total_uncompressed_bytes) / static_cast<double>(denom);
    return res;
}

} // namespace

TarReadResult read_tar_archive(const std::string& path, const TarReadOptions& opts) {
    std::ifstream probe(path, std::ios::binary);
    if (!probe) return {};
    uint8_t magic[6]{};
    probe.read(reinterpret_cast<char*>(magic), sizeof(magic));
    size_t magic_len = static_cast<size_t>(probe.gcount());
    probe.clear();
    probe.seekg(0);

    bool is_comp = false;
    auto stream = make_decompressed_stream(
        magic, magic_len, std::make_unique<FileInputSource>(std::move(probe)), is_comp);
    if (!stream) return {};
    return read_tar_from_stream(*stream, is_comp, opts);
}

TarReadResult read_tar_buffer(const ByteVec& data, const TarReadOptions& opts) {
    if (data.empty()) return {};
    bool is_comp = false;
    auto stream = make_decompressed_stream(
        data.data(), std::min<size_t>(data.size(), 6),
        std::make_unique<MemoryInputSource>(data.data(), data.size()), is_comp);
    if (!stream) return {};
    return read_tar_from_stream(*stream, is_comp, opts);
}

CompressedReadResult decompress_from_stream_bounded(ByteStream& stream, uint64_t max_bytes) {
    CompressedReadResult res;
    res.is_compressed = true;
    uint8_t buf[32768];
    while (true) {
        ssize_t got = stream.read(buf, sizeof(buf));
        if (got < 0) {
            res.error = stream.last_error();
            res.ok = false;
            res.trailing_raw_sample = stream.trailing_raw_sample();
            res.trailing_raw_bytes = stream.trailing_raw_bytes();
            return res;
        }
        if (got == 0) break;
        if (static_cast<uint64_t>(got) > max_bytes || res.data.size() > max_bytes - static_cast<uint64_t>(got)) {
            res.limit_hit = true;
            res.ok = false;
            res.error = "Decompressed stream exceeded safety limit";
            res.trailing_raw_sample = stream.trailing_raw_sample();
            res.trailing_raw_bytes = stream.trailing_raw_bytes();
            return res;
        }
        res.data.insert(res.data.end(), buf, buf + got);
    }
    res.trailing_raw_sample = stream.trailing_raw_sample();
    res.trailing_raw_bytes = stream.trailing_raw_bytes();
    res.ok = true;
    return res;
}

CompressedReadResult decompress_single_compressed_file(const std::string& path, uint64_t max_bytes) {
    CompressedReadResult res;
    std::ifstream probe(path, std::ios::binary);
    if (!probe) return res;
    uint8_t magic[6]{};
    probe.read(reinterpret_cast<char*>(magic), sizeof(magic));
    size_t magic_len = static_cast<size_t>(probe.gcount());
    probe.clear();
    probe.seekg(0);

    bool is_comp = false;
    auto stream = make_decompressed_stream(
        magic, magic_len, std::make_unique<FileInputSource>(std::move(probe)), is_comp);
    res.is_compressed = is_comp;
    if (!is_comp || !stream) return res;
    return decompress_from_stream_bounded(*stream, max_bytes);
}

CompressedReadResult decompress_single_compressed_buffer(const ByteVec& data, uint64_t max_bytes) {
    CompressedReadResult res;
    if (data.empty()) return res;
    bool is_comp = false;
    auto stream = make_decompressed_stream(
        data.data(), std::min<size_t>(data.size(), 6),
        std::make_unique<MemoryInputSource>(data.data(), data.size()), is_comp);
    res.is_compressed = is_comp;
    if (!is_comp || !stream) return res;
    return decompress_from_stream_bounded(*stream, max_bytes);
}

} // namespace warden
