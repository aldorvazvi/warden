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

class ByteStream {
public:
    virtual ~ByteStream() = default;
    // Returns bytes read (0 = EOF, -1 = error)
    virtual ssize_t read(uint8_t* dst, size_t n) = 0;
    virtual std::string last_error() const { return err_; }

protected:
    std::string err_;
};

class RawFileStream : public ByteStream {
public:
    explicit RawFileStream(std::ifstream ifs) : ifs_(std::move(ifs)) {}
    ssize_t read(uint8_t* dst, size_t n) override {
        ifs_.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
        auto got = ifs_.gcount();
        if (got > 0) return static_cast<ssize_t>(got);
        if (ifs_.eof()) return 0;
        err_ = "File read error";
        return -1;
    }

private:
    std::ifstream ifs_;
};

class GzipStream : public ByteStream {
public:
    explicit GzipStream(std::ifstream ifs) : ifs_(std::move(ifs)) {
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
        if (!ok_) return -1;
        if (eof_) return 0;
        zs_.next_out = dst;
        zs_.avail_out = static_cast<uInt>(n);
        while (zs_.avail_out > 0) {
            if (zs_.avail_in == 0) {
                ifs_.read(reinterpret_cast<char*>(inbuf_), sizeof(inbuf_));
                auto got = ifs_.gcount();
                if (got == 0) {
                    if (ifs_.eof()) {
                        if (zs_.avail_out < n) break;
                        err_ = "Truncated gzip stream";
                        return -1;
                    }
                    err_ = "Read error on gzip stream";
                    return -1;
                }
                zs_.next_in = inbuf_;
                zs_.avail_in = static_cast<uInt>(got);
            }
            int rc = inflate(&zs_, Z_NO_FLUSH);
            if (rc == Z_STREAM_END) {
                eof_ = true;
                break;
            }
            if (rc != Z_OK) {
                err_ = "Corrupted gzip stream";
                return -1;
            }
        }
        return static_cast<ssize_t>(n - zs_.avail_out);
    }

private:
    std::ifstream ifs_;
    z_stream zs_{};
    uint8_t inbuf_[32768]{};
    bool ok_ = false;
    bool eof_ = false;
};

class Bzip2Stream : public ByteStream {
public:
    explicit Bzip2Stream(std::ifstream ifs) : ifs_(std::move(ifs)) {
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
        if (!ok_) return -1;
        if (eof_) return 0;
        bz_.next_out = reinterpret_cast<char*>(dst);
        bz_.avail_out = static_cast<unsigned int>(n);
        while (bz_.avail_out > 0) {
            if (bz_.avail_in == 0) {
                ifs_.read(reinterpret_cast<char*>(inbuf_), sizeof(inbuf_));
                auto got = ifs_.gcount();
                if (got == 0) {
                    if (ifs_.eof()) {
                        if (bz_.avail_out < n) break;
                        err_ = "Truncated bzip2 stream";
                        return -1;
                    }
                    err_ = "Read error on bzip2 stream";
                    return -1;
                }
                bz_.next_in = reinterpret_cast<char*>(inbuf_);
                bz_.avail_in = static_cast<unsigned int>(got);
            }
            int rc = BZ2_bzDecompress(&bz_);
            if (rc == BZ_STREAM_END) {
                eof_ = true;
                break;
            }
            if (rc != BZ_OK) {
                err_ = "Corrupted bzip2 stream";
                return -1;
            }
        }
        return static_cast<ssize_t>(n - bz_.avail_out);
    }

private:
    std::ifstream ifs_;
    bz_stream bz_{};
    uint8_t inbuf_[32768]{};
    bool ok_ = false;
    bool eof_ = false;
};

#ifdef WARDEN_HAS_LZMA
class XzStream : public ByteStream {
public:
    explicit XzStream(std::ifstream ifs) : ifs_(std::move(ifs)) {
        if (lzma_stream_decoder(&ls_, UINT64_MAX, LZMA_CONCATENATED) == LZMA_OK) {
            ok_ = true;
        } else {
            err_ = "Failed to initialize xz decoder";
        }
    }
    ~XzStream() override {
        if (ok_) lzma_end(&ls_);
    }

    ssize_t read(uint8_t* dst, size_t n) override {
        if (!ok_) return -1;
        if (eof_) return 0;
        ls_.next_out = dst;
        ls_.avail_out = n;
        while (ls_.avail_out > 0) {
            lzma_action action = LZMA_RUN;
            if (ls_.avail_in == 0) {
                ifs_.read(reinterpret_cast<char*>(inbuf_), sizeof(inbuf_));
                auto got = ifs_.gcount();
                if (got == 0) {
                    action = LZMA_FINISH;
                } else {
                    ls_.next_in = inbuf_;
                    ls_.avail_in = static_cast<size_t>(got);
                }
            }
            lzma_ret rc = lzma_code(&ls_, action);
            if (rc == LZMA_STREAM_END) {
                eof_ = true;
                break;
            }
            if (rc != LZMA_OK) {
                err_ = "Corrupted xz stream";
                return -1;
            }
        }
        return static_cast<ssize_t>(n - ls_.avail_out);
    }

private:
    std::ifstream ifs_;
    lzma_stream ls_ = LZMA_STREAM_INIT;
    uint8_t inbuf_[32768]{};
    bool ok_ = false;
    bool eof_ = false;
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
        uint64_t v = field[0] & 0x7Fu;
        for (size_t i = 1; i < len; ++i) {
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

void parse_pax_records(const ByteVec& data, std::string& pax_path, std::string& pax_linkpath,
                       bool& has_pax_size, uint64_t& pax_size) {
    size_t pos = 0;
    while (pos < data.size()) {
        size_t sp = pos;
        while (sp < data.size() && data[sp] != ' ') ++sp;
        if (sp == pos || sp >= data.size()) break;
        size_t rec_len = 0;
        try {
            rec_len = std::stoull(std::string(reinterpret_cast<const char*>(data.data() + pos), sp - pos));
        } catch (...) {
            break;
        }
        if (rec_len == 0 || pos + rec_len > data.size()) break;
        std::string_view kv(reinterpret_cast<const char*>(data.data() + sp + 1),
                            (pos + rec_len) - (sp + 1));
        if (!kv.empty() && kv.back() == '\n') kv.remove_suffix(1);
        size_t eq = kv.find('=');
        if (eq != std::string_view::npos) {
            auto k = kv.substr(0, eq);
            auto v = kv.substr(eq + 1);
            if (k == "path") pax_path = std::string(v);
            else if (k == "linkpath") pax_linkpath = std::string(v);
            else if (k == "size") {
                try {
                    pax_size = std::stoull(std::string(v));
                    has_pax_size = true;
                } catch (...) {
                }
            }
        }
        pos += rec_len;
    }
}

} // namespace

TarReadResult read_tar_archive(const std::string& path, const TarReadOptions& opts) {
    TarReadResult res;

    std::ifstream probe(path, std::ios::binary);
    if (!probe) return res;
    uint8_t magic[6]{};
    probe.read(reinterpret_cast<char*>(magic), sizeof(magic));
    size_t magic_len = static_cast<size_t>(probe.gcount());
    probe.seekg(0);

    std::unique_ptr<ByteStream> stream;
    if (magic_len >= 2 && magic[0] == 0x1F && magic[1] == 0x8B) {
        stream = std::make_unique<GzipStream>(std::move(probe));
    } else if (magic_len >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h') {
        stream = std::make_unique<Bzip2Stream>(std::move(probe));
    } else if (magic_len >= 6 && magic[0] == 0xFD && magic[1] == '7' && magic[2] == 'z' &&
               magic[3] == 'X' && magic[4] == 'Z' && magic[5] == 0x00) {
#ifdef WARDEN_HAS_LZMA
        stream = std::make_unique<XzStream>(std::move(probe));
#else
        return res;
#endif
    } else {
        stream = std::make_unique<RawFileStream>(std::move(probe));
    }

    uint8_t hdr[512];
    ssize_t first_got = read_exact(*stream, hdr, 512);
    if (first_got < 512) {
        // Not a valid tar archive (e.g. plain .gz file of non-tar data)
        return res;
    }
    if (!is_zero_block(hdr) && !verify_tar_checksum(hdr)) {
        return res;
    }
    res.is_tar = true;

    std::string next_long_name;
    std::string next_long_link;
    std::string pax_path;
    std::string pax_link;
    bool has_pax_size = false;
    uint64_t pax_size = 0;

    uint64_t bytes_stored = 0;
    uint64_t denom = std::max<uint64_t>(opts.compressed_file_size, 1);

    bool have_hdr = true;
    while (have_hdr) {
        if (is_zero_block(hdr)) {
            break;
        }
        if (!verify_tar_checksum(hdr)) {
            res.corrupt = true;
            res.error = "Invalid tar header checksum";
            break;
        }

        uint64_t fsize = 0;
        if (!parse_octal(hdr + 124, 12, fsize)) {
            res.corrupt = true;
            res.error = "Invalid tar entry size field";
            break;
        }
        if (has_pax_size) {
            fsize = pax_size;
        }

        char typeflag = static_cast<char>(hdr[156]);
        uint64_t padded = (fsize + 511ULL) & ~511ULL;

        // GNU long name / link or PAX header
        if (typeflag == 'L' || typeflag == 'K' || typeflag == 'x' || typeflag == 'g') {
            if (fsize > 1024 * 1024) {
                res.corrupt = true;
                res.error = "Oversized tar metadata header";
                break;
            }
            ByteVec meta(static_cast<size_t>(fsize));
            if (fsize > 0 && read_exact(*stream, meta.data(), meta.size()) != static_cast<ssize_t>(fsize)) {
                res.corrupt = true;
                res.error = "Truncated tar metadata header";
                break;
            }
            if (padded > fsize && !skip_exact(*stream, padded - fsize)) {
                res.corrupt = true;
                res.error = "Truncated tar metadata padding";
                break;
            }
            if (typeflag == 'L') {
                next_long_name = read_cstr(meta.data(), meta.size());
            } else if (typeflag == 'K') {
                next_long_link = read_cstr(meta.data(), meta.size());
            } else if (typeflag == 'x') {
                parse_pax_records(meta, pax_path, pax_link, has_pax_size, pax_size);
            }
        } else {
            TarEntry entry;
            std::string name = read_cstr(hdr, 100);
            std::string prefix = read_cstr(hdr + 345, 155);
            if (!prefix.empty() && std::memcmp(hdr + 257, "ustar", 5) == 0) {
                name = prefix + "/" + name;
            }
            std::string linkname = read_cstr(hdr + 157, 100);

            if (!next_long_name.empty()) name = std::move(next_long_name);
            if (!next_long_link.empty()) linkname = std::move(next_long_link);
            if (!pax_path.empty()) name = std::move(pax_path);
            if (!pax_link.empty()) linkname = std::move(pax_link);

            next_long_name.clear();
            next_long_link.clear();
            pax_path.clear();
            pax_link.clear();
            has_pax_size = false;
            pax_size = 0;

            entry.name = std::move(name);
            entry.linkname = std::move(linkname);
            entry.size = fsize;

            switch (typeflag) {
                case '0':
                case '\0':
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
                res.total_uncompressed_bytes += fsize;
                res.compression_ratio = static_cast<double>(res.total_uncompressed_bytes) / static_cast<double>(denom);
                if (res.total_uncompressed_bytes > opts.bomb_min_uncomp_bytes &&
                    res.compression_ratio > opts.bomb_min_ratio) {
                    res.tar_bomb = true;
                    return res;
                }

                if (fsize > opts.max_entry_size_bytes) {
                    entry.content_skipped_size = true;
                    if (padded > 0 && !skip_exact(*stream, padded)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member data";
                        break;
                    }
                } else if (bytes_stored + fsize > opts.max_total_budget_bytes) {
                    entry.content_skipped_budget = true;
                    if (padded > 0 && !skip_exact(*stream, padded)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member data";
                        break;
                    }
                } else {
                    entry.content.resize(static_cast<size_t>(fsize));
                    if (fsize > 0 && read_exact(*stream, entry.content.data(), entry.content.size()) !=
                                         static_cast<ssize_t>(fsize)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member data";
                        break;
                    }
                    if (padded > fsize && !skip_exact(*stream, padded - fsize)) {
                        res.corrupt = true;
                        res.error = "Truncated tar member padding";
                        break;
                    }
                    bytes_stored += fsize;
                }
            } else if (padded > 0) {
                if (!skip_exact(*stream, padded)) {
                    res.corrupt = true;
                    res.error = "Truncated tar entry payload";
                    break;
                }
            }

            res.entries.push_back(std::move(entry));
        }

        ssize_t got = read_exact(*stream, hdr, 512);
        if (got == 0) {
            have_hdr = false;
        } else if (got < 512) {
            res.corrupt = true;
            res.error = stream->last_error().empty() ? "Unexpected EOF in tar archive" : stream->last_error();
            have_hdr = false;
        }
    }

    res.compression_ratio = static_cast<double>(res.total_uncompressed_bytes) / static_cast<double>(denom);
    return res;
}

} // namespace warden
