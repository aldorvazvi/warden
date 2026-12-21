#include "archive/zip.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace warden {

namespace {

constexpr uint32_t kSigLocalHeader = 0x04034B50;
constexpr uint32_t kSigCentralDir = 0x02014B50;
constexpr uint32_t kSigEocd = 0x06054B50;
constexpr uint32_t kSigZip64EocdLocator = 0x07064B50;
constexpr uint32_t kSigZip64Eocd = 0x06064B50;
constexpr size_t kMaxZipEntries = 200000;

bool decompress_raw_deflate(const uint8_t* src, size_t src_len,
                            ByteVec& out, uint64_t max_out, std::string& err, bool& limit_hit) {
    limit_hit = false;
    z_stream zs{};
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
        err = "zlib inflateInit2 failed";
        return false;
    }

    size_t in_pos = 0;
    uint8_t chunk[32768];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        if (zs.avail_in == 0 && in_pos < src_len) {
            size_t feed = std::min<size_t>(src_len - in_pos, 1ULL << 30);
            zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src + in_pos));
            zs.avail_in = static_cast<uInt>(feed);
            in_pos += feed;
        }
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            err = "zlib inflate error (" + std::to_string(rc) + ")";
            return false;
        }
        size_t produced = sizeof(chunk) - zs.avail_out;
        if (produced > max_out || out.size() > max_out - produced) {
            inflateEnd(&zs);
            limit_hit = true;
            err = "Decompressed size exceeded safety limit";
            return false;
        }
        out.insert(out.end(), chunk, chunk + produced);
        if (rc == Z_OK && zs.avail_in == 0 && in_pos >= src_len && produced == 0) {
            inflateEnd(&zs);
            err = "Truncated deflate stream";
            return false;
        }
    }
    inflateEnd(&zs);
    return true;
}

ByteVec compress_raw_deflate(const uint8_t* src, size_t src_len) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        throw std::runtime_error("zlib deflateInit2 failed");
    }

    ByteVec out;
    uint8_t chunk[32768];
    size_t in_pos = 0;
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        if (zs.avail_in == 0 && in_pos < src_len) {
            size_t feed = std::min<size_t>(src_len - in_pos, 1ULL << 30);
            zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src + in_pos));
            zs.avail_in = static_cast<uInt>(feed);
            in_pos += feed;
        }
        int flush = (in_pos >= src_len && zs.avail_in == 0) ? Z_FINISH : Z_NO_FLUSH;
        if (in_pos >= src_len) flush = Z_FINISH;
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, flush);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            deflateEnd(&zs);
            throw std::runtime_error("zlib deflate failed");
        }
        size_t produced = sizeof(chunk) - zs.avail_out;
        out.insert(out.end(), chunk, chunk + produced);
    }
    deflateEnd(&zs);
    return out;
}

uint32_t compute_crc32(const uint8_t* data, size_t len) {
    uLong crc = crc32(0L, Z_NULL, 0);
    size_t pos = 0;
    while (pos < len) {
        size_t step = std::min<size_t>(len - pos, 1ULL << 30);
        crc = crc32(crc, data + pos, static_cast<uInt>(step));
        pos += step;
    }
    return static_cast<uint32_t>(crc);
}

} // namespace

std::optional<ZipArchive> ZipArchive::open_buffer(const uint8_t* data, size_t len, std::string* err_out) {
    if (!data || len < 22) {
        if (err_out) *err_out = "File is too small to be a ZIP archive";
        return std::nullopt;
    }
    ByteVec owned(data, data + len);
    return parse_owned(std::move(owned), err_out);
}

std::optional<ZipArchive> ZipArchive::open_buffer(ByteVec&& data, std::string* err_out) {
    return parse_owned(std::move(data), err_out);
}

std::optional<ZipArchive> ZipArchive::parse_owned(ByteVec owned, std::string* err_out) {
    auto fail = [&](const std::string& msg) -> std::optional<ZipArchive> {
        if (err_out) *err_out = msg;
        return std::nullopt;
    };

    const uint8_t* data = owned.data();
    const size_t len = owned.size();
    if (!data || len < 22) {
        return fail("File is too small to be a ZIP archive");
    }

    // Search backwards through ALL PK\x05\x06 candidates (defeats fake trailing EOCD appended after payload)
    // and validate that the candidate's Central Directory actually resolves to PK\x01\x02 (or is empty).
    struct ValidEocd {
        size_t eocd_pos = 0;
        size_t eocd_end = 0;
        uint64_t total_entries = 0;
        uint64_t cd_size = 0;
        uint64_t cd_offset = 0;
        uint64_t base_shift = 0;
    };

    auto cd_parses_cleanly = [&](uint64_t cd_pos, uint64_t cd_sz, uint64_t total_ent) -> bool {
        if (cd_sz == 0) return total_ent == 0;
        if (!range_in_bounds(cd_pos, cd_sz, len)) return false;
        uint64_t p = cd_pos;
        uint64_t end = p + cd_sz;
        size_t cnt = 0;
        while (p < end && cnt < kMaxZipEntries) {
            if (!range_in_bounds(p, 46, end) || read_le32(data + p) != kSigCentralDir) return false;
            uint16_t nlen = read_le16(data + p + 28);
            uint16_t elen = read_le16(data + p + 30);
            uint16_t clen = read_le16(data + p + 32);
            uint64_t etot = 46ULL + nlen + elen + clen;
            if (!range_in_bounds(p, etot, end)) return false;
            p += etot;
            ++cnt;
        }
        return p == end && cnt > 0;
    };

    auto try_validate_eocd = [&](size_t cand_pos) -> std::optional<ValidEocd> {
        if (!range_in_bounds(cand_pos, 22, len)) return std::nullopt;
        uint16_t comment_len = read_le16(data + cand_pos + 20);
        if (!range_in_bounds(cand_pos, 22ULL + comment_len, len)) return std::nullopt;

        uint64_t total_entries = read_le16(data + cand_pos + 10);
        uint64_t cd_size = read_le32(data + cand_pos + 12);
        uint64_t cd_offset = read_le32(data + cand_pos + 16);

        std::optional<uint64_t> z64_actual;
        if (cand_pos >= 20 && read_le32(data + cand_pos - 20) == kSigZip64EocdLocator) {
            uint64_t z64_eocd_off = read_le64(data + cand_pos - 12);
            if (range_in_bounds(z64_eocd_off, 56, len) && read_le32(data + z64_eocd_off) == kSigZip64Eocd) {
                z64_actual = z64_eocd_off;
            } else if (cand_pos >= 76 && read_le32(data + cand_pos - 76) == kSigZip64Eocd) {
                z64_actual = cand_pos - 76;
            }
            if (z64_actual.has_value()) {
                if (total_entries == 0xFFFF) total_entries = read_le64(data + *z64_actual + 32);
                if (cd_size == 0xFFFFFFFF) cd_size = read_le64(data + *z64_actual + 40);
                if (cd_offset == 0xFFFFFFFF) cd_offset = read_le64(data + *z64_actual + 48);
            }
        }

        // Reject inconsistent EOCD headers (e.g. non-zero entries with zero CD size, or CD smaller than 1 entry)
        if ((total_entries == 0) != (cd_size == 0)) return std::nullopt;
        if (cd_size > 0 && cd_size < 46) return std::nullopt;

        uint64_t cd_end_actual = z64_actual.has_value() ? *z64_actual : cand_pos;
        if (!range_in_bounds(cd_offset, cd_size, cd_end_actual)) return std::nullopt;

        uint64_t base_shift = 0;
        if (cd_size > 0) {
            // Try base_shift = 0 first; if CD doesn't parse cleanly (e.g. stray PK\x01\x02 in prepended stub),
            // also try shifted candidate = cd_end_actual - (cd_offset + cd_size)
            bool ok_zero = cd_parses_cleanly(cd_offset, cd_size, total_entries);
            if (ok_zero) {
                base_shift = 0;
            } else {
                uint64_t cd_end_rel = cd_offset + cd_size;
                if (cd_end_actual >= cd_end_rel) {
                    uint64_t candidate = cd_end_actual - cd_end_rel;
                    if (!add_overflows_u64(candidate, cd_offset) &&
                        cd_parses_cleanly(candidate + cd_offset, cd_size, total_entries)) {
                        base_shift = candidate;
                    } else {
                        return std::nullopt;
                    }
                } else {
                    return std::nullopt;
                }
            }
        }
        if (add_overflows_u64(base_shift, cd_offset) || !range_in_bounds(base_shift + cd_offset, cd_size, len)) {
            return std::nullopt;
        }
        return ValidEocd{cand_pos, cand_pos + 22 + comment_len, total_entries, cd_size, cd_offset, base_shift};
    };

    std::optional<ValidEocd> found;
    std::optional<ValidEocd> fallback_empty_exact;
    std::optional<ValidEocd> fallback_empty_any;
    static const uint8_t kEocdSigBytes[4] = {0x50, 0x4B, 0x05, 0x06};

    // Pass 1: Prefer a valid non-empty EOCD with exact EOF match (cand + 22 + comment_len == len)
    // within the standard 65,557-byte ZIP EOCD window (defeats fake EOCDs inside valid EOCD comments
    // and defeats >512 fake PK\x05\x06 markers inside comment padding).
    size_t win_start = (len > 65557) ? (len - 65557) : 0;
    size_t search_end = len;
    while (search_end >= win_start + 4) {
        size_t cand = rfind_bytes(data, search_end, kEocdSigBytes, 4);
        if (cand == std::string::npos || cand < win_start) break;
        if (auto v = try_validate_eocd(cand)) {
            if (v->eocd_end == len) {
                if (v->cd_size > 0) {
                    found = *v;
                    break;
                }
                if (v->cd_size == 0 && !fallback_empty_exact.has_value()) {
                    fallback_empty_exact = *v;
                }
            }
        }
        if (cand == 0) break;
        search_end = cand;
    }

    // Pass 2: If no exact-EOF non-empty EOCD matched (e.g. trailing polyglot bytes after EOCD),
    // search backwards across the file for the rightmost real non-empty EOCD whose CD parses cleanly.
    if (!found.has_value()) {
        search_end = len;
        int attempts = 0;
        while (search_end >= 22 && attempts < 65536) {
            size_t cand = rfind_bytes(data, search_end, kEocdSigBytes, 4);
            if (cand == std::string::npos) break;
            ++attempts;
            if (auto v = try_validate_eocd(cand)) {
                if (v->cd_size > 0) {
                    found = *v;
                    break;
                }
                if (v->cd_size == 0 && !fallback_empty_any.has_value()) {
                    fallback_empty_any = *v;
                }
            }
            if (cand == 0) break;
            search_end = cand;
        }
    }

    if (!found.has_value()) {
        found = fallback_empty_exact.has_value() ? fallback_empty_exact : fallback_empty_any;
    }

    if (!found.has_value()) {
        return fail("File is not a valid zip file (missing valid EOCD / central directory)");
    }

    uint64_t total_entries = found->total_entries;
    uint64_t cd_size = found->cd_size;
    uint64_t cd_offset = found->cd_offset;
    uint64_t base_shift = found->base_shift;

    uint64_t pos = base_shift + cd_offset;
    uint64_t end = pos + cd_size;

    ZipArchive archive;
    archive.owned_buf_ = std::move(owned);
    archive.buf_ = archive.owned_buf_.data();
    archive.len_ = archive.owned_buf_.size();
    archive.eocd_end_offset_ = found->eocd_end;
    archive.entries_.reserve(static_cast<size_t>(std::min<uint64_t>(total_entries, 100000)));

    while (range_in_bounds(pos, 46, end)) {
        if (archive.entries_.size() >= kMaxZipEntries) {
            return fail("ZIP archive exceeds maximum entry count limit");
        }
        if (read_le32(archive.buf_ + pos) != kSigCentralDir) {
            return fail("Bad magic number for central directory entry");
        }
        ZipEntryInfo info;
        info.version_made_by = read_le16(archive.buf_ + pos + 4);
        info.flags = read_le16(archive.buf_ + pos + 8);
        info.compression_method = read_le16(archive.buf_ + pos + 10);
        info.crc32 = read_le32(archive.buf_ + pos + 16);
        info.compressed_size = read_le32(archive.buf_ + pos + 20);
        info.uncompressed_size = read_le32(archive.buf_ + pos + 24);
        uint16_t name_len = read_le16(archive.buf_ + pos + 28);
        uint16_t extra_len = read_le16(archive.buf_ + pos + 30);
        uint16_t comment_len = read_le16(archive.buf_ + pos + 32);
        info.external_attrs = read_le32(archive.buf_ + pos + 38);
        info.local_header_offset = read_le32(archive.buf_ + pos + 42);

        uint64_t entry_total = 46ULL + name_len + extra_len + comment_len;
        if (!range_in_bounds(pos, entry_total, end)) {
            return fail("Truncated central directory entry");
        }

        info.filename.assign(reinterpret_cast<const char*>(archive.buf_ + pos + 46), name_len);

        // Parse ZIP64 extra field if needed
        const uint8_t* extra = archive.buf_ + pos + 46 + name_len;
        size_t epos = 0;
        while (epos + 4 <= extra_len) {
            uint16_t eid = read_le16(extra + epos);
            uint16_t esz = read_le16(extra + epos + 2);
            epos += 4;
            if (esz > extra_len - epos) break;
            if (eid == 0x0001) {
                size_t zpos = 0;
                if (info.uncompressed_size == 0xFFFFFFFF && zpos + 8 <= esz) {
                    info.uncompressed_size = read_le64(extra + epos + zpos);
                    zpos += 8;
                }
                if (info.compressed_size == 0xFFFFFFFF && zpos + 8 <= esz) {
                    info.compressed_size = read_le64(extra + epos + zpos);
                    zpos += 8;
                }
                if (info.local_header_offset == 0xFFFFFFFF && zpos + 8 <= esz) {
                    info.local_header_offset = read_le64(extra + epos + zpos);
                    zpos += 8;
                }
            }
            epos += esz;
        }

        if (add_overflows_u64(info.local_header_offset, base_shift)) {
            return fail("Local file header offset overflow");
        }
        info.local_header_offset += base_shift;
        archive.entries_.push_back(std::move(info));
        pos += entry_total;
    }

    return archive;
}

std::optional<ZipArchive> ZipArchive::open_file(const std::string& path, std::string* err_out) {
    try {
        ByteVec data = read_file_bytes(path);
        return open_buffer(std::move(data), err_out);
    } catch (const std::exception& ex) {
        if (err_out) *err_out = ex.what();
        return std::nullopt;
    }
}

ZipReadResult ZipArchive::read_entry(size_t index, uint64_t max_uncompressed_bytes) const {
    ZipReadResult res;
    if (index >= entries_.size()) {
        res.status = ZipReadStatus::Corrupt;
        res.error = "Entry index out of range";
        return res;
    }

    const auto& info = entries_[index];
    if (info.is_encrypted()) {
        res.status = ZipReadStatus::Encrypted;
        res.error = "File is encrypted, password required for extraction";
        return res;
    }

    if (!range_in_bounds(info.local_header_offset, 30, len_)) {
        res.status = ZipReadStatus::Corrupt;
        res.error = "Local file header out of bounds";
        return res;
    }

    const uint8_t* lh = buf_ + info.local_header_offset;
    if (read_le32(lh) != kSigLocalHeader) {
        res.status = ZipReadStatus::Corrupt;
        res.error = "Bad magic number for local file header";
        return res;
    }

    uint16_t lh_flags = read_le16(lh + 6);
    uint16_t lh_method = read_le16(lh + 8);
    uint16_t name_len = read_le16(lh + 26);
    uint16_t extra_len = read_le16(lh + 28);
    uint64_t hdr_total = 30ULL + name_len + extra_len;
    if (!range_in_bounds(info.local_header_offset, hdr_total, len_)) {
        res.status = ZipReadStatus::Corrupt;
        res.error = "Local file header extends past archive EOF";
        return res;
    }

    res.lfh_filename.assign(reinterpret_cast<const char*>(lh + 30), name_len);
    bool lh_encrypted = (lh_flags & 0x0001u) != 0;
    if (res.lfh_filename != info.filename || lh_method != info.compression_method || lh_encrypted != info.is_encrypted()) {
        res.header_mismatch = true;
    }
    if (lh_encrypted) {
        res.status = ZipReadStatus::Encrypted;
        res.error = "File is encrypted in local header, password required for extraction";
        return res;
    }

    uint64_t data_off = info.local_header_offset + hdr_total;
    if (!range_in_bounds(data_off, info.compressed_size, len_)) {
        res.status = ZipReadStatus::Corrupt;
        res.error = "Compressed entry data extends past archive EOF";
        return res;
    }

    const uint8_t* comp_ptr = buf_ + data_off;
    size_t comp_len = static_cast<size_t>(info.compressed_size);

    if (info.compression_method == ZipWriter::kStored) {
        if (info.compressed_size != info.uncompressed_size) {
            res.header_mismatch = true;
        }
        if (comp_len > max_uncompressed_bytes) {
            res.status = ZipReadStatus::SizeLimitExceeded;
            res.error = "Stored entry exceeds size limit";
            return res;
        }
        res.data.assign(comp_ptr, comp_ptr + comp_len);
        if (info.crc32 != 0 && compute_crc32(res.data.data(), res.data.size()) != info.crc32) {
            // Preserve data so forensic scanners still inspect payloads despite spoofed CRC-32
            res.crc_mismatch = true;
            res.error = "CRC-32 mismatch for stored entry";
        }
        res.status = ZipReadStatus::Ok;
        return res;
    }

    if (info.compression_method == ZipWriter::kDeflated) {
        bool limit_hit = false;
        if (!decompress_raw_deflate(comp_ptr, comp_len, res.data, max_uncompressed_bytes, res.error, limit_hit)) {
            res.status = limit_hit ? ZipReadStatus::SizeLimitExceeded : ZipReadStatus::Corrupt;
            return res;
        }
        if (info.crc32 != 0 && compute_crc32(res.data.data(), res.data.size()) != info.crc32) {
            res.crc_mismatch = true;
            res.error = "CRC-32 mismatch for deflated entry";
        }
        res.status = ZipReadStatus::Ok;
        return res;
    }

    res.status = ZipReadStatus::UnsupportedMethod;
    res.error = "Unsupported ZIP compression method " + std::to_string(info.compression_method);
    return res;
}

void ZipWriter::add_entry(const std::string& filename, const uint8_t* data, size_t len,
                          uint16_t compression_method) {
    if (filename.size() > 0xFFFFu) {
        throw std::runtime_error("ZIP entry filename exceeds 65535 bytes");
    }
    if (entries_.size() >= 0xFFFFu) {
        throw std::runtime_error("ZipWriter exceeds 65535 entry limit");
    }
    if (len > 0xFFFFFFFFULL || out_.size() > 0xFFFFFFFFULL) {
        throw std::runtime_error("ZipWriter does not support entries/archives larger than 4 GiB");
    }

    PendingEntry e;
    e.filename = filename;
    e.method = (compression_method == kStored) ? kStored : kDeflated;
    e.crc = compute_crc32(data, len);
    e.uncomp_size = static_cast<uint32_t>(len);
    e.local_offset = static_cast<uint32_t>(out_.size());

    ByteVec payload;
    const uint8_t* payload_ptr = data;
    size_t payload_len = len;
    if (e.method == kDeflated) {
        payload = compress_raw_deflate(data, len);
        payload_ptr = payload.data();
        payload_len = payload.size();
    }
    if (payload_len > 0xFFFFFFFFULL || out_.size() + 30ULL + filename.size() + payload_len > 0xFFFFFFFFULL) {
        throw std::runtime_error("ZipWriter archive size exceeds 4 GiB limit");
    }
    e.comp_size = static_cast<uint32_t>(payload_len);

    // Local file header (30 bytes)
    write_le32(out_, kSigLocalHeader);
    write_le16(out_, 20);       // version needed
    write_le16(out_, 0x0800);   // UTF-8 filename flag
    write_le16(out_, e.method);
    write_le16(out_, 0);        // mod time
    write_le16(out_, 0x0021);   // mod date (1980-01-01)
    write_le32(out_, e.crc);
    write_le32(out_, e.comp_size);
    write_le32(out_, e.uncomp_size);
    write_le16(out_, static_cast<uint16_t>(e.filename.size()));
    write_le16(out_, 0);        // extra length
    out_.insert(out_.end(), e.filename.begin(), e.filename.end());
    out_.insert(out_.end(), payload_ptr, payload_ptr + payload_len);

    entries_.push_back(std::move(e));
}

ByteVec ZipWriter::finish_to_buffer() {
    if (out_.size() > 0xFFFFFFFFULL) {
        throw std::runtime_error("ZipWriter central directory offset exceeds 4 GiB limit");
    }
    uint32_t cd_offset = static_cast<uint32_t>(out_.size());
    for (const auto& e : entries_) {
        write_le32(out_, kSigCentralDir);
        write_le16(out_, 20);       // version made by
        write_le16(out_, 20);       // version needed
        write_le16(out_, 0x0800);   // UTF-8 flag
        write_le16(out_, e.method);
        write_le16(out_, 0);
        write_le16(out_, 0x0021);
        write_le32(out_, e.crc);
        write_le32(out_, e.comp_size);
        write_le32(out_, e.uncomp_size);
        write_le16(out_, static_cast<uint16_t>(e.filename.size()));
        write_le16(out_, 0);        // extra len
        write_le16(out_, 0);        // comment len
        write_le16(out_, 0);        // disk start
        write_le16(out_, 0);        // internal attrs
        write_le32(out_, 0);        // external attrs
        write_le32(out_, e.local_offset);
        out_.insert(out_.end(), e.filename.begin(), e.filename.end());
    }
    uint64_t cd_size_u64 = out_.size() - cd_offset;
    if (cd_size_u64 > 0xFFFFFFFFULL) {
        throw std::runtime_error("ZipWriter central directory size exceeds 4 GiB limit");
    }
    uint32_t cd_size = static_cast<uint32_t>(cd_size_u64);

    write_le32(out_, kSigEocd);
    write_le16(out_, 0);
    write_le16(out_, 0);
    write_le16(out_, static_cast<uint16_t>(entries_.size()));
    write_le16(out_, static_cast<uint16_t>(entries_.size()));
    write_le32(out_, cd_size);
    write_le32(out_, cd_offset);
    write_le16(out_, 0); // comment len

    return out_;
}

void ZipWriter::finish_to_file(const std::string& path) {
    ByteVec buf = finish_to_buffer();
    write_file_bytes(path, buf);
}

} // namespace warden
