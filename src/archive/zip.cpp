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

bool decompress_raw_deflate(const uint8_t* src, size_t src_len,
                            ByteVec& out, uint64_t max_out, std::string& err, bool& limit_hit) {
    limit_hit = false;
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
    zs.avail_in = static_cast<uInt>(src_len);

    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
        err = "zlib inflateInit2 failed";
        return false;
    }

    uint8_t chunk[32768];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            err = "zlib inflate error (" + std::to_string(rc) + ")";
            return false;
        }
        size_t produced = sizeof(chunk) - zs.avail_out;
        if (out.size() + produced > max_out) {
            inflateEnd(&zs);
            limit_hit = true;
            err = "Decompressed size exceeded safety limit";
            return false;
        }
        out.insert(out.end(), chunk, chunk + produced);
        if (rc == Z_OK && zs.avail_in == 0 && produced == 0) {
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
    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
    zs.avail_in = static_cast<uInt>(src_len);

    ByteVec out;
    uint8_t chunk[32768];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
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

} // namespace

std::optional<ZipArchive> ZipArchive::open_buffer(const uint8_t* data, size_t len, std::string* err_out) {
    auto fail = [&](const std::string& msg) -> std::optional<ZipArchive> {
        if (err_out) *err_out = msg;
        return std::nullopt;
    };

    if (!data || len < 22) {
        return fail("File is too small to be a ZIP archive");
    }

    // Search backwards for End of Central Directory (PK\x05\x06)
    size_t min_search = (len > 65557) ? (len - 65557) : 0;
    size_t eocd_pos = std::string::npos;
    for (size_t i = len - 22; ; --i) {
        if (read_le32(data + i) == kSigEocd) {
            uint16_t comment_len = read_le16(data + i + 20);
            if (i + 22 + comment_len <= len) {
                eocd_pos = i;
                break;
            }
        }
        if (i == min_search) break;
    }

    // Fallback: if trailing bytes exist after EOCD, scan the whole buffer for last PK\x05\x06
    if (eocd_pos == std::string::npos) {
        static const uint8_t kEocdSigBytes[4] = {0x50, 0x4B, 0x05, 0x06};
        eocd_pos = rfind_bytes(data, len, kEocdSigBytes, 4);
    }

    if (eocd_pos == std::string::npos || eocd_pos + 22 > len) {
        return fail("File is not a zip file (missing EOCD)");
    }

    uint64_t total_entries = read_le16(data + eocd_pos + 10);
    uint64_t cd_size = read_le32(data + eocd_pos + 12);
    uint64_t cd_offset = read_le32(data + eocd_pos + 16);

    // Check for ZIP64 EOCD locator immediately preceding EOCD
    if (eocd_pos >= 20 && read_le32(data + eocd_pos - 20) == kSigZip64EocdLocator) {
        uint64_t z64_eocd_off = read_le64(data + eocd_pos - 12);
        if (z64_eocd_off + 56 <= len && read_le32(data + z64_eocd_off) == kSigZip64Eocd) {
            if (total_entries == 0xFFFF) total_entries = read_le64(data + z64_eocd_off + 32);
            if (cd_size == 0xFFFFFFFF) cd_size = read_le64(data + z64_eocd_off + 40);
            if (cd_offset == 0xFFFFFFFF) cd_offset = read_le64(data + z64_eocd_off + 48);
        }
    }

    // Handle leading-data polyglots where offsets are relative to the start of ZIP data
    uint64_t base_shift = 0;
    if (cd_offset + cd_size <= eocd_pos) {
        if (cd_size > 0 && cd_offset + 4 <= len && read_le32(data + cd_offset) != kSigCentralDir) {
            // Try computing base shift from eocd_pos - cd_size - cd_offset
            if (eocd_pos >= cd_size + cd_offset) {
                uint64_t candidate = eocd_pos - cd_size - cd_offset;
                if (candidate + cd_offset + 4 <= len && read_le32(data + candidate + cd_offset) == kSigCentralDir) {
                    base_shift = candidate;
                }
            }
        }
    } else {
        return fail("Central directory extends past EOCD");
    }

    ZipArchive archive;
    archive.owned_buf_.assign(data, data + len);
    archive.buf_ = archive.owned_buf_.data();
    archive.len_ = archive.owned_buf_.size();

    uint64_t pos = base_shift + cd_offset;
    uint64_t end = pos + cd_size;
    if (end > len) {
        return fail("Central directory out of bounds");
    }

    archive.entries_.reserve(static_cast<size_t>(std::min<uint64_t>(total_entries, 100000)));

    while (pos + 46 <= end) {
        if (read_le32(archive.buf_ + pos) != kSigCentralDir) {
            return fail("Bad magic number for central directory entry");
        }
        ZipEntryInfo info;
        info.flags = read_le16(archive.buf_ + pos + 8);
        info.compression_method = read_le16(archive.buf_ + pos + 10);
        info.crc32 = read_le32(archive.buf_ + pos + 16);
        info.compressed_size = read_le32(archive.buf_ + pos + 20);
        info.uncompressed_size = read_le32(archive.buf_ + pos + 24);
        uint16_t name_len = read_le16(archive.buf_ + pos + 28);
        uint16_t extra_len = read_le16(archive.buf_ + pos + 30);
        uint16_t comment_len = read_le16(archive.buf_ + pos + 32);
        info.local_header_offset = read_le32(archive.buf_ + pos + 42);

        if (pos + 46 + name_len + extra_len + comment_len > end) {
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
            if (epos + esz > extra_len) break;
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

        info.local_header_offset += base_shift;
        archive.entries_.push_back(std::move(info));
        pos += 46 + name_len + extra_len + comment_len;
    }

    return archive;
}

std::optional<ZipArchive> ZipArchive::open_file(const std::string& path, std::string* err_out) {
    try {
        ByteVec data = read_file_bytes(path);
        return open_buffer(data.data(), data.size(), err_out);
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

    if (info.local_header_offset + 30 > len_) {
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

    uint16_t name_len = read_le16(lh + 26);
    uint16_t extra_len = read_le16(lh + 28);
    uint64_t data_off = info.local_header_offset + 30 + name_len + extra_len;
    if (data_off > len_ || info.compressed_size > len_ - data_off) {
        res.status = ZipReadStatus::Corrupt;
        res.error = "Compressed entry data extends past archive EOF";
        return res;
    }

    const uint8_t* comp_ptr = buf_ + data_off;
    size_t comp_len = static_cast<size_t>(info.compressed_size);

    if (info.compression_method == ZipWriter::kStored) {
        if (comp_len > max_uncompressed_bytes) {
            res.status = ZipReadStatus::SizeLimitExceeded;
            res.error = "Stored entry exceeds size limit";
            return res;
        }
        res.data.assign(comp_ptr, comp_ptr + comp_len);
        res.status = ZipReadStatus::Ok;
        return res;
    }

    if (info.compression_method == ZipWriter::kDeflated) {
        bool limit_hit = false;
        if (!decompress_raw_deflate(comp_ptr, comp_len, res.data, max_uncompressed_bytes, res.error, limit_hit)) {
            res.status = limit_hit ? ZipReadStatus::SizeLimitExceeded : ZipReadStatus::Corrupt;
            return res;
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
    PendingEntry e;
    e.filename = filename;
    e.method = (compression_method == kStored) ? kStored : kDeflated;
    e.crc = static_cast<uint32_t>(crc32(0L, data, static_cast<uInt>(len)));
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
    uint32_t cd_size = static_cast<uint32_t>(out_.size()) - cd_offset;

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
