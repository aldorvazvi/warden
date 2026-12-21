#include "analyzers/media.hpp"
#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace warden {

namespace {

bool has_metadata_script(const uint8_t* data, size_t len) {
    std::string low = to_lower_ascii(std::string_view(reinterpret_cast<const char*>(data), len));
    for (const auto& marker : get_rules().media.metadata_script_markers) {
        if (low.find(marker) != std::string::npos) return true;
    }
    return false;
}

void scan_unparsed_tail_for_exec(const uint8_t* data, size_t len, size_t from_pos,
                                 const std::string& fmt_name, FileReport& report) {
    if (from_pos >= len) return;
    constexpr size_t kTailWin = 1024ULL * 1024;
    size_t start = (len > kTailWin) ? std::max<size_t>(from_pos, len - kTailWin) : from_pos;
    auto exec_hits = scan_embedded_exec_signatures(data + start, len - start);
    if (!exec_hits.empty()) {
        std::vector<std::string> labels;
        for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
        report.add(
            Severity::DANGER,
            fmt_name + "_TRAILING_EXEC",
            "Executable signature found in unparsed trailing region of " + fmt_name,
            join_strings(labels, ", ", 5));
    }
}

void check_tail(const uint8_t* tail, size_t len, const std::string& fmt_name,
                FileReport& report, size_t tolerance = 0) {
    if (len == 0) return;
    // Always scan for embedded executable signatures regardless of tolerance
    auto exec_hits = scan_embedded_exec_signatures(tail, len);
    if (!exec_hits.empty()) {
        std::vector<std::string> labels;
        for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
        report.add(
            Severity::DANGER,
            fmt_name + "_TRAILING_EXEC",
            "Executable signature appended after " + fmt_name + " end marker (" +
                format_with_commas(static_cast<int64_t>(len)) + " bytes)",
            join_strings(labels, ", ", 5));
        return;
    }
    if (len <= tolerance) return;
    static const uint8_t kPk[4] = {0x50, 0x4B, 0x03, 0x04};
    if (find_bytes(tail, len, kPk, 4) != std::string::npos) {
        report.add(
            Severity::WARN,
            fmt_name + "_TRAILING_ZIP",
            "Embedded ZIP archive appended after " + fmt_name + " end marker (" +
                format_with_commas(static_cast<int64_t>(len)) + " bytes)");
    } else {
        report.add(
            Severity::WARN,
            fmt_name + "_TRAILING_DATA",
            "Unexpected trailing data (" + format_with_commas(static_cast<int64_t>(len)) +
                " bytes) appended after " + fmt_name + " end marker");
    }
}

struct InflateBoundedResult {
    ByteVec data;
    bool ok = false;
    bool truncated = false;
};

InflateBoundedResult inflate_zlib_bounded(const uint8_t* src, size_t len, size_t max_out) {
    InflateBoundedResult res;
    if (len == 0) return res;
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
    zs.avail_in = static_cast<uInt>(std::min<size_t>(len, 1ULL << 30));
    if (inflateInit(&zs) != Z_OK) return res;
    uint8_t chunk[16384];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            return res;
        }
        size_t got = sizeof(chunk) - zs.avail_out;
        if (got > 0) {
            if (res.data.size() >= max_out || got > max_out - res.data.size()) {
                size_t take = (res.data.size() < max_out) ? (max_out - res.data.size()) : 0;
                if (take > 0) res.data.insert(res.data.end(), chunk, chunk + take);
                res.truncated = true;
                inflateEnd(&zs);
                return res;
            }
            res.data.insert(res.data.end(), chunk, chunk + got);
        }
        if (rc == Z_OK && zs.avail_in == 0 && got == 0) {
            inflateEnd(&zs);
            return res;
        }
    }
    inflateEnd(&zs);
    res.ok = true;
    return res;
}

void analyze_png(const std::string& path, FileReport& report) {
    ByteVec data = read_file_bytes(path);
    static const uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    if (data.size() < 8 || std::memcmp(data.data(), kPngSig, 8) != 0) {
        report.add(Severity::WARN, "PNG_MISSING_IEND", "Invalid PNG signature");
        return;
    }

    size_t pos = 8;
    std::optional<size_t> iend_end;
    int chunks = 0;

    while (range_in_bounds(pos, 12, data.size()) && chunks < 100000) {
        uint32_t clen = read_be32(data.data() + pos);
        std::string ctype(reinterpret_cast<const char*>(data.data() + pos + 4), 4);
        uint64_t total_chunk = 12ULL + clen;
        if (!range_in_bounds(pos, total_chunk, data.size())) {
            report.add(Severity::WARN, "PNG_TRUNCATED_CHUNK",
                       "Truncated PNG chunk '" + ctype + "' at offset " + std::to_string(pos));
            break;
        }
        ++chunks;

        static const std::set<std::string> kKnownStandardPngChunks = {
            "IHDR", "PLTE", "IDAT", "IEND",
            "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "sBIT", "bKGD", "hIST", "pHYs", "sPLT", "tIME",
            "acTL", "fcTL", "fdAT", "cICP", "mDCv", "cLLi",
        };
        const uint8_t* payload = data.data() + pos + 8;
        bool is_malformed_iend = (ctype == "IEND" && clen > 0);
        if (is_malformed_iend) {
            report.add(Severity::WARN, "PNG_MALFORMED_IEND",
                       "PNG IEND chunk has non-zero payload (" + std::to_string(clen) + " bytes)");
        }
        bool is_text_chunk = (ctype == "tEXt" || ctype == "iTXt" || ctype == "zTXt");
        bool is_custom_chunk = is_malformed_iend || (!is_text_chunk && !kKnownStandardPngChunks.count(ctype));
        if (is_text_chunk || is_custom_chunk) {
            ByteVec decoded;
            const uint8_t* scan_ptr = payload;
            size_t scan_len = std::min<size_t>(clen, 2ULL * 1024 * 1024);

            auto handle_zlib_chunk = [&](const uint8_t* zsrc, size_t zlen) {
                InflateBoundedResult ir = inflate_zlib_bounded(zsrc, zlen, 2ULL * 1024 * 1024);
                if (ir.truncated) {
                    report.add(Severity::WARN, "PNG_METADATA_DECOMPRESS_LIMIT",
                               "PNG '" + ctype + "' compressed metadata exceeded 2 MB scan limit");
                } else if (!ir.ok) {
                    report.add(Severity::WARN, "PNG_METADATA_CORRUPT",
                               "Failed to decompress PNG '" + ctype + "' zlib payload");
                }
                if (!ir.data.empty()) {
                    decoded = std::move(ir.data);
                    scan_ptr = decoded.data();
                    scan_len = decoded.size();
                }
            };

            if (ctype == "zTXt" && clen > 2) {
                size_t nul = 0;
                while (nul < clen && payload[nul] != 0) ++nul;
                if (nul + 2 < clen && payload[nul + 1] == 0) {
                    handle_zlib_chunk(payload + nul + 2, clen - (nul + 2));
                }
            } else if (ctype == "iTXt" && clen > 5) {
                size_t p = 0;
                while (p < clen && payload[p] != 0) ++p;
                if (p + 3 < clen && payload[p + 1] == 1 && payload[p + 2] == 0) {
                    p += 3;
                    while (p < clen && payload[p] != 0) ++p;
                    if (p < clen) ++p;
                    while (p < clen && payload[p] != 0) ++p;
                    if (p < clen) ++p;
                    if (p < clen) {
                        handle_zlib_chunk(payload + p, clen - p);
                    }
                }
            }

            auto exec_hits = scan_embedded_exec_signatures(scan_ptr, scan_len);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    is_custom_chunk ? "PNG_CUSTOM_CHUNK_EXEC" : "PNG_METADATA_EXEC",
                    "Executable signature found inside PNG '" + ctype + "' chunk",
                    join_strings(labels, ", ", 5));
            }
            if (has_metadata_script(scan_ptr, scan_len)) {
                report.add(
                    Severity::WARN,
                    is_custom_chunk ? "PNG_CUSTOM_CHUNK_SCRIPT" : "PNG_METADATA_SCRIPT",
                    "Script/javascript text found inside PNG '" + ctype + "' chunk");
            }
        }

        pos += static_cast<size_t>(total_chunk);
        if (ctype == "IEND") {
            iend_end = pos;
            break;
        }
    }

    if (!iend_end.has_value()) {
        report.add(Severity::WARN, "PNG_MISSING_IEND", "PNG is missing valid IEND terminator chunk");
        scan_unparsed_tail_for_exec(data.data(), data.size(), pos, "PNG", report);
        return;
    }

    if (*iend_end < data.size()) {
        check_tail(data.data() + *iend_end, data.size() - *iend_end, "PNG", report);
    }
}

void analyze_jpeg(const std::string& path, FileReport& report) {
    ByteVec data = read_file_bytes(path);
    if (data.size() < 4 || data[0] != 0xFF || data[1] != 0xD8) {
        report.add(Severity::WARN, "JPEG_MISSING_EOI", "Invalid JPEG SOI header");
        return;
    }

    size_t pos = 2;
    std::optional<size_t> eoi_end;
    int segments = 0;
    ByteVec inter_seg_gap;

    while (pos + 1 < data.size() && segments < 100000) {
        if (data[pos] != 0xFF) {
            if (inter_seg_gap.size() < 1024 * 1024) {
                inter_seg_gap.push_back(data[pos]);
            }
            ++pos;
            continue;
        }
        while (pos < data.size() && data[pos] == 0xFF) ++pos;
        if (pos >= data.size()) break;
        uint8_t marker = data[pos++];
        ++segments;

        if (marker == 0xD9) {
            // Real EOI
            eoi_end = pos;
            break;
        }
        if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD8) || marker == 0x01) {
            continue; // standalone markers without length
        }
        if (pos + 2 > data.size()) break;
        uint16_t seg_len = read_be16(data.data() + pos);
        if (seg_len < 2 || !range_in_bounds(pos, seg_len, data.size())) {
            report.add(Severity::WARN, "JPEG_MALFORMED_SEGMENT",
                       "Truncated JPEG marker segment at offset " + std::to_string(pos));
            break;
        }

        // Inspect COM (0xFE) and APP0..APP15 (0xE0..0xEF) metadata segments
        if (marker == 0xFE || (marker >= 0xE0 && marker <= 0xEF)) {
            const uint8_t* payload = data.data() + pos + 2;
            size_t plen = std::min<size_t>(seg_len - 2, 1024ULL * 1024);
            auto exec_hits = scan_embedded_exec_signatures(payload, plen);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "JPEG_METADATA_EXEC",
                    "Executable signature found inside JPEG metadata segment",
                    join_strings(labels, ", ", 5));
            }
            if (has_metadata_script(payload, plen)) {
                report.add(
                    Severity::WARN,
                    "JPEG_METADATA_SCRIPT",
                    "Script/javascript text found inside JPEG metadata segment");
            }
        }

        pos += seg_len;

        // After SOS (0xDA), scan entropy-coded data until real non-stuffed marker
        if (marker == 0xDA) {
            while (pos + 1 < data.size()) {
                if (data[pos] == 0xFF) {
                    uint8_t nxt = data[pos + 1];
                    if (nxt == 0x00 || (nxt >= 0xD0 && nxt <= 0xD7)) {
                        pos += 2; // byte-stuffed 0xFF or RSTn
                        continue;
                    }
                    if (nxt == 0xFF) {
                        ++pos;
                        continue;
                    }
                    // Found next real marker (commonly 0xD9 EOI or another SOS/DHT)
                    break;
                }
                ++pos;
            }
        }
    }

    if (!inter_seg_gap.empty()) {
        auto exec_hits = scan_embedded_exec_signatures(inter_seg_gap);
        if (!exec_hits.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
            report.add(Severity::DANGER, "JPEG_METADATA_EXEC",
                       "Executable signature found in unexpected inter-segment JPEG data",
                       join_strings(labels, ", ", 5));
        } else if (has_metadata_script(inter_seg_gap.data(), inter_seg_gap.size())) {
            report.add(Severity::WARN, "JPEG_METADATA_SCRIPT",
                       "Script/javascript text found in unexpected inter-segment JPEG data");
        } else {
            report.add(Severity::WARN, "JPEG_INTERSEGMENT_DATA",
                       "Unexpected non-marker data (" + std::to_string(inter_seg_gap.size()) +
                           " bytes) between JPEG segments");
        }
    }

    if (!eoi_end.has_value()) {
        report.add(Severity::WARN, "JPEG_MISSING_EOI", "JPEG is missing FFD9 end-of-image marker");
        scan_unparsed_tail_for_exec(data.data(), data.size(), pos, "JPEG", report);
        return;
    }

    if (*eoi_end < data.size()) {
        check_tail(data.data() + *eoi_end, data.size() - *eoi_end, "JPEG", report);
    }
}

void analyze_gif(const std::string& path, FileReport& report) {
    ByteVec data = read_file_bytes(path);
    if (data.size() < 13 || (std::memcmp(data.data(), "GIF87a", 6) != 0 &&
                             std::memcmp(data.data(), "GIF89a", 6) != 0)) {
        return;
    }

    size_t pos = 13;
    uint8_t packed = data[10];
    if (packed & 0x80u) {
        size_t gct_size = 3ULL * (1ULL << ((packed & 0x07u) + 1));
        if (!range_in_bounds(pos, gct_size, data.size())) {
            report.add(Severity::WARN, "GIF_TRUNCATED", "Truncated GIF global color table");
            return;
        }
        pos += gct_size;
    }

    auto skip_sub_blocks = [&](ByteVec* collect) -> bool {
        while (pos < data.size()) {
            uint8_t sz = data[pos++];
            if (sz == 0) return true;
            if (!range_in_bounds(pos, sz, data.size())) return false;
            if (collect && collect->size() < 1024 * 1024) {
                collect->insert(collect->end(), data.begin() + static_cast<std::ptrdiff_t>(pos),
                                data.begin() + static_cast<std::ptrdiff_t>(pos + sz));
            }
            pos += sz;
        }
        return false;
    };

    std::optional<size_t> trailer_end;
    int blocks = 0;
    while (pos < data.size() && blocks < 100000) {
        uint8_t intro = data[pos++];
        ++blocks;
        if (intro == 0x3B) {
            trailer_end = pos;
            break;
        } else if (intro == 0x2C) {
            // Image descriptor (9 bytes)
            if (!range_in_bounds(pos, 9, data.size())) break;
            uint8_t ipacked = data[pos + 8];
            pos += 9;
            if (ipacked & 0x80u) {
                size_t lct_size = 3ULL * (1ULL << ((ipacked & 0x07u) + 1));
                if (!range_in_bounds(pos, lct_size, data.size())) break;
                pos += lct_size;
            }
            if (pos >= data.size()) break;
            ++pos; // LZW minimum code size
            if (!skip_sub_blocks(nullptr)) break;
        } else if (intro == 0x21) {
            // Extension block: inspect Comment (0xFE), Application (0xFF), and Plain Text (0x01) extensions
            if (pos >= data.size()) break;
            uint8_t label = data[pos++];
            ByteVec comment;
            ByteVec* target = (label == 0xFE || label == 0xFF || label == 0x01) ? &comment : nullptr;
            if (!skip_sub_blocks(target)) break;
            if (!comment.empty()) {
                auto exec_hits = scan_embedded_exec_signatures(comment);
                if (!exec_hits.empty()) {
                    std::vector<std::string> labels;
                    for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                    report.add(Severity::DANGER, "GIF_METADATA_EXEC",
                               "Executable signature found inside GIF extension block",
                               join_strings(labels, ", ", 5));
                }
                if (has_metadata_script(comment.data(), comment.size())) {
                    report.add(Severity::WARN, "GIF_METADATA_SCRIPT",
                               "Script/javascript text found inside GIF extension block");
                }
            }
        } else {
            break;
        }
    }

    if (!trailer_end.has_value()) {
        report.add(Severity::WARN, "GIF_MISSING_TRAILER", "GIF is missing 0x3B trailer terminator");
        scan_unparsed_tail_for_exec(data.data(), data.size(), pos, "GIF", report);
        return;
    }
    if (*trailer_end < data.size()) {
        check_tail(data.data() + *trailer_end, data.size() - *trailer_end, "GIF", report);
    }
}

void analyze_mp4(const std::string& path, FileReport& report) {
    uint64_t size = report.size;
    std::vector<std::string> boxes;
    uint64_t pos = 0;
    bool hit_box_cap = false;

    std::ifstream f(path, std::ios::binary);
    if (!f) return;

    constexpr size_t kMaxMp4Boxes = 4096;
    while (range_in_bounds(pos, 8, size)) {
        if (boxes.size() >= kMaxMp4Boxes) {
            hit_box_cap = true;
            break;
        }
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        uint8_t hdr[16]{};
        f.read(reinterpret_cast<char*>(hdr), 16);
        auto got = static_cast<size_t>(f.gcount());
        if (got < 8) break;

        uint64_t box_size = read_be32(hdr);
        uint64_t hdr_len = 8;
        std::string box_type = decode_latin1_to_utf8(hdr + 4, 4);
        if (box_size == 1) {
            if (got < 16) break;
            box_size = read_be64(hdr + 8);
            hdr_len = 16;
        } else if (box_size == 0) {
            box_size = size - pos;
        }

        if (box_size < hdr_len || !range_in_bounds(pos, box_size, size)) {
            report.add(
                Severity::WARN,
                "MP4_MALFORMED_BOX",
                "Malformed MP4/MOV box at offset " + std::to_string(pos) +
                    " (size=" + std::to_string(box_size) + ")");
            break;
        }

        auto inspect_mp4_box_payload = [&](uint64_t p_off, uint64_t p_len, const std::string& label) {
            if (p_len == 0) return;
            size_t to_read = static_cast<size_t>(std::min<uint64_t>(p_len, 1024ULL * 1024));
            ByteVec bdata(to_read);
            f.clear();
            f.seekg(static_cast<std::streamoff>(p_off));
            f.read(reinterpret_cast<char*>(bdata.data()), static_cast<std::streamsize>(to_read));
            bdata.resize(static_cast<size_t>(f.gcount()));

            auto exec_hits = scan_embedded_exec_signatures(bdata);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "MP4_BOX_EXEC",
                    "Executable signature found inside MP4 '" + label + "' box",
                    join_strings(labels, ", ", 5));
            }
            if (has_metadata_script(bdata.data(), bdata.size())) {
                report.add(
                    Severity::WARN,
                    "MP4_BOX_SCRIPT",
                    "Script/javascript text found inside MP4 '" + label + "' box");
            }
        };

        auto is_mp4_meta_box = [](const std::string& t) {
            return t == "udta" || t == "meta" || t == "free" || t == "skip" || t == "uuid";
        };

        auto walk_mp4_children = [&](uint64_t start_off, uint64_t end_off, const std::string& parent_lbl,
                                     bool descend_trak) {
            uint64_t cpos = start_off;
            int children = 0;
            while (range_in_bounds(cpos, 8, end_off) && children < 256) {
                f.clear();
                f.seekg(static_cast<std::streamoff>(cpos));
                uint8_t chdr[16]{};
                f.read(reinterpret_cast<char*>(chdr), 16);
                auto cgot = static_cast<size_t>(f.gcount());
                if (cgot < 8) break;
                uint64_t csz = read_be32(chdr);
                uint64_t chdr_len = 8;
                std::string ctype = decode_latin1_to_utf8(chdr + 4, 4);
                if (csz == 1) {
                    if (cgot < 16) break;
                    csz = read_be64(chdr + 8);
                    chdr_len = 16;
                } else if (csz == 0) {
                    csz = end_off - cpos;
                }
                if (csz < chdr_len || !range_in_bounds(cpos, csz, end_off)) break;
                if (is_mp4_meta_box(ctype) && csz > chdr_len) {
                    inspect_mp4_box_payload(cpos + chdr_len, csz - chdr_len, parent_lbl + "/" + ctype);
                } else if (descend_trak && ctype == "trak" && csz > chdr_len) {
                    uint64_t tpos = cpos + chdr_len;
                    uint64_t tend = cpos + csz;
                    int tchildren = 0;
                    while (range_in_bounds(tpos, 8, tend) && tchildren < 128) {
                        f.clear();
                        f.seekg(static_cast<std::streamoff>(tpos));
                        uint8_t thdr[16]{};
                        f.read(reinterpret_cast<char*>(thdr), 16);
                        auto tgot = static_cast<size_t>(f.gcount());
                        if (tgot < 8) break;
                        uint64_t tsz = read_be32(thdr);
                        uint64_t thdr_len = 8;
                        std::string ttype = decode_latin1_to_utf8(thdr + 4, 4);
                        if (tsz == 1) {
                            if (tgot < 16) break;
                            tsz = read_be64(thdr + 8);
                            thdr_len = 16;
                        } else if (tsz == 0) {
                            tsz = tend - tpos;
                        }
                        if (tsz < thdr_len || !range_in_bounds(tpos, tsz, tend)) break;
                        if (is_mp4_meta_box(ttype) && tsz > thdr_len) {
                            inspect_mp4_box_payload(tpos + thdr_len, tsz - thdr_len,
                                                    parent_lbl + "/trak/" + ttype);
                        }
                        tpos += tsz;
                        ++tchildren;
                    }
                }
                cpos += csz;
                ++children;
            }
        };

        // Inspect top-level metadata/padding/uuid boxes (udta, meta, free, skip, uuid)
        if (is_mp4_meta_box(box_type) && box_size > hdr_len) {
            inspect_mp4_box_payload(pos + hdr_len, box_size - hdr_len, box_type);
        } else if (box_type == "moov" && box_size > hdr_len) {
            walk_mp4_children(pos + hdr_len, pos + box_size, "moov", true);
        }

        boxes.push_back(std::move(box_type));
        pos += box_size;
    }

    if (hit_box_cap) {
        report.add(
            Severity::WARN,
            "MP4_BOX_LIMIT_REACHED",
            "MP4/MOV exceeded top-level box inspection limit (" + std::to_string(kMaxMp4Boxes) + " boxes)");
        // Still inspect final 1 MiB for appended executables even if box cap was hit
        if (pos < size) {
            uint64_t tail_start = (size > 1024ULL * 1024) ? std::max<uint64_t>(pos, size - 1024ULL * 1024) : pos;
            size_t to_read = static_cast<size_t>(size - tail_start);
            ByteVec tail(to_read);
            f.clear();
            f.seekg(static_cast<std::streamoff>(tail_start));
            f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(to_read));
            tail.resize(static_cast<size_t>(f.gcount()));
            auto exec_hits = scan_embedded_exec_signatures(tail);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(Severity::DANGER, "MP4_TRAILING_EXEC",
                           "Executable signature found in trailing region of MP4/MOV",
                           join_strings(labels, ", ", 5));
            }
        }
    } else if (pos < size) {
        uint64_t rem = size - pos;
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(rem, 1024ULL * 1024));
        ByteVec tail(to_read);
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(to_read));
        tail.resize(static_cast<size_t>(f.gcount()));
        check_tail(tail.data(), tail.size(), "MP4", report, 64);
    }

    JsonValue arr = JsonValue::array();
    for (size_t i = 0; i < std::min<size_t>(20, boxes.size()); ++i) arr.as_array().emplace_back(boxes[i]);
    JsonValue meta = JsonValue::object();
    meta["top_level_boxes"] = std::move(arr);
    report.metadata["mp4"] = std::move(meta);
}

void analyze_mp3(const std::string& path, FileReport& report) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return;
    uint64_t id3_end = 0;
    uint8_t hdr[10]{};
    f.read(reinterpret_cast<char*>(hdr), 10);
    if (f.gcount() == 10 && hdr[0] == 'I' && hdr[1] == 'D' && hdr[2] == '3') {
        uint32_t tag_size =
            (static_cast<uint32_t>(hdr[6] & 0x7Fu) << 21) |
            (static_cast<uint32_t>(hdr[7] & 0x7Fu) << 14) |
            (static_cast<uint32_t>(hdr[8] & 0x7Fu) << 7) |
            static_cast<uint32_t>(hdr[9] & 0x7Fu);
        id3_end = std::min<uint64_t>(10ULL + tag_size, report.size);
        size_t to_read = std::min<size_t>(tag_size, 2ULL * 1024 * 1024);
        ByteVec tag_data(to_read);
        if (to_read > 0) {
            f.read(reinterpret_cast<char*>(tag_data.data()), static_cast<std::streamsize>(to_read));
            tag_data.resize(static_cast<size_t>(f.gcount()));
        }
        auto exec_hits = scan_embedded_exec_signatures(tag_data);
        if (!exec_hits.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "MP3_ID3_EMBEDDED_EXEC",
                "Executable signature found inside MP3 ID3 tag",
                join_strings(labels, ", ", 5));
        }
        if (has_metadata_script(tag_data.data(), tag_data.size())) {
            report.add(
                Severity::WARN,
                "MP3_ID3_SCRIPT",
                "Script/javascript text found inside MP3 ID3 tag");
        }
        JsonValue meta = JsonValue::object();
        meta["id3v2_size"] = static_cast<int64_t>(tag_size);
        report.metadata["mp3"] = std::move(meta);
    }

    // Check trailing up to 1 MiB strictly after ID3v2 header (catches large appended ELF/Mach-O binaries)
    if (report.size > id3_end + 16) {
        constexpr uint64_t kMp3TailWindow = 1024ULL * 1024;
        uint64_t start = std::max<uint64_t>(id3_end, (report.size > kMp3TailWindow) ? (report.size - kMp3TailWindow) : 0);
        uint64_t tail_len = report.size - start;
        ByteVec tail(static_cast<size_t>(tail_len));
        f.clear();
        f.seekg(static_cast<std::streamoff>(start));
        f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tail_len));
        tail.resize(static_cast<size_t>(f.gcount()));
        auto exec_hits = scan_embedded_exec_signatures(tail);
        if (!exec_hits.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "MP3_TRAILING_EXEC",
                "Executable signature found in trailing section of MP3",
                join_strings(labels, ", ", 5));
        }
    }
}

struct EbmlVint {
    uint64_t value = 0;
    size_t length = 0;
    bool is_unknown = false;
};

std::optional<EbmlVint> read_ebml_vint(std::ifstream& f, bool mask_leading_bit, size_t max_len = 8) {
    uint8_t b0 = 0;
    f.read(reinterpret_cast<char*>(&b0), 1);
    if (f.gcount() != 1 || b0 == 0) return std::nullopt;

    size_t width = 1;
    uint8_t bit = 0x80;
    while ((b0 & bit) == 0 && width < max_len) {
        bit >>= 1;
        ++width;
    }
    if ((b0 & bit) == 0) return std::nullopt;

    uint8_t rest[8]{};
    if (width > 1) {
        f.read(reinterpret_cast<char*>(rest), static_cast<std::streamsize>(width - 1));
        if (static_cast<size_t>(f.gcount()) != width - 1) return std::nullopt;
    }

    uint64_t val = mask_leading_bit ? static_cast<uint64_t>(b0 & (bit - 1)) : static_cast<uint64_t>(b0);
    for (size_t i = 0; i + 1 < width; ++i) {
        val = (val << 8) | rest[i];
    }

    uint64_t all_ones = mask_leading_bit ? ((uint64_t{1} << (7 * width)) - 1) : 0;
    return EbmlVint{val, width, mask_leading_bit && (val == all_ones)};
}

std::string format_hex_id(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

void analyze_mkv(const std::string& path, FileReport& report) {
    const auto& media = get_rules().media;
    uint64_t size = report.size;
    uint64_t pos = 0;
    std::vector<std::string> elements;
    std::string doctype = "unknown";
    bool unknown_size_seen = false;
    uint64_t unknown_seg_unparsed_pos = size;

    std::ifstream f(path, std::ios::binary);
    if (!f) return;

    while (pos < size && elements.size() < 64) {
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        auto id_res = read_ebml_vint(f, false, 4);
        if (!id_res.has_value()) break;
        auto sz_res = read_ebml_vint(f, true, 8);
        if (!sz_res.has_value()) break;

        uint32_t elem_id = static_cast<uint32_t>(id_res->value);
        if (!media.mkv_top_level_element_ids.count(elem_id)) break;

        elements.push_back(format_hex_id(elem_id));
        uint64_t data_start = pos + id_res->length + sz_res->length;

        if (elem_id == 0x1A45DFA3 && !sz_res->is_unknown && sz_res->value <= 65536) {
            ByteVec hdr_bytes(static_cast<size_t>(sz_res->value));
            f.read(reinterpret_cast<char*>(hdr_bytes.data()), static_cast<std::streamsize>(hdr_bytes.size()));
            hdr_bytes.resize(static_cast<size_t>(f.gcount()));
            std::string_view hsv = bytes_to_sv(hdr_bytes);
            if (hsv.find("webm") != std::string_view::npos) doctype = "webm";
            else if (hsv.find("matroska") != std::string_view::npos) doctype = "matroska";

            auto exec_hits = scan_embedded_exec_signatures(hdr_bytes);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "MKV_HEADER_EXEC",
                    "Executable signature found inside MKV/WebM EBML header",
                    join_strings(labels, ", ", 5));
            }
        }

        if (elem_id == 0x18538067) {
            // Walk top-level children of Matroska Segment (up to 16384 children) to detect Attachments & Tags
            uint64_t seg_end = sz_res->is_unknown ? size : std::min<uint64_t>(size, data_start + sz_res->value);
            uint64_t cpos = data_start;
            int seg_children = 0;
            constexpr int kMaxSegChildren = 16384;
            while (cpos < seg_end && seg_children < kMaxSegChildren) {
                f.clear();
                f.seekg(static_cast<std::streamoff>(cpos));
                auto cid = read_ebml_vint(f, false, 4);
                if (!cid.has_value()) break;
                auto csz = read_ebml_vint(f, true, 8);
                if (!csz.has_value()) break;
                ++seg_children;
                uint64_t cdata = cpos + cid->length + csz->length;
                if (cid->value == 0x1941A469) {
                    uint64_t alen = csz->is_unknown ? (seg_end - cdata) : std::min<uint64_t>(csz->value, seg_end - cdata);
                    size_t to_read = static_cast<size_t>(std::min<uint64_t>(alen, 2ULL * 1024 * 1024));
                    ByteVec abuf(to_read);
                    if (to_read > 0) {
                        f.read(reinterpret_cast<char*>(abuf.data()), static_cast<std::streamsize>(to_read));
                        abuf.resize(static_cast<size_t>(f.gcount()));
                    }
                    auto exec_hits = scan_embedded_exec_signatures(abuf);
                    if (!exec_hits.empty()) {
                        std::vector<std::string> labels;
                        for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                        report.add(Severity::DANGER, "MKV_ATTACHMENT_EXEC",
                                   "Executable signature found inside MKV/WebM Attachments element",
                                   join_strings(labels, ", ", 5));
                    } else {
                        report.add(Severity::INFO, "MKV_EMBEDDED_ATTACHMENTS",
                                   "MKV/WebM contains embedded Attachments element");
                    }
                } else if (cid->value == 0x1254C367) {
                    // Matroska Tags element (metadata strings)
                    uint64_t tlen = csz->is_unknown ? (seg_end - cdata) : std::min<uint64_t>(csz->value, seg_end - cdata);
                    size_t to_read = static_cast<size_t>(std::min<uint64_t>(tlen, 1024ULL * 1024));
                    ByteVec tbuf(to_read);
                    if (to_read > 0) {
                        f.read(reinterpret_cast<char*>(tbuf.data()), static_cast<std::streamsize>(to_read));
                        tbuf.resize(static_cast<size_t>(f.gcount()));
                    }
                    auto exec_hits = scan_embedded_exec_signatures(tbuf);
                    if (!exec_hits.empty()) {
                        std::vector<std::string> labels;
                        for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                        report.add(Severity::DANGER, "MKV_TAGS_EXEC",
                                   "Executable signature found inside MKV/WebM Tags element",
                                   join_strings(labels, ", ", 5));
                    }
                    if (has_metadata_script(tbuf.data(), tbuf.size())) {
                        report.add(Severity::WARN, "MKV_TAGS_SCRIPT",
                                   "Script/javascript text found inside MKV/WebM Tags element");
                    }
                }
                if (csz->is_unknown || !range_in_bounds(cdata, csz->value, seg_end)) break;
                cpos = cdata + csz->value;
            }
            if (cpos < seg_end && seg_children >= kMaxSegChildren) {
                report.add(Severity::WARN, "MKV_ELEMENT_LIMIT_REACHED",
                           "MKV/WebM Segment exceeded child element inspection limit");
            }
            if (sz_res->is_unknown && cpos < seg_end) {
                unknown_seg_unparsed_pos = std::min(unknown_seg_unparsed_pos, cpos);
            }
        }

        if (sz_res->is_unknown) {
            unknown_size_seen = true;
            pos = size;
            break;
        }

        if (!range_in_bounds(data_start, sz_res->value, size)) {
            report.add(
                Severity::WARN,
                "MKV_TRUNCATED_ELEMENT",
                "EBML element " + format_hex_id(elem_id) + " extends past EOF (size=" +
                    std::to_string(size) + ")");
            pos = size;
            break;
        }
        pos = data_start + sz_res->value;
    }

    if (!unknown_size_seen && pos < size) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(size - pos, 1024ULL * 1024));
        ByteVec tail(to_read);
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(to_read));
        tail.resize(static_cast<size_t>(f.gcount()));
        check_tail(tail.data(), tail.size(), "MKV", report, 64);
    } else if (unknown_size_seen && unknown_seg_unparsed_pos < size) {
        constexpr uint64_t kMkvTailWin = 1024ULL * 1024;
        uint64_t start = (size > kMkvTailWin) ? std::max<uint64_t>(unknown_seg_unparsed_pos, size - kMkvTailWin)
                                              : unknown_seg_unparsed_pos;
        size_t to_read = static_cast<size_t>(size - start);
        ByteVec tail(to_read);
        f.clear();
        f.seekg(static_cast<std::streamoff>(start));
        f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(to_read));
        tail.resize(static_cast<size_t>(f.gcount()));
        auto exec_hits = scan_embedded_exec_signatures(tail);
        if (!exec_hits.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
            report.add(Severity::DANGER, "MKV_TRAILING_EXEC",
                       "Executable signature found in unparsed trailing region of MKV/WebM",
                       join_strings(labels, ", ", 5));
        }
    }

    JsonValue arr = JsonValue::array();
    for (const auto& e : elements) arr.as_array().emplace_back(e);
    JsonValue meta = JsonValue::object();
    meta["doctype"] = doctype;
    meta["top_level_elements"] = std::move(arr);
    report.metadata["mkv"] = std::move(meta);
}

void analyze_flac(const std::string& path, FileReport& report) {
    const auto& media = get_rules().media;
    uint64_t size = report.size;
    int blocks = 0;
    uint64_t pos = 4; // skip 'fLaC'

    std::ifstream f(path, std::ios::binary);
    if (!f) return;

    bool saw_last_block = false;
    while (range_in_bounds(pos, 4, size) && blocks < 1024) {
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        uint8_t hdr[4]{};
        f.read(reinterpret_cast<char*>(hdr), 4);
        if (f.gcount() < 4) break;

        bool is_last = (hdr[0] & 0x80u) != 0;
        int block_type = hdr[0] & 0x7Fu;
        uint32_t block_len = read_be24(hdr + 1);
        ++blocks;

        if (block_type == 127 || !range_in_bounds(pos, 4ULL + block_len, size)) {
            report.add(
                Severity::WARN,
                "FLAC_MALFORMED_METADATA",
                "Malformed FLAC metadata block #" + std::to_string(blocks) +
                    " at offset " + std::to_string(pos));
            break;
        }

        if (media.flac_inspected_block_types.count(block_type) && block_len > 0) {
            size_t to_read = std::min<size_t>(block_len, 2ULL * 1024 * 1024);
            ByteVec payload(to_read);
            f.read(reinterpret_cast<char*>(payload.data()), static_cast<std::streamsize>(to_read));
            payload.resize(static_cast<size_t>(f.gcount()));

            auto exec_hits = scan_embedded_exec_signatures(payload);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    "FLAC_METADATA_EXEC",
                    "Executable signature found inside FLAC metadata block (type=" +
                        std::to_string(block_type) + ")",
                    join_strings(labels, ", ", 5));
            }
            if (media.flac_text_block_types.count(block_type) &&
                has_metadata_script(payload.data(), payload.size())) {
                report.add(
                    Severity::WARN,
                    "FLAC_METADATA_SCRIPT",
                    "Script/javascript string found inside FLAC metadata block (type=" +
                        std::to_string(block_type) + ")");
            }
        }

        pos += 4ULL + block_len;
        if (is_last) {
            saw_last_block = true;
            break;
        }
    }
    if (!saw_last_block && blocks >= 1024 && range_in_bounds(pos, 4, size)) {
        report.add(Severity::WARN, "FLAC_BLOCK_LIMIT_REACHED",
                   "FLAC metadata exceeded block inspection limit (1024 blocks)");
    }

    // Scan trailing up to 1 MiB strictly after metadata blocks for appended executable signatures
    if (size > pos + 16) {
        constexpr uint64_t kFlacTailWin = 1024ULL * 1024;
        uint64_t start = std::max<uint64_t>(pos, (size > kFlacTailWin) ? (size - kFlacTailWin) : 0);
        size_t to_read = static_cast<size_t>(size - start);
        ByteVec tail(to_read);
        f.clear();
        f.seekg(static_cast<std::streamoff>(start));
        f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(to_read));
        tail.resize(static_cast<size_t>(f.gcount()));
        auto exec_hits = scan_embedded_exec_signatures(tail);
        if (!exec_hits.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
            report.add(
                Severity::DANGER,
                "FLAC_TRAILING_EXEC",
                "Executable signature found in trailing section of FLAC",
                join_strings(labels, ", ", 5));
        }
    }

    JsonValue meta = JsonValue::object();
    meta["metadata_blocks"] = blocks;
    meta["audio_offset"] = static_cast<int64_t>(pos);
    report.metadata["flac"] = std::move(meta);
}

void analyze_riff(const std::string& path, FileReport& report, const std::string& fmt_name) {
    const auto& media = get_rules().media;
    uint64_t size = report.size;
    std::vector<std::string> chunks;

    std::ifstream f(path, std::ios::binary);
    if (!f) return;

    uint8_t hdr[12]{};
    f.read(reinterpret_cast<char*>(hdr), 12);
    if (f.gcount() < 12) return;

    uint32_t riff_size = read_le32(hdr + 4);
    uint64_t expected_end = 8ULL + riff_size;
    if ((expected_end % 2 == 1) && expected_end + 1 == size) {
        expected_end += 1;
    }

    uint64_t limit = expected_end;
    if (expected_end > size) {
        report.add(
            Severity::WARN,
            fmt_name + "_TRUNCATED_RIFF",
            "RIFF declared size (" + format_with_commas(static_cast<int64_t>(expected_end)) +
                " bytes) exceeds actual file size (" + format_with_commas(static_cast<int64_t>(size)) + " bytes)");
        limit = size;
    }

    uint64_t pos = 12;
    while (range_in_bounds(pos, 8, limit) && chunks.size() < 2048) {
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        uint8_t chdr[8]{};
        f.read(reinterpret_cast<char*>(chdr), 8);
        if (f.gcount() < 8) break;

        std::string cid = decode_latin1_to_utf8(chdr, 4);
        uint32_t csize = read_le32(chdr + 4);
        chunks.push_back(cid);

        if (media.riff_inspected_chunks.count(cid) && csize > 0) {
            size_t to_read = std::min<size_t>(csize, 1024ULL * 1024);
            ByteVec cdata(to_read);
            f.read(reinterpret_cast<char*>(cdata.data()), static_cast<std::streamsize>(to_read));
            cdata.resize(static_cast<size_t>(f.gcount()));

            auto exec_hits = scan_embedded_exec_signatures(cdata);
            if (!exec_hits.empty()) {
                std::vector<std::string> labels;
                for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                report.add(
                    Severity::DANGER,
                    fmt_name + "_CHUNK_EXEC",
                    "Executable signature found inside " + fmt_name + " '" + cid + "' chunk",
                    join_strings(labels, ", ", 5));
            }
            if (has_metadata_script(cdata.data(), cdata.size())) {
                report.add(
                    Severity::WARN,
                    fmt_name + "_CHUNK_SCRIPT",
                    "Script/javascript text found inside " + fmt_name + " '" + cid + "' chunk");
            }
        }

        uint64_t step = 8ULL + csize + (csize % 2);
        if (step < 8 || !range_in_bounds(pos, step, limit)) break;
        pos += step;
    }
    if (chunks.size() >= 2048 && range_in_bounds(pos, 8, limit)) {
        report.add(Severity::WARN, fmt_name + "_CHUNK_LIMIT_REACHED",
                   fmt_name + " exceeded RIFF chunk inspection limit (2048 chunks)");
    }

    if (expected_end < size) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(size - expected_end, 1024ULL * 1024));
        ByteVec tail(to_read);
        f.clear();
        f.seekg(static_cast<std::streamoff>(expected_end));
        f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(to_read));
        tail.resize(static_cast<size_t>(f.gcount()));
        check_tail(tail.data(), tail.size(), fmt_name, report, 16);
    }

    JsonValue arr = JsonValue::array();
    for (size_t i = 0; i < std::min<size_t>(20, chunks.size()); ++i) arr.as_array().emplace_back(chunks[i]);
    JsonValue meta = JsonValue::object();
    meta["riff_declared_end"] = static_cast<int64_t>(expected_end);
    meta["chunks"] = std::move(arr);
    report.metadata[to_lower_ascii(fmt_name)] = std::move(meta);
}

void analyze_ogg(const std::string& path, FileReport& report) {
    uint64_t size = report.size;
    uint64_t pos = 0;
    int pages = 0;

    std::ifstream f(path, std::ios::binary);
    if (!f) return;

    bool in_comment_packet = false;
    size_t comment_bytes_scanned = 0;
    ByteVec prev_comment_tail; // 64-byte overlap across continuation pages catches split signatures

    while (range_in_bounds(pos, 27, size) && pages < 200000) {
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        uint8_t hdr[27]{};
        f.read(reinterpret_cast<char*>(hdr), 27);
        if (f.gcount() < 27 || hdr[0] != 'O' || hdr[1] != 'g' || hdr[2] != 'g' ||
            hdr[3] != 'S' || hdr[4] != 0) {
            break;
        }
        bool is_continuation = (hdr[5] & 0x01u) != 0;
        uint8_t n_segs = hdr[26];
        uint8_t lacing[255]{};
        if (n_segs > 0) {
            f.read(reinterpret_cast<char*>(lacing), n_segs);
            if (static_cast<size_t>(f.gcount()) != n_segs) break;
        }
        uint64_t payload_len = 0;
        for (uint8_t i = 0; i < n_segs; ++i) payload_len += lacing[i];
        uint64_t page_total = 27ULL + n_segs + payload_len;
        if (!range_in_bounds(pos, page_total, size)) {
            report.add(
                Severity::WARN,
                "OGG_TRUNCATED_PAGE",
                "Ogg page #" + std::to_string(pages) + " at offset " + std::to_string(pos) + " extends past EOF");
            pos = size;
            break;
        }
        bool packet_continues_next = (n_segs > 0 && lacing[n_segs - 1] == 255);
        // Inspect Vorbis/Opus comment headers on ANY page (chained/multiplexed streams or padded pages)
        // plus multi-page continuations, bounded by a 2 MiB total comment scan budget
        if (payload_len > 0 && comment_bytes_scanned < 2ULL * 1024 * 1024) {
            bool scan_full = (in_comment_packet && is_continuation);
            uint8_t probe[8]{};
            size_t probe_len = 0;
            if (!scan_full && payload_len >= 7) {
                probe_len = static_cast<size_t>(std::min<uint64_t>(payload_len, 8));
                f.read(reinterpret_cast<char*>(probe), static_cast<std::streamsize>(probe_len));
                probe_len = static_cast<size_t>(f.gcount());
                std::string_view psv(reinterpret_cast<const char*>(probe), probe_len);
                if ((probe_len >= 7 && probe[0] == 0x03 && psv.compare(1, 6, "vorbis") == 0) ||
                    (probe_len >= 8 && psv.compare(0, 8, "OpusTags") == 0)) {
                    scan_full = true;
                    prev_comment_tail.clear();
                }
            }
            if (scan_full) {
                size_t cap = std::min<size_t>(1024ULL * 1024, (2ULL * 1024 * 1024) - comment_bytes_scanned);
                size_t to_read = static_cast<size_t>(std::min<uint64_t>(payload_len, cap));
                ByteVec pdata;
                pdata.reserve(prev_comment_tail.size() + to_read);
                if (in_comment_packet && is_continuation && !prev_comment_tail.empty()) {
                    pdata.insert(pdata.end(), prev_comment_tail.begin(), prev_comment_tail.end());
                }
                size_t base_sz = pdata.size();
                if (probe_len > 0) {
                    size_t take_p = std::min(probe_len, to_read);
                    pdata.insert(pdata.end(), probe, probe + take_p);
                }
                if (to_read > probe_len) {
                    size_t rem_r = to_read - probe_len;
                    size_t old_sz = pdata.size();
                    pdata.resize(old_sz + rem_r);
                    f.read(reinterpret_cast<char*>(pdata.data() + old_sz), static_cast<std::streamsize>(rem_r));
                    pdata.resize(old_sz + static_cast<size_t>(f.gcount()));
                }
                comment_bytes_scanned += (pdata.size() - base_sz);
                auto exec_hits = scan_embedded_exec_signatures(pdata);
                if (!exec_hits.empty()) {
                    std::vector<std::string> labels;
                    for (const auto& [_, lbl] : exec_hits) labels.push_back(lbl);
                    report.add(Severity::DANGER, "OGG_METADATA_EXEC",
                               "Executable signature found inside OGG comment header",
                               join_strings(labels, ", ", 5));
                }
                if (has_metadata_script(pdata.data(), pdata.size())) {
                    report.add(Severity::WARN, "OGG_METADATA_SCRIPT",
                               "Script/javascript text found inside OGG comment header");
                }
                if (packet_continues_next) {
                    size_t keep = std::min<size_t>(64, pdata.size());
                    prev_comment_tail.assign(pdata.end() - static_cast<std::ptrdiff_t>(keep), pdata.end());
                } else {
                    prev_comment_tail.clear();
                }
                in_comment_packet = packet_continues_next;
            } else if (!is_continuation) {
                in_comment_packet = false;
                prev_comment_tail.clear();
            }
        } else if (!is_continuation) {
            in_comment_packet = false;
            prev_comment_tail.clear();
        }
        ++pages;
        pos += page_total;
    }

    if (pos < size) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(size - pos, 1024ULL * 1024));
        ByteVec tail(to_read);
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(to_read));
        tail.resize(static_cast<size_t>(f.gcount()));
        check_tail(tail.data(), tail.size(), "OGG", report, 0);
    }

    JsonValue meta = JsonValue::object();
    meta["pages"] = pages;
    report.metadata["ogg"] = std::move(meta);
}

} // namespace

std::optional<size_t> find_png_eof_offset(const ByteVec& data) {
    static const uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    if (data.size() < 8 || std::memcmp(data.data(), kPngSig, 8) != 0) return std::nullopt;
    size_t pos = 8;
    int chunks = 0;
    while (range_in_bounds(pos, 12, data.size()) && chunks < 100000) {
        uint32_t clen = read_be32(data.data() + pos);
        bool is_iend = std::memcmp(data.data() + pos + 4, "IEND", 4) == 0;
        uint64_t total_chunk = 12ULL + clen;
        if (!range_in_bounds(pos, total_chunk, data.size())) return std::nullopt;
        pos += static_cast<size_t>(total_chunk);
        ++chunks;
        if (is_iend) return pos;
    }
    return std::nullopt;
}

std::optional<size_t> find_jpeg_eof_offset(const ByteVec& data) {
    if (data.size() < 4 || data[0] != 0xFF || data[1] != 0xD8) return std::nullopt;
    size_t pos = 2;
    int segments = 0;
    while (pos + 1 < data.size() && segments < 100000) {
        if (data[pos] != 0xFF) {
            ++pos;
            continue;
        }
        while (pos < data.size() && data[pos] == 0xFF) ++pos;
        if (pos >= data.size()) break;
        uint8_t marker = data[pos++];
        ++segments;
        if (marker == 0xD9) return pos;
        if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD8) || marker == 0x01) continue;
        if (pos + 2 > data.size()) return std::nullopt;
        uint16_t seg_len = read_be16(data.data() + pos);
        if (seg_len < 2 || !range_in_bounds(pos, seg_len, data.size())) return std::nullopt;
        pos += seg_len;
        if (marker == 0xDA) {
            while (pos + 1 < data.size()) {
                if (data[pos] == 0xFF) {
                    uint8_t nxt = data[pos + 1];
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
        }
    }
    return std::nullopt;
}

void analyze_media_or_image(const std::string& path, FileReport& report) {
    const std::string& dtype = report.detected_type;
    if (dtype == "PNG") analyze_png(path, report);
    else if (dtype == "JPEG") analyze_jpeg(path, report);
    else if (dtype == "GIF") analyze_gif(path, report);
    else if (dtype == "WEBP") analyze_riff(path, report, "WEBP");
    else if (dtype == "MP4") analyze_mp4(path, report);
    else if (dtype == "MP3") analyze_mp3(path, report);
    else if (dtype == "MKV") analyze_mkv(path, report);
    else if (dtype == "FLAC") analyze_flac(path, report);
    else if (dtype == "WAV" || dtype == "AVI") analyze_riff(path, report, dtype);
    else if (dtype == "OGG") analyze_ogg(path, report);
}

} // namespace warden
