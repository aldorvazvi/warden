#include "analyzers/media.hpp"
#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <optional>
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

void check_tail(const uint8_t* tail, size_t len, const std::string& fmt_name,
                FileReport& report, size_t tolerance = 0) {
    if (len <= tolerance) return;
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

void analyze_png(const std::string& path, FileReport& report) {
    ByteVec data = read_file_bytes(path);
    const auto& spec = get_rules().media.image_eof_markers.at(".png");
    size_t idx = rfind_bytes(data, spec.marker);
    if (idx == std::string::npos || idx + spec.tail_offset > data.size()) {
        report.add(Severity::WARN, "PNG_MISSING_IEND", "PNG is missing valid IEND terminator chunk");
        return;
    }
    size_t start = idx + spec.tail_offset;
    check_tail(data.data() + start, data.size() - start, "PNG", report);
}

void analyze_jpeg(const std::string& path, FileReport& report) {
    ByteVec data = read_file_bytes(path);
    const auto& spec = get_rules().media.image_eof_markers.at(".jpg");
    size_t idx = rfind_bytes(data, spec.marker);
    if (idx == std::string::npos) {
        report.add(Severity::WARN, "JPEG_MISSING_EOI", "JPEG is missing FFD9 end-of-image marker");
        return;
    }
    size_t start = idx + spec.tail_offset;
    if (start < data.size()) {
        check_tail(data.data() + start, data.size() - start, "JPEG", report);
    }
}

void analyze_mp4(const std::string& path, FileReport& report) {
    uint64_t size = report.size;
    std::vector<std::string> boxes;
    uint64_t pos = 0;

    std::ifstream f(path, std::ios::binary);
    if (!f) return;

    while (pos + 8 <= size && boxes.size() < 256) {
        f.seekg(static_cast<std::streamoff>(pos));
        uint8_t hdr[16]{};
        f.read(reinterpret_cast<char*>(hdr), 16);
        auto got = static_cast<size_t>(f.gcount());
        if (got < 8) break;

        uint64_t box_size = read_be32(hdr);
        std::string box_type = decode_latin1_to_utf8(hdr + 4, 4);
        if (box_size == 1) {
            if (got < 16) break;
            box_size = read_be64(hdr + 8);
        } else if (box_size == 0) {
            box_size = size - pos;
        }

        if (box_size < 8 || pos + box_size > size) {
            report.add(
                Severity::WARN,
                "MP4_MALFORMED_BOX",
                "Malformed MP4/MOV box at offset " + std::to_string(pos) +
                    " (size=" + std::to_string(box_size) + ")");
            break;
        }
        boxes.push_back(std::move(box_type));
        pos += box_size;
    }

    if (pos < size) {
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
    uint8_t hdr[10]{};
    f.read(reinterpret_cast<char*>(hdr), 10);
    if (f.gcount() == 10 && hdr[0] == 'I' && hdr[1] == 'D' && hdr[2] == '3') {
        uint32_t tag_size =
            (static_cast<uint32_t>(hdr[6] & 0x7Fu) << 21) |
            (static_cast<uint32_t>(hdr[7] & 0x7Fu) << 14) |
            (static_cast<uint32_t>(hdr[8] & 0x7Fu) << 7) |
            static_cast<uint32_t>(hdr[9] & 0x7Fu);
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

        if (sz_res->is_unknown) {
            unknown_size_seen = true;
            pos = size;
            break;
        }

        if (data_start + sz_res->value > size) {
            report.add(
                Severity::WARN,
                "MKV_TRUNCATED_ELEMENT",
                "EBML element " + format_hex_id(elem_id) + " extends past EOF (end=" +
                    std::to_string(data_start + sz_res->value) + ", size=" + std::to_string(size) + ")");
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

    while (pos + 4 <= size && blocks < 256) {
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        uint8_t hdr[4]{};
        f.read(reinterpret_cast<char*>(hdr), 4);
        if (f.gcount() < 4) break;

        bool is_last = (hdr[0] & 0x80u) != 0;
        int block_type = hdr[0] & 0x7Fu;
        uint32_t block_len = read_be24(hdr + 1);
        ++blocks;

        if (block_type == 127 || pos + 4 + block_len > size) {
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

        pos += 4 + block_len;
        if (is_last) break;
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
    while (pos + 8 <= limit && chunks.size() < 256) {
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
        if (step < 8 || pos + step > limit) break;
        pos += step;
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

    while (pos + 27 <= size && pages < 200000) {
        f.clear();
        f.seekg(static_cast<std::streamoff>(pos));
        uint8_t hdr[27]{};
        f.read(reinterpret_cast<char*>(hdr), 27);
        if (f.gcount() < 27 || hdr[0] != 'O' || hdr[1] != 'g' || hdr[2] != 'g' ||
            hdr[3] != 'S' || hdr[4] != 0) {
            break;
        }
        uint8_t n_segs = hdr[26];
        uint8_t lacing[255]{};
        if (n_segs > 0) {
            f.read(reinterpret_cast<char*>(lacing), n_segs);
            if (static_cast<size_t>(f.gcount()) != n_segs) break;
        }
        uint64_t payload_len = 0;
        for (uint8_t i = 0; i < n_segs; ++i) payload_len += lacing[i];
        uint64_t next_pos = pos + 27 + n_segs + payload_len;
        if (next_pos > size) {
            report.add(
                Severity::WARN,
                "OGG_TRUNCATED_PAGE",
                "Ogg page #" + std::to_string(pages) + " at offset " + std::to_string(pos) + " extends past EOF");
            pos = size;
            break;
        }
        ++pages;
        pos = next_pos;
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

void analyze_media_or_image(const std::string& path, FileReport& report) {
    const std::string& dtype = report.detected_type;
    if (dtype == "PNG") analyze_png(path, report);
    else if (dtype == "JPEG") analyze_jpeg(path, report);
    else if (dtype == "MP4") analyze_mp4(path, report);
    else if (dtype == "MP3") analyze_mp3(path, report);
    else if (dtype == "MKV") analyze_mkv(path, report);
    else if (dtype == "FLAC") analyze_flac(path, report);
    else if (dtype == "WAV" || dtype == "AVI") analyze_riff(path, report, dtype);
    else if (dtype == "OGG") analyze_ogg(path, report);
}

} // namespace warden
