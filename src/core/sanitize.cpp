#include "core/sanitize.hpp"
#include "archive/zip.hpp"
#include "core/common.hpp"
#include "core/engine.hpp"
#include "core/rules.hpp"
#include "util/bytes.hpp"
#include "util/regex.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace warden {

namespace {

std::string path_ext_lower(const std::string& name) {
    size_t slash = name.rfind('/');
    size_t dot = name.rfind('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return "";
    return to_lower_ascii(name.substr(dot));
}

bool is_std_namespace(const std::string& url) {
    std::string low = to_lower_ascii(url);
    for (const auto& ns : get_rules().epub.std_xml_namespaces) {
        std::string nlow = to_lower_ascii(ns);
        if (low.size() >= nlow.size() && low.compare(0, nlow.size(), nlow) == 0) return true;
    }
    return false;
}

std::pair<ByteVec, size_t> strip_image_trailing(const std::string& ext, const ByteVec& content) {
    const auto& markers = get_rules().media.image_eof_markers;
    auto it = markers.find(ext);
    if (it == markers.end()) return {content, 0};
    size_t idx = rfind_bytes(content, it->second.marker);
    if (idx != std::string::npos && idx + it->second.tail_offset < content.size()) {
        size_t end = idx + it->second.tail_offset;
        ByteVec cleaned(content.begin(), content.begin() + static_cast<std::ptrdiff_t>(end));
        return {std::move(cleaned), content.size() - end};
    }
    return {content, 0};
}

bool is_zip_traversal(const std::string& name) {
    if (name.empty()) return false;
    if (name[0] == '/' || name[0] == '\\') return true;
    if (name.find('\\') != std::string::npos) return true;
    size_t pos = 0;
    while (pos <= name.size()) {
        size_t next = name.find('/', pos);
        std::string_view part = (next == std::string::npos)
                                    ? std::string_view(name).substr(pos)
                                    : std::string_view(name).substr(pos, next - pos);
        if (part == "..") return true;
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return false;
}

std::string sanitize_epub_markup(std::string text, const std::string& ext, std::map<std::string, size_t>& stats) {
    const auto& epub = get_rules().epub;

    // 1. Strip active HTML/SVG/XML tags
    for (const auto& tag : epub.sanitize_strip_paired_tags) {
        std::string t = Regex::escape(tag);
        Regex pat("<" + t + R"(\b[^>]*>.*?</)" + t + R"(\s*>)", Regex::kCaseless | Regex::kDotAll);
        auto [t1, n1] = pat.replace_all_literal(text, "");
        text = std::move(t1);
        stats["active_tags_removed"] += n1;

        Regex pat_sc("<" + t + R"(\b[^>]*/>)", Regex::kCaseless);
        auto [t2, n2] = pat_sc.replace_all_literal(text, "");
        text = std::move(t2);
        stats["active_tags_removed"] += n2;
    }

    for (const auto& tag : epub.sanitize_strip_void_tags) {
        std::string t = Regex::escape(tag);
        Regex pat("<" + t + R"(\b[^>]*>)", Regex::kCaseless);
        auto [t1, n1] = pat.replace_all_literal(text, "");
        text = std::move(t1);
        stats["active_tags_removed"] += n1;
    }

    // Meta refresh
    static const Regex kMetaRefreshRe(
        R"(<meta\b[^>]*http-equiv\s*=\s*['"]?refresh['"]?[^>]*>)", Regex::kCaseless);
    {
        auto [t, n] = kMetaRefreshRe.replace_all_literal(text, "");
        text = std::move(t);
        stats["active_tags_removed"] += n;
    }

    // XXE external ENTITY declarations
    static const Regex kXxeRe(R"(<!ENTITY\b[^>]*\b(?:SYSTEM|PUBLIC)\b[^>]*>)", Regex::kCaseless);
    {
        auto [t, n] = kXxeRe.replace_all_literal(text, "");
        text = std::move(t);
        stats["xxe_removed"] += n;
    }

    // Inline event handlers (onload=..., onclick=..., etc.)
    static const Regex kEventHandlerRe = [&]() {
        std::string pat = R"(\s+\bon(?:)";
        for (size_t i = 0; i < epub.event_handler_names.size(); ++i) {
            if (i > 0) pat.push_back('|');
            pat.append(Regex::escape(epub.event_handler_names[i]));
        }
        pat.append(R"()\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))");
        return Regex(pat, Regex::kCaseless);
    }();
    {
        auto [t, n] = kEventHandlerRe.replace_all_literal(text, "");
        text = std::move(t);
        stats["handlers_removed"] += n;
    }

    // Remote tracking <img src="http(s)://..."> tags
    static const Regex kRemoteImgRe(
        R"(<img\b[^>]*\bsrc\s*=\s*["']\s*(?:https?|ftp|file)://[^"']+["'][^>]*/?>)", Regex::kCaseless);
    {
        auto [t, n] = kRemoteImgRe.replace_all_literal(text, "");
        text = std::move(t);
        stats["remote_imgs_removed"] += n;
    }

    // <form> tags -> neutral <div>
    static const Regex kFormOpenRe(R"(<form\b[^>]*>)", Regex::kCaseless);
    static const Regex kFormCloseRe(R"(</form\s*>)", Regex::kCaseless);
    {
        auto [t1, n1] = kFormOpenRe.replace_all_literal(text, "<div>");
        auto [t2, _] = kFormCloseRe.replace_all_literal(t1, "</div>");
        text = std::move(t2);
        stats["forms_neutralized"] += n1;
    }

    // CSS @import and external url(...)
    static const Regex kCssImportRe(R"(@import\b[^;]+;)", Regex::kCaseless);
    static const Regex kCssUrlRe(R"(url\s*\(([^)]+)\))", Regex::kCaseless);
    static const Regex kCssSchemeRe(R"(^(?:https?|ftp|file|javascript):)", Regex::kCaseless);
    std::string text_low = to_lower_ascii(text);
    if (ext == ".css" || text_low.find("@import") != std::string::npos || text_low.find("url(") != std::string::npos) {
        auto [t1, n1] = kCssImportRe.replace_all_literal(text, "");
        text = std::move(t1);
        stats["css_imports_removed"] += n1;

        auto [t2, _] = kCssUrlRe.replace_all(text, [&](const RegexMatch& m, std::string_view input) {
            std::string inner(m.group(input, 1));
            size_t s = 0, e = inner.size();
            while (s < e && (inner[s] == ' ' || inner[s] == '\'' || inner[s] == '"' || inner[s] == '\t')) ++s;
            while (e > s && (inner[e - 1] == ' ' || inner[e - 1] == '\'' || inner[e - 1] == '"' || inner[e - 1] == '\t')) --e;
            inner = inner.substr(s, e - s);
            if (kCssSchemeRe.search(inner)) {
                stats["external_urls_removed"]++;
                return std::string("url()");
            }
            return std::string(m.group(input, 0));
        });
        text = std::move(t2);
    }

    // Neutralize javascript:/vbscript: href/src attributes
    static const Regex kActiveUriRe(
        R"((\b(?:href|src|xlink:href)\s*=\s*["'])\s*(?:javascript|vbscript):[^"']*(['"]))", Regex::kCaseless);
    {
        auto [t, n] = kActiveUriRe.replace_all(text, [](const RegexMatch& m, std::string_view input) {
            return std::string(m.group(input, 1)) + "#" + std::string(m.group(input, 2));
        });
        text = std::move(t);
        stats["active_uris_neutralized"] += n;
    }

    // Neutralize non-namespace external URLs in href="..." -> href="#"
    static const Regex kExtHrefRe(
        R"((\b(?:href|xlink:href)\s*=\s*["'])((?:https?|ftp|file)://[^"']+)(['"]))", Regex::kCaseless);
    {
        auto [t, _] = kExtHrefRe.replace_all(text, [&](const RegexMatch& m, std::string_view input) {
            std::string url(m.group(input, 2));
            if (is_std_namespace(url)) return std::string(m.group(input, 0));
            stats["external_urls_removed"]++;
            return std::string(m.group(input, 1)) + "#" + std::string(m.group(input, 3));
        });
        text = std::move(t);
    }

    // Neutralize any remaining non-namespace external URLs
    static const Regex kBareUrlRe(R"((?:https?|ftp|file)://[^\s"'<>)\]]+)", Regex::kCaseless);
    {
        auto [t, _] = kBareUrlRe.replace_all(text, [&](const RegexMatch& m, std::string_view input) {
            std::string url(m.group(input, 0));
            if (is_std_namespace(url)) return url;
            stats["external_urls_removed"]++;
            return std::string("[external-url-removed]");
        });
        text = std::move(t);
    }

    return text;
}

bool sanitize_epub_or_zip(const std::string& source_path, const std::string& out_path,
                          bool is_epub, SanitizeResult& result) {
    const auto& rules = get_rules();
    std::map<std::string, size_t> stats;

    std::string err;
    auto zin = ZipArchive::open_file(source_path, &err);
    if (!zin.has_value()) {
        result.notes.push_back("Could not open archive: " + err);
        return false;
    }

    // Per EPUB spec, 'mimetype' must be the very first entry and uncompressed (STORED)
    std::vector<size_t> order;
    order.reserve(zin->entries().size());
    for (size_t i = 0; i < zin->entries().size(); ++i) {
        if (zin->entries()[i].filename == "mimetype") {
            order.insert(order.begin(), i);
        } else {
            order.push_back(i);
        }
    }

    ZipWriter zout;
    for (size_t idx : order) {
        const auto& info = zin->entries()[idx];
        const std::string& name = info.filename;
        if (info.is_directory()) continue;
        if (is_zip_traversal(name)) {
            stats["skipped_traversal"]++;
            continue;
        }

        std::string ext = path_ext_lower(name);
        std::string name_low = to_lower_ascii(name);
        if (is_epub && (rules.common.executable_extensions.count(ext) || name_low.find(".app/") != std::string::npos)) {
            stats["skipped_exec"]++;
            continue;
        }

        ZipReadResult rr = zin->read_entry(idx);
        if (rr.status != ZipReadStatus::Ok) {
            result.notes.push_back("Skipped unreadable entry '" + name + "': " + rr.error);
            continue;
        }
        ByteVec content = std::move(rr.data);
        ByteVec hdr(content.begin(), content.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(content.size(), 4096)));
        std::string inner_magic = detect_magic(hdr);

        if (rules.common.executable_types.count(inner_magic) && !rules.common.executable_extensions.count(ext)) {
            stats["skipped_exec"]++;
            continue;
        }

        if (rules.media.image_eof_markers.count(ext)) {
            auto [cleaned, trimmed] = strip_image_trailing(ext, content);
            content = std::move(cleaned);
            stats["img_trailing_bytes_trimmed"] += trimmed;
        } else if (is_epub && (rules.epub.markup_extensions.count(ext) || inner_magic == "XML_HTML")) {
            std::string text = decode_utf8_replace(content.data(), content.size());
            std::string cleaned = sanitize_epub_markup(std::move(text), ext, stats);
            content.assign(reinterpret_cast<const uint8_t*>(cleaned.data()),
                           reinterpret_cast<const uint8_t*>(cleaned.data()) + cleaned.size());
        }

        uint16_t method = (name == "mimetype") ? ZipWriter::kStored : ZipWriter::kDeflated;
        zout.add_entry(name, content, method);
    }

    zout.finish_to_file(out_path);

    if (stats["skipped_traversal"])
        result.actions.push_back("Removed " + std::to_string(stats["skipped_traversal"]) + " path-traversal entry(ies)");
    if (stats["skipped_exec"])
        result.actions.push_back("Removed " + std::to_string(stats["skipped_exec"]) + " executable/disguised entry(ies)");
    if (stats["active_tags_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["active_tags_removed"]) + " active HTML/SVG tag(s)");
    if (stats["xxe_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["xxe_removed"]) + " external XML ENTITY declaration(s)");
    if (stats["handlers_removed"])
        result.actions.push_back("Stripped " + std::to_string(stats["handlers_removed"]) + " inline DOM event handler(s)");
    if (stats["remote_imgs_removed"])
        result.actions.push_back("Removed " + std::to_string(stats["remote_imgs_removed"]) + " remote tracking <img> tag(s)");
    if (stats["forms_neutralized"])
        result.actions.push_back("Neutralized " + std::to_string(stats["forms_neutralized"]) + " <form> tag(s)");
    if (stats["css_imports_removed"])
        result.actions.push_back("Removed " + std::to_string(stats["css_imports_removed"]) + " CSS @import rule(s)");
    if (stats["active_uris_neutralized"])
        result.actions.push_back("Neutralized " + std::to_string(stats["active_uris_neutralized"]) + " active javascript:/vbscript: URI(s)");
    if (stats["external_urls_removed"])
        result.actions.push_back("Neutralized " + std::to_string(stats["external_urls_removed"]) +
                                 " external URL(s) (preserved standard XML namespaces)");
    if (stats["img_trailing_bytes_trimmed"])
        result.actions.push_back("Trimmed " + format_with_commas(static_cast<int64_t>(stats["img_trailing_bytes_trimmed"])) +
                                 " trailing bytes from inner image(s)");
    if (result.actions.empty())
        result.actions.push_back("Rebuilt clean ZIP/EPUB container without trailing EOCD data");

    return true;
}

bool sanitize_image(const std::string& source_path, const std::string& out_path,
                    const std::string& ext, SanitizeResult& result) {
    ByteVec data = read_file_bytes(source_path);
    auto [cleaned, removed] = strip_image_trailing(ext, data);
    write_file_bytes(out_path, cleaned);
    if (removed > 0) {
        result.actions.push_back("Trimmed " + format_with_commas(static_cast<int64_t>(removed)) +
                                 " trailing bytes appended after image EOF");
    } else {
        result.actions.push_back("Copied clean image (no trailing bytes found)");
    }
    return true;
}

std::string find_executable_in_path(const std::string& name) {
    const char* path_env = std::getenv("PATH");
    if (!path_env) return "";
    std::istringstream iss(path_env);
    std::string dir;
    while (std::getline(iss, dir, ':')) {
        if (dir.empty()) continue;
        std::string full = dir + "/" + name;
        if (access(full.c_str(), X_OK) == 0) return full;
    }
    return "";
}

std::pair<int, std::string> run_subprocess(const std::vector<std::string>& argv) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return {-1, "pipe() failed"};

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return {-1, "fork() failed"};
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDERR_FILENO);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& s : argv) cargv.push_back(const_cast<char*>(s.c_str()));
        cargv.push_back(nullptr);
        execv(argv[0].c_str(), cargv.data());
        _exit(127);
    }

    close(pipefd[1]);
    std::string output;
    char buf[1024];
    ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        output.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return {code, output};
}

bool sanitize_pdf(const std::string& source_path, const std::string& out_path, SanitizeResult& result) {
    namespace fs = std::filesystem;

    std::string gs = find_executable_in_path("gs");
    if (!gs.empty()) {
        auto [rc, out] = run_subprocess({
            gs, "-dSAFER", "-dBATCH", "-dNOPAUSE", "-q",
            "-sDEVICE=pdfwrite", "-dPDFSETTINGS=/prepress",
            "-sOutputFile=" + out_path, source_path
        });
        std::error_code ec;
        if (rc == 0 && fs::exists(out_path, ec)) {
            result.actions.push_back("Reconstructed PDF cleanly via Ghostscript (CDR pdfwrite -dSAFER)");
            return true;
        }
        result.notes.push_back("Ghostscript rebuild failed: " + trim_ascii(out).substr(0, 200));
    }

    std::string qpdf = find_executable_in_path("qpdf");
    if (!qpdf.empty()) {
        auto [rc, out] = run_subprocess({qpdf, "--linearize", source_path, out_path});
        std::error_code ec;
        if ((rc == 0 || rc == 3) && fs::exists(out_path, ec)) {
            result.actions.push_back("Rebuilt PDF object/xref structure cleanly via qpdf");
            return true;
        }
    }

    // Pure fallback: strip trailing data after last %%EOF
    ByteVec data = read_file_bytes(source_path);
    static const uint8_t kEof[5] = {'%', '%', 'E', 'O', 'F'};
    size_t idx = rfind_bytes(data.data(), data.size(), kEof, 5);
    if (idx != std::string::npos && data.size() > idx + 7) {
        ByteVec cleaned(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(idx + 5));
        cleaned.push_back('\n');
        size_t trimmed = data.size() - cleaned.size();
        write_file_bytes(out_path, cleaned);
        result.actions.push_back("Trimmed " + format_with_commas(static_cast<int64_t>(trimmed)) +
                                 " trailing bytes after last %%EOF");
        result.notes.push_back(
            "For full PDF CDR reconstruction (removing JS/URIs/corrupted ObjStms), install Ghostscript: brew install ghostscript");
        return true;
    }

    result.notes.push_back(
        "Full PDF CDR reconstruction requires Ghostscript or qpdf (install with: brew install ghostscript). "
        "Alternatively, if you already audited this PDF, use 'warden --allow <file> --reason ...'.");
    return false;
}

} // namespace

JsonValue SanitizeResult::to_json() const {
    JsonValue o = JsonValue::object();
    o["source_path"] = source_path;
    o["output_path"] = output_path.has_value() ? JsonValue(*output_path) : JsonValue(nullptr);
    o["success"] = success;

    JsonValue jacts = JsonValue::array();
    for (const auto& a : actions) jacts.as_array().emplace_back(a);
    o["actions"] = std::move(jacts);

    JsonValue jnotes = JsonValue::array();
    for (const auto& n : notes) jnotes.as_array().emplace_back(n);
    o["notes"] = std::move(jnotes);

    o["before_verdict"] = before_report.has_value() ? JsonValue(verdict_to_string(before_report->verdict)) : JsonValue(nullptr);
    o["after_verdict"] = after_report.has_value() ? JsonValue(verdict_to_string(after_report->verdict)) : JsonValue(nullptr);
    o["after_report"] = after_report.has_value() ? after_report->to_json() : JsonValue(nullptr);
    return o;
}

std::string default_clean_path(const std::string& path) {
    namespace fs = std::filesystem;
    fs::path abs_p = fs::absolute(path).lexically_normal();
    fs::path dir = abs_p.parent_path();
    std::string stem = abs_p.stem().string();
    std::string ext = abs_p.extension().string();
    constexpr std::string_view kSuffix = ".clean";
    if (stem.size() >= kSuffix.size() && stem.compare(stem.size() - kSuffix.size(), kSuffix.size(), kSuffix) == 0) {
        return (dir / (stem + ".2" + ext)).string();
    }
    return (dir / (stem + ".clean" + ext)).string();
}

SanitizeResult sanitize_file(const std::string& source_path, const std::optional<std::string>& out_path) {
    namespace fs = std::filesystem;
    std::string abs_src = fs::absolute(source_path).lexically_normal().string();
    std::string target = out_path.has_value()
                             ? fs::absolute(*out_path).lexically_normal().string()
                             : default_clean_path(abs_src);

    if (target == abs_src) {
        SanitizeResult r;
        r.source_path = abs_src;
        r.success = false;
        r.notes.push_back("Refusing to overwrite original file in place; choose a different --out path.");
        return r;
    }

    FileReport before = scan_file(abs_src);
    SanitizeResult res;
    res.source_path = abs_src;
    res.output_path = target;
    res.success = false;
    res.before_report = before;

    bool ok = false;
    const std::string& dtype = before.detected_type;
    if (dtype == "EPUB") {
        ok = sanitize_epub_or_zip(abs_src, target, true, res);
    } else if (dtype == "ZIP") {
        ok = sanitize_epub_or_zip(abs_src, target, false, res);
    } else if (dtype == "PNG") {
        ok = sanitize_image(abs_src, target, ".png", res);
    } else if (dtype == "JPEG") {
        ok = sanitize_image(abs_src, target, ".jpg", res);
    } else if (dtype == "PDF") {
        ok = sanitize_pdf(abs_src, target, res);
    } else {
        res.notes.push_back("CDR sanitization is not supported for file type '" + dtype + "'.");
    }

    if (!ok) {
        res.output_path = std::nullopt;
        return res;
    }

    res.success = true;
    res.after_report = scan_file(target);
    return res;
}

} // namespace warden
