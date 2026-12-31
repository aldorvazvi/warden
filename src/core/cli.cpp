#include "core/cli.hpp"
#include "core/common.hpp"
#include "core/config.hpp"
#include "core/engine.hpp"
#include "core/models.hpp"
#include "core/sanitize.hpp"
#include "util/bytes.hpp"
#include "util/json.hpp"
#include "util/regex.hpp"
#include "version.hpp"

#include <signal.h>
#include <termios.h>
#include <unistd.h>

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

namespace warden {

namespace {

struct Colors {
    std::string reset;
    std::string bold;
    std::string dim;
    std::string green;
    std::string yellow;
    std::string red;
    std::string cyan;

    explicit Colors(bool enabled) {
        if (enabled) {
            reset = "\033[0m";
            bold = "\033[1m";
            dim = "\033[2m";
            green = "\033[32m";
            yellow = "\033[33m";
            red = "\033[31m";
            cyan = "\033[36m";
        }
    }

    std::string verdict_badge(Verdict v) const {
        if (v == Verdict::GREEN) return bold + green + "[GREEN ]" + reset;
        if (v == Verdict::YELLOW) return bold + yellow + "[YELLOW]" + reset;
        return bold + red + "[RED   ]" + reset;
    }

    std::string severity_tag(Severity s) const {
        if (s == Severity::DANGER) return bold + red + "DANGER" + reset;
        if (s == Severity::WARN) return bold + yellow + "WARN  " + reset;
        return dim + "INFO  " + reset;
    }
};

std::string format_size(uint64_t n) {
    char buf[64];
    if (n < 1024) return std::to_string(n) + " B";
    if (n < 1024ULL * 1024) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(n) / 1024.0);
        return buf;
    }
    if (n < 1024ULL * 1024 * 1024) {
        std::snprintf(buf, sizeof(buf), "%.2f MB", static_cast<double>(n) / (1024.0 * 1024.0));
        return buf;
    }
    std::snprintf(buf, sizeof(buf), "%.2f GB", static_cast<double>(n) / (1024.0 * 1024.0 * 1024.0));
    return buf;
}

std::string format_quota_line(const VTQuotaSnapshot& snap, const Colors& c) {
    return c.cyan + "VirusTotal quota remaining:" + c.reset + " " +
           std::to_string(snap.remaining_min) + "/" + std::to_string(snap.limit_min) + " this min | " +
           std::to_string(snap.remaining_day) + "/" + std::to_string(snap.limit_day) + " today (" + snap.day_utc + " UTC) | " +
           format_with_commas(snap.remaining_month) + "/" + format_with_commas(snap.limit_month) +
           " this month (" + snap.month_utc + " UTC)";
}

struct TermiosGuard {
    static inline struct termios saved_termios{};
    static inline std::atomic<bool> active{false};
    struct sigaction old_sigint{};
    bool installed = false;

    static void handle_sigint(int) {
        if (active.exchange(false)) {
            tcsetattr(STDIN_FILENO, TCSANOW, &saved_termios);
        }
        _exit(130);
    }

    TermiosGuard() {
        if (tcgetattr(STDIN_FILENO, &saved_termios) == 0) {
            struct termios newt = saved_termios;
            newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
            active.store(true);
            struct sigaction sa{};
            sa.sa_handler = handle_sigint;
            sigemptyset(&sa.sa_mask);
            sigaction(SIGINT, &sa, &old_sigint);
            tcsetattr(STDIN_FILENO, TCSANOW, &newt);
            installed = true;
        }
    }

    ~TermiosGuard() {
        if (installed) {
            if (active.exchange(false)) {
                tcsetattr(STDIN_FILENO, TCSANOW, &saved_termios);
            }
            sigaction(SIGINT, &old_sigint, nullptr);
        }
    }
};

std::string read_hidden_line(const std::string& prompt) {
    if (isatty(STDIN_FILENO)) {
        std::cerr << prompt << std::flush;
        std::string line;
        {
            TermiosGuard guard;
            std::getline(std::cin, line);
        }
        std::cerr << "\n";
        return trim_ascii(line);
    }
    std::string line;
    std::getline(std::cin, line);
    return trim_ascii(line);
}

int prompt_and_save_key(const std::string& label, const std::string& key_name) {
    std::string val = read_hidden_line("Enter " + label + " API key (hidden): ");
    if (val.empty()) {
        std::cerr << "warden: error: empty " << label << " API key; nothing saved.\n";
        return 3;
    }
    std::string saved_to = save_api_key(key_name, val);
    std::cout << "Saved " << label << " API key to " << saved_to << " (permissions: 0600).\n";
    return 0;
}

std::pair<std::string, std::string> resolve_target_hash(const std::string& target) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::is_regular_file(target, ec)) {
        auto stats = compute_sha256_and_entropy(target);
        return {stats.sha256, fs::path(target).filename().string()};
    }
    static const Regex kSha256Re(R"(^[0-9a-fA-F]{64}$)");
    if (kSha256Re.search(target)) {
        return {to_lower_ascii(target), ""};
    }
    return {"", ""};
}

int print_quota_status(bool as_json, const Colors& c) {
    VTQuotaSnapshot snap = VTQuotaTracker().snapshot();
    bool vt_cfg = !resolve_vt_api_key().empty();
    bool mb_cfg = !resolve_mb_api_key().empty();
    if (as_json) {
        JsonValue out = JsonValue::object();
        out["config_path"] = config_path();
        out["cache_path"] = vt_cache_path();
        out["allowlist_path"] = allowlist_path();
        out["virustotal_key_configured"] = vt_cfg;
        out["malwarebazaar_key_configured"] = mb_cfg;
        out["virustotal_quota"] = snap.to_json();
        std::cout << out.dump(2) << "\n";
    } else {
        std::cout << c.bold << "warden " << kVersion << " — Reputation Quota & Config" << c.reset << "\n";
        std::cout << "Config file:     " << config_path() << "\n";
        std::cout << "Allowlist file:  " << allowlist_path() << "\n";
        std::cout << "VT key status:   " << (vt_cfg ? "configured" : "NOT configured (run: warden --set-vt-key)") << "\n";
        std::cout << "MB key status:   " << (mb_cfg ? "configured" : "not set (optional: warden --set-mb-key)") << "\n\n";
        std::cout << format_quota_line(snap, c) << "\n";
        std::cout << c.dim << "Used so far:     "
                  << snap.used_min << "/" << snap.limit_min << " min | "
                  << snap.used_day << "/" << snap.limit_day << " day | "
                  << format_with_commas(snap.used_month) << "/" << format_with_commas(snap.limit_month)
                  << " month" << c.reset << "\n";
        if (snap.wait_seconds_for_next > 0.0) {
            std::cout << c.yellow << "Next per-minute slot opens in " << snap.wait_seconds_for_next << "s" << c.reset << "\n";
        }
    }
    return 0;
}

int print_allowlist(bool as_json, const Colors& c) {
    auto entries = load_allowlist();
    if (as_json) {
        JsonValue jentries = JsonValue::object();
        for (const auto& [digest, meta] : entries) {
            JsonValue item = JsonValue::object();
            item["added_at"] = meta.added_at;
            item["filename"] = meta.filename;
            item["reason"] = meta.reason;
            jentries[digest] = std::move(item);
        }
        JsonValue out = JsonValue::object();
        out["allowlist_path"] = allowlist_path();
        out["entries"] = std::move(jentries);
        std::cout << out.dump(2) << "\n";
    } else {
        std::cout << c.bold << "Allowlist (" << entries.size() << " entry(ies))" << c.reset
                  << " — " << allowlist_path() << "\n";
        if (entries.empty()) {
            std::cout << "  " << c.dim << "(empty)" << c.reset << "\n";
        }
        for (const auto& [digest, meta] : entries) {
            std::string fn = meta.filename.empty() ? "(hash only)" : sanitize_terminal_string(meta.filename);
            std::string reason = meta.reason.empty() ? "-" : sanitize_terminal_string(meta.reason);
            std::cout << "  " << c.green << digest.substr(0, 16) << "…" << c.reset
                      << "  " << c.bold << fn << c.reset
                      << "  " << c.dim << "[" << sanitize_terminal_string(meta.added_at) << "]" << c.reset << "\n";
            std::cout << "    " << c.dim << "Reason:" << c.reset << " " << reason << "\n";
        }
    }
    return 0;
}

void print_report(const FileReport& report, const Colors& c, bool verbose, bool show_online_info) {
    namespace fs = std::filesystem;
    std::string name = sanitize_terminal_string(fs::path(report.path).filename().string());
    char hbuf[32];
    std::snprintf(hbuf, sizeof(hbuf), "%.2f", report.entropy);
    std::string al_note = report.allowlisted
                              ? ("  " + c.cyan + "(allowlisted: " +
                                 sanitize_terminal_string(report.allowlist_reason.value_or("")) + ")" + c.reset)
                              : "";
    std::cout << c.verdict_badge(report.verdict) << " " << c.bold << name << c.reset
              << "  " << c.dim << "(" << sanitize_terminal_string(report.detected_type) << ", "
              << format_size(report.size) << ", H=" << hbuf << ")" << c.reset << al_note << "\n";

    if (verbose) {
        std::cout << "         " << c.dim << "Path:" << c.reset << "       "
                  << sanitize_terminal_string(report.path) << "\n";
        std::cout << "         " << c.dim << "SHA-256:" << c.reset << "    " << report.sha256 << "\n";
        std::cout << "         " << c.dim << "VirusTotal:" << c.reset << " " << report.virustotal_url << "\n";
        if (!report.where_from.empty()) {
            std::cout << "         " << c.dim << "Origin:" << c.reset << "     "
                      << sanitize_terminal_string(report.where_from.back()) << "\n";
        }
        if (report.quarantine.has_value()) {
            std::cout << "         " << c.dim << "Quarantine:" << c.reset << " "
                      << sanitize_terminal_string(*report.quarantine) << "\n";
        }
    }

    for (const auto& f : report.findings) {
        if (report.allowlisted && f.severity == Severity::WARN && !verbose) continue;
        bool is_online_info = (f.code.rfind("VT_", 0) == 0 || f.code.rfind("MB_", 0) == 0);
        if (f.severity == Severity::INFO && !verbose && !(show_online_info && is_online_info)) continue;
        std::cout << "         " << c.severity_tag(f.severity) << " [" << sanitize_terminal_string(f.code)
                  << "] " << sanitize_terminal_string(f.message) << "\n";
        if (f.detail.has_value() && (verbose || f.severity != Severity::INFO)) {
            std::cout << "                " << c.dim << "-> "
                      << sanitize_terminal_string(*f.detail) << c.reset << "\n";
        }
    }

    if (!verbose && report.verdict != Verdict::GREEN) {
        std::cout << "         " << c.dim << "VT: " << report.virustotal_url << c.reset << "\n";
    }
}

void print_usage(std::ostream& os) {
    os << "usage: warden [-h] [-v] [--json] [-r] [--include-hidden] [--vt] [--mb]\n"
       << "              [--online] [--no-cache] [--no-wait] [--quota] [--set-vt-key]\n"
       << "              [--set-mb-key] [--allow FILE_OR_SHA256] [--unallow FILE_OR_SHA256]\n"
       << "              [--reason REASON] [--allowlist] [--sanitize FILE]\n"
       << "              [--out OUTPUT_PATH] [--rm] [--timeout SECONDS] [--no-color]\n"
       << "              [--version] [paths ...]\n";
}

void print_help(std::ostream& os) {
    print_usage(os);
    os << "\nDeterministic static forensic scanner for downloads (PDF, EPUB, ZIP/TAR, torrents, media, binaries).\n\n"
       << "Options:\n"
       << "  -h, --help                Show this help message and exit\n"
       << "  -v, --verbose             Show INFO findings, hashes, origin metadata, and VT URLs\n"
       << "  --json                    Emit deterministic JSON report\n"
       << "  -r, --recursive           Scan directories recursively\n"
       << "  --include-hidden          Include hidden dotfiles (e.g. .DS_Store)\n"
       << "  --vt                      Query VirusTotal v3 by SHA-256 (reads VIRUSTOTAL_API_KEY or ~/.config/warden/config.json)\n"
       << "  --mb                      Query abuse.ch MalwareBazaar by SHA-256\n"
       << "  --online                  Enable both VirusTotal (--vt) and MalwareBazaar (--mb)\n"
       << "  --no-cache                Bypass local 7-day VirusTotal hash cache\n"
       << "  --no-wait                 Do not wait when hitting VirusTotal 4/min rate limit\n"
       << "  --quota                   Show remaining VirusTotal free-tier quota and config status\n"
       << "  --set-vt-key              Securely save your VirusTotal API key to ~/.config/warden/config.json (0600)\n"
       << "  --set-mb-key              Securely save your MalwareBazaar API key to ~/.config/warden/config.json (0600)\n"
       << "  --allow FILE_OR_SHA256    Approve a reviewed file/SHA-256 in ~/.config/warden/allowlist.json (YELLOW->GREEN only)\n"
       << "  --unallow FILE_OR_SHA256  Remove a file/SHA-256 from ~/.config/warden/allowlist.json\n"
       << "  --reason TEXT             Optional reason note when using --allow\n"
       << "  --allowlist               Show all allowlisted SHA-256 hashes\n"
       << "  --sanitize FILE           Non-destructive CDR: create a clean copy (<stem>.clean<ext>) and re-scan it\n"
       << "  --out OUTPUT_PATH         Optional output path when using --sanitize\n"
       << "  --rm                      With --sanitize: delete original only if clean copy passes as GREEN\n"
       << "  --timeout SECONDS         HTTP timeout in seconds for online lookups (default: 10)\n"
       << "  --no-color                Disable ANSI color output\n"
       << "  --version                 Show program version and exit\n\n"
       << "Exit codes: 0=GREEN (clean), 1=YELLOW (warnings), 2=RED (danger), 3=error\n";
}

struct CliArgs {
    std::vector<std::string> paths;
    bool verbose = false;
    bool as_json = false;
    bool recursive = false;
    bool include_hidden = false;
    bool vt = false;
    bool mb = false;
    bool online = false;
    bool no_cache = false;
    bool no_wait = false;
    bool quota = false;
    bool set_vt_key = false;
    bool set_mb_key = false;
    std::optional<std::string> allow;
    std::optional<std::string> unallow;
    std::string reason;
    bool allowlist = false;
    std::optional<std::string> sanitize;
    std::optional<std::string> out;
    bool rm = false;
    double timeout = 10.0;
    bool no_color = false;
    bool show_help = false;
    bool show_version = false;
};

} // namespace

int run_cli(const std::vector<std::string>& raw_args) {
    CliArgs args;
    bool end_of_opts = false;

    auto require_value = [&](size_t& i, const std::string& opt) -> std::optional<std::string> {
        if (i + 1 >= raw_args.size()) {
            std::cerr << "warden: error: option " << opt << " requires a value\n";
            return std::nullopt;
        }
        return raw_args[++i];
    };

    for (size_t i = 0; i < raw_args.size(); ++i) {
        const std::string& tok = raw_args[i];
        if (!end_of_opts && tok == "--") {
            end_of_opts = true;
            continue;
        }
        if (end_of_opts || tok.empty() || tok[0] != '-' || tok == "-") {
            args.paths.push_back(tok);
            continue;
        }

        if (tok == "-h" || tok == "--help") args.show_help = true;
        else if (tok == "--version") args.show_version = true;
        else if (tok == "-v" || tok == "--verbose") args.verbose = true;
        else if (tok == "--json") args.as_json = true;
        else if (tok == "-r" || tok == "--recursive") args.recursive = true;
        else if (tok == "--include-hidden") args.include_hidden = true;
        else if (tok == "--vt") args.vt = true;
        else if (tok == "--mb") args.mb = true;
        else if (tok == "--online") args.online = true;
        else if (tok == "--no-cache") args.no_cache = true;
        else if (tok == "--no-wait") args.no_wait = true;
        else if (tok == "--quota") args.quota = true;
        else if (tok == "--set-vt-key") args.set_vt_key = true;
        else if (tok == "--set-mb-key") args.set_mb_key = true;
        else if (tok == "--allowlist") args.allowlist = true;
        else if (tok == "--rm") args.rm = true;
        else if (tok == "--no-color") args.no_color = true;
        else if (tok == "--allow") {
            auto v = require_value(i, tok);
            if (!v) return 3;
            args.allow = *v;
        } else if (tok == "--unallow") {
            auto v = require_value(i, tok);
            if (!v) return 3;
            args.unallow = *v;
        } else if (tok == "--reason") {
            auto v = require_value(i, tok);
            if (!v) return 3;
            args.reason = *v;
        } else if (tok == "--sanitize") {
            auto v = require_value(i, tok);
            if (!v) return 3;
            args.sanitize = *v;
        } else if (tok == "--out") {
            auto v = require_value(i, tok);
            if (!v) return 3;
            args.out = *v;
        } else if (tok == "--timeout") {
            auto v = require_value(i, tok);
            if (!v) return 3;
            try {
                size_t idx = 0;
                double parsed = std::stod(*v, &idx);
                if (idx != v->size() || !std::isfinite(parsed) || parsed <= 0.0 || parsed > 3600.0) {
                    std::cerr << "warden: error: --timeout must be a finite number in (0, 3600]: "
                              << sanitize_terminal_string(*v) << "\n";
                    return 3;
                }
                args.timeout = parsed;
            } catch (...) {
                std::cerr << "warden: error: invalid --timeout value: "
                          << sanitize_terminal_string(*v) << "\n";
                return 3;
            }
        } else {
            std::cerr << "warden: error: unrecognized argument: "
                      << sanitize_terminal_string(tok) << "\n";
            return 3;
        }
    }

    if (args.show_help) {
        print_help(std::cout);
        return 0;
    }
    if (args.show_version) {
        std::cout << "warden " << kVersion << "\n";
        return 0;
    }

    bool use_color = !args.no_color && std::getenv("NO_COLOR") == nullptr && isatty(STDOUT_FILENO);
    Colors c(use_color);

    if (args.set_vt_key) {
        int rc = prompt_and_save_key("VirusTotal", "virustotal_api_key");
        if (rc != 0 || args.paths.empty()) return rc;
    }
    if (args.set_mb_key) {
        int rc = prompt_and_save_key("MalwareBazaar", "malwarebazaar_api_key");
        if (rc != 0 || args.paths.empty()) return rc;
    }

    if (args.allow.has_value()) {
        std::string digest, fname;
        try {
            std::tie(digest, fname) = resolve_target_hash(*args.allow);
        } catch (const std::exception& exc) {
            std::cerr << "warden: error: " << sanitize_terminal_string(exc.what()) << "\n";
            return 3;
        }
        if (digest.empty()) {
            std::cerr << "warden: error: '" << sanitize_terminal_string(*args.allow)
                      << "' is neither an existing file nor a valid 64-char SHA-256\n";
            return 3;
        }
        std::string p = allowlist_add(digest, fname, args.reason);
        std::cout << "Allowlisted " << digest << " ("
                  << (fname.empty() ? std::string("hash") : sanitize_terminal_string(fname))
                  << ") in " << sanitize_terminal_string(p) << ".\n";
        if (args.paths.empty()) return 0;
    }

    if (args.unallow.has_value()) {
        std::string digest, fname;
        try {
            std::tie(digest, fname) = resolve_target_hash(*args.unallow);
        } catch (const std::exception& exc) {
            std::cerr << "warden: error: " << sanitize_terminal_string(exc.what()) << "\n";
            return 3;
        }
        if (digest.empty()) {
            std::cerr << "warden: error: '" << sanitize_terminal_string(*args.unallow)
                      << "' is neither an existing file nor a valid 64-char SHA-256\n";
            return 3;
        }
        bool removed = allowlist_remove(digest);
        if (removed) {
            std::cout << "Removed " << digest << " ("
                      << (fname.empty() ? std::string("hash") : sanitize_terminal_string(fname))
                      << ") from allowlist.\n";
        } else {
            std::cout << "Hash " << digest << " was not in allowlist.\n";
        }
        if (args.paths.empty()) return 0;
    }

    if (args.allowlist && args.paths.empty()) {
        return print_allowlist(args.as_json, c);
    }

    if (args.rm && !args.sanitize.has_value()) {
        std::cerr << "warden: error: --rm can only be used together with --sanitize\n";
        return 3;
    }

    if (args.sanitize.has_value()) {
        namespace fs = std::filesystem;
        std::error_code ec;
        if (!fs::is_regular_file(*args.sanitize, ec)) {
            std::cerr << "warden: error: file not found: " << sanitize_terminal_string(*args.sanitize) << "\n";
            return 3;
        }
        SanitizeResult res;
        try {
            res = sanitize_file(*args.sanitize, args.out);
        } catch (const std::exception& exc) {
            std::cerr << "warden: error: " << sanitize_terminal_string(exc.what()) << "\n";
            return 3;
        }
        bool original_removed = false;
        if (args.rm) {
            std::error_code ec_reg, ec_sz;
            bool out_is_reg = res.output_path.has_value() && fs::is_regular_file(*res.output_path, ec_reg) && !ec_reg;
            uintmax_t out_sz = out_is_reg ? fs::file_size(*res.output_path, ec_sz) : 0;
            if (res.success && out_is_reg && !ec_sz && out_sz > 0 &&
                res.after_report.has_value() &&
                res.after_report->verdict == Verdict::GREEN) {
                if (fs::remove(res.source_path, ec) && !ec) {
                    original_removed = true;
                    res.actions.push_back("Removed original file: " + res.source_path);
                } else {
                    res.notes.push_back("Could not remove original file: " + ec.message());
                }
            } else {
                res.notes.push_back("Kept original file because sanitized output did not verify as GREEN.");
            }
        }
        if (args.as_json) {
            JsonValue out = res.to_json();
            out["original_removed"] = original_removed;
            std::cout << out.dump(2) << "\n";
        } else {
            std::string src_name = sanitize_terminal_string(fs::path(res.source_path).filename().string());
            std::string b_badge = res.before_report ? c.verdict_badge(res.before_report->verdict) : "";
            std::cout << c.bold << "Sanitize (CDR):" << c.reset << " " << src_name << "  " << b_badge << "\n";
            for (const auto& act : res.actions) {
                std::cout << "  " << c.green << "✓" << c.reset << " " << sanitize_terminal_string(act) << "\n";
            }
            for (const auto& note : res.notes) {
                std::cout << "  " << c.yellow << "!" << c.reset << " " << sanitize_terminal_string(note) << "\n";
            }
            if (res.success && res.after_report.has_value() && res.output_path.has_value()) {
                std::cout << "  " << c.dim << "Clean copy:" << c.reset << " "
                          << sanitize_terminal_string(*res.output_path) << "\n\n";
                print_report(*res.after_report, c, args.verbose, false);
            }
        }
        if (!res.success || !res.after_report.has_value()) return 3;
        return verdict_exit_code(res.after_report->verdict);
    }

    if (args.quota && args.paths.empty()) {
        return print_quota_status(args.as_json, c);
    }

    if (args.paths.empty()) {
        print_usage(std::cerr);
        std::cerr << "warden: error: provide at least one path to scan (or use --quota / --set-vt-key / --allow / --sanitize)\n";
        return 3;
    }

    bool check_vt = args.vt || args.online;
    bool check_mb = args.mb || args.online;

    auto [files, errors] = collect_targets(args.paths, args.recursive, args.include_hidden);
    if (!errors.empty()) {
        for (const auto& e : errors) {
            std::cerr << "warden: error: " << sanitize_terminal_string(e) << "\n";
        }
        return 3;
    }
    if (files.empty()) {
        std::cerr << "warden: no files to scan\n";
        return 3;
    }

    std::vector<FileReport> reports;
    reports.reserve(files.size());
    ScanOptions scan_opts;
    scan_opts.check_vt = check_vt;
    scan_opts.check_mb = check_mb;
    scan_opts.use_cache = !args.no_cache;
    scan_opts.wait_for_rate_limit = !args.no_wait;
    scan_opts.timeout = args.timeout;

    bool had_read_error = false;
    for (const auto& fpath : files) {
        try {
            reports.push_back(scan_file(fpath, scan_opts));
        } catch (const std::exception& exc) {
            std::cerr << "warden: error reading " << sanitize_terminal_string(fpath)
                      << ": " << sanitize_terminal_string(exc.what()) << "\n";
            had_read_error = true;
        }
    }
    if (reports.empty() && had_read_error) {
        return 3;
    }

    Verdict worst = Verdict::GREEN;
    int cnt_green = 0, cnt_yellow = 0, cnt_red = 0;
    for (const auto& r : reports) {
        if (r.verdict == Verdict::RED) {
            ++cnt_red;
            worst = Verdict::RED;
        } else if (r.verdict == Verdict::YELLOW) {
            ++cnt_yellow;
            if (worst == Verdict::GREEN) worst = Verdict::YELLOW;
        } else {
            ++cnt_green;
        }
    }

    std::optional<VTQuotaSnapshot> vt_snap;
    if (check_vt || args.quota) {
        vt_snap = VTQuotaTracker().snapshot();
    }

    if (args.as_json) {
        JsonValue payload = JsonValue::object();
        payload["version"] = kVersion;
        payload["overall_verdict"] = verdict_to_string(worst);
        JsonValue summary = JsonValue::object();
        summary["total"] = static_cast<int64_t>(reports.size());
        summary["GREEN"] = cnt_green;
        summary["YELLOW"] = cnt_yellow;
        summary["RED"] = cnt_red;
        payload["summary"] = std::move(summary);

        JsonValue jfiles = JsonValue::array();
        for (const auto& r : reports) jfiles.as_array().push_back(r.to_json());
        payload["files"] = std::move(jfiles);
        if (vt_snap.has_value()) {
            payload["virustotal_quota"] = vt_snap->to_json();
        }
        std::cout << payload.dump(2) << "\n";
    } else {
        for (const auto& r : reports) {
            print_report(r, c, args.verbose, check_vt || check_mb);
        }
        std::cout << "\nSummary: " << reports.size() << " file(s) scanned — "
                  << c.green << "GREEN: " << cnt_green << c.reset << ", "
                  << c.yellow << "YELLOW: " << cnt_yellow << c.reset << ", "
                  << c.red << "RED: " << cnt_red << c.reset
                  << " | Overall: " << c.verdict_badge(worst) << "\n";
        if (vt_snap.has_value()) {
            std::cout << format_quota_line(*vt_snap, c) << "\n";
        }
    }

    if (had_read_error && worst != Verdict::RED) {
        return 3;
    }
    return verdict_exit_code(worst);
}

} // namespace warden
