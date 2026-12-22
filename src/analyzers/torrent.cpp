#include "analyzers/torrent.hpp"

#include "core/common.hpp"
#include "core/rules.hpp"
#include "util/bencode.hpp"
#include "util/bytes.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace warden {

namespace {

constexpr size_t kMaxListSample = 5;
constexpr size_t kMaxMetaTrackers = 20;

std::string path_ext_lower(std::string_view name) {
    size_t slash = name.rfind('/');
    size_t dot = name.rfind('.');
    if (dot == std::string_view::npos || (slash != std::string_view::npos && dot < slash)) return "";
    if (dot == 0 || (slash != std::string_view::npos && dot == slash + 1)) return "";
    return to_lower_ascii(name.substr(dot));
}

bool has_windows_drive_prefix(std::string_view s) {
    return s.size() >= 2 &&
           std::isalpha(static_cast<unsigned char>(s[0])) != 0 &&
           s[1] == ':';
}

bool is_unsafe_component(std::string_view comp) {
    if (comp.empty() || comp == "." || comp == "..") return true;
    if (comp.find('/') != std::string_view::npos || comp.find('\\') != std::string_view::npos) return true;
    if (has_windows_drive_prefix(comp)) return true;
    return false;
}

bool is_double_ext_torrent_exec(std::string_view filename) {
    const auto& rules = get_rules();
    const auto& common = rules.common;
    const auto& tor = rules.torrent;

    if (check_filename_risks(std::string(filename)).double_ext_exec) return true;

    // Also catch document/media + torrent-specific risky extension (e.g. Movie.mkv.lnk, Book.pdf.chm)
    size_t slash = filename.rfind('/');
    std::string_view base = (slash == std::string_view::npos) ? filename : filename.substr(slash + 1);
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
        if ((common.executable_extensions.count(last_ext) || tor.risky_extensions.count(last_ext)) &&
            common.non_exec_document_or_media_exts.count(prev_ext)) {
            return true;
        }
    }
    return false;
}

bool is_exec_or_risky_ext(const std::string& ext) {
    const auto& rules = get_rules();
    return rules.common.executable_extensions.count(ext) > 0 ||
           rules.torrent.risky_extensions.count(ext) > 0;
}

bool is_media_bait_name(std::string_view name) {
    const auto& patterns = get_rules().torrent.media_bait_name_patterns;
    for (const auto& rule : patterns) {
        if (rule.compiled.valid() && rule.compiled.search(name)) {
            return true;
        }
    }
    return false;
}

std::string safe_display_utf8(std::string_view sv, size_t max_len = 256) {
    std::string s = decode_utf8_replace(reinterpret_cast<const uint8_t*>(sv.data()),
                                        std::min(sv.size(), max_len));
    if (sv.size() > max_len) s.append("...");
    return s;
}

bool starts_with_ci(std::string_view text, std::string_view prefix) {
    if (text.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        char a = static_cast<char>(std::tolower(static_cast<unsigned char>(text[i])));
        char b = static_cast<char>(std::tolower(static_cast<unsigned char>(prefix[i])));
        if (a != b) return false;
    }
    return true;
}

bool is_private_ipv4_u32(uint32_t ip) {
    uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFFu);
    uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFFu);
    if (a == 0) return true;                                // 0.0.0.0/8
    if (a == 10) return true;                               // 10.0.0.0/8 (RFC 1918)
    if (a == 127) return true;                              // 127.0.0.0/8 (loopback)
    if (a == 169 && b == 254) return true;                  // 169.254.0.0/16 (link-local / cloud metadata)
    if (a == 172 && b >= 16 && b <= 31) return true;        // 172.16.0.0/12 (RFC 1918)
    if (a == 192 && b == 168) return true;                  // 192.168.0.0/16 (RFC 1918)
    if (a == 100 && (b & 0xC0u) == 64) return true;         // 100.64.0.0/10 (CGNAT / Tailscale)
    return false;
}

bool parse_ipv4_part(std::string_view s, uint64_t& out) {
    if (s.empty()) return false;
    uint64_t base = 10;
    size_t i = 0;
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        i = 2;
        if (i >= s.size()) return false;
    } else if (s.size() > 1 && s[0] == '0') {
        base = 8;
        i = 1;
    }
    uint64_t val = 0;
    for (; i < s.size(); ++i) {
        char c = s[i];
        uint64_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<uint64_t>(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') d = static_cast<uint64_t>(10 + (c - 'a'));
        else if (base == 16 && c >= 'A' && c <= 'F') d = static_cast<uint64_t>(10 + (c - 'A'));
        else return false;
        if (d >= base) return false;
        if (val > (0xFFFFFFFFULL - d) / base) return false;
        val = val * base + d;
    }
    out = val;
    return true;
}

// Supports dotted quad, shorthand forms (e.g. 127.1), octal/hex octets, and integer IPv4 (2130706433).
bool parse_ipv4_addr(std::string_view host, uint32_t& ip_out) {
    if (host.empty()) return false;
    std::vector<uint64_t> parts;
    size_t start = 0;
    while (start <= host.size()) {
        size_t dot = host.find('.', start);
        std::string_view tok = (dot == std::string_view::npos) ? host.substr(start) : host.substr(start, dot - start);
        uint64_t v = 0;
        if (!parse_ipv4_part(tok, v)) return false;
        parts.push_back(v);
        if (parts.size() > 4) return false;
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }
    if (parts.empty()) return false;
    if (parts.size() == 1) {
        if (parts[0] > 0xFFFFFFFFULL) return false;
        ip_out = static_cast<uint32_t>(parts[0]);
        return true;
    }
    if (parts.size() == 2) {
        if (parts[0] > 0xFFULL || parts[1] > 0xFFFFFFULL) return false;
        ip_out = static_cast<uint32_t>((parts[0] << 24) | parts[1]);
        return true;
    }
    if (parts.size() == 3) {
        if (parts[0] > 0xFFULL || parts[1] > 0xFFULL || parts[2] > 0xFFFFULL) return false;
        ip_out = static_cast<uint32_t>((parts[0] << 24) | (parts[1] << 16) | parts[2]);
        return true;
    }
    for (uint64_t p : parts) {
        if (p > 0xFFULL) return false;
    }
    ip_out = static_cast<uint32_t>((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]);
    return true;
}

bool is_private_or_local_ipv6(std::string_view host) {
    // Strip zone ID (e.g. fe80::1%en0)
    size_t pct = host.find('%');
    if (pct != std::string_view::npos) host = host.substr(0, pct);
    if (host.empty()) return false;

    // Parse full 128-bit IPv6 address into 8 groups
    std::array<uint16_t, 8> groups{};
    size_t dcolon = host.find("::");
    if (dcolon != std::string_view::npos && host.find("::", dcolon + 2) != std::string_view::npos) {
        return false; // invalid multiple ::
    }

    auto parse_side = [](std::string_view side, std::vector<uint16_t>& out, bool allow_ipv4_tail) -> bool {
        if (side.empty()) return true;
        size_t pos = 0;
        while (pos <= side.size()) {
            size_t colon = side.find(':', pos);
            std::string_view tok = (colon == std::string_view::npos) ? side.substr(pos) : side.substr(pos, colon - pos);
            if (tok.empty()) return false;
            if (allow_ipv4_tail && colon == std::string_view::npos && tok.find('.') != std::string_view::npos) {
                uint32_t v4 = 0;
                if (!parse_ipv4_addr(tok, v4)) return false;
                out.push_back(static_cast<uint16_t>((v4 >> 16) & 0xFFFFu));
                out.push_back(static_cast<uint16_t>(v4 & 0xFFFFu));
                return true;
            }
            if (tok.size() > 4) return false;
            uint16_t g = 0;
            for (char c : tok) {
                uint16_t d = 0;
                if (c >= '0' && c <= '9') d = static_cast<uint16_t>(c - '0');
                else if (c >= 'a' && c <= 'f') d = static_cast<uint16_t>(10 + (c - 'a'));
                else if (c >= 'A' && c <= 'F') d = static_cast<uint16_t>(10 + (c - 'A'));
                else return false;
                g = static_cast<uint16_t>((g << 4) | d);
            }
            out.push_back(g);
            if (out.size() > 8) return false;
            if (colon == std::string_view::npos) break;
            pos = colon + 1;
        }
        return true;
    };

    std::vector<uint16_t> left, right;
    if (dcolon == std::string_view::npos) {
        if (!parse_side(host, left, true) || left.size() != 8) return false;
        for (size_t i = 0; i < 8; ++i) groups[i] = left[i];
    } else {
        if (!parse_side(host.substr(0, dcolon), left, false)) return false;
        if (!parse_side(host.substr(dcolon + 2), right, true)) return false;
        if (left.size() + right.size() > 7) return false;
        for (size_t i = 0; i < left.size(); ++i) groups[i] = left[i];
        size_t rstart = 8 - right.size();
        for (size_t i = 0; i < right.size(); ++i) groups[rstart + i] = right[i];
    }

    bool all_zero_first_6 = (groups[0] == 0 && groups[1] == 0 && groups[2] == 0 &&
                             groups[3] == 0 && groups[4] == 0 && groups[5] == 0);
    // :: (unspecified) or ::1 (loopback)
    if (all_zero_first_6 && groups[6] == 0 && (groups[7] == 0 || groups[7] == 1)) return true;
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if (groups[0] == 0 && groups[1] == 0 && groups[2] == 0 &&
        groups[3] == 0 && groups[4] == 0 && groups[5] == 0xFFFFu) {
        uint32_t v4 = (static_cast<uint32_t>(groups[6]) << 16) | groups[7];
        return is_private_ipv4_u32(v4);
    }
    // fc00::/7 (Unique Local Address)
    if ((groups[0] & 0xFE00u) == 0xFC00u) return true;
    // fe80::/10 (Link-local)
    if ((groups[0] & 0xFFC0u) == 0xFE80u) return true;
    return false;
}

std::string extract_url_host(std::string_view url) {
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) return "";
    std::string_view rest = url.substr(scheme_end + 3);
    size_t end = rest.find_first_of("/?#");
    std::string_view authority = (end == std::string_view::npos) ? rest : rest.substr(0, end);
    size_t at = authority.rfind('@');
    if (at != std::string_view::npos) authority = authority.substr(at + 1);
    if (authority.empty()) return "";

    if (authority[0] == '[') {
        size_t rb = authority.find(']');
        if (rb == std::string_view::npos) return "";
        return to_lower_ascii(authority.substr(1, rb - 1));
    }
    size_t colon = authority.rfind(':');
    std::string_view host = (colon == std::string_view::npos) ? authority : authority.substr(0, colon);
    while (!host.empty() && host.back() == '.') host.remove_suffix(1);
    return to_lower_ascii(host);
}

bool is_private_or_local_host(std::string_view host) {
    if (host.empty()) return false;
    if (host == "localhost" || host == "ip6-localhost" || host == "ip6-loopback" ||
        host == "metadata.google.internal" || host == "metadata") {
        return true;
    }
    if (host.size() > 10 && host.substr(host.size() - 10) == ".localhost") return true;
    if (host.find(':') != std::string_view::npos) {
        return is_private_or_local_ipv6(host);
    }
    uint32_t v4 = 0;
    if (parse_ipv4_addr(host, v4)) {
        return is_private_ipv4_u32(v4);
    }
    return false;
}

bool has_dangerous_url_scheme(std::string_view url) {
    static constexpr std::string_view kBadSchemes[] = {
        "javascript:", "vbscript:", "data:", "file:", "smb:", "cifs:", "ldap:", "ldaps:", "gopher:", "\\\\"
    };
    std::string trimmed = trim_ascii(url);
    for (std::string_view s : kBadSchemes) {
        if (starts_with_ci(trimmed, s)) return true;
    }
    return false;
}

bool has_url_control_injection(std::string_view url) {
    for (char c : url) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc == '\0' || uc == '\r' || uc == '\n' || uc < 0x20 || uc == 0x7F) return true;
    }
    return false;
}

struct TorrentScanState {
    std::string pfx; // "" or "archive.zip!/"
    std::vector<std::string> traversal_paths;
    std::vector<std::string> nul_paths;
    std::vector<std::string> bidi_paths;
    std::vector<std::string> double_ext_paths;
    std::vector<std::string> dangerous_symlinks;
    std::vector<std::string> benign_symlinks;
    std::vector<std::string> exec_entries;
    std::vector<std::string> shortcut_entries;
    std::vector<std::string> invalid_entries;
    std::vector<std::string> url_injections;
    std::vector<std::string> suspicious_urls;
    std::vector<std::string> unusual_tracker_schemes;
    std::vector<std::string> private_trackers;
    std::vector<std::string> unusual_webseed_schemes;
    std::vector<std::string> private_webseeds;
    std::vector<std::string> metadata_scripts;
    std::vector<std::string> embedded_execs;

    std::set<std::string> seen_exec_entries;
    std::set<std::string> seen_shortcut_entries;
    std::set<std::string> v1_rel_paths;
    std::set<std::string> v2_rel_paths;
    std::set<std::string> seen_nonpad_paths;

    bool is_media_bait = false;
    bool has_v1 = false;
    bool has_v2 = false;
    bool is_private = false;
    int64_t piece_length = 0;
    uint64_t v1_total_bytes_incl_pad = 0;
    uint64_t unique_nonpad_bytes = 0;
    size_t unique_nonpad_files = 0;
    std::string root_name;
    std::string infohash_v1;
    std::string infohash_v2;
    std::vector<std::string> trackers;
    std::set<std::string> seen_trackers;
    std::vector<std::string> web_seeds;
    std::set<std::string> seen_web_seeds;
};

void add_unique(std::vector<std::string>& dst, std::set<std::string>& seen, const std::string& val) {
    if (seen.insert(val).second) dst.push_back(val);
}

void inspect_path_component(std::string_view raw_comp, const std::string& label, TorrentScanState& st) {
    size_t nul_pos = raw_comp.find('\0');
    std::string_view eff = raw_comp;
    if (nul_pos != std::string_view::npos) {
        st.nul_paths.push_back(label);
        eff = raw_comp.substr(0, nul_pos);
    }
    if (is_unsafe_component(raw_comp) || (nul_pos != std::string_view::npos && is_unsafe_component(eff))) {
        st.traversal_paths.push_back(label);
    }
    if (!find_bidi_codepoints(raw_comp).empty() ||
        (nul_pos != std::string_view::npos && !find_bidi_codepoints(eff).empty())) {
        st.bidi_paths.push_back(label);
    }
}

void inspect_declared_file(const std::string& display_path,
                           std::string_view raw_leaf_name,
                           std::string_view attr,
                           const BNode* symlink_path_node,
                           size_t parent_depth,
                           TorrentScanState& st) {
    std::string full_label = st.pfx + display_path;
    bool is_pad = (attr.find('p') != std::string_view::npos);
    bool is_symlink = (attr.find('l') != std::string_view::npos) || (symlink_path_node != nullptr);
    bool is_exec_attr = (attr.find('x') != std::string_view::npos);

    if (is_symlink) {
        if (!symlink_path_node || !symlink_path_node->is_list() || symlink_path_node->items.empty()) {
            st.invalid_entries.push_back(full_label + " (invalid symlink path)");
            return;
        }
        std::string target_joined;
        bool dangerous = false;
        int64_t cur_depth = static_cast<int64_t>(parent_depth);
        for (size_t i = 0; i < symlink_path_node->items.size(); ++i) {
            const BNode& item = symlink_path_node->items[i];
            if (!item.is_bytes()) {
                dangerous = true;
                continue;
            }
            std::string_view comp = item.bytes;
            if (i > 0) target_joined.push_back('/');
            target_joined.append(safe_display_utf8(comp, 64));

            if (comp.find('\0') != std::string_view::npos) {
                st.nul_paths.push_back(full_label + " -> " + target_joined);
                dangerous = true;
            }
            if (comp.empty() || comp.find('/') != std::string_view::npos ||
                comp.find('\\') != std::string_view::npos || has_windows_drive_prefix(comp)) {
                dangerous = true;
            } else if (comp == "..") {
                --cur_depth;
                if (cur_depth < 0) dangerous = true;
            } else if (comp != ".") {
                ++cur_depth;
            }
        }
        if (dangerous) {
            st.dangerous_symlinks.push_back(full_label + " -> " + target_joined);
        } else {
            st.benign_symlinks.push_back(full_label + " -> " + target_joined);
        }
        return;
    }

    if (is_pad) return;

    // Check double-extension disguise (both raw and pre-NUL)
    std::string_view eff_leaf = raw_leaf_name;
    if (size_t np = raw_leaf_name.find('\0'); np != std::string_view::npos) {
        eff_leaf = raw_leaf_name.substr(0, np);
    }
    if (is_double_ext_torrent_exec(raw_leaf_name) ||
        (eff_leaf.size() != raw_leaf_name.size() && is_double_ext_torrent_exec(eff_leaf))) {
        st.double_ext_paths.push_back(full_label);
    }

    std::string ext = path_ext_lower(raw_leaf_name);
    std::string eff_ext = path_ext_lower(eff_leaf);
    std::string path_low = to_lower_ascii(display_path);
    bool in_app_bundle = (path_low.find(".app/") != std::string::npos);

    if (is_exec_or_risky_ext(ext) || is_exec_or_risky_ext(eff_ext) || in_app_bundle || is_exec_attr) {
        add_unique(st.exec_entries, st.seen_exec_entries, full_label);
    } else if (get_rules().torrent.shortcut_extensions.count(ext) ||
               get_rules().torrent.shortcut_extensions.count(eff_ext)) {
        add_unique(st.shortcut_entries, st.seen_shortcut_entries, full_label);
    }
}

void inspect_url(std::string_view raw_url, bool is_webseed, TorrentScanState& st) {
    if (raw_url.empty()) return;
    std::string disp = safe_display_utf8(raw_url, 160);

    if (has_url_control_injection(raw_url)) {
        st.url_injections.push_back(disp);
        return;
    }

    if (has_dangerous_url_scheme(raw_url)) {
        st.suspicious_urls.push_back(disp);
        return;
    }

    const auto& tor = get_rules().torrent;
    const auto& allowed = is_webseed ? tor.web_seed_schemes : tor.tracker_schemes;
    bool scheme_ok = false;
    for (const auto& sc : allowed) {
        if (starts_with_ci(raw_url, sc)) {
            scheme_ok = true;
            break;
        }
    }
    if (!scheme_ok) {
        if (is_webseed) st.unusual_webseed_schemes.push_back(disp);
        else st.unusual_tracker_schemes.push_back(disp);
    }

    std::string host = extract_url_host(raw_url);
    if (is_private_or_local_host(host)) {
        if (is_webseed) st.private_webseeds.push_back(disp);
        else st.private_trackers.push_back(disp);
    }

    if (is_webseed) add_unique(st.web_seeds, st.seen_web_seeds, disp);
    else add_unique(st.trackers, st.seen_trackers, disp);
}

void inspect_metadata_text(std::string_view field_name, std::string_view text, TorrentScanState& st) {
    if (text.empty()) return;
    std::string low = to_lower_ascii(text);
    for (const auto& marker : get_rules().torrent.metadata_script_markers) {
        if (!marker.empty() && low.find(marker) != std::string::npos) {
            st.metadata_scripts.push_back(std::string(field_name) + " (" + marker + ")");
            break;
        }
    }
    auto hits = scan_embedded_exec_signatures(
        reinterpret_cast<const uint8_t*>(text.data()), text.size());
    if (!hits.empty()) {
        st.embedded_execs.push_back(std::string(field_name) + " (" + hits[0].second + ")");
    }
}

void walk_v2_file_tree(const BNode& node,
                       std::vector<std::string>& comp_stack,
                       TorrentScanState& st,
                       FileReport& report) {
    if (!node.is_dict()) {
        st.invalid_entries.push_back(st.pfx + "file tree node is not a dictionary");
        return;
    }
    const BNode* leaf = node.get("");
    if (leaf != nullptr) {
        if (node.entries.size() > 1) {
            report.add(Severity::WARN, "TORRENT_CORRUPT",
                       "BitTorrent v2 file tree node mixes file leaf '' with child entries",
                       st.pfx + join_strings(comp_stack, "/"));
        }
        if (!leaf->is_dict()) {
            st.invalid_entries.push_back(st.pfx + join_strings(comp_stack, "/") + " (non-dict leaf)");
            return;
        }
        std::string rel = join_strings(comp_stack, "/");
        std::string display = (comp_stack.size() == 1 && !st.root_name.empty() && comp_stack[0] == st.root_name)
                                  ? rel
                                  : (st.root_name.empty() ? rel : (st.root_name + "/" + rel));

        std::string_view attr;
        if (const BNode* a = leaf->get("attr"); a && a->is_bytes()) attr = a->bytes;
        const BNode* sym = leaf->get("symlink path");
        bool is_pad = (attr.find('p') != std::string_view::npos);
        bool is_symlink = (attr.find('l') != std::string_view::npos) || (sym != nullptr);

        uint64_t flen = 0;
        if (const BNode* ln = leaf->get("length")) {
            if (!ln->is_int() || ln->integer < 0) {
                st.invalid_entries.push_back(st.pfx + display + " (invalid v2 length)");
            } else {
                flen = static_cast<uint64_t>(ln->integer);
            }
        } else if (!is_symlink) {
            st.invalid_entries.push_back(st.pfx + display + " (missing v2 length)");
        }

        if (const BNode* pr = leaf->get("pieces root")) {
            if (!pr->is_bytes() || pr->bytes.size() != 32) {
                st.invalid_entries.push_back(st.pfx + display + " (invalid v2 pieces root)");
            }
        } else if (flen > 0 && !is_symlink && !is_pad) {
            st.invalid_entries.push_back(st.pfx + display + " (missing v2 pieces root)");
        }

        if (!is_pad && !rel.empty()) {
            st.v2_rel_paths.insert(rel);
            if (st.seen_nonpad_paths.insert(rel).second) {
                ++st.unique_nonpad_files;
                st.unique_nonpad_bytes = saturating_add_u64(st.unique_nonpad_bytes, flen);
            }
        }
        std::string_view leaf_name = comp_stack.empty() ? std::string_view{} : std::string_view(comp_stack.back());
        size_t parent_depth = comp_stack.size() > 1 ? (comp_stack.size() - 1) : 0;
        inspect_declared_file(display, leaf_name, attr, sym, parent_depth, st);
        return;
    }

    for (const auto& [k, child] : node.entries) {
        std::string safe_k = safe_display_utf8(k, 128);
        comp_stack.push_back(safe_k);
        std::string cur_path = st.root_name.empty() ? join_strings(comp_stack, "/")
                                                    : (st.root_name + "/" + join_strings(comp_stack, "/"));
        inspect_path_component(k, st.pfx + cur_path, st);
        walk_v2_file_tree(child, comp_stack, st, report);
        comp_stack.pop_back();
    }
}

void inspect_info_dict(const BNode& info,
                       const ByteVec& data,
                       bool is_primary_info,
                       TorrentScanState& st,
                       FileReport& report) {
    if (!info.is_dict()) {
        report.add(Severity::WARN, "TORRENT_CORRUPT",
                   st.pfx + "Torrent 'info' entry is not a dictionary");
        return;
    }

    bool local_v1 = (info.get("pieces") != nullptr || info.get("files") != nullptr || info.get("length") != nullptr);
    bool local_v2 = (info.get("file tree") != nullptr);
    if (const BNode* mv = info.get("meta version"); mv && mv->is_int() && mv->integer == 2) {
        local_v2 = true;
    }
    if (local_v1) st.has_v1 = true;
    if (local_v2) st.has_v2 = true;

    if (is_primary_info && info.end > info.begin && info.end <= data.size()) {
        const uint8_t* ptr = data.data() + info.begin;
        size_t sz = info.end - info.begin;
        if (local_v1 || !local_v2) st.infohash_v1 = sha1_hex_bytes(ptr, sz);
        if (local_v2) st.infohash_v2 = sha256_hex_bytes(ptr, sz);
    }

    if (const BNode* priv = info.get("private"); priv && priv->is_int() && priv->integer == 1) {
        st.is_private = true;
    }

    // Piece length validation
    const BNode* pl_node = info.get("piece length");
    int64_t piece_len = 0;
    if (!pl_node || !pl_node->is_int() || pl_node->integer <= 0) {
        report.add(Severity::WARN, "TORRENT_INVALID_PIECE_LENGTH",
                   st.pfx + "Torrent 'info.piece length' is missing or non-positive");
    } else {
        piece_len = pl_node->integer;
        if (is_primary_info) st.piece_length = piece_len;
        if (local_v2) {
            uint64_t upl = static_cast<uint64_t>(piece_len);
            if (upl < 16384ULL || (upl & (upl - 1ULL)) != 0ULL) {
                report.add(Severity::WARN, "TORRENT_INVALID_PIECE_LENGTH",
                           st.pfx + "BitTorrent v2 'piece length' must be a power of 2 >= 16,384 bytes (" +
                               format_with_commas(piece_len) + ")");
            }
        }
    }

    // Root name & name.utf-8
    std::string raw_name;
    auto inspect_root_name_field = [&](const char* key) {
        for (const BNode* nn : info.get_all(key)) {
            if (!nn->is_bytes()) {
                st.invalid_entries.push_back(st.pfx + std::string("info.") + key + " is not a byte string");
                continue;
            }
            std::string disp = safe_display_utf8(nn->bytes, 128);
            if (raw_name.empty()) {
                raw_name.assign(nn->bytes.data(), nn->bytes.size());
                if (is_primary_info) st.root_name = disp;
            }
            inspect_path_component(nn->bytes, st.pfx + disp, st);
            if (is_media_bait_name(disp)) st.is_media_bait = true;
        }
    };
    inspect_root_name_field("name");
    inspect_root_name_field("name.utf-8");

    if (raw_name.empty()) {
        report.add(Severity::WARN, "TORRENT_CORRUPT", st.pfx + "Torrent 'info.name' is missing or empty");
    }

    auto files_nodes = info.get_all("files");
    const BNode* files_node = files_nodes.empty() ? nullptr : files_nodes[0];
    const BNode* length_node = info.get("length");
    auto tree_nodes = info.get_all("file tree");
    const BNode* tree_node = tree_nodes.empty() ? nullptr : tree_nodes[0];

    uint64_t local_v1_total_incl_pad = 0;

    // 1. v1 multi-file mode (inspect all `files` entries if duplicated)
    if (files_node != nullptr) {
        for (size_t fn_idx = 0; fn_idx < files_nodes.size(); ++fn_idx) {
            const BNode* fn = files_nodes[fn_idx];
            if (!fn->is_list()) {
                report.add(Severity::WARN, "TORRENT_CORRUPT", st.pfx + "Torrent 'info.files' is not a list");
                continue;
            }
            for (size_t idx = 0; idx < fn->items.size(); ++idx) {
                const BNode& entry = fn->items[idx];
                if (!entry.is_dict()) {
                    st.invalid_entries.push_back(st.pfx + "files[" + std::to_string(idx) + "] is not a dict");
                    continue;
                }
                std::string_view attr;
                if (const BNode* a = entry.get("attr"); a && a->is_bytes()) attr = a->bytes;
                const BNode* sym = entry.get("symlink path");
                bool is_pad = (attr.find('p') != std::string_view::npos);
                bool is_symlink = (attr.find('l') != std::string_view::npos) || (sym != nullptr);

                uint64_t flen = 0;
                if (const BNode* ln = entry.get("length")) {
                    if (!ln->is_int() || ln->integer < 0) {
                        st.invalid_entries.push_back(st.pfx + "files[" + std::to_string(idx) + "] has invalid length");
                    } else {
                        flen = static_cast<uint64_t>(ln->integer);
                        if (fn_idx == 0) {
                            local_v1_total_incl_pad = saturating_add_u64(local_v1_total_incl_pad, flen);
                        }
                    }
                } else if (!is_symlink) {
                    st.invalid_entries.push_back(st.pfx + "files[" + std::to_string(idx) + "] missing length");
                }

                // Inspect BOTH `path` and `path.utf-8` (parser-differential evasion if they disagree)
                bool any_path = false;
                auto inspect_path_list = [&](const char* key, bool primary) {
                    const BNode* pn = entry.get(key);
                    if (!pn) return;
                    any_path = true;
                    if (!pn->is_list() || pn->items.empty()) {
                        st.invalid_entries.push_back(st.pfx + "files[" + std::to_string(idx) + "]." + key + " is invalid");
                        return;
                    }
                    std::vector<std::string> disp_parts;
                    disp_parts.reserve(pn->items.size());
                    std::string_view last_raw;
                    bool pad_by_dir = false;
                    for (size_t ci = 0; ci < pn->items.size(); ++ci) {
                        const BNode& comp = pn->items[ci];
                        if (!comp.is_bytes()) {
                            st.invalid_entries.push_back(st.pfx + "files[" + std::to_string(idx) + "]." + key + " has non-string component");
                            continue;
                        }
                        if (ci == 0 && comp.bytes == ".pad") pad_by_dir = true;
                        disp_parts.push_back(safe_display_utf8(comp.bytes, 128));
                        last_raw = comp.bytes;
                    }
                    std::string rel = join_strings(disp_parts, "/");
                    std::string full_disp = st.root_name.empty() ? rel : (st.root_name + "/" + rel);
                    for (const BNode& comp : pn->items) {
                        if (comp.is_bytes()) inspect_path_component(comp.bytes, st.pfx + full_disp, st);
                    }
                    bool eff_pad = is_pad || pad_by_dir;
                    if (primary && fn_idx == 0 && !eff_pad && !rel.empty()) {
                        st.v1_rel_paths.insert(rel);
                        if (st.seen_nonpad_paths.insert(rel).second) {
                            ++st.unique_nonpad_files;
                            st.unique_nonpad_bytes = saturating_add_u64(st.unique_nonpad_bytes, flen);
                        }
                    }
                    size_t parent_depth = disp_parts.size() > 1 ? (disp_parts.size() - 1) : 0;
                    inspect_declared_file(full_disp, last_raw, eff_pad ? std::string_view("p") : attr, sym, parent_depth, st);
                };
                inspect_path_list("path", true);
                inspect_path_list("path.utf-8", false);
                if (!any_path) {
                    st.invalid_entries.push_back(st.pfx + "files[" + std::to_string(idx) + "] missing path");
                }
            }
        }
    } else if (length_node != nullptr) {
        // 2. v1 single-file mode
        std::string_view attr;
        if (const BNode* a = info.get("attr"); a && a->is_bytes()) attr = a->bytes;
        const BNode* sym = info.get("symlink path");
        bool is_pad = (attr.find('p') != std::string_view::npos);
        uint64_t flen = 0;
        if (!length_node->is_int() || length_node->integer < 0) {
            st.invalid_entries.push_back(st.pfx + "info.length is invalid");
        } else {
            flen = static_cast<uint64_t>(length_node->integer);
            local_v1_total_incl_pad = flen;
        }
        std::string disp = st.root_name.empty() ? safe_display_utf8(raw_name, 128) : st.root_name;
        if (!is_pad && !disp.empty()) {
            st.v1_rel_paths.insert(disp);
            if (st.seen_nonpad_paths.insert(disp).second) {
                ++st.unique_nonpad_files;
                st.unique_nonpad_bytes = saturating_add_u64(st.unique_nonpad_bytes, flen);
            }
        }
        inspect_declared_file(disp, raw_name, attr, sym, 0, st);
    }

    if (is_primary_info) st.v1_total_bytes_incl_pad = local_v1_total_incl_pad;

    // 3. v2 file tree (BEP 52; inspect all `file tree` entries if duplicated)
    if (tree_node != nullptr) {
        for (const BNode* tn : tree_nodes) {
            std::vector<std::string> stack;
            walk_v2_file_tree(*tn, stack, st, report);
        }
    }

    // 4. v1 pieces consistency check
    if (const BNode* pieces = info.get("pieces")) {
        if (!pieces->is_bytes()) {
            report.add(Severity::WARN, "TORRENT_PIECES_MISMATCH",
                       st.pfx + "Torrent 'info.pieces' is not a byte string");
        } else if (pieces->bytes.size() % 20 != 0) {
            report.add(Severity::WARN, "TORRENT_PIECES_MISMATCH",
                       st.pfx + "Torrent 'info.pieces' length (" +
                           format_with_commas(static_cast<int64_t>(pieces->bytes.size())) +
                           " bytes) is not a multiple of 20");
        } else if (piece_len > 0 && (files_node != nullptr || length_node != nullptr)) {
            uint64_t upl = static_cast<uint64_t>(piece_len);
            uint64_t expected_pieces = (local_v1_total_incl_pad == 0)
                                           ? 0ULL
                                           : ((local_v1_total_incl_pad - 1ULL) / upl + 1ULL);
            uint64_t actual_pieces = static_cast<uint64_t>(pieces->bytes.size() / 20);
            if (actual_pieces != expected_pieces) {
                report.add(Severity::WARN, "TORRENT_PIECES_MISMATCH",
                           st.pfx + "Torrent piece count mismatch (declared=" +
                               format_with_commas(static_cast<int64_t>(actual_pieces)) +
                               ", expected=" + format_with_commas(static_cast<int64_t>(expected_pieces)) + ")");
            }
        }
    } else if (local_v1 && !local_v2) {
        report.add(Severity::WARN, "TORRENT_PIECES_MISMATCH",
                   st.pfx + "BitTorrent v1 torrent is missing 'info.pieces'");
    }
}

} // namespace

void analyze_torrent_bytes(const ByteVec& data, const std::string& label,
                           FileReport& report, bool emit_meta) {
    const auto& tor = get_rules().torrent;
    std::string pfx = label.empty() ? "" : (label + "!/");

    if (data.size() > tor.max_file_bytes) {
        report.add(Severity::WARN, "TORRENT_TOO_LARGE",
                   pfx + "Torrent metainfo exceeds " +
                       format_with_commas(static_cast<int64_t>(tor.max_file_bytes)) + " byte scan limit");
        return;
    }

    BencodeLimits blim;
    blim.max_depth = tor.max_bencode_depth;
    blim.max_nodes = tor.max_bencode_nodes;
    BencodeParseResult parsed = parse_bencode(data.data(), data.size(), blim);

    if (!parsed.ok) {
        if (parsed.limit_hit) {
            report.add(Severity::DANGER, "TORRENT_BENCODE_BOMB",
                       pfx + "Bencode complexity limit exceeded (possible parser DoS bomb): " + parsed.error);
        } else {
            report.add(Severity::WARN, "TORRENT_CORRUPT",
                       pfx + "Malformed or truncated Bencode metainfo at offset " +
                           std::to_string(parsed.error_offset) + ": " + parsed.error);
        }
        // Fail-closed: never let Bencode corruption hide an embedded executable payload
        auto raw_exec = scan_embedded_exec_signatures(data);
        if (!raw_exec.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : raw_exec) labels.push_back(lbl);
            report.add(Severity::DANGER, "TORRENT_EMBEDDED_EXEC",
                       pfx + "Executable signature found inside malformed torrent file",
                       join_strings(labels, ", ", kMaxListSample));
        }
        return;
    }

    if (!parsed.root.is_dict()) {
        report.add(Severity::WARN, "TORRENT_CORRUPT",
                   pfx + "Root Bencode structure is not a dictionary");
        return;
    }

    // Trailing data after the root Bencode dictionary (polyglot / appended payload vector)
    if (parsed.consumed < data.size()) {
        size_t trailing_len = data.size() - parsed.consumed;
        auto tail_exec = scan_embedded_exec_signatures(data.data(), data.size(), parsed.consumed);
        if (!tail_exec.empty()) {
            std::vector<std::string> labels;
            for (const auto& [_, lbl] : tail_exec) labels.push_back(lbl);
            report.add(Severity::DANGER, "TORRENT_TRAILING_EXEC",
                       pfx + "Executable signature appended after torrent Bencode root (" +
                           format_with_commas(static_cast<int64_t>(trailing_len)) + " bytes)",
                       join_strings(labels, ", ", kMaxListSample));
        } else {
            report.add(Severity::WARN, "TORRENT_TRAILING_DATA",
                       pfx + "Trailing data (" +
                           format_with_commas(static_cast<int64_t>(trailing_len)) +
                           " bytes) found after torrent Bencode root");
        }
    }

    // Locate all `info` dictionaries (duplicate `info` is a severe parser-differential attack)
    auto infos = parsed.root.get_all("info");
    std::vector<std::pair<size_t, size_t>> info_ranges;
    for (const BNode* inf : infos) {
        info_ranges.emplace_back(inf->begin, inf->end);
    }

    // Classify Bencode anomalies (duplicate keys inside `info` or duplicate `info` itself -> DANGER)
    std::vector<std::string> danger_dup_keys;
    std::vector<std::string> warn_dup_keys;
    std::vector<std::string> noncanonical_notes;
    for (const auto& an : parsed.anomalies) {
        if (an.kind == BencodeAnomalyKind::DuplicateKey) {
            bool in_info = (an.detail == "info");
            if (!in_info) {
                for (const auto& [b, e] : info_ranges) {
                    if (an.offset >= b && an.offset < e) {
                        in_info = true;
                        break;
                    }
                }
            }
            if (in_info) danger_dup_keys.push_back(safe_display_utf8(an.detail, 64));
            else warn_dup_keys.push_back(safe_display_utf8(an.detail, 64));
        } else if (an.kind == BencodeAnomalyKind::UnsortedKeys) {
            noncanonical_notes.push_back("unsorted key '" + safe_display_utf8(an.detail, 48) + "'");
        } else if (an.kind == BencodeAnomalyKind::NonCanonicalInt) {
            noncanonical_notes.push_back("non-canonical integer '" + safe_display_utf8(an.detail, 32) + "'");
        } else if (an.kind == BencodeAnomalyKind::NonCanonicalLen) {
            noncanonical_notes.push_back("non-canonical length '" + safe_display_utf8(an.detail, 32) + "'");
        }
    }
    if (!danger_dup_keys.empty()) {
        report.add(Severity::DANGER, "TORRENT_DUPLICATE_KEY",
                   pfx + "Duplicate Bencode dictionary key in 'info' structure (parser-differential evasion)",
                   join_strings(danger_dup_keys, ", ", kMaxListSample));
    }
    if (!warn_dup_keys.empty()) {
        report.add(Severity::WARN, "TORRENT_DUPLICATE_KEY",
                   pfx + "Duplicate top-level Bencode dictionary key detected",
                   join_strings(warn_dup_keys, ", ", kMaxListSample));
    }
    if (!noncanonical_notes.empty()) {
        report.add(Severity::WARN, "TORRENT_NONCANONICAL_BENCODE",
                   pfx + "Non-canonical Bencode encoding (" + std::to_string(noncanonical_notes.size()) + " issue(s))",
                   join_strings(noncanonical_notes, ", ", kMaxListSample));
    }

    TorrentScanState st;
    st.pfx = pfx;

    // Inspect top-level trackers (`announce`, `announce-list`)
    for (const BNode* ann : parsed.root.get_all("announce")) {
        if (ann->is_bytes()) inspect_url(ann->bytes, false, st);
    }
    for (const BNode* al : parsed.root.get_all("announce-list")) {
        if (!al->is_list()) continue;
        for (const BNode& tier : al->items) {
            if (!tier.is_list()) continue;
            for (const BNode& u : tier.items) {
                if (u.is_bytes()) inspect_url(u.bytes, false, st);
            }
        }
    }

    // Inspect web seeds (`url-list` per BEP 19, `httpseeds` per BEP 17)
    for (const BNode* ul : parsed.root.get_all("url-list")) {
        if (ul->is_bytes()) {
            inspect_url(ul->bytes, true, st);
        } else if (ul->is_list()) {
            for (const BNode& u : ul->items) {
                if (u.is_bytes()) inspect_url(u.bytes, true, st);
            }
        }
    }
    for (const BNode* hs : parsed.root.get_all("httpseeds")) {
        if (!hs->is_list()) continue;
        for (const BNode& u : hs->items) {
            if (u.is_bytes()) inspect_url(u.bytes, true, st);
        }
    }

    // Inspect text metadata fields for XSS/script markers and embedded executables
    std::string comment_meta;
    std::string created_by_meta;
    int64_t creation_date_meta = 0;
    bool has_creation_date = false;
    auto check_meta_field = [&](const char* key, std::string* save_out) {
        for (const BNode* n : parsed.root.get_all(key)) {
            if (!n->is_bytes()) continue;
            if (save_out && save_out->empty()) *save_out = safe_display_utf8(n->bytes, 256);
            inspect_metadata_text(key, n->bytes, st);
        }
    };
    check_meta_field("comment", &comment_meta);
    check_meta_field("comment.utf-8", &comment_meta);
    check_meta_field("created by", &created_by_meta);
    check_meta_field("created by.utf-8", &created_by_meta);
    check_meta_field("publisher", nullptr);
    for (const BNode* pu : parsed.root.get_all("publisher-url")) {
        if (!pu->is_bytes()) continue;
        inspect_metadata_text("publisher-url", pu->bytes, st);
        if (has_url_control_injection(pu->bytes)) {
            st.url_injections.push_back(safe_display_utf8(pu->bytes, 160));
        } else if (has_dangerous_url_scheme(pu->bytes)) {
            st.suspicious_urls.push_back(safe_display_utf8(pu->bytes, 160));
        }
    }
    if (const BNode* cd = parsed.root.get("creation date"); cd && cd->is_int()) {
        creation_date_meta = cd->integer;
        has_creation_date = true;
    }

    // Validate v2 `piece layers` (BEP 52) if present at root
    if (const BNode* pl = parsed.root.get("piece layers")) {
        if (!pl->is_dict()) {
            report.add(Severity::WARN, "TORRENT_INVALID_PIECE_LAYERS",
                       pfx + "BitTorrent v2 'piece layers' is not a dictionary");
        } else {
            bool bad_layer = false;
            for (const auto& [k, v] : pl->entries) {
                if (k.size() != 32 || !v.is_bytes() || (v.bytes.size() % 32) != 0) {
                    bad_layer = true;
                    break;
                }
            }
            if (bad_layer) {
                report.add(Severity::WARN, "TORRENT_INVALID_PIECE_LAYERS",
                           pfx + "BitTorrent v2 'piece layers' contains malformed SHA-256 layer entries");
            }
        }
    }

    // Inspect `info` dictionary(ies)
    if (infos.empty()) {
        report.add(Severity::WARN, "TORRENT_MISSING_INFO",
                   pfx + "Torrent metainfo is missing required 'info' dictionary");
    } else {
        for (size_t i = 0; i < infos.size(); ++i) {
            inspect_info_dict(*infos[i], data, i == 0, st, report);
        }
    }

    // Hybrid torrent consistency check (v1 vs v2 file lists diverging is a client-differential attack)
    if (st.has_v1 && st.has_v2 && !st.v1_rel_paths.empty() && !st.v2_rel_paths.empty() &&
        st.v1_rel_paths != st.v2_rel_paths) {
        std::vector<std::string> diffs;
        for (const auto& p : st.v1_rel_paths) {
            if (!st.v2_rel_paths.count(p)) diffs.push_back("v1-only: " + p);
        }
        for (const auto& p : st.v2_rel_paths) {
            if (!st.v1_rel_paths.count(p)) diffs.push_back("v2-only: " + p);
        }
        report.add(Severity::WARN, "TORRENT_HYBRID_MISMATCH",
                   pfx + "Hybrid torrent v1 and v2 file lists disagree (" +
                       std::to_string(diffs.size()) + " differing path(s))",
                   join_strings(diffs, ", ", kMaxListSample));
    }

    // Emit aggregated findings
    if (!st.traversal_paths.empty()) {
        report.add(Severity::DANGER, "TORRENT_PATH_TRAVERSAL",
                   pfx + "Torrent Slip / path traversal entry detected (" +
                       std::to_string(st.traversal_paths.size()) + ")",
                   join_strings(st.traversal_paths, ", ", kMaxListSample));
    }
    if (!st.nul_paths.empty()) {
        report.add(Severity::DANGER, "TORRENT_NUL_BYTE_PATH",
                   pfx + "Torrent path or symlink contains embedded NUL byte (" +
                       std::to_string(st.nul_paths.size()) + ")",
                   join_strings(st.nul_paths, ", ", kMaxListSample));
    }
    if (!st.bidi_paths.empty()) {
        report.add(Severity::DANGER, "TORRENT_FILENAME_BIDI_SPOOF",
                   pfx + "Torrent path contains Unicode Bidi override characters (" +
                       std::to_string(st.bidi_paths.size()) + ")",
                   join_strings(st.bidi_paths, ", ", kMaxListSample));
    }
    if (!st.double_ext_paths.empty()) {
        report.add(Severity::DANGER, "TORRENT_FILENAME_DOUBLE_EXT_EXEC",
                   pfx + "Torrent file uses suspicious double-extension executable disguise (" +
                       std::to_string(st.double_ext_paths.size()) + ")",
                   join_strings(st.double_ext_paths, ", ", kMaxListSample));
    }
    if (!st.dangerous_symlinks.empty()) {
        report.add(Severity::DANGER, "TORRENT_DANGEROUS_SYMLINK",
                   pfx + "Torrent declares symlink escaping download root (" +
                       std::to_string(st.dangerous_symlinks.size()) + ")",
                   join_strings(st.dangerous_symlinks, ", ", kMaxListSample));
    }
    if (!st.benign_symlinks.empty()) {
        report.add(Severity::WARN, "TORRENT_SYMLINK_ENTRY",
                   pfx + "Torrent declares " + std::to_string(st.benign_symlinks.size()) + " symlink entry(ies)",
                   join_strings(st.benign_symlinks, ", ", kMaxListSample));
    }
    if (!st.exec_entries.empty()) {
        if (st.is_media_bait) {
            report.add(Severity::DANGER, "TORRENT_MEDIA_BAIT_EXEC",
                       pfx + "Media/document-named torrent contains " +
                           std::to_string(st.exec_entries.size()) +
                           " executable/risky payload(s) (likely fake release lure)",
                       join_strings(st.exec_entries, ", ", kMaxListSample));
        } else {
            report.add(Severity::WARN, "TORRENT_EXECUTABLE_ENTRY",
                       pfx + "Torrent contains " + std::to_string(st.exec_entries.size()) +
                           " executable/script/installer entry(ies)",
                       join_strings(st.exec_entries, ", ", kMaxListSample));
        }
    }
    if (!st.shortcut_entries.empty()) {
        report.add(Severity::WARN, "TORRENT_SHORTCUT_ENTRY",
                   pfx + "Torrent contains " + std::to_string(st.shortcut_entries.size()) +
                       " internet shortcut file(s) (.url/.webloc/.inetloc)",
                   join_strings(st.shortcut_entries, ", ", kMaxListSample));
    }
    if (!st.invalid_entries.empty()) {
        report.add(Severity::WARN, "TORRENT_INVALID_FILE_ENTRY",
                   pfx + "Torrent contains " + std::to_string(st.invalid_entries.size()) +
                       " malformed file entry(ies)",
                   join_strings(st.invalid_entries, ", ", kMaxListSample));
    }
    if (!st.url_injections.empty()) {
        report.add(Severity::DANGER, "TORRENT_URL_INJECTION",
                   pfx + "Torrent tracker/web-seed URL contains CR/LF or control characters (" +
                       std::to_string(st.url_injections.size()) + ")",
                   join_strings(st.url_injections, ", ", kMaxListSample));
    }
    if (!st.suspicious_urls.empty()) {
        report.add(Severity::DANGER, "TORRENT_SUSPICIOUS_URL",
                   pfx + "Torrent URL uses dangerous active or local scheme (" +
                       std::to_string(st.suspicious_urls.size()) + ")",
                   join_strings(st.suspicious_urls, ", ", kMaxListSample));
    }
    if (!st.unusual_tracker_schemes.empty()) {
        report.add(Severity::WARN, "TORRENT_UNUSUAL_TRACKER_SCHEME",
                   pfx + "Tracker URL uses non-standard scheme (" +
                       std::to_string(st.unusual_tracker_schemes.size()) + ")",
                   join_strings(st.unusual_tracker_schemes, ", ", kMaxListSample));
    }
    if (!st.private_trackers.empty()) {
        report.add(Severity::WARN, "TORRENT_PRIVATE_TRACKER_URL",
                   pfx + "Tracker URL targets localhost or private/link-local IP (possible SSRF)",
                   join_strings(st.private_trackers, ", ", kMaxListSample));
    }
    if (!st.unusual_webseed_schemes.empty()) {
        report.add(Severity::WARN, "TORRENT_UNUSUAL_WEBSEED_SCHEME",
                   pfx + "Web seed URL uses non-standard scheme (" +
                       std::to_string(st.unusual_webseed_schemes.size()) + ")",
                   join_strings(st.unusual_webseed_schemes, ", ", kMaxListSample));
    }
    if (!st.private_webseeds.empty()) {
        report.add(Severity::WARN, "TORRENT_PRIVATE_WEBSEED_URL",
                   pfx + "Web seed URL targets localhost or private/link-local IP (possible SSRF)",
                   join_strings(st.private_webseeds, ", ", kMaxListSample));
    }
    if (!st.metadata_scripts.empty()) {
        report.add(Severity::DANGER, "TORRENT_METADATA_SCRIPT",
                   pfx + "Script/HTML injection marker found in torrent metadata (" +
                       std::to_string(st.metadata_scripts.size()) + ")",
                   join_strings(st.metadata_scripts, ", ", kMaxListSample));
    }
    if (!st.embedded_execs.empty()) {
        report.add(Severity::DANGER, "TORRENT_EMBEDDED_EXEC",
                   pfx + "Executable signature found inside torrent metadata (" +
                       std::to_string(st.embedded_execs.size()) + ")",
                   join_strings(st.embedded_execs, ", ", kMaxListSample));
    }

    std::string version_str = (st.has_v1 && st.has_v2) ? "hybrid"
                              : (st.has_v2 ? "v2" : (st.has_v1 ? "v1" : "unknown"));

    if (emit_meta) {
        JsonValue meta = JsonValue::object();
        meta["version"] = version_str;
        if (!st.root_name.empty()) meta["name"] = st.root_name;
        if (!st.infohash_v1.empty()) meta["infohash_v1"] = st.infohash_v1;
        if (!st.infohash_v2.empty()) meta["infohash_v2"] = st.infohash_v2;
        meta["private"] = st.is_private;
        if (st.piece_length > 0) meta["piece_length"] = st.piece_length;
        meta["file_count"] = static_cast<int64_t>(st.unique_nonpad_files);
        meta["total_bytes"] = static_cast<int64_t>(
            std::min<uint64_t>(st.unique_nonpad_bytes, static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
        meta["tracker_count"] = static_cast<int64_t>(st.trackers.size());
        JsonValue tr_arr = JsonValue::array();
        size_t tr_n = std::min(st.trackers.size(), kMaxMetaTrackers);
        for (size_t i = 0; i < tr_n; ++i) tr_arr.as_array().push_back(st.trackers[i]);
        meta["trackers"] = std::move(tr_arr);
        meta["web_seed_count"] = static_cast<int64_t>(st.web_seeds.size());
        if (!created_by_meta.empty()) meta["created_by"] = created_by_meta;
        if (has_creation_date) meta["creation_date"] = creation_date_meta;
        if (!comment_meta.empty()) meta["comment"] = comment_meta;
        report.metadata["torrent"] = std::move(meta);

        std::string hash_desc = !st.infohash_v1.empty() ? ("v1=" + st.infohash_v1) : "";
        if (!st.infohash_v2.empty()) {
            if (!hash_desc.empty()) hash_desc += ", ";
            hash_desc += "v2=" + st.infohash_v2;
        }
        report.add(Severity::INFO, "TORRENT_SUMMARY",
                   "BitTorrent " + version_str + " manifest: " +
                       std::to_string(st.unique_nonpad_files) + " file(s), " +
                       format_with_commas(static_cast<int64_t>(
                           std::min<uint64_t>(st.unique_nonpad_bytes,
                                              static_cast<uint64_t>(std::numeric_limits<int64_t>::max())))) +
                       " bytes, " + std::to_string(st.trackers.size()) + " tracker(s)",
                   hash_desc.empty() ? std::nullopt : std::optional<std::string>(hash_desc));
    }
}

void analyze_torrent(const std::string& path, FileReport& report) {
    const auto& tor = get_rules().torrent;
    if (report.size > tor.max_file_bytes) {
        report.add(Severity::WARN, "TORRENT_TOO_LARGE",
                   "Torrent metainfo exceeds " +
                       format_with_commas(static_cast<int64_t>(tor.max_file_bytes)) + " byte scan limit");
        return;
    }
    ByteVec data = read_file_bytes(path, tor.max_file_bytes);
    analyze_torrent_bytes(data, "", report, true);
}

} // namespace warden
