#include "util/regex.hpp"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

#include <stdexcept>

namespace warden {

namespace {

constexpr uint32_t kPcre2MatchLimit = 250000;
constexpr uint32_t kPcre2DepthLimit = 10000;
constexpr uint32_t kPcre2HeapLimitKiB = 16384;

pcre2_match_context* create_safe_match_context() {
    pcre2_match_context* ctx = pcre2_match_context_create(nullptr);
    if (ctx) {
        pcre2_set_match_limit(ctx, kPcre2MatchLimit);
        pcre2_set_depth_limit(ctx, kPcre2DepthLimit);
        pcre2_set_heap_limit(ctx, kPcre2HeapLimitKiB);
    }
    return ctx;
}

} // namespace

struct Regex::Impl {
    pcre2_code* re = nullptr;
    ~Impl() {
        if (re) pcre2_code_free(re);
    }
};

Regex::Regex(std::string_view pattern, uint32_t flags) : pattern_(pattern) {
    uint32_t opts = 0;
    if (flags & kCaseless) opts |= PCRE2_CASELESS;
    if (flags & kDotAll) opts |= PCRE2_DOTALL;
    if (flags & kMultiline) opts |= PCRE2_MULTILINE;

    int errcode = 0;
    PCRE2_SIZE erroff = 0;
    pcre2_code* re = pcre2_compile(
        reinterpret_cast<PCRE2_SPTR>(pattern.data()),
        pattern.size(),
        opts,
        &errcode,
        &erroff,
        nullptr);
    if (!re) {
        PCRE2_UCHAR buf[256];
        pcre2_get_error_message(errcode, buf, sizeof(buf));
        throw std::runtime_error("Regex compile failed for '" + pattern_ + "': " +
                                 reinterpret_cast<const char*>(buf));
    }
    pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
    code_ = std::make_shared<Impl>();
    code_->re = re;
}

bool Regex::search(const uint8_t* data, size_t len, RegexMatch* out, size_t start_offset) const {
    if (!code_ || !code_->re || start_offset > len) return false;
    pcre2_match_data* md = pcre2_match_data_create_from_pattern(code_->re, nullptr);
    if (!md) return false;
    pcre2_match_context* mctx = create_safe_match_context();

    int rc = pcre2_match(
        code_->re,
        reinterpret_cast<PCRE2_SPTR>(data),
        len,
        start_offset,
        0,
        md,
        mctx);

    if (mctx) pcre2_match_context_free(mctx);

    bool matched = rc >= 0;
    if (matched && out) {
        PCRE2_SIZE* ov = pcre2_get_ovector_pointer(md);
        uint32_t cnt = pcre2_get_ovector_count(md);
        out->start = ov[0];
        out->end = ov[1];
        out->groups.clear();
        out->groups.reserve(cnt);
        for (uint32_t i = 0; i < cnt; ++i) {
            if (ov[2 * i] == PCRE2_UNSET || ov[2 * i + 1] == PCRE2_UNSET) {
                out->groups.emplace_back(std::string::npos, std::string::npos);
            } else {
                out->groups.emplace_back(ov[2 * i], ov[2 * i + 1]);
            }
        }
    }
    pcre2_match_data_free(md);
    return matched;
}

std::vector<RegexMatch> Regex::find_all(const uint8_t* data, size_t len) const {
    std::vector<RegexMatch> results;
    if (!code_ || !code_->re) return results;

    pcre2_match_data* md = pcre2_match_data_create_from_pattern(code_->re, nullptr);
    if (!md) return results;
    pcre2_match_context* mctx = create_safe_match_context();

    size_t offset = 0;
    while (offset <= len) {
        int rc = pcre2_match(
            code_->re,
            reinterpret_cast<PCRE2_SPTR>(data),
            len,
            offset,
            0,
            md,
            mctx);
        if (rc < 0) break;

        PCRE2_SIZE* ov = pcre2_get_ovector_pointer(md);
        uint32_t cnt = pcre2_get_ovector_count(md);
        RegexMatch m;
        m.start = ov[0];
        m.end = ov[1];
        m.groups.reserve(cnt);
        for (uint32_t i = 0; i < cnt; ++i) {
            if (ov[2 * i] == PCRE2_UNSET || ov[2 * i + 1] == PCRE2_UNSET) {
                m.groups.emplace_back(std::string::npos, std::string::npos);
            } else {
                m.groups.emplace_back(ov[2 * i], ov[2 * i + 1]);
            }
        }
        results.push_back(std::move(m));

        if (ov[1] > offset) {
            offset = ov[1];
        } else {
            offset = ov[1] + 1;
        }
    }

    if (mctx) pcre2_match_context_free(mctx);
    pcre2_match_data_free(md);
    return results;
}

std::pair<std::string, size_t> Regex::replace_all(
    std::string_view text,
    const std::function<std::string(const RegexMatch&, std::string_view)>& repl_fn) const {
    auto matches = find_all(text);
    if (matches.empty()) return {std::string(text), 0};

    std::string out;
    out.reserve(text.size());
    size_t cursor = 0;
    for (const auto& m : matches) {
        out.append(text.substr(cursor, m.start - cursor));
        out.append(repl_fn(m, text));
        cursor = m.end;
    }
    out.append(text.substr(cursor));
    return {std::move(out), matches.size()};
}

std::pair<std::string, size_t> Regex::replace_all_literal(
    std::string_view text, std::string_view replacement) const {
    return replace_all(text, [&](const RegexMatch&, std::string_view) {
        return std::string(replacement);
    });
}

std::string Regex::escape(std::string_view literal) {
    static constexpr std::string_view kMeta = R"(\.^$|?*+()[]{})";
    std::string out;
    out.reserve(literal.size() * 2);
    for (char c : literal) {
        if (kMeta.find(c) != std::string_view::npos) out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

} // namespace warden
