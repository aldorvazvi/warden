#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace warden {

struct RegexMatch {
    size_t start = 0;
    size_t end = 0;
    std::vector<std::pair<size_t, size_t>> groups; // index 0 = full match, 1..N = capture groups

    std::string_view group(std::string_view input, size_t idx = 0) const {
        if (idx >= groups.size()) return {};
        auto [s, e] = groups[idx];
        if (s == std::string::npos || e == std::string::npos || e < s || e > input.size()) return {};
        return input.substr(s, e - s);
    }
};

class Regex {
public:
    enum Flags : uint32_t {
        kNone = 0,
        kCaseless = 1u << 0,
        kDotAll = 1u << 1,
        kMultiline = 1u << 2,
    };

    Regex() = default;
    explicit Regex(std::string_view pattern, uint32_t flags = kNone);

    bool valid() const { return code_ != nullptr; }
    const std::string& pattern() const { return pattern_; }

    bool search(const uint8_t* data, size_t len, RegexMatch* out = nullptr, size_t start_offset = 0) const;
    bool search(std::string_view text, RegexMatch* out = nullptr, size_t start_offset = 0) const {
        return search(reinterpret_cast<const uint8_t*>(text.data()), text.size(), out, start_offset);
    }

    std::vector<RegexMatch> find_all(const uint8_t* data, size_t len) const;
    std::vector<RegexMatch> find_all(std::string_view text) const {
        return find_all(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    }

    // Replace all matches using callback(match) -> replacement string. Returns (new_str, num_replacements).
    std::pair<std::string, size_t> replace_all(
        std::string_view text,
        const std::function<std::string(const RegexMatch&, std::string_view)>& repl_fn) const;

    // Replace all matches with a fixed literal string.
    std::pair<std::string, size_t> replace_all_literal(std::string_view text, std::string_view replacement) const;

    static std::string escape(std::string_view literal);

private:
    struct Impl;
    std::string pattern_;
    std::shared_ptr<Impl> code_;
};

} // namespace warden
