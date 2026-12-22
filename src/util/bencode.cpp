#include "util/bencode.hpp"

#include <algorithm>
#include <limits>

namespace warden {

const BNode* BNode::get(std::string_view key) const {
    if (type != BType::Dict) return nullptr;
    for (const auto& [k, v] : entries) {
        if (k == key) return &v;
    }
    return nullptr;
}

std::vector<const BNode*> BNode::get_all(std::string_view key) const {
    std::vector<const BNode*> out;
    if (type != BType::Dict) return out;
    for (const auto& [k, v] : entries) {
        if (k == key) out.push_back(&v);
    }
    return out;
}

namespace {

inline bool is_digit(uint8_t c) { return c >= '0' && c <= '9'; }

class Parser {
public:
    Parser(const uint8_t* data, size_t len, const BencodeLimits& lim, BencodeParseResult& res)
        : data_(data), len_(len), lim_(lim), res_(res) {}

    bool parse_root() {
        if (len_ == 0) return fail(0, "empty input");
        if (!parse_value(res_.root, 0)) return false;
        res_.consumed = pos_;
        return true;
    }

private:
    bool fail(size_t at, std::string msg, bool limit = false) {
        if (res_.error.empty()) {
            res_.error = std::move(msg);
            res_.error_offset = at;
        }
        if (limit) res_.limit_hit = true;
        return false;
    }

    bool count_node() {
        if (++res_.node_count > lim_.max_nodes) {
            return fail(pos_, "node budget exceeded (" + std::to_string(lim_.max_nodes) + ")", true);
        }
        return true;
    }

    bool parse_value(BNode& out, size_t depth) {
        if (pos_ >= len_) return fail(pos_, "unexpected end of data");
        if (!count_node()) return false;
        out.begin = pos_;
        uint8_t c = data_[pos_];
        bool ok = false;
        if (c == 'i') {
            ok = parse_int(out);
        } else if (is_digit(c)) {
            ok = parse_bytes(out);
        } else if (c == 'l' || c == 'd') {
            if (depth + 1 > lim_.max_depth) {
                return fail(pos_, "nesting depth exceeded (" + std::to_string(lim_.max_depth) + ")", true);
            }
            ok = (c == 'l') ? parse_list(out, depth + 1) : parse_dict(out, depth + 1);
        } else {
            return fail(pos_, "invalid token byte 0x" + hex_byte(c));
        }
        if (ok) out.end = pos_;
        return ok;
    }

    bool parse_int(BNode& out) {
        size_t start = pos_;
        ++pos_;  // 'i'
        bool neg = false;
        if (pos_ < len_ && data_[pos_] == '-') {
            neg = true;
            ++pos_;
        }
        size_t dig_start = pos_;
        uint64_t mag = 0;
        const uint64_t limit = neg ? (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL)
                                   : static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        while (pos_ < len_ && is_digit(data_[pos_])) {
            uint64_t d = static_cast<uint64_t>(data_[pos_] - '0');
            if (mag > (limit - d) / 10ULL) return fail(start, "integer overflow");
            mag = mag * 10ULL + d;
            ++pos_;
        }
        size_t ndig = pos_ - dig_start;
        if (ndig == 0) return fail(start, "integer without digits");
        if (pos_ >= len_ || data_[pos_] != 'e') return fail(pos_, "unterminated integer");
        ++pos_;  // 'e'
        if ((ndig > 1 && data_[dig_start] == '0') || (neg && mag == 0)) {
            res_.anomalies.push_back({BencodeAnomalyKind::NonCanonicalInt, start,
                                      std::string(reinterpret_cast<const char*>(data_ + start), pos_ - start)});
        }
        out.type = BType::Int;
        if (neg) {
            out.integer = (mag == static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL)
                              ? std::numeric_limits<int64_t>::min()
                              : -static_cast<int64_t>(mag);
        } else {
            out.integer = static_cast<int64_t>(mag);
        }
        return true;
    }

    bool parse_bytes(BNode& out) {
        size_t start = pos_;
        uint64_t n = 0;
        size_t dig_start = pos_;
        while (pos_ < len_ && is_digit(data_[pos_])) {
            uint64_t d = static_cast<uint64_t>(data_[pos_] - '0');
            if (n > (static_cast<uint64_t>(len_) - d) / 10ULL) return fail(start, "string length exceeds input size");
            n = n * 10ULL + d;
            ++pos_;
        }
        size_t ndig = pos_ - dig_start;
        if (pos_ >= len_ || data_[pos_] != ':') return fail(pos_, "malformed string length prefix");
        ++pos_;  // ':'
        if (ndig > 1 && data_[dig_start] == '0') {
            res_.anomalies.push_back({BencodeAnomalyKind::NonCanonicalLen, start,
                                      std::string(reinterpret_cast<const char*>(data_ + start), ndig)});
        }
        if (n > static_cast<uint64_t>(len_ - pos_)) return fail(start, "string extends past end of data");
        out.type = BType::Bytes;
        out.bytes = std::string_view(reinterpret_cast<const char*>(data_ + pos_), static_cast<size_t>(n));
        pos_ += static_cast<size_t>(n);
        return true;
    }

    bool parse_list(BNode& out, size_t depth) {
        out.type = BType::List;
        ++pos_;  // 'l'
        while (true) {
            if (pos_ >= len_) return fail(pos_, "unterminated list");
            if (data_[pos_] == 'e') {
                ++pos_;
                return true;
            }
            out.items.emplace_back();
            if (!parse_value(out.items.back(), depth)) return false;
        }
    }

    bool parse_dict(BNode& out, size_t depth) {
        out.type = BType::Dict;
        size_t dict_start = pos_;
        ++pos_;  // 'd'
        bool strictly_sorted = true;
        while (true) {
            if (pos_ >= len_) return fail(pos_, "unterminated dictionary");
            if (data_[pos_] == 'e') {
                ++pos_;
                break;
            }
            if (!is_digit(data_[pos_])) return fail(pos_, "dictionary key is not a byte string");
            BNode key;
            if (!count_node()) return false;
            key.begin = pos_;
            size_t key_off = pos_;
            if (!parse_bytes(key)) return false;
            if (!out.entries.empty()) {
                std::string_view prev = out.entries.back().first;
                if (!(prev < key.bytes)) {
                    strictly_sorted = false;
                    if (key.bytes < prev) {
                        res_.anomalies.push_back({BencodeAnomalyKind::UnsortedKeys, key_off,
                                                  std::string(key.bytes.substr(0, 64))});
                    }
                }
            }
            out.entries.emplace_back(key.bytes, BNode{});
            if (!parse_value(out.entries.back().second, depth)) return false;
        }
        if (!strictly_sorted) {
            std::vector<std::string_view> keys;
            keys.reserve(out.entries.size());
            for (const auto& [k, _] : out.entries) keys.push_back(k);
            std::sort(keys.begin(), keys.end());
            for (size_t i = 1; i < keys.size(); ++i) {
                if (keys[i] == keys[i - 1] && (i < 2 || keys[i - 2] != keys[i])) {
                    res_.anomalies.push_back({BencodeAnomalyKind::DuplicateKey, dict_start,
                                              std::string(keys[i].substr(0, 64))});
                }
            }
        }
        return true;
    }

    static std::string hex_byte(uint8_t c) {
        static constexpr char kHex[] = "0123456789abcdef";
        return std::string{kHex[(c >> 4) & 0x0F], kHex[c & 0x0F]};
    }

    const uint8_t* data_;
    size_t len_;
    const BencodeLimits& lim_;
    BencodeParseResult& res_;
    size_t pos_ = 0;
};

} // namespace

BencodeParseResult parse_bencode(const uint8_t* data, size_t len, const BencodeLimits& limits) {
    BencodeParseResult res;
    if (!data) {
        res.error = "null input";
        return res;
    }
    Parser p(data, len, limits, res);
    res.ok = p.parse_root();
    if (!res.ok) {
        res.root = BNode{};
        res.consumed = 0;
    }
    return res;
}

bool bencode_dict_prefix_valid(const uint8_t* data, size_t len, std::string* first_key) {
    if (!data || len < 2 || data[0] != 'd') return false;

    struct Frame {
        bool dict;
        bool expect_key;
    };
    constexpr size_t kMaxFrames = 256;
    std::vector<Frame> stack;
    stack.push_back({true, true});
    bool have_first_key = false;
    size_t pos = 1;

    auto value_done = [&]() {
        if (!stack.empty() && stack.back().dict) stack.back().expect_key = !stack.back().expect_key;
    };

    while (pos < len) {
        if (stack.empty()) return have_first_key;  // root closed; trailing bytes are the analyzer's concern
        if (stack.size() > kMaxFrames) return have_first_key;
        Frame& f = stack.back();
        uint8_t c = data[pos];

        if (c == 'e') {
            if (f.dict && !f.expect_key) return false;  // key without value
            stack.pop_back();
            ++pos;
            value_done();
            continue;
        }
        if (f.dict && f.expect_key && !is_digit(c)) return false;

        if (is_digit(c)) {
            uint64_t n = 0;
            size_t digits = 0;
            while (pos < len && is_digit(data[pos])) {
                if (++digits > 19) return false;
                n = n * 10ULL + static_cast<uint64_t>(data[pos] - '0');
                ++pos;
            }
            if (pos >= len) return have_first_key;
            if (data[pos] != ':') return false;
            ++pos;
            bool is_first_key = (!have_first_key && stack.size() == 1 && f.dict && f.expect_key);
            if (n > static_cast<uint64_t>(len - pos)) {
                return have_first_key;  // truncated by header window
            }
            if (is_first_key) {
                have_first_key = true;
                if (first_key) first_key->assign(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(n));
            }
            pos += static_cast<size_t>(n);
            value_done();
            continue;
        }
        if (c == 'i') {
            ++pos;
            if (pos < len && data[pos] == '-') ++pos;
            size_t digits = 0;
            while (pos < len && is_digit(data[pos])) {
                ++digits;
                ++pos;
            }
            if (pos >= len) return have_first_key;
            if (digits == 0 || data[pos] != 'e') return false;
            ++pos;
            value_done();
            continue;
        }
        if (c == 'l' || c == 'd') {
            stack.push_back({c == 'd', true});
            ++pos;
            continue;
        }
        return false;
    }
    return have_first_key;
}

} // namespace warden
