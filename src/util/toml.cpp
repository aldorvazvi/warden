#include "util/toml.hpp"
#include "util/bytes.hpp"

#include <cctype>
#include <stdexcept>
#include <string>
#include <vector>

namespace warden {

namespace {

class TomlParser {
public:
    explicit TomlParser(std::string_view s) : s_(s) {}

    TomlValue parse() {
        TomlValue root(TomlValue::Table{});
        TomlValue* current_table = &root;

        while (true) {
            skip_ws_and_comments_multiline();
            if (eof()) break;

            char c = peek();
            if (c == '[') {
                if (pos_ + 1 < s_.size() && s_[pos_ + 1] == '[') {
                    // Array of tables: [[a.b.c]]
                    pos_ += 2;
                    auto keys = parse_key_path();
                    skip_inline_ws();
                    if (pos_ + 1 >= s_.size() || s_[pos_] != ']' || s_[pos_ + 1] != ']') {
                        throw error("Expected ']]' to close array-of-tables header");
                    }
                    pos_ += 2;
                    expect_eol_or_eof();
                    current_table = navigate_array_of_tables(root, keys);
                } else {
                    // Standard table: [a.b.c]
                    ++pos_;
                    auto keys = parse_key_path();
                    skip_inline_ws();
                    if (eof() || get() != ']') {
                        throw error("Expected ']' to close table header");
                    }
                    expect_eol_or_eof();
                    current_table = navigate_table(root, keys);
                }
            } else {
                auto keys = parse_key_path();
                skip_inline_ws();
                if (eof() || get() != '=') {
                    throw error("Expected '=' after key");
                }
                skip_inline_ws();
                TomlValue val = parse_value();
                expect_eol_or_eof();
                assign_key_path(*current_table, keys, std::move(val));
            }
        }
        return root;
    }

private:
    static constexpr int kMaxDepth = 64;
    std::string_view s_;
    size_t pos_ = 0;
    int line_ = 1;
    int depth_ = 0;

    std::runtime_error error(const std::string& msg) const {
        return std::runtime_error("TOML parse error at line " + std::to_string(line_) + ": " + msg);
    }

    bool eof() const { return pos_ >= s_.size(); }
    char peek() const { return s_[pos_]; }
    char get() {
        char c = s_[pos_++];
        if (c == '\n') ++line_;
        return c;
    }

    void skip_inline_ws() {
        while (!eof() && (s_[pos_] == ' ' || s_[pos_] == '\t')) ++pos_;
    }

    void skip_comment() {
        if (!eof() && s_[pos_] == '#') {
            while (!eof() && s_[pos_] != '\n') ++pos_;
        }
    }

    void skip_ws_and_comments_multiline() {
        while (!eof()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r') {
                ++pos_;
            } else if (c == '\n') {
                ++pos_;
                ++line_;
            } else if (c == '#') {
                skip_comment();
            } else {
                break;
            }
        }
    }

    void expect_eol_or_eof() {
        skip_inline_ws();
        skip_comment();
        if (eof()) return;
        if (s_[pos_] == '\r') ++pos_;
        if (eof()) return;
        if (s_[pos_] == '\n') {
            ++pos_;
            ++line_;
            return;
        }
        throw error(std::string("Unexpected trailing character: ") + s_[pos_]);
    }

    static bool is_bare_key_char(char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-';
    }

    std::string parse_single_key() {
        skip_inline_ws();
        if (eof()) throw error("Expected key");
        if (peek() == '"') return parse_basic_string();
        if (peek() == '\'') return parse_literal_string();
        size_t start = pos_;
        while (!eof() && is_bare_key_char(s_[pos_])) ++pos_;
        if (pos_ == start) throw error("Invalid bare key");
        return std::string(s_.substr(start, pos_ - start));
    }

    std::vector<std::string> parse_key_path() {
        std::vector<std::string> keys;
        keys.push_back(parse_single_key());
        while (true) {
            skip_inline_ws();
            if (!eof() && peek() == '.') {
                ++pos_;
                keys.push_back(parse_single_key());
            } else {
                break;
            }
        }
        return keys;
    }

    uint32_t parse_hex_n(int n) {
        if (pos_ + static_cast<size_t>(n) > s_.size()) throw error("Truncated unicode escape");
        uint32_t cp = 0;
        for (int i = 0; i < n; ++i) {
            char c = s_[pos_++];
            cp <<= 4;
            if (c >= '0' && c <= '9') cp |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') cp |= static_cast<uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') cp |= static_cast<uint32_t>(10 + c - 'A');
            else throw error("Invalid hex digit in unicode escape");
        }
        return cp;
    }

    std::string parse_basic_string() {
        if (get() != '"') throw error("Expected '\"'");
        std::string out;
        while (!eof()) {
            char c = get();
            if (c == '"') return out;
            if (c == '\n') throw error("Unescaped newline in basic string");
            if (c == '\\') {
                if (eof()) throw error("Unterminated escape in string");
                char esc = get();
                switch (esc) {
                    case 'b': out.push_back('\b'); break;
                    case 't': out.push_back('\t'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'r': out.push_back('\r'); break;
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case 'u': append_utf8(out, parse_hex_n(4)); break;
                    case 'U': append_utf8(out, parse_hex_n(8)); break;
                    default: throw error(std::string("Unknown escape \\") + esc);
                }
            } else {
                out.push_back(c);
            }
        }
        throw error("Unterminated basic string");
    }

    std::string parse_literal_string() {
        if (get() != '\'') throw error("Expected '''");
        std::string out;
        while (!eof()) {
            char c = get();
            if (c == '\'') return out;
            if (c == '\n') throw error("Unescaped newline in literal string");
            out.push_back(c);
        }
        throw error("Unterminated literal string");
    }

    TomlValue parse_array() {
        if (++depth_ > kMaxDepth) {
            throw error("TOML maximum nesting depth exceeded");
        }
        get(); // '['
        TomlValue::Array arr;
        while (true) {
            skip_ws_and_comments_multiline();
            if (eof()) throw error("Unterminated array");
            if (peek() == ']') {
                ++pos_;
                break;
            }
            arr.push_back(parse_value());
            skip_ws_and_comments_multiline();
            if (eof()) throw error("Unterminated array");
            if (peek() == ',') {
                ++pos_;
                continue;
            }
            if (peek() == ']') {
                ++pos_;
                break;
            }
            throw error("Expected ',' or ']' in array");
        }
        --depth_;
        return TomlValue(std::move(arr));
    }

    TomlValue parse_inline_table() {
        if (++depth_ > kMaxDepth) {
            throw error("TOML maximum nesting depth exceeded");
        }
        get(); // '{'
        TomlValue tbl(TomlValue::Table{});
        skip_inline_ws();
        if (!eof() && peek() == '}') {
            ++pos_;
            --depth_;
            return tbl;
        }
        while (true) {
            skip_inline_ws();
            auto keys = parse_key_path();
            skip_inline_ws();
            if (eof() || get() != '=') throw error("Expected '=' in inline table");
            skip_inline_ws();
            TomlValue val = parse_value();
            assign_key_path(tbl, keys, std::move(val));
            skip_inline_ws();
            if (eof()) throw error("Unterminated inline table");
            char c = get();
            if (c == '}') break;
            if (c != ',') throw error("Expected ',' or '}' in inline table");
        }
        --depth_;
        return tbl;
    }

    TomlValue parse_value() {
        if (eof()) throw error("Expected value");
        char c = peek();
        if (c == '"') return TomlValue(parse_basic_string());
        if (c == '\'') return TomlValue(parse_literal_string());
        if (c == '[') return parse_array();
        if (c == '{') return parse_inline_table();
        if (s_.substr(pos_, 4) == "true" && (pos_ + 4 >= s_.size() || !is_bare_key_char(s_[pos_ + 4]))) {
            pos_ += 4;
            return TomlValue(true);
        }
        if (s_.substr(pos_, 5) == "false" && (pos_ + 5 >= s_.size() || !is_bare_key_char(s_[pos_ + 5]))) {
            pos_ += 5;
            return TomlValue(false);
        }
        // Number (int or float)
        size_t start = pos_;
        if (c == '+' || c == '-') ++pos_;
        bool is_float = false;
        std::string cleaned;
        if (pos_ > start) cleaned.push_back(s_[start]);
        while (!eof()) {
            char ch = s_[pos_];
            if (std::isdigit(static_cast<unsigned char>(ch))) {
                cleaned.push_back(ch);
                ++pos_;
            } else if (ch == '_') {
                ++pos_;
            } else if (ch == '.' || ch == 'e' || ch == 'E' ||
                       ((ch == '+' || ch == '-') && !cleaned.empty() &&
                        (cleaned.back() == 'e' || cleaned.back() == 'E'))) {
                is_float = true;
                cleaned.push_back(ch);
                ++pos_;
            } else {
                break;
            }
        }
        if (cleaned.empty() || cleaned == "+" || cleaned == "-") {
            throw error("Invalid value token");
        }
        try {
            size_t idx = 0;
            if (is_float) {
                double d = std::stod(cleaned, &idx);
                if (idx != cleaned.size()) throw error("Invalid float literal: " + cleaned);
                return TomlValue(d);
            }
            int64_t iv = static_cast<int64_t>(std::stoll(cleaned, &idx));
            if (idx != cleaned.size()) throw error("Invalid integer literal: " + cleaned);
            return TomlValue(iv);
        } catch (const std::runtime_error&) {
            throw;
        } catch (...) {
            throw error("Numeric literal out of range: " + cleaned);
        }
    }

    TomlValue* navigate_table(TomlValue& root, const std::vector<std::string>& keys) {
        TomlValue* cur = &root;
        for (const auto& k : keys) {
            if (!cur->is_table()) throw error("Key path conflicts with non-table: " + k);
            auto& tbl = cur->as_table();
            auto it = tbl.find(k);
            if (it == tbl.end()) {
                it = tbl.emplace(k, TomlValue(TomlValue::Table{})).first;
            }
            cur = &it->second;
            if (cur->is_array()) {
                auto& arr = cur->as_array();
                if (arr.empty() || !arr.back().is_table()) {
                    throw error("Invalid table navigation into array: " + k);
                }
                cur = &arr.back();
            }
        }
        if (!cur->is_table()) throw error("Target is not a table");
        return cur;
    }

    TomlValue* navigate_array_of_tables(TomlValue& root, const std::vector<std::string>& keys) {
        TomlValue* cur = &root;
        for (size_t i = 0; i + 1 < keys.size(); ++i) {
            const auto& k = keys[i];
            if (!cur->is_table()) throw error("Key path conflicts with non-table: " + k);
            auto& tbl = cur->as_table();
            auto it = tbl.find(k);
            if (it == tbl.end()) {
                it = tbl.emplace(k, TomlValue(TomlValue::Table{})).first;
            }
            cur = &it->second;
            if (cur->is_array()) {
                auto& arr = cur->as_array();
                if (arr.empty() || !arr.back().is_table()) {
                    throw error("Invalid array-of-tables navigation: " + k);
                }
                cur = &arr.back();
            }
        }
        const auto& last = keys.back();
        if (!cur->is_table()) throw error("Parent of array-of-tables is not a table");
        auto& tbl = cur->as_table();
        auto it = tbl.find(last);
        if (it == tbl.end()) {
            it = tbl.emplace(last, TomlValue(TomlValue::Array{})).first;
        }
        if (!it->second.is_array()) throw error("Expected array for [[" + last + "]]");
        auto& arr = it->second.as_array();
        arr.emplace_back(TomlValue::Table{});
        return &arr.back();
    }

    void assign_key_path(TomlValue& table, const std::vector<std::string>& keys, TomlValue val) {
        TomlValue* cur = &table;
        for (size_t i = 0; i + 1 < keys.size(); ++i) {
            if (!cur->is_table()) throw error("Cannot index non-table key: " + keys[i]);
            auto& tbl = cur->as_table();
            auto it = tbl.find(keys[i]);
            if (it == tbl.end()) {
                it = tbl.emplace(keys[i], TomlValue(TomlValue::Table{})).first;
            }
            cur = &it->second;
        }
        if (!cur->is_table()) throw error("Target parent is not a table");
        auto& tbl = cur->as_table();
        if (tbl.count(keys.back())) {
            throw error("Duplicate key: " + keys.back());
        }
        tbl.emplace(keys.back(), std::move(val));
    }
};

} // namespace

TomlValue TomlValue::parse(std::string_view text) {
    TomlParser p(text);
    return p.parse();
}

} // namespace warden
