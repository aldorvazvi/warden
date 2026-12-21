#include "util/json.hpp"
#include "util/bytes.hpp"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace warden {

namespace {

class JsonParser {
public:
    explicit JsonParser(std::string_view s) : s_(s) {}

    JsonValue parse() {
        skip_ws();
        JsonValue v = parse_value();
        skip_ws();
        if (pos_ != s_.size()) {
            throw std::runtime_error("Trailing characters in JSON");
        }
        return v;
    }

private:
    static constexpr int kMaxDepth = 128;
    std::string_view s_;
    size_t pos_ = 0;
    int depth_ = 0;

    void skip_ws() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    char peek() const {
        if (pos_ >= s_.size()) throw std::runtime_error("Unexpected end of JSON");
        return s_[pos_];
    }

    char get() {
        char c = peek();
        ++pos_;
        return c;
    }

    JsonValue parse_value() {
        skip_ws();
        char c = peek();
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') return JsonValue(parse_string());
        if (c == 't') return parse_literal("true", JsonValue(true));
        if (c == 'f') return parse_literal("false", JsonValue(false));
        if (c == 'n') return parse_literal("null", JsonValue(nullptr));
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        throw std::runtime_error(std::string("Unexpected character in JSON: ") + c);
    }

    JsonValue parse_literal(std::string_view lit, JsonValue val) {
        if (s_.substr(pos_, lit.size()) != lit) {
            throw std::runtime_error("Invalid JSON literal");
        }
        pos_ += lit.size();
        return val;
    }

    uint32_t parse_hex4() {
        if (pos_ + 4 > s_.size()) throw std::runtime_error("Truncated \\u escape in JSON");
        uint32_t cp = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            cp <<= 4;
            if (c >= '0' && c <= '9') cp |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') cp |= static_cast<uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') cp |= static_cast<uint32_t>(10 + c - 'A');
            else throw std::runtime_error("Invalid hex in \\u escape");
        }
        return cp;
    }

    std::string parse_string() {
        if (get() != '"') throw std::runtime_error("Expected '\"'");
        std::string out;
        while (pos_ < s_.size()) {
            char c = get();
            if (c == '"') return out;
            if (c == '\\') {
                char esc = get();
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = parse_hex4();
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= s_.size() &&
                            s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                            size_t saved = pos_;
                            pos_ += 2;
                            uint32_t lo = parse_hex4();
                            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                            } else {
                                // Not a valid low surrogate; rewind so next \uXXXX is parsed normally
                                pos_ = saved;
                                cp = 0xFFFD;
                            }
                        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
                            cp = 0xFFFD;
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        throw std::runtime_error("Invalid escape in JSON string");
                }
            } else if (static_cast<unsigned char>(c) < 0x20) {
                throw std::runtime_error("Unescaped control char in JSON string");
            } else {
                out.push_back(c);
            }
        }
        throw std::runtime_error("Unterminated JSON string");
    }

    JsonValue parse_number() {
        size_t start = pos_;
        bool is_float = false;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            throw std::runtime_error("Invalid JSON number");
        }
        if (s_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                throw std::runtime_error("Invalid JSON fraction");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                throw std::runtime_error("Invalid JSON exponent");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        std::string token(s_.substr(start, pos_ - start));
        if (!is_float) {
            try {
                size_t idx = 0;
                int64_t val = std::stoll(token, &idx);
                if (idx == token.size()) return JsonValue(val);
            } catch (...) {
            }
        }
        errno = 0;
        char* endptr = nullptr;
        double dval = std::strtod(token.c_str(), &endptr);
        if (endptr != token.c_str() + token.size() || !std::isfinite(dval)) {
            throw std::runtime_error("JSON number out of range: " + token);
        }
        return JsonValue(dval);
    }

    JsonValue parse_array() {
        if (++depth_ > kMaxDepth) {
            throw std::runtime_error("JSON maximum nesting depth exceeded");
        }
        get(); // '['
        JsonValue::Array arr;
        skip_ws();
        if (peek() == ']') {
            ++pos_;
            --depth_;
            return JsonValue(std::move(arr));
        }
        while (true) {
            arr.push_back(parse_value());
            skip_ws();
            char c = get();
            if (c == ']') break;
            if (c != ',') throw std::runtime_error("Expected ',' or ']' in JSON array");
        }
        --depth_;
        return JsonValue(std::move(arr));
    }

    JsonValue parse_object() {
        if (++depth_ > kMaxDepth) {
            throw std::runtime_error("JSON maximum nesting depth exceeded");
        }
        get(); // '{'
        JsonValue::Object obj;
        skip_ws();
        if (peek() == '}') {
            ++pos_;
            --depth_;
            return JsonValue(std::move(obj));
        }
        while (true) {
            skip_ws();
            std::string key = parse_string();
            skip_ws();
            if (get() != ':') throw std::runtime_error("Expected ':' in JSON object");
            obj[std::move(key)] = parse_value();
            skip_ws();
            char c = get();
            if (c == '}') break;
            if (c != ',') throw std::runtime_error("Expected ',' or '}' in JSON object");
        }
        --depth_;
        return JsonValue(std::move(obj));
    }
};

void write_escaped_string(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

void dump_impl(const JsonValue& v, std::string& out, int indent, int level) {
    switch (v.type()) {
        case JsonValue::Type::Null:
            out.append("null");
            break;
        case JsonValue::Type::Bool:
            out.append(v.as_bool() ? "true" : "false");
            break;
        case JsonValue::Type::Int:
            out.append(std::to_string(v.as_int()));
            break;
        case JsonValue::Type::Double: {
            double d = v.as_double();
            if (!std::isfinite(d)) {
                out.append("null");
            } else {
                std::ostringstream oss;
                oss << std::setprecision(15) << d;
                std::string num = oss.str();
                if (num.find('.') == std::string::npos && num.find('e') == std::string::npos &&
                    num.find('E') == std::string::npos) {
                    num.append(".0");
                }
                out.append(num);
            }
            break;
        }
        case JsonValue::Type::String:
            write_escaped_string(out, v.as_string());
            break;
        case JsonValue::Type::Array: {
            const auto& arr = v.as_array();
            if (arr.empty()) {
                out.append("[]");
                break;
            }
            out.push_back('[');
            for (size_t i = 0; i < arr.size(); ++i) {
                if (i > 0) out.push_back(',');
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>((level + 1) * indent), ' ');
                }
                dump_impl(arr[i], out, indent, level + 1);
            }
            if (indent >= 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>(level * indent), ' ');
            }
            out.push_back(']');
            break;
        }
        case JsonValue::Type::Object: {
            const auto& obj = v.as_object();
            if (obj.empty()) {
                out.append("{}");
                break;
            }
            out.push_back('{');
            bool first = true;
            for (const auto& [k, val] : obj) {
                if (!first) out.push_back(',');
                first = false;
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>((level + 1) * indent), ' ');
                }
                write_escaped_string(out, k);
                out.append(indent >= 0 ? ": " : ":");
                dump_impl(val, out, indent, level + 1);
            }
            if (indent >= 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>(level * indent), ' ');
            }
            out.push_back('}');
            break;
        }
    }
}

} // namespace

bool JsonValue::as_bool(bool def) const {
    if (is_bool()) return std::get<bool>(data_);
    return def;
}

int64_t JsonValue::as_int(int64_t def) const {
    if (is_int()) return std::get<int64_t>(data_);
    if (is_double()) {
        double d = std::get<double>(data_);
        // IEEE-754 double bounds for UB-free conversion to int64_t: [-2^63, 2^63)
        if (!std::isfinite(d) || d < -9223372036854775808.0 || d >= 9223372036854775808.0) {
            return def;
        }
        return static_cast<int64_t>(d);
    }
    return def;
}

double JsonValue::as_double(double def) const {
    if (is_double()) return std::get<double>(data_);
    if (is_int()) return static_cast<double>(std::get<int64_t>(data_));
    return def;
}

const std::string& JsonValue::as_string() const {
    return std::get<std::string>(data_);
}

std::string JsonValue::as_string_or(std::string_view def) const {
    if (is_string()) return std::get<std::string>(data_);
    return std::string(def);
}

const JsonValue::Array& JsonValue::as_array() const {
    return std::get<Array>(data_);
}

JsonValue::Array& JsonValue::as_array() {
    return std::get<Array>(data_);
}

const JsonValue::Object& JsonValue::as_object() const {
    return std::get<Object>(data_);
}

JsonValue::Object& JsonValue::as_object() {
    return std::get<Object>(data_);
}

bool JsonValue::contains(const std::string& key) const {
    if (!is_object()) return false;
    return std::get<Object>(data_).count(key) > 0;
}

const JsonValue* JsonValue::get(const std::string& key) const {
    if (!is_object()) return nullptr;
    const auto& obj = std::get<Object>(data_);
    auto it = obj.find(key);
    return it == obj.end() ? nullptr : &it->second;
}

JsonValue& JsonValue::operator[](const std::string& key) {
    if (!is_object()) data_ = Object{};
    return std::get<Object>(data_)[key];
}

JsonValue JsonValue::parse(std::string_view text) {
    JsonParser p(text);
    return p.parse();
}

std::string JsonValue::dump(int indent) const {
    std::string out;
    dump_impl(*this, out, indent, 0);
    return out;
}

} // namespace warden
