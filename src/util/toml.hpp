#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace warden {

class TomlValue {
public:
    using Table = std::map<std::string, TomlValue>;
    using Array = std::vector<TomlValue>;

    enum class Type { Bool, Int, Float, String, Array, Table };

    TomlValue() : data_(Table{}) {}
    explicit TomlValue(bool v) : data_(v) {}
    explicit TomlValue(int64_t v) : data_(v) {}
    explicit TomlValue(double v) : data_(v) {}
    explicit TomlValue(std::string v) : data_(std::move(v)) {}
    explicit TomlValue(Array v) : data_(std::move(v)) {}
    explicit TomlValue(Table v) : data_(std::move(v)) {}

    Type type() const { return static_cast<Type>(data_.index()); }
    bool is_bool() const { return type() == Type::Bool; }
    bool is_int() const { return type() == Type::Int; }
    bool is_float() const { return type() == Type::Float; }
    bool is_string() const { return type() == Type::String; }
    bool is_array() const { return type() == Type::Array; }
    bool is_table() const { return type() == Type::Table; }

    bool as_bool() const { return std::get<bool>(data_); }
    int64_t as_int() const { return std::get<int64_t>(data_); }
    double as_float() const {
        if (is_float()) return std::get<double>(data_);
        return static_cast<double>(std::get<int64_t>(data_));
    }
    const std::string& as_string() const { return std::get<std::string>(data_); }
    const Array& as_array() const { return std::get<Array>(data_); }
    Array& as_array() { return std::get<Array>(data_); }
    const Table& as_table() const { return std::get<Table>(data_); }
    Table& as_table() { return std::get<Table>(data_); }

    const TomlValue* get(const std::string& key) const {
        if (!is_table()) return nullptr;
        const auto& t = as_table();
        auto it = t.find(key);
        return it == t.end() ? nullptr : &it->second;
    }

    static TomlValue parse(std::string_view text);

private:
    std::variant<bool, int64_t, double, std::string, Array, Table> data_;
};

} // namespace warden
