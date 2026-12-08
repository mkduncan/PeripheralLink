#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "pl/error.hpp"

namespace pl {

/*
 * First-party bounded RFC 8259 JSON parser, serializer, and JSON Schema Draft 2020-12
 * validator. Designed for adversarial untrusted input: strict nesting depth cap,
 * strict node & byte caps, zero exception-based control flow, exact JSON Pointer paths.
 */

struct JsonLimits {
    size_t max_depth{64};
    size_t max_bytes{16u * 1024u * 1024u};
    size_t max_nodes{262144};
};

class JsonValue {
public:
    using Null    = std::monostate;
    using Bool    = bool;
    using Int     = int64_t;
    using Double  = double;
    using String  = std::string;
    using Array   = std::vector<JsonValue>;
    using Object  = std::map<std::string, JsonValue, std::less<>>;
    using Storage = std::variant<Null, Bool, Int, Double, String, Array, Object>;

    JsonValue() noexcept : data_(Null{}) {}
    JsonValue(std::nullptr_t) noexcept : data_(Null{}) {}
    JsonValue(bool b) noexcept : data_(b) {}
    JsonValue(int32_t v) noexcept : data_(static_cast<int64_t>(v)) {}
    JsonValue(uint32_t v) noexcept : data_(static_cast<int64_t>(v)) {}
    JsonValue(int64_t v) noexcept : data_(v) {}
    JsonValue(double v) noexcept : data_(v) {}
    JsonValue(const char* s) : data_(String(s ? s : "")) {}
    JsonValue(std::string_view s) : data_(String(s)) {}
    JsonValue(std::string s) : data_(std::move(s)) {}
    JsonValue(Array a) : data_(std::move(a)) {}
    JsonValue(Object o) : data_(std::move(o)) {}

    static JsonValue object() { return JsonValue(Object{}); }
    static JsonValue array() { return JsonValue(Array{}); }

    [[nodiscard]] bool is_null()   const noexcept { return std::holds_alternative<Null>(data_); }
    [[nodiscard]] bool is_bool()   const noexcept { return std::holds_alternative<Bool>(data_); }
    [[nodiscard]] bool is_int()    const noexcept { return std::holds_alternative<Int>(data_); }
    [[nodiscard]] bool is_double() const noexcept { return std::holds_alternative<Double>(data_); }
    [[nodiscard]] bool is_number() const noexcept { return is_int() || is_double(); }
    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<String>(data_); }
    [[nodiscard]] bool is_array()  const noexcept { return std::holds_alternative<Array>(data_); }
    [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<Object>(data_); }

    [[nodiscard]] bool as_bool(bool def = false) const noexcept {
        return is_bool() ? std::get<Bool>(data_) : def;
    }
    [[nodiscard]] int64_t as_int(int64_t def = 0) const noexcept {
        if (is_int()) return std::get<Int>(data_);
        if (is_double()) return static_cast<int64_t>(std::get<Double>(data_));
        return def;
    }
    [[nodiscard]] double as_double(double def = 0.0) const noexcept {
        if (is_double()) return std::get<Double>(data_);
        if (is_int()) return static_cast<double>(std::get<Int>(data_));
        return def;
    }
    [[nodiscard]] const std::string& as_string() const {
        static const std::string kEmpty;
        return is_string() ? std::get<String>(data_) : kEmpty;
    }
    [[nodiscard]] const Array& as_array() const {
        static const Array kEmpty;
        return is_array() ? std::get<Array>(data_) : kEmpty;
    }
    [[nodiscard]] Array& as_array_mut() { return std::get<Array>(data_); }
    [[nodiscard]] const Object& as_object() const {
        static const Object kEmpty;
        return is_object() ? std::get<Object>(data_) : kEmpty;
    }
    [[nodiscard]] Object& as_object_mut() { return std::get<Object>(data_); }

    [[nodiscard]] bool contains(std::string_view key) const {
        if (!is_object()) return false;
        const auto& obj = std::get<Object>(data_);
        return obj.find(key) != obj.end();
    }
    [[nodiscard]] const JsonValue* find(std::string_view key) const {
        if (!is_object()) return nullptr;
        const auto& obj = std::get<Object>(data_);
        auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }
    JsonValue& operator[](std::string key) {
        if (!is_object()) data_ = Object{};
        return std::get<Object>(data_)[std::move(key)];
    }
    void push_back(JsonValue v) {
        if (!is_array()) data_ = Array{};
        std::get<Array>(data_).push_back(std::move(v));
    }

    [[nodiscard]] std::string dump(int indent = -1) const;
    [[nodiscard]] bool operator==(const JsonValue& other) const = default;

private:
    Storage data_;
};

Result<JsonValue> parse_json(std::string_view text, const JsonLimits& limits = {});

struct SchemaError {
    std::string json_pointer;
    std::string message;
};

struct SchemaValidationResult {
    bool valid{true};
    std::vector<SchemaError> errors;

    [[nodiscard]] std::string summary() const;
};

SchemaValidationResult validate_json_schema(const JsonValue& schema,
                                            const JsonValue& instance,
                                            size_t max_depth = 64);

} // namespace pl
