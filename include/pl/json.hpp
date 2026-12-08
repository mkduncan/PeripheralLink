#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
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

private:
    /* Heap-boxed Object avoids instantiating std::map<std::string, IncompleteType>
     * directly inside std::variant (undefined behavior in C++17/20/23 that corrupts
     * libc++ std::__tree parent pointers across moves/reallocations). */
    struct ObjectBox {
        std::unique_ptr<Object> ptr;
        ObjectBox();
        explicit ObjectBox(Object o);
        ObjectBox(const ObjectBox& other);
        ObjectBox& operator=(const ObjectBox& other);
        ObjectBox(ObjectBox&&) noexcept;
        ObjectBox& operator=(ObjectBox&&) noexcept;
        ~ObjectBox();
        [[nodiscard]] bool operator==(const ObjectBox& other) const;
    };

public:
    using Storage = std::variant<Null, Bool, Int, Double, String, Array, ObjectBox>;

    JsonValue() noexcept : data_(Null{}) {}
    JsonValue(const JsonValue&) = default;
    JsonValue& operator=(const JsonValue&) = default;
    JsonValue(JsonValue&&) noexcept = default;
    JsonValue& operator=(JsonValue&&) noexcept = default;
    ~JsonValue() = default;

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
    JsonValue(Object o);

    static JsonValue object();
    static JsonValue array() { return JsonValue(Array{}); }

    [[nodiscard]] bool is_null()   const noexcept { return std::holds_alternative<Null>(data_); }
    [[nodiscard]] bool is_bool()   const noexcept { return std::holds_alternative<Bool>(data_); }
    [[nodiscard]] bool is_int()    const noexcept { return std::holds_alternative<Int>(data_); }
    [[nodiscard]] bool is_double() const noexcept { return std::holds_alternative<Double>(data_); }
    [[nodiscard]] bool is_number() const noexcept { return is_int() || is_double(); }
    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<String>(data_); }
    [[nodiscard]] bool is_array()  const noexcept { return std::holds_alternative<Array>(data_); }
    [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<ObjectBox>(data_); }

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
    [[nodiscard]] const Object& as_object() const;
    [[nodiscard]] Object& as_object_mut();

    [[nodiscard]] bool contains(std::string_view key) const;
    [[nodiscard]] const JsonValue* find(std::string_view key) const;
    JsonValue& operator[](std::string key);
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
