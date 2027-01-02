#include "pl/json.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <regex>
#include <set>
#include <sstream>

namespace pl {
namespace {

bool needs_no_escape(char c) noexcept { return static_cast<unsigned char>(c) >= 0x20u && c != '"' && c != '\\'; }

/* The beginning of the text that can be taken over as it is. In one piece, so that a long string is not copied as it grows. */
std::string_view plain_part(std::string_view s) noexcept {
    return s.substr(0, static_cast<size_t>(std::ranges::find_if_not(s, needs_no_escape) - s.begin()));
}

void escape_json_string(std::string_view s, std::string& out) {
    out.push_back('"');
    while (true) {
        const std::string_view plain = plain_part(s);
        out += plain;
        s.remove_prefix(plain.size());
        if (s.empty()) break;
        const auto c = static_cast<unsigned char>(s.front());
        s.remove_prefix(1);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                out += buf;
                break;
            }
        }
    }
    out.push_back('"');
}

/* About as long as the text becomes if nothing in it needs an escape, and not shorter. */
size_t expected_size(const JsonValue& v, size_t indent, size_t level) {
    constexpr size_t kLongestNumber = 32;
    if (v.is_string()) return v.as_string().size() + 2;
    const size_t each = 5 + (level + 1) * indent;
    size_t size = kLongestNumber + level * indent;
    for (const auto& item : v.as_array()) size += each + expected_size(item, indent, level + 1);
    for (const auto& [key, item] : v.as_object()) size += each + key.size() + expected_size(item, indent, level + 1);
    return size;
}

void dump_impl(const JsonValue& v, int indent, int level, std::string& out) {
    auto add_indent = [&](int lv) {
        if (indent >= 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(lv * indent), ' ');
        }
    };

    if (v.is_null()) {
        out += "null";
    } else if (v.is_bool()) {
        out += v.as_bool() ? "true" : "false";
    } else if (v.is_int()) {
        out += std::to_string(v.as_int());
    } else if (v.is_double()) {
        double d = v.as_double();
        if (!std::isfinite(d)) {
            out += "null";
        } else {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.17g", d);
            out += buf;
        }
    } else if (v.is_string()) {
        escape_json_string(v.as_string(), out);
    } else if (v.is_array()) {
        const auto& arr = v.as_array();
        out.push_back('[');
        for (size_t i = 0; i < arr.size(); ++i) {
            if (i > 0) out.push_back(',');
            if (indent >= 0) add_indent(level + 1);
            dump_impl(arr[i], indent, level + 1, out);
        }
        if (!arr.empty() && indent >= 0) add_indent(level);
        out.push_back(']');
    } else if (v.is_object()) {
        const auto& obj = v.as_object();
        out.push_back('{');
        size_t i = 0;
        for (const auto& [k, val] : obj) {
            if (i++ > 0) out.push_back(',');
            if (indent >= 0) add_indent(level + 1);
            escape_json_string(k, out);
            out.push_back(':');
            if (indent >= 0) out.push_back(' ');
            dump_impl(val, indent, level + 1, out);
        }
        if (!obj.empty() && indent >= 0) add_indent(level);
        out.push_back('}');
    }
}

class JsonParser {
public:
    JsonParser(std::string_view input, JsonLimits limits)
        : in_(input), limits_(limits) {}

    Result<JsonValue> parse() {
        if (in_.size() > limits_.max_bytes) {
            return std::unexpected(Error::make(ErrorCode::ResourceLimit, "JSON input exceeds max_bytes limit", "json", "parse"));
        }
        skip_ws();
        auto val = parse_value(0);
        if (!val) return val;
        skip_ws();
        if (pos_ != in_.size()) {
            return fail("Unexpected trailing characters after JSON value");
        }
        return val;
    }

private:
    std::string_view in_;
    JsonLimits limits_;
    size_t pos_{0};
    size_t nodes_{0};

    std::unexpected<Error> fail(std::string msg) const {
        return std::unexpected(Error::make(ErrorCode::Protocol,
            "JSON parse error at byte " + std::to_string(pos_) + ": " + msg, "json", "parse"));
    }

    void skip_ws() noexcept {
        while (pos_ < in_.size()) {
            char c = in_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    Result<JsonValue> parse_value(size_t depth) {
        if (depth > limits_.max_depth) {
            return std::unexpected(Error::make(ErrorCode::ResourceLimit, "JSON nesting exceeds max_depth", "json", "parse"));
        }
        if (++nodes_ > limits_.max_nodes) {
            return std::unexpected(Error::make(ErrorCode::ResourceLimit, "JSON node count exceeds max_nodes", "json", "parse"));
        }
        skip_ws();
        if (pos_ >= in_.size()) return fail("Unexpected end of input");
        char c = in_[pos_];
        if (c == '{') return parse_object(depth + 1);
        if (c == '[') return parse_array(depth + 1);
        if (c == '"') {
            auto s = parse_string();
            if (!s) return std::unexpected(s.error());
            return JsonValue(std::move(*s));
        }
        if (c == 't') return parse_literal("true", JsonValue(true));
        if (c == 'f') return parse_literal("false", JsonValue(false));
        if (c == 'n') return parse_literal("null", JsonValue(nullptr));
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        return fail("Unexpected token");
    }

    Result<JsonValue> parse_literal(std::string_view lit, JsonValue val) {
        if (in_.substr(pos_, lit.size()) == lit) {
            pos_ += lit.size();
            return val;
        }
        return fail("Invalid literal");
    }

    static bool decode_hex4(std::string_view s, uint32_t& out) noexcept {
        if (s.size() < 4) return false;
        uint32_t v = 0;
        for (size_t i = 0; i < 4; ++i) {
            char c = s[i];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(10 + c - 'A');
            else return false;
        }
        out = v;
        return true;
    }

    static void append_utf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    Result<std::string> parse_string() {
        if (pos_ >= in_.size() || in_[pos_] != '"') return fail("Expected '\"'");
        ++pos_;
        std::string out;
        while (true) {
            const std::string_view plain = plain_part(in_.substr(pos_));
            out += plain;
            pos_ += plain.size();
            if (pos_ >= in_.size()) break;
            unsigned char c = static_cast<unsigned char>(in_[pos_++]);
            if (c == '"') return out;
            if (c < 0x20u) return fail("Unescaped control character in string");
            if (c == '\\') {
                if (pos_ >= in_.size()) return fail("Unterminated escape sequence");
                char e = in_[pos_++];
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > in_.size()) return fail("Truncated \\u escape");
                        uint32_t cp = 0;
                        if (!decode_hex4(in_.substr(pos_, 4), cp)) return fail("Invalid hex in \\u escape");
                        pos_ += 4;
                        if (cp >= 0xD800u && cp <= 0xDBFFu) {
                            if (pos_ + 6 > in_.size() || in_[pos_] != '\\' || in_[pos_ + 1] != 'u') {
                                return fail("Missing low surrogate");
                            }
                            uint32_t low = 0;
                            if (!decode_hex4(in_.substr(pos_ + 2, 4), low) || low < 0xDC00u || low > 0xDFFFu) {
                                return fail("Invalid low surrogate");
                            }
                            pos_ += 6;
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                            return fail("Unpaired low surrogate");
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        return fail("Invalid escape character");
                }
            }
        }
        return fail("Unterminated string");
    }

    Result<JsonValue> parse_number() {
        size_t start = pos_;
        bool is_float = false;
        if (in_[pos_] == '-') ++pos_;
        if (pos_ >= in_.size()) return fail("Invalid number");
        if (in_[pos_] == '0') {
            ++pos_;
        } else if (in_[pos_] >= '1' && in_[pos_] <= '9') {
            while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
        } else {
            return fail("Invalid number digit");
        }
        if (pos_ < in_.size() && in_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return fail("Invalid fraction");
            while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
        }
        if (pos_ < in_.size() && (in_[pos_] == 'e' || in_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < in_.size() && (in_[pos_] == '+' || in_[pos_] == '-')) ++pos_;
            if (pos_ >= in_.size() || in_[pos_] < '0' || in_[pos_] > '9') return fail("Invalid exponent");
            while (pos_ < in_.size() && in_[pos_] >= '0' && in_[pos_] <= '9') ++pos_;
        }
        std::string num_str(in_.substr(start, pos_ - start));
        if (!is_float) {
            char* endp = nullptr;
            errno = 0;
            long long v = std::strtoll(num_str.c_str(), &endp, 10);
            if (errno == 0 && endp && *endp == '\0') {
                return JsonValue(static_cast<int64_t>(v));
            }
        }
        char* endp = nullptr;
        errno = 0;
        double d = std::strtod(num_str.c_str(), &endp);
        if (errno != 0 || !endp || *endp != '\0' || !std::isfinite(d)) {
            return fail("Number out of range");
        }
        return JsonValue(d);
    }

    Result<JsonValue> parse_array(size_t depth) {
        ++pos_; /* '[' */
        JsonValue::Array arr;
        skip_ws();
        if (pos_ < in_.size() && in_[pos_] == ']') {
            ++pos_;
            return JsonValue(std::move(arr));
        }
        while (pos_ < in_.size()) {
            auto elem = parse_value(depth);
            if (!elem) return elem;
            arr.push_back(std::move(*elem));
            skip_ws();
            if (pos_ >= in_.size()) return fail("Unterminated array");
            if (in_[pos_] == ']') {
                ++pos_;
                return JsonValue(std::move(arr));
            }
            if (in_[pos_] != ',') return fail("Expected ',' or ']' in array");
            ++pos_;
        }
        return fail("Unterminated array");
    }

    Result<JsonValue> parse_object(size_t depth) {
        ++pos_; /* '{' */
        JsonValue::Object obj;
        skip_ws();
        if (pos_ < in_.size() && in_[pos_] == '}') {
            ++pos_;
            return JsonValue(std::move(obj));
        }
        while (pos_ < in_.size()) {
            skip_ws();
            auto key = parse_string();
            if (!key) return std::unexpected(key.error());
            skip_ws();
            if (pos_ >= in_.size() || in_[pos_] != ':') return fail("Expected ':' after object key");
            ++pos_;
            auto val = parse_value(depth);
            if (!val) return val;
            obj[std::move(*key)] = std::move(*val);
            skip_ws();
            if (pos_ >= in_.size()) return fail("Unterminated object");
            if (in_[pos_] == '}') {
                ++pos_;
                return JsonValue(std::move(obj));
            }
            if (in_[pos_] != ',') return fail("Expected ',' or '}' in object");
            ++pos_;
        }
        return fail("Unterminated object");
    }
};

const JsonValue* resolve_ref(const JsonValue& root, std::string_view ref) {
    if (!ref.starts_with("#/")) return nullptr;
    const JsonValue* cur = &root;
    size_t pos = 2;
    while (pos <= ref.size()) {
        size_t slash = ref.find('/', pos);
        std::string_view part = (slash == std::string_view::npos) ? ref.substr(pos) : ref.substr(pos, slash - pos);
        if (!cur->is_object()) return nullptr;
        cur = cur->find(part);
        if (!cur) return nullptr;
        if (slash == std::string_view::npos) break;
        pos = slash + 1;
    }
    return cur;
}

bool matches_single_type(std::string_view t, const JsonValue& v) {
    if (t == "null")    return v.is_null();
    if (t == "boolean") return v.is_bool();
    if (t == "integer") {
        if (v.is_int()) return true;
        if (v.is_double()) {
            double d = v.as_double();
            return std::isfinite(d) && std::floor(d) == d;
        }
        return false;
    }
    if (t == "number")  return v.is_number();
    if (t == "string")  return v.is_string();
    if (t == "array")   return v.is_array();
    if (t == "object")  return v.is_object();
    return false;
}

void validate_node(const JsonValue& root_schema,
                   const JsonValue& schema,
                   const JsonValue& instance,
                   const std::string& ptr,
                   size_t depth,
                   size_t max_depth,
                   SchemaValidationResult& out) {
    if (out.errors.size() >= 64) return;
    if (depth > max_depth) {
        out.valid = false;
        out.errors.push_back({ptr, "Schema validation depth exceeded limit"});
        return;
    }
    if (schema.is_bool()) {
        if (!schema.as_bool()) {
            out.valid = false;
            out.errors.push_back({ptr, "Value disallowed by false schema"});
        }
        return;
    }
    if (!schema.is_object()) return;

    if (const auto* ref = schema.find("$ref"); ref && ref->is_string()) {
        const JsonValue* target = resolve_ref(root_schema, ref->as_string());
        if (!target) {
            out.valid = false;
            out.errors.push_back({ptr, "Unresolvable $ref: " + ref->as_string()});
            return;
        }
        validate_node(root_schema, *target, instance, ptr, depth + 1, max_depth, out);
    }

    if (const auto* type_v = schema.find("type")) {
        bool ok = false;
        if (type_v->is_string()) {
            ok = matches_single_type(type_v->as_string(), instance);
        } else if (type_v->is_array()) {
            for (const auto& t : type_v->as_array()) {
                if (t.is_string() && matches_single_type(t.as_string(), instance)) {
                    ok = true;
                    break;
                }
            }
        }
        if (!ok) {
            out.valid = false;
            out.errors.push_back({ptr, "Type mismatch against schema"});
            return;
        }
    }

    if (const auto* c_val = schema.find("const")) {
        if (!(*c_val == instance)) {
            out.valid = false;
            out.errors.push_back({ptr, "Value does not match const"});
        }
    }

    if (const auto* en = schema.find("enum"); en && en->is_array()) {
        bool matched = false;
        for (const auto& candidate : en->as_array()) {
            if (candidate == instance) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            out.valid = false;
            out.errors.push_back({ptr, "Value not in enum set"});
        }
    }

    if (instance.is_number()) {
        double d = instance.as_double();
        if (const auto* mn = schema.find("minimum"); mn && mn->is_number() && d < mn->as_double()) {
            out.valid = false;
            out.errors.push_back({ptr, "Number below minimum"});
        }
        if (const auto* mx = schema.find("maximum"); mx && mx->is_number() && d > mx->as_double()) {
            out.valid = false;
            out.errors.push_back({ptr, "Number above maximum"});
        }
    }

    if (instance.is_string()) {
        const auto& s = instance.as_string();
        if (const auto* mnl = schema.find("minLength"); mnl && mnl->is_number() &&
            static_cast<double>(s.size()) < mnl->as_double()) {
            out.valid = false;
            out.errors.push_back({ptr, "String shorter than minLength"});
        }
        if (const auto* mxl = schema.find("maxLength"); mxl && mxl->is_number() &&
            static_cast<double>(s.size()) > mxl->as_double()) {
            out.valid = false;
            out.errors.push_back({ptr, "String longer than maxLength"});
        }
        if (const auto* pat = schema.find("pattern"); pat && pat->is_string() && pat->as_string().size() <= 256) {
            try {
                std::regex re(pat->as_string(), std::regex::ECMAScript);
                if (!std::regex_search(s, re)) {
                    out.valid = false;
                    out.errors.push_back({ptr, "String does not match pattern"});
                }
            } catch (...) {
                out.valid = false;
                out.errors.push_back({ptr, "Invalid regex pattern in schema"});
            }
        }
    }

    if (instance.is_array()) {
        const auto& arr = instance.as_array();
        if (const auto* mni = schema.find("minItems"); mni && mni->is_number() &&
            static_cast<double>(arr.size()) < mni->as_double()) {
            out.valid = false;
            out.errors.push_back({ptr, "Array has fewer than minItems"});
        }
        if (const auto* mxi = schema.find("maxItems"); mxi && mxi->is_number() &&
            static_cast<double>(arr.size()) > mxi->as_double()) {
            out.valid = false;
            out.errors.push_back({ptr, "Array exceeds maxItems"});
        }
        if (const auto* items = schema.find("items")) {
            for (size_t i = 0; i < arr.size(); ++i) {
                validate_node(root_schema, *items, arr[i], ptr + "/" + std::to_string(i), depth + 1, max_depth, out);
            }
        }
    }

    if (instance.is_object()) {
        const auto& obj = instance.as_object();
        if (const auto* req = schema.find("required"); req && req->is_array()) {
            for (const auto& r : req->as_array()) {
                if (r.is_string() && !instance.contains(r.as_string())) {
                    out.valid = false;
                    out.errors.push_back({ptr + "/" + r.as_string(), "Missing required property"});
                }
            }
        }
        const JsonValue* props = schema.find("properties");
        const JsonValue* addl  = schema.find("additionalProperties");
        for (const auto& [k, v] : obj) {
            if (props && props->is_object()) {
                if (const auto* prop_schema = props->find(k)) {
                    validate_node(root_schema, *prop_schema, v, ptr + "/" + k, depth + 1, max_depth, out);
                    continue;
                }
            }
            if (addl) {
                validate_node(root_schema, *addl, v, ptr + "/" + k, depth + 1, max_depth, out);
            }
        }
    }

    if (const auto* all_of = schema.find("allOf"); all_of && all_of->is_array()) {
        for (const auto& sub : all_of->as_array()) {
            validate_node(root_schema, sub, instance, ptr, depth + 1, max_depth, out);
        }
    }
    if (const auto* any_of = schema.find("anyOf"); any_of && any_of->is_array()) {
        bool any_ok = false;
        for (const auto& sub : any_of->as_array()) {
            SchemaValidationResult tmp;
            validate_node(root_schema, sub, instance, ptr, depth + 1, max_depth, tmp);
            if (tmp.valid) { any_ok = true; break; }
        }
        if (!any_ok) {
            out.valid = false;
            out.errors.push_back({ptr, "Value did not satisfy anyOf"});
        }
    }
    if (const auto* one_of = schema.find("oneOf"); one_of && one_of->is_array()) {
        int matches = 0;
        for (const auto& sub : one_of->as_array()) {
            SchemaValidationResult tmp;
            validate_node(root_schema, sub, instance, ptr, depth + 1, max_depth, tmp);
            if (tmp.valid) ++matches;
        }
        if (matches != 1) {
            out.valid = false;
            out.errors.push_back({ptr, "Value must satisfy exactly one branch of oneOf"});
        }
    }
}

} // namespace

JsonValue::ObjectBox::ObjectBox() : ptr(std::make_unique<Object>()) {}
JsonValue::ObjectBox::ObjectBox(Object o) : ptr(std::make_unique<Object>(std::move(o))) {}
JsonValue::ObjectBox::ObjectBox(const ObjectBox& other)
    : ptr(std::make_unique<Object>(other.ptr ? *other.ptr : Object{})) {}
JsonValue::ObjectBox& JsonValue::ObjectBox::operator=(const ObjectBox& other) {
    if (this != &other) {
        ptr = std::make_unique<Object>(other.ptr ? *other.ptr : Object{});
    }
    return *this;
}
JsonValue::ObjectBox::ObjectBox(ObjectBox&&) noexcept = default;
JsonValue::ObjectBox& JsonValue::ObjectBox::operator=(ObjectBox&&) noexcept = default;
JsonValue::ObjectBox::~ObjectBox() = default;
bool JsonValue::ObjectBox::operator==(const ObjectBox& other) const {
    if (ptr && other.ptr) return *ptr == *other.ptr;
    const Object empty;
    return (ptr ? *ptr : empty) == (other.ptr ? *other.ptr : empty);
}

JsonValue::JsonValue(Object o) : data_(ObjectBox(std::move(o))) {}

JsonValue JsonValue::object() {
    return JsonValue(Object{});
}

const JsonValue::Object& JsonValue::as_object() const {
    static const Object kEmpty;
    if (!is_object()) return kEmpty;
    const auto& box = std::get<ObjectBox>(data_);
    return box.ptr ? *box.ptr : kEmpty;
}

JsonValue::Object& JsonValue::as_object_mut() {
    auto& box = std::get<ObjectBox>(data_);
    if (!box.ptr) box.ptr = std::make_unique<Object>();
    return *box.ptr;
}

bool JsonValue::contains(std::string_view key) const {
    if (!is_object()) return false;
    const auto& obj = as_object();
    return obj.find(key) != obj.end();
}

const JsonValue* JsonValue::find(std::string_view key) const {
    if (!is_object()) return nullptr;
    const auto& obj = as_object();
    auto it = obj.find(key);
    return it == obj.end() ? nullptr : &it->second;
}

JsonValue& JsonValue::operator[](std::string key) {
    if (!is_object()) data_ = ObjectBox{};
    return as_object_mut()[std::move(key)];
}

std::string JsonValue::dump(int indent) const {
    std::string out;
    out.reserve(expected_size(*this, static_cast<size_t>(std::max(indent, 0)), 0));
    dump_impl(*this, indent, 0, out);
    return out;
}

Result<JsonValue> parse_json(std::string_view text, const JsonLimits& limits) {
    JsonParser p(text, limits);
    return p.parse();
}

std::string SchemaValidationResult::summary() const {
    if (valid) return "OK";
    std::ostringstream oss;
    for (size_t i = 0; i < errors.size(); ++i) {
        if (i > 0) oss << "; ";
        oss << (errors[i].json_pointer.empty() ? "/" : errors[i].json_pointer) << ": " << errors[i].message;
    }
    return oss.str();
}

SchemaValidationResult validate_json_schema(const JsonValue& schema,
                                            const JsonValue& instance,
                                            size_t max_depth) {
    SchemaValidationResult res;
    validate_node(schema, schema, instance, "", 0, max_depth, res);
    return res;
}

} // namespace pl
