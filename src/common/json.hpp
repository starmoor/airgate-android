#pragma once

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace airgate {

// Exception-free, lightweight JSON value/parser/serializer tailored for
// low-RSS embedded daemons.
class Json {
 public:
  enum class Type : uint8_t { Null, Bool, Int, Double, String, Array, Object };

  using Array = std::vector<Json>;
  using Object = std::map<std::string, Json>;

  Json() : type_(Type::Null) {}
  Json(std::nullptr_t) : type_(Type::Null) {}
  Json(bool b) : type_(Type::Bool), bool_val_(b) {}
  Json(int v) : type_(Type::Int), int_val_(v) {}
  Json(int64_t v) : type_(Type::Int), int_val_(v) {}
  Json(uint64_t v) : type_(Type::Int), int_val_(static_cast<int64_t>(v)) {}
  Json(double d) : type_(Type::Double), double_val_(d) {}
  Json(const char* s) : type_(Type::String), str_val_(s ? s : "") {}
  Json(std::string s) : type_(Type::String), str_val_(std::move(s)) {}
  Json(Array a) : type_(Type::Array), arr_val_(std::move(a)) {}
  Json(Object o) : type_(Type::Object), obj_val_(std::move(o)) {}

  static Json object() { return Json(Object{}); }
  static Json array() { return Json(Array{}); }

  Type type() const { return type_; }
  bool is_null() const { return type_ == Type::Null; }
  bool is_bool() const { return type_ == Type::Bool; }
  bool is_int() const { return type_ == Type::Int; }
  bool is_number() const { return type_ == Type::Int || type_ == Type::Double; }
  bool is_string() const { return type_ == Type::String; }
  bool is_array() const { return type_ == Type::Array; }
  bool is_object() const { return type_ == Type::Object; }

  bool as_bool(bool def = false) const {
    return type_ == Type::Bool ? bool_val_ : def;
  }
  int64_t as_int(int64_t def = 0) const {
    if (type_ == Type::Int) return int_val_;
    if (type_ == Type::Double) return static_cast<int64_t>(double_val_);
    return def;
  }
  double as_double(double def = 0.0) const {
    if (type_ == Type::Double) return double_val_;
    if (type_ == Type::Int) return static_cast<double>(int_val_);
    return def;
  }
  const std::string& as_string() const {
    static const std::string kEmpty;
    return type_ == Type::String ? str_val_ : kEmpty;
  }
  std::string as_string(const std::string& def) const {
    return type_ == Type::String ? str_val_ : def;
  }
  const Array& as_array() const {
    static const Array kEmpty;
    return type_ == Type::Array ? arr_val_ : kEmpty;
  }
  Array& as_array_mut() {
    if (type_ != Type::Array) {
      type_ = Type::Array;
      arr_val_.clear();
    }
    return arr_val_;
  }
  const Object& as_object() const {
    static const Object kEmpty;
    return type_ == Type::Object ? obj_val_ : kEmpty;
  }
  Object& as_object_mut() {
    if (type_ != Type::Object) {
      type_ = Type::Object;
      obj_val_.clear();
    }
    return obj_val_;
  }

  bool has(const std::string& key) const {
    return type_ == Type::Object && obj_val_.find(key) != obj_val_.end();
  }

  const Json& get(const std::string& key) const {
    static const Json kNull;
    if (type_ != Type::Object) return kNull;
    auto it = obj_val_.find(key);
    return it != obj_val_.end() ? it->second : kNull;
  }

  Json& operator[](const std::string& key) {
    if (type_ != Type::Object) {
      type_ = Type::Object;
      obj_val_.clear();
    }
    return obj_val_[key];
  }

  void push_back(Json v) {
    as_array_mut().push_back(std::move(v));
  }

  std::string dump(int indent = -1) const {
    std::string out;
    out.reserve(256);
    dump_impl(out, indent, 0);
    return out;
  }

  static bool parse(const std::string& input, Json& out, std::string* err = nullptr) {
    Parser p(input.data(), input.size());
    p.skip_ws();
    if (!p.parse_value(out, 0)) {
      if (err) *err = p.error;
      return false;
    }
    p.skip_ws();
    if (p.pos != p.len) {
      if (err) *err = "trailing characters after JSON value";
      return false;
    }
    return true;
  }

 private:
  static void escape_string(std::string& out, const std::string& s) {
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
      }
    }
    out.push_back('"');
  }

  void dump_impl(std::string& out, int indent, int depth) const {
    char num_buf[64];
    switch (type_) {
      case Type::Null:
        out.append("null");
        break;
      case Type::Bool:
        out.append(bool_val_ ? "true" : "false");
        break;
      case Type::Int:
        std::snprintf(num_buf, sizeof(num_buf), "%lld", static_cast<long long>(int_val_));
        out.append(num_buf);
        break;
      case Type::Double:
        if (!std::isfinite(double_val_)) {
          out.append("null");
        } else {
          std::snprintf(num_buf, sizeof(num_buf), "%.6g", double_val_);
          out.append(num_buf);
        }
        break;
      case Type::String:
        escape_string(out, str_val_);
        break;
      case Type::Array: {
        out.push_back('[');
        if (!arr_val_.empty()) {
          for (size_t i = 0; i < arr_val_.size(); ++i) {
            if (i > 0) out.push_back(',');
            if (indent >= 0) {
              out.push_back('\n');
              out.append(static_cast<size_t>((depth + 1) * indent), ' ');
            }
            arr_val_[i].dump_impl(out, indent, depth + 1);
          }
          if (indent >= 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(depth * indent), ' ');
          }
        }
        out.push_back(']');
        break;
      }
      case Type::Object: {
        out.push_back('{');
        if (!obj_val_.empty()) {
          size_t idx = 0;
          for (const auto& kv : obj_val_) {
            if (idx++ > 0) out.push_back(',');
            if (indent >= 0) {
              out.push_back('\n');
              out.append(static_cast<size_t>((depth + 1) * indent), ' ');
            }
            escape_string(out, kv.first);
            out.push_back(':');
            if (indent >= 0) out.push_back(' ');
            kv.second.dump_impl(out, indent, depth + 1);
          }
          if (indent >= 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(depth * indent), ' ');
          }
        }
        out.push_back('}');
        break;
      }
    }
  }

  struct Parser {
    const char* data;
    size_t len;
    size_t pos = 0;
    std::string error;

    Parser(const char* d, size_t l) : data(d), len(l) {}

    void skip_ws() {
      while (pos < len) {
        char c = data[pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
          ++pos;
        } else {
          break;
        }
      }
    }

    bool parse_value(Json& out, int depth) {
      if (depth > 64) {
        error = "max nesting depth exceeded";
        return false;
      }
      skip_ws();
      if (pos >= len) {
        error = "unexpected end of input";
        return false;
      }
      char c = data[pos];
      if (c == '{') return parse_object(out, depth + 1);
      if (c == '[') return parse_array(out, depth + 1);
      if (c == '"') {
        std::string s;
        if (!parse_string(s)) return false;
        out = Json(std::move(s));
        return true;
      }
      if (c == 't' && pos + 4 <= len && std::memcmp(data + pos, "true", 4) == 0) {
        pos += 4;
        out = Json(true);
        return true;
      }
      if (c == 'f' && pos + 5 <= len && std::memcmp(data + pos, "false", 5) == 0) {
        pos += 5;
        out = Json(false);
        return true;
      }
      if (c == 'n' && pos + 4 <= len && std::memcmp(data + pos, "null", 4) == 0) {
        pos += 4;
        out = Json(nullptr);
        return true;
      }
      if (c == '-' || (c >= '0' && c <= '9')) {
        return parse_number(out);
      }
      error = "unexpected token";
      return false;
    }

    bool parse_hex4(uint32_t& code) {
      if (pos + 4 > len) return false;
      code = 0;
      for (int i = 0; i < 4; ++i) {
        char ch = data[pos++];
        code <<= 4;
        if (ch >= '0' && ch <= '9') code |= static_cast<uint32_t>(ch - '0');
        else if (ch >= 'a' && ch <= 'f') code |= static_cast<uint32_t>(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') code |= static_cast<uint32_t>(ch - 'A' + 10);
        else return false;
      }
      return true;
    }

    static void append_utf8(std::string& s, uint32_t cp) {
      if (cp <= 0x7F) {
        s.push_back(static_cast<char>(cp));
      } else if (cp <= 0x7FF) {
        s.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      } else if (cp <= 0xFFFF) {
        s.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      } else {
        s.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        s.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      }
    }

    bool parse_string(std::string& out) {
      if (pos >= len || data[pos] != '"') {
        error = "expected '\"'";
        return false;
      }
      ++pos;
      out.clear();
      while (pos < len) {
        char c = data[pos++];
        if (c == '"') return true;
        if (c == '\\') {
          if (pos >= len) {
            error = "unterminated escape";
            return false;
          }
          char esc = data[pos++];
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
              uint32_t cp = 0;
              if (!parse_hex4(cp)) {
                error = "invalid unicode escape";
                return false;
              }
              append_utf8(out, cp);
              break;
            }
            default:
              error = "invalid escape character";
              return false;
          }
        } else {
          out.push_back(c);
        }
      }
      error = "unterminated string";
      return false;
    }

    bool parse_number(Json& out) {
      size_t start = pos;
      bool is_float = false;
      if (data[pos] == '-') ++pos;
      if (pos >= len || !(data[pos] >= '0' && data[pos] <= '9')) {
        error = "invalid number";
        return false;
      }
      while (pos < len && data[pos] >= '0' && data[pos] <= '9') ++pos;
      if (pos < len && data[pos] == '.') {
        is_float = true;
        ++pos;
        if (pos >= len || !(data[pos] >= '0' && data[pos] <= '9')) {
          error = "invalid fraction";
          return false;
        }
        while (pos < len && data[pos] >= '0' && data[pos] <= '9') ++pos;
      }
      if (pos < len && (data[pos] == 'e' || data[pos] == 'E')) {
        is_float = true;
        ++pos;
        if (pos < len && (data[pos] == '+' || data[pos] == '-')) ++pos;
        if (pos >= len || !(data[pos] >= '0' && data[pos] <= '9')) {
          error = "invalid exponent";
          return false;
        }
        while (pos < len && data[pos] >= '0' && data[pos] <= '9') ++pos;
      }
      std::string token(data + start, pos - start);
      if (is_float) {
        char* endp = nullptr;
        double d = std::strtod(token.c_str(), &endp);
        out = Json(d);
      } else {
        char* endp = nullptr;
        long long v = std::strtoll(token.c_str(), &endp, 10);
        out = Json(static_cast<int64_t>(v));
      }
      return true;
    }

    bool parse_array(Json& out, int depth) {
      ++pos;  // '['
      Array arr;
      skip_ws();
      if (pos < len && data[pos] == ']') {
        ++pos;
        out = Json(std::move(arr));
        return true;
      }
      while (true) {
        Json elem;
        if (!parse_value(elem, depth)) return false;
        arr.push_back(std::move(elem));
        skip_ws();
        if (pos < len && data[pos] == ',') {
          ++pos;
          continue;
        }
        if (pos < len && data[pos] == ']') {
          ++pos;
          out = Json(std::move(arr));
          return true;
        }
        error = "expected ',' or ']' in array";
        return false;
      }
    }

    bool parse_object(Json& out, int depth) {
      ++pos;  // '{'
      Object obj;
      skip_ws();
      if (pos < len && data[pos] == '}') {
        ++pos;
        out = Json(std::move(obj));
        return true;
      }
      while (true) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) return false;
        skip_ws();
        if (pos >= len || data[pos] != ':') {
          error = "expected ':' in object";
          return false;
        }
        ++pos;
        Json val;
        if (!parse_value(val, depth)) return false;
        obj[std::move(key)] = std::move(val);
        skip_ws();
        if (pos < len && data[pos] == ',') {
          ++pos;
          continue;
        }
        if (pos < len && data[pos] == '}') {
          ++pos;
          out = Json(std::move(obj));
          return true;
        }
        error = "expected ',' or '}' in object";
        return false;
      }
    }
  };

  Type type_ = Type::Null;
  bool bool_val_ = false;
  int64_t int_val_ = 0;
  double double_val_ = 0.0;
  std::string str_val_;
  Array arr_val_;
  Object obj_val_;
};

}  // namespace airgate
