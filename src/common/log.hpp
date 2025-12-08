#pragma once

#include <string>

namespace airgate {

class Logger {
 public:
  static void init(const std::string& path, bool enabled = true);
  static void set_enabled(bool enabled);
  static void info(const char* tag, const char* fmt, ...);
  static void warn(const char* tag, const char* fmt, ...);
  static void error(const char* tag, const char* fmt, ...);
};

}  // namespace airgate
