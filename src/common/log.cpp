#include "common/log.hpp"

#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <sys/stat.h>

namespace airgate {

namespace {
constexpr size_t kMaxLogBytes = 256 * 1024;
std::string g_log_path;
bool g_log_enabled = false;

void write_line(const char* level, const char* tag, const char* fmt, va_list ap) {
  if (!g_log_enabled || g_log_path.empty()) return;

  struct stat st {};
  if (::stat(g_log_path.c_str(), &st) == 0 && static_cast<size_t>(st.st_size) >= kMaxLogBytes) {
    std::string rotated = g_log_path + ".1";
    ::rename(g_log_path.c_str(), rotated.c_str());
  }

  FILE* f = std::fopen(g_log_path.c_str(), "a");
  if (!f) return;

  std::time_t now = std::time(nullptr);
  struct tm tm_buf {};
  localtime_r(&now, &tm_buf);
  char ts[32];
  std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_buf);

  std::fprintf(f, "%s [%s] [%s] ", ts, level, tag);
  std::vfprintf(f, fmt, ap);
  std::fputc('\n', f);
  std::fclose(f);
}
}  // namespace

void Logger::init(const std::string& path, bool enabled) {
  g_log_path = path;
  g_log_enabled = enabled;
}

void Logger::set_enabled(bool enabled) {
  g_log_enabled = enabled;
}

void Logger::info(const char* tag, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  write_line("INFO", tag, fmt, ap);
  va_end(ap);
}

void Logger::warn(const char* tag, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  write_line("WARN", tag, fmt, ap);
  va_end(ap);
}

void Logger::error(const char* tag, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  write_line("ERR", tag, fmt, ap);
  va_end(ap);
}

}  // namespace airgate
