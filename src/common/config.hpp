#pragma once

#include "common/json.hpp"

#include <string>

namespace airgate {

class ConfigStore {
 public:
  static Json default_config();
  static Json merge(const Json& base, const Json& patch);

  explicit ConfigStore(std::string path);

  bool load();
  bool save(std::string* err = nullptr) const;
  bool reset(std::string* err = nullptr);

  const Json& data() const { return data_; }
  Json& data_mut() { return data_; }

  bool apply_patch(const Json& patch, std::string* err = nullptr);

  const std::string& path() const { return path_; }

 private:
  std::string path_;
  Json data_;
};

}  // namespace airgate
