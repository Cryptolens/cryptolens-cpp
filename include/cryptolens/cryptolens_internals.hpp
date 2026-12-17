#pragma once

#include <string>

namespace cryptolens_io {

namespace v20190401 {

namespace internal {

inline bool valid_machine_code(std::string const& code)
{
  return code.find_first_not_of(" \t\r\n\f\v") != std::string::npos &&
         code.find('\0') == std::string::npos;
}

// The original RSA API supports an explicitly empty ID for both activation modes.
inline bool valid_legacy_machine_code(std::string const& code)
{
  return code.empty() || valid_machine_code(code);
}

// The transport accepts NUL-terminated strings. Reject input that would be truncated.
inline bool valid_key_arguments(std::string const& token, std::string const& key)
{
  return token.find('\0') == std::string::npos && !key.empty() &&
         key.find('\0') == std::string::npos;
}

int activate_parse_server_error_message(char const* server_response);

} // namespace internal

} // namespace v20190401

} // namespace cryptolens_io
