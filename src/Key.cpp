#include "Key.hpp"

#ifdef _WIN32
#include "RequestHandler_WinHTTP.hpp"
#else
#include "RequestHandler_curl.hpp"
#endif

namespace cryptolens_io {
namespace latest {

optional<LicenseKey> Key::Activate(
    basic_Error& error, std::string const& token, std::string const& public_key,
    int product_id, std::string const& license_key, std::string const& machine_code)
{
  if (error) { return nullopt; }

  LicenseOptions options;
  options.public_key = public_key;
  return Activate(error, token, options, product_id, license_key, machine_code);
}

optional<LicenseKey> Key::Activate(
    basic_Error& error, std::string const& token, LicenseOptions const& options,
    int product_id, std::string const& license_key, std::string const& machine_code)
{
  if (error) { return nullopt; }

#ifdef _WIN32
  RequestHandler_WinHTTP transport(error);
#else
  RequestHandler_curl transport(error);
  transport.set_timeout(error, 30000L);
#endif
  return Activate(error, transport, token, options, product_id, license_key, machine_code);
}

} // namespace latest
} // namespace cryptolens_io
