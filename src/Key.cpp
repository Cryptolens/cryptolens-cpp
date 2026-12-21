#include "Key.hpp"

#ifdef _WIN32
#include "RequestHandler_WinHTTP.hpp"
#else
#include "RequestHandler_curl.hpp"
#endif

namespace cryptolens_io {
namespace latest {

namespace {
#ifdef _WIN32
using PlatformTransport = RequestHandler_WinHTTP;
#else
class PlatformTransport : public RequestHandler_curl {
public:
  explicit PlatformTransport(basic_Error& error) : RequestHandler_curl(error)
  {
    set_timeout(error, 30000L);
  }
};
#endif
} // namespace

optional<LicenseKey> Key::Activate(
    basic_Error& error, std::string const& token, std::string const& public_key,
    int product_id, std::string const& license_key, std::string const& machine_code)
{
  if (error) { return nullopt; }

  return Activate(error, token, hosted_options(public_key), product_id, license_key, machine_code);
}

optional<LicenseKey> Key::Activate(
    basic_Error& error, std::string const& token, LicenseOptions const& options,
    int product_id, std::string const& license_key, std::string const& machine_code)
{
  if (error) { return nullopt; }

  PlatformTransport transport(error);
  return Activate(error, transport, token, options, product_id, license_key, machine_code);
}

optional<LicenseKey> Key::GetKey(
    basic_Error& error, std::string const& token, std::string const& public_key,
    int product_id, std::string const& license_key)
{
  if (error) { return nullopt; }

  return GetKey(error, token, hosted_options(public_key), product_id, license_key);
}

optional<LicenseKey> Key::GetKey(
    basic_Error& error, std::string const& token, LicenseOptions const& options,
    int product_id, std::string const& license_key)
{
  if (error) { return nullopt; }

  PlatformTransport transport(error);
  return GetKey(error, transport, token, options, product_id, license_key);
}

optional<LicenseKey> Key::ActivateFloating(
    basic_Error& error, std::string const& token, std::string const& public_key,
    int product_id, std::string const& license_key, std::string const& machine_code,
    int floating_time_interval)
{
  if (error) { return nullopt; }

  return ActivateFloating(error, token, hosted_options(public_key), product_id,
                          license_key, machine_code, floating_time_interval);
}

optional<LicenseKey> Key::ActivateFloating(
    basic_Error& error, std::string const& token, LicenseOptions const& options,
    int product_id, std::string const& license_key, std::string const& machine_code,
    int floating_time_interval)
{
  if (error) { return nullopt; }

  PlatformTransport transport(error);
  return ActivateFloating(error, transport, token, options, product_id,
                          license_key, machine_code, floating_time_interval);
}

} // namespace latest
} // namespace cryptolens_io
