#pragma once

#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
#include "LicenseServerMlDsa.hpp"

namespace cryptolens_io {
namespace latest {

class Key {
public:
  Key() = delete;

#ifdef CRYPTOLENS_HAS_DEFAULT_TRANSPORT
  // Activate a hosted license using the platform HTTP client.
  static optional<LicenseKey> Activate(
      basic_Error& error, std::string const& token, std::string const& public_key,
      int product_id, std::string const& license_key, std::string const& machine_code);

  // Use the same options for activation and checked offline loading.
  static optional<LicenseKey> Activate(
      basic_Error& error, std::string const& token, LicenseOptions const& options,
      int product_id, std::string const& license_key, std::string const& machine_code);
#endif

  // Applications with their own request handler can reuse the same activation path.
  template<typename RequestHandler>
  static optional<LicenseKey> Activate(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      std::string const& public_key, int product_id, std::string const& license_key,
      std::string const& machine_code)
  {
    if (error) { return nullopt; }

    LicenseOptions options;
    options.public_key = public_key;
    return Activate(error, transport, token, options, product_id, license_key, machine_code);
  }

  template<typename RequestHandler>
  static optional<LicenseKey> Activate(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      LicenseOptions const& options, int product_id, std::string const& license_key,
      std::string const& machine_code)
  {
    return activate_configured(error, transport, options, token, product_id, license_key, machine_code);
  }
};

} // namespace latest
} // namespace cryptolens_io
#endif
