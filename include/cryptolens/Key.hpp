#pragma once

#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
#include "SignedLicense.hpp"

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

  // Retrieve signed license details without activating a device. A blocked or
  // expired license can still be returned for inspection.
  static optional<LicenseKey> GetKey(
      basic_Error& error, std::string const& token, std::string const& public_key,
      int product_id, std::string const& license_key);

  static optional<LicenseKey> GetKey(
      basic_Error& error, std::string const& token, LicenseOptions const& options,
      int product_id, std::string const& license_key);

  // Acquire or renew a floating seat. The interval is a positive number of seconds.
  static optional<LicenseKey> ActivateFloating(
      basic_Error& error, std::string const& token, std::string const& public_key,
      int product_id, std::string const& license_key, std::string const& machine_code,
      int floating_time_interval);

  static optional<LicenseKey> ActivateFloating(
      basic_Error& error, std::string const& token, LicenseOptions const& options,
      int product_id, std::string const& license_key, std::string const& machine_code,
      int floating_time_interval);
#endif

  // Verify a saved activation offline, including its identity and device policy.
  // Pass the original positive interval for a floating seat. Loading never renews it.
  static optional<LicenseKey> LoadFromString(
      basic_Error& error, std::string const& saved, std::string const& public_key,
      int product_id, std::string const& license_key, std::string const& machine_code,
      int floating_time_interval = 0)
  {
    if (error) { return nullopt; }

    return LoadFromString(error, saved, hosted_options(public_key), product_id,
                          license_key, machine_code, floating_time_interval);
  }

  static optional<LicenseKey> LoadFromString(
      basic_Error& error, std::string const& saved, LicenseOptions const& options,
      int product_id, std::string const& license_key, std::string const& machine_code,
      int floating_time_interval = 0)
  {
    return load_configured_license(error, options, saved, product_id, license_key,
                                   machine_code, floating_time_interval);
  }

  // Applications with their own request handler can use the same operations.
  template<typename RequestHandler>
  static optional<LicenseKey> Activate(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      std::string const& public_key, int product_id, std::string const& license_key,
      std::string const& machine_code)
  {
    if (error) { return nullopt; }

    return Activate(error, transport, token, hosted_options(public_key), product_id,
                    license_key, machine_code);
  }

  template<typename RequestHandler>
  static optional<LicenseKey> Activate(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      LicenseOptions const& options, int product_id, std::string const& license_key,
      std::string const& machine_code)
  {
    return activate_configured(error, transport, options, token, product_id, license_key, machine_code);
  }

  template<typename RequestHandler>
  static optional<LicenseKey> GetKey(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      std::string const& public_key, int product_id, std::string const& license_key)
  {
    if (error) { return nullopt; }

    return GetKey(error, transport, token, hosted_options(public_key), product_id, license_key);
  }

  template<typename RequestHandler>
  static optional<LicenseKey> GetKey(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      LicenseOptions const& options, int product_id, std::string const& license_key)
  {
    return get_key_configured(error, transport, options, token, product_id, license_key);
  }

  template<typename RequestHandler>
  static optional<LicenseKey> ActivateFloating(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      std::string const& public_key, int product_id, std::string const& license_key,
      std::string const& machine_code, int floating_time_interval)
  {
    if (error) { return nullopt; }

    return ActivateFloating(error, transport, token, hosted_options(public_key),
                            product_id, license_key, machine_code, floating_time_interval);
  }

  template<typename RequestHandler>
  static optional<LicenseKey> ActivateFloating(
      basic_Error& error, RequestHandler& transport, std::string const& token,
      LicenseOptions const& options, int product_id, std::string const& license_key,
      std::string const& machine_code, int floating_time_interval)
  {
    if (error) { return nullopt; }

    // The shared activation function treats zero as a node-locked activation.
    if (floating_time_interval <= 0) {
      error.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
      error.set_call(api::main(), errors::Call::BASIC_CRYPTOLENS_ACTIVATE_FLOATING);
      return nullopt;
    }

    return activate_configured(error, transport, options, token, product_id, license_key,
                               machine_code, floating_time_interval);
  }

private:
  static LicenseOptions hosted_options(std::string const& public_key)
  {
    LicenseOptions options;
    options.public_key = public_key;
    return options;
  }
};

} // namespace latest
} // namespace cryptolens_io
#endif
