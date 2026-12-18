#pragma once

#include <string>
#include "basic_Error.hpp"
#include "cryptolens_internals.hpp"
#include "imports/std/optional"
#include "LicenseKey.hpp"
#include "LicenseKeyChecker.hpp"

namespace cryptolens_io {
namespace latest {

#ifdef CRYPTOLENS_ENABLE_ML_DSA
// Returns verified license claims as JSON. Apply machine, expiry and lease policy before use.
optional<std::string> verify_local_ml_dsa_license(
    std::string const& response_json,
    std::string const& trusted_public_key_pem,
    int product_id,
    std::string const& license_key);

// Like verify_local_ml_dsa_license, this only authenticates the signed claims.
// Use load_configured_license to apply activation checks to the saved response.
optional<std::string> verify_ml_dsa_activation_file(
    std::string const& path,
    std::string const& trusted_publisher_key_pem,
    int product_id,
    std::string const& license_key);

#endif

enum class LicenseSignatureAlgorithm { Rsa, MlDsa44, Auto };

namespace detail {
inline const char* hosted_server_url() { return "https://api.cryptolens.io"; }

inline std::string server_base(std::string url)
{
  while (!url.empty() && url.back() == '/') { url.pop_back(); }
  return url;
}
} // namespace detail

struct LicenseOptions {
  std::string public_key;
  LicenseSignatureAlgorithm signature_algorithm = LicenseSignatureAlgorithm::Auto;
  // Keep the same server URL and assignment policy when verifying saved responses.
  std::string server_url = detail::hosted_server_url();
  // Equivalent to the existing CheckExpires / IgnoreExpires configurations.
  bool check_expiry = true;
  // Require a registration even if the hosted service returns a zero machine limit.
  bool require_machine_match = false;
  // Required for unlimited RSA use offline. Enable only if every accepted
  // publisher response exposes the actual MaxNoOfMachines.
  // Custom servers require a match by default. Opt in only for a forwarding
  // proxy, never for locally managed seats. require_machine_match takes priority.
  bool trust_zero_machine_limit = false;
};

// Reverify a saved response without making a request. RSA requires a matching
// device offline unless the caller explicitly trusts a signed zero limit.
// For a floating license, pass the same positive interval as at activation.
optional<LicenseKey> load_configured_license(
    basic_Error& error, LicenseOptions const& options, std::string const& response_json,
    int product_id, std::string const& license_key, std::string const& machine_code,
    int floating_time_interval = 0);

namespace detail {
inline bool permits_unlimited_devices(LicenseOptions const& options)
{
  return !options.require_machine_match &&
         (options.trust_zero_machine_limit || server_base(options.server_url) == hosted_server_url());
}

inline bool valid_activation_code(LicenseOptions const& options, std::string const& code, int interval)
{
  // Only an ordinary activation can defer the decision until the signed limit is known.
  if (code.empty()) { return interval == 0 && permits_unlimited_devices(options); }
  return v20190401::internal::valid_machine_code(code);
}

optional<LicenseSignatureAlgorithm> select_algorithm(basic_Error& error, LicenseOptions const& options);
// Both the traditional handle and the options-based API consume this same verified
// response. Only signature-only loading has no expected product and key.
struct SignedLicenseReader {
  static optional<RawLicenseKey> read(basic_Error& error, std::string const& response_json,
      LicenseOptions const& options, int product_id, std::string const* license_key,
      std::string const* machine_code, bool floating,
      v20190401::internal::ActivationSource source = v20190401::internal::ActivationSource::Offline);
};

optional<LicenseKey> as_license_key(basic_Error& error, optional<RawLicenseKey> raw);

template<typename RequestHandler>
optional<RawLicenseKey> request_signed_license(
    basic_Error& error, RequestHandler& request_handler, LicenseOptions const& options,
    std::string const& token, int product_id, std::string const& license_key,
    std::string const* machine_code, int floating_time_interval, std::string* signed_response,
    int fields_to_return = 0, char const* friendly_name = nullptr)
{
  if (error) { return nullopt; }
  auto algorithm = select_algorithm(error, options);
  if (!algorithm) { return nullopt; }

  auto base = server_base(options.server_url);
  auto scheme_length = base.compare(0, 8, "https://") == 0 ? 8u :
      base.compare(0, 7, "http://") == 0 ? 7u : 0u;
  if (!scheme_length || base.size() <= scheme_length || base[scheme_length] == '/' ||
      base.find_first_of("@?#") != std::string::npos || base.find('\0') != std::string::npos ||
      !v20190401::internal::valid_key_arguments(token, license_key) ||
      (machine_code && !valid_activation_code(options, *machine_code, floating_time_interval)) ||
      floating_time_interval < 0) {
    error.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
    return nullopt;
  }

  auto endpoint = machine_code ? "/api/key/Activate" : "/api/key/GetKey";
  auto request = request_handler.post_request(error, base.c_str(), endpoint);
  auto product = std::to_string(product_id);
  request.add_argument(error, "token", token.c_str())
         .add_argument(error, "ProductId", product.c_str())
         .add_argument(error, "Key", license_key.c_str());
  if (*algorithm == LicenseSignatureAlgorithm::MlDsa44) {
    request.add_argument(error, "LicenseFormat", "MLDsaV1");
  } else {
    request.add_argument(error, "Sign", "true")
           .add_argument(error, "SignMethod", "1")
           .add_argument(error, "ModelVersion", "3");
  }
  if (fields_to_return != 0) {
    request.add_argument(error, "FieldsToReturn", std::to_string(fields_to_return).c_str());
  }
  if (machine_code) {
    if (friendly_name) { request.add_argument(error, "FriendlyName", friendly_name); }
    auto interval = std::to_string(floating_time_interval);
    request.add_argument(error, "MachineCode", machine_code->c_str())
           .add_argument(error, "FloatingTimeInterval", interval.c_str());
  }

  if (error) { return nullopt; }
  auto response = request.make(error);
  if (error) { return nullopt; }
  auto selected = options;
  selected.signature_algorithm = *algorithm;

  // Hosted Activate enforces the machine limit. Old registrations can remain
  // after the limit is removed. Keep this policy local to the online response.
  using v20190401::internal::ActivationSource;
  const auto source = base == hosted_server_url() ? ActivationSource::Hosted : ActivationSource::CustomServer;
  if (machine_code && *algorithm == LicenseSignatureAlgorithm::Rsa && source == ActivationSource::Hosted) {
    selected.trust_zero_machine_limit = true;
  }

  auto raw = SignedLicenseReader::read(error, response, selected, product_id, &license_key,
                                       machine_code, floating_time_interval > 0, source);
  if (raw && signed_response) { signed_response->swap(response); }
  return raw;
}

template<typename RequestHandler>
optional<LicenseKey> request_configured_license(
    basic_Error& error, RequestHandler& request_handler, LicenseOptions const& options,
    std::string const& token, int product_id, std::string const& license_key,
    std::string const* machine_code, int floating_time_interval, std::string* signed_response)
{
  std::string response;
  auto raw = request_signed_license(error, request_handler, options, token, product_id,
                                    license_key, machine_code, floating_time_interval, &response);
  auto result = as_license_key(error, std::move(raw));
  if (result && signed_response) { signed_response->swap(response); }
  return result;
}
} // namespace detail

// Both methods return the same LicenseKey as basic_Cryptolens. The optional output receives the original
// signed response only on success. A failed request leaves the previous value intact.
// Always check the result before using the response.
template<typename RequestHandler>
optional<LicenseKey> activate_configured(
    basic_Error& error, RequestHandler& request_handler, LicenseOptions const& options,
    std::string const& token, int product_id, std::string const& license_key,
    std::string const& machine_code, int floating_time_interval = 0,
    std::string* signed_response = nullptr)
{
  if (error) { return nullopt; }
  auto result = detail::request_configured_license(error, request_handler, options, token,
      product_id, license_key, &machine_code, floating_time_interval, signed_response);
  if (error) {
    error.set_call(api::main(), floating_time_interval > 0 ? errors::Call::BASIC_CRYPTOLENS_ACTIVATE_FLOATING
                                                          : errors::Call::BASIC_CRYPTOLENS_ACTIVATE);
  }
  return result;
}

// GetKey can return an expired or blocked license for inspection.
template<typename RequestHandler>
optional<LicenseKey> get_key_configured(
    basic_Error& error, RequestHandler& request_handler, LicenseOptions const& options,
    std::string const& token, int product_id, std::string const& license_key,
    std::string* signed_response = nullptr)
{
  if (error) { return nullopt; }
  auto result = detail::request_configured_license(error, request_handler, options, token,
      product_id, license_key, nullptr, 0, signed_response);
  if (error) { error.set_call(api::main(), errors::Call::BASIC_CRYPTOLENS_GET_KEY); }
  return result;
}

#ifdef CRYPTOLENS_ENABLE_ML_DSA
// Activates a hosted license and returns a verified LicenseKey.
template<typename RequestHandler>
optional<LicenseKey> activate_hosted_ml_dsa_license(
    basic_Error& error, RequestHandler& request_handler, std::string const& token,
    std::string const& trusted_publisher_key_pem, int product_id,
    std::string const& license_key, std::string const& machine_code,
    std::string* signed_response = nullptr)
{
  LicenseOptions options;
  options.public_key = trusted_publisher_key_pem;
  options.signature_algorithm = LicenseSignatureAlgorithm::MlDsa44;
  return activate_configured(error, request_handler, options, token, product_id, license_key,
                             machine_code, 0, signed_response);
}

// Retrieves and verifies a hosted license without activating a device.
template<typename RequestHandler>
optional<LicenseKey> get_hosted_ml_dsa_license(
    basic_Error& error, RequestHandler& request_handler, std::string const& token,
    std::string const& trusted_publisher_key_pem, int product_id, std::string const& license_key,
    std::string* signed_response = nullptr)
{
  LicenseOptions options;
  options.public_key = trusted_publisher_key_pem;
  options.signature_algorithm = LicenseSignatureAlgorithm::MlDsa44;
  return get_key_configured(error, request_handler, options, token, product_id, license_key,
                            signed_response);
}
#endif

} // namespace latest
} // namespace cryptolens_io
