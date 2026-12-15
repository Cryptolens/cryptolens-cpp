#pragma once

#include <string>
#include "basic_Error.hpp"
#include "imports/std/optional"

namespace cryptolens_io {
namespace latest {

#ifdef CRYPTOLENS_ENABLE_ML_DSA
// Returns verified license claims as JSON. Apply machine, expiry and lease policy before use.
optional<std::string> verify_local_ml_dsa_license(
    std::string const& response_json,
    std::string const& trusted_public_key_pem,
    int product_id,
    std::string const& license_key);

// Reads a hosted .skm file and verifies it with the trusted publisher key.
optional<std::string> verify_ml_dsa_activation_file(
    std::string const& path,
    std::string const& trusted_publisher_key_pem,
    int product_id,
    std::string const& license_key);

enum class LicenseSignatureAlgorithm { Rsa, MlDsa44, Auto };

struct LicenseOptions {
  std::string public_key;
  LicenseSignatureAlgorithm signature_algorithm = LicenseSignatureAlgorithm::Auto;
  std::string server_url = "https://api.cryptolens.io";
};

namespace detail {
optional<LicenseSignatureAlgorithm> detect_signature_algorithm(std::string const& public_key);
optional<std::string> verify_configured_license(std::string const& response_json,
    LicenseOptions const& options, int product_id, std::string const& license_key);

template<typename RequestHandler>
optional<std::string> request_configured_license(
    basic_Error& error, RequestHandler& request_handler, char const* endpoint,
    LicenseOptions const& options, std::string const& token,
    int product_id, std::string const& license_key, std::string const* machine_code,
    int floating_time_interval)
{
  if (error || options.public_key.empty()) { return nullopt; }
  auto algorithm = detect_signature_algorithm(options.public_key);
  if (!algorithm || (options.signature_algorithm != LicenseSignatureAlgorithm::Auto &&
                     options.signature_algorithm != *algorithm)) { return nullopt; }
  auto selected = options;
  selected.signature_algorithm = *algorithm;

  auto base = options.server_url;
  auto scheme_length = base.compare(0, 8, "https://") == 0 ? 8u :
      base.compare(0, 7, "http://") == 0 ? 7u : 0u;
  if (!scheme_length || base.size() <= scheme_length || base[scheme_length] == '/' ||
      base.find_first_of("@?#") != std::string::npos) { return nullopt; }
  while (base.back() == '/') { base.pop_back(); }

  auto request = request_handler.post_request(error, base.c_str(), endpoint);
  auto product = std::to_string(product_id);
  request.add_argument(error, "token", token.c_str())
         .add_argument(error, "ProductId", product.c_str())
         .add_argument(error, "Key", license_key.c_str());
  if (selected.signature_algorithm == LicenseSignatureAlgorithm::MlDsa44) {
    request.add_argument(error, "LicenseFormat", "MLDsaV1");
  } else {
    request.add_argument(error, "Sign", "true")
           .add_argument(error, "SignMethod", "1")
           .add_argument(error, "ModelVersion", "3");
  }
  if (machine_code) {
    auto interval = std::to_string(floating_time_interval);
    request.add_argument(error, "MachineCode", machine_code->c_str())
           .add_argument(error, "FloatingTimeInterval", interval.c_str());
  }

  auto response = request.make(error);
  if (error) { return nullopt; }
  return verify_configured_license(response, selected, product_id, license_key);
}

template<typename RequestHandler>
optional<std::string> request_hosted_ml_dsa_license(
    basic_Error& error, RequestHandler& request_handler, char const* endpoint,
    std::string const& token, std::string const& trusted_publisher_key_pem,
    int product_id, std::string const& license_key, std::string const* machine_code)
{
  if (error) { return nullopt; }
  auto algorithm = detect_signature_algorithm(trusted_publisher_key_pem);
  if (!algorithm || *algorithm != LicenseSignatureAlgorithm::MlDsa44) { return nullopt; }

  auto request = request_handler.post_request(error, "api.cryptolens.io", endpoint);
  auto product = std::to_string(product_id);
  request.add_argument(error, "token", token.c_str())
         .add_argument(error, "ProductId", product.c_str())
         .add_argument(error, "Key", license_key.c_str())
         .add_argument(error, "LicenseFormat", "MLDsaV1");
  if (machine_code) {
    request.add_argument(error, "MachineCode", machine_code->c_str());
  }

  auto response = request.make(error);
  if (error) { return nullopt; }
  return verify_local_ml_dsa_license(response, trusted_publisher_key_pem, product_id, license_key);
}
} // namespace detail

// Activate and GetKey return verified claims using the algorithm and trusted key in options.
template<typename RequestHandler>
optional<std::string> activate_configured(
    basic_Error& error, RequestHandler& request_handler, LicenseOptions const& options,
    std::string const& token, int product_id, std::string const& license_key,
    std::string const& machine_code, int floating_time_interval = 0)
{
  return detail::request_configured_license(error, request_handler, "/api/key/Activate",
      options, token, product_id, license_key, &machine_code, floating_time_interval);
}

template<typename RequestHandler>
optional<std::string> get_key_configured(
    basic_Error& error, RequestHandler& request_handler, LicenseOptions const& options,
    std::string const& token, int product_id, std::string const& license_key)
{
  return detail::request_configured_license(error, request_handler, "/api/key/GetKey",
      options, token, product_id, license_key, nullptr, 0);
}

// Activates a hosted license and returns its verified claims as JSON.
template<typename RequestHandler>
optional<std::string> activate_hosted_ml_dsa_license(
    basic_Error& error, RequestHandler& request_handler, std::string const& token,
    std::string const& trusted_publisher_key_pem, int product_id,
    std::string const& license_key, std::string const& machine_code)
{
  return detail::request_hosted_ml_dsa_license(error, request_handler, "/api/key/Activate",
      token, trusted_publisher_key_pem, product_id, license_key, &machine_code);
}

// Retrieves and verifies a hosted license without activating a device.
template<typename RequestHandler>
optional<std::string> get_hosted_ml_dsa_license(
    basic_Error& error, RequestHandler& request_handler, std::string const& token,
    std::string const& trusted_publisher_key_pem, int product_id, std::string const& license_key)
{
  return detail::request_hosted_ml_dsa_license(error, request_handler, "/api/key/GetKey",
      token, trusted_publisher_key_pem, product_id, license_key, nullptr);
}
#endif

} // namespace latest
} // namespace cryptolens_io
