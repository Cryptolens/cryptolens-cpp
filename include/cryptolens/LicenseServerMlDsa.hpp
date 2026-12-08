#pragma once

#include <string>
#include <functional>
#include <memory>
#include <utility>
#include <vector>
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

namespace detail {
template<typename RequestHandler>
optional<std::string> request_hosted_ml_dsa_license(
    basic_Error& error, RequestHandler& request_handler, char const* endpoint,
    std::string const& token, std::string const& trusted_publisher_key_pem,
    int product_id, std::string const& license_key, std::string const* machine_code)
{
  if (error) { return nullopt; }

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
// The request handler must validate TLS and keep requests on the supplied host.
using MlDsaDelegatedParameters = std::vector<std::pair<std::string,std::string>>;
using MlDsaDelegatedRequest = std::function<optional<std::string>(
    char const* endpoint, MlDsaDelegatedParameters const& parameters)>;

class MlDsaDelegatedApproval {
public:
  std::string const& url() const;
  // Returns an empty string while approval is pending, or nullopt if redemption fails.
  optional<std::string> complete(MlDsaDelegatedRequest const& request);

  static optional<MlDsaDelegatedApproval> begin(std::string const& parent_token,
      std::string const& machine_code, std::string const& app_name, int expires);

private:
  struct State;
  explicit MlDsaDelegatedApproval(std::shared_ptr<State> state);
  std::shared_ptr<State> state_;
};

template<typename RequestHandler>
MlDsaDelegatedRequest ml_dsa_delegated_request(basic_Error& error, RequestHandler& request_handler)
{
  return [&error, &request_handler](char const* endpoint, MlDsaDelegatedParameters const& parameters)
      -> optional<std::string> {
    if (error) { return nullopt; }
    auto request = request_handler.post_request(error, "api.cryptolens.io", endpoint);
    for (auto const& parameter : parameters) {
      request.add_argument(error, parameter.first.c_str(), parameter.second.c_str());
    }
    auto response = request.make(error);
    if (error) { return nullopt; }
    return response;
  };
}

optional<std::string> get_ml_dsa_delegated_licenses(MlDsaDelegatedRequest const& request,
    std::string const& token, std::string const& publisher_pem, std::string const& machine_code);
optional<std::string> verify_ml_dsa_delegated_licenses(std::string const& response,
    std::string const& publisher_pem, std::string const& machine_code);
#endif

} // namespace latest
} // namespace cryptolens_io
