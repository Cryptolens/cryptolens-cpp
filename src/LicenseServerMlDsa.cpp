#include "LicenseServerMlDsa.hpp"

#include <climits>
#include <cstdint>
#include <ctime>
#include <mutex>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <fstream>
#include <memory>
#include <vector>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "base64.hpp"
#include "imports/ArduinoJson7/ArduinoJson.hpp"

namespace cryptolens_io {
namespace latest {

namespace {

std::string public_key_id(EVP_PKEY* key)
{
  int der_size = i2d_PUBKEY(key, nullptr);
  if (der_size <= 0) { return {}; }

  std::vector<unsigned char> der(static_cast<std::size_t>(der_size));
  auto output = der.data();
  if (i2d_PUBKEY(key, &output) != der_size) { return {}; }

  unsigned char digest[32];
  unsigned int digest_size = 0;
  if (EVP_Digest(der.data(), der.size(), digest, &digest_size, EVP_sha256(), nullptr) != 1
      || digest_size != sizeof(digest)) { return {}; }

  const char* hex = "0123456789abcdef";
  std::string result;
  for (auto byte : digest) {
    result += hex[byte >> 4];
    result += hex[byte & 15];
  }
  return result;
}

} // namespace

static optional<std::string> verify_ml_dsa_envelope(std::string const& response_json,
    std::string const& trusted_public_key_pem, char const* format)
{
  ArduinoJson::JsonDocument response;
  if (deserializeJson(response, response_json) || !response["result"].is<int>()
      || response["result"].as<int>() != 0 || !response["signedPayload"].is<const char*>()
      || !response["signature"].is<const char*>()
      || trusted_public_key_pem.size() > INT_MAX) {
    return nullopt;
  }

  auto payload = v20190401::internal::b64_decode(response["signedPayload"].as<std::string>());
  auto signature = v20190401::internal::b64_decode(response["signature"].as<std::string>());
  if (!payload || payload->empty() || !signature || signature->size() != 2420) { return nullopt; }

  std::unique_ptr<BIO, decltype(&BIO_free)> bio(
      BIO_new_mem_buf(trusted_public_key_pem.data(), static_cast<int>(trusted_public_key_pem.size())), BIO_free);
  if (!bio) { return nullopt; }

  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!key || !context || EVP_PKEY_is_a(key.get(), "ML-DSA-44") != 1
      || EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1
      || EVP_DigestVerify(context.get(), signature->data(), signature->size(),
                          payload->data(), payload->size()) != 1) {
    return nullopt;
  }

  ArduinoJson::JsonDocument signed_payload;
  if (deserializeJson(signed_payload, reinterpret_cast<const char*>(payload->data()), payload->size())) {
    return nullopt;
  }

  auto id = public_key_id(key.get());
  if (id.empty() || signed_payload["keyId"].as<std::string>() != id
      || signed_payload["format"].as<std::string>() != format
      || signed_payload["algorithm"].as<std::string>() != "ML-DSA-44") {
    return nullopt;
  }

  std::string verified;
  serializeJson(signed_payload, verified);
  return verified;
}

optional<std::string> verify_local_ml_dsa_license(std::string const& response_json,
    std::string const& trusted_public_key_pem, int product_id, std::string const& license_key)
{
  auto verified = verify_ml_dsa_envelope(response_json, trusted_public_key_pem, "MLDsaV1");
  if (!verified || license_key.empty()) { return nullopt; }
  ArduinoJson::JsonDocument signed_payload;
  if (deserializeJson(signed_payload, *verified)) { return nullopt; }
  auto license = signed_payload["license"];
  if (!license["ProductId"].is<int>() || license["ProductId"].as<int>() != product_id ||
      !license["Key"].is<const char*>() || license["Key"].as<std::string>() != license_key) {
    return nullopt;
  }
  std::string claims;
  serializeJson(license, claims);
  return claims;
}

optional<std::string> verify_ml_dsa_activation_file(
    std::string const& path,
    std::string const& trusted_publisher_key_pem,
    int product_id,
    std::string const& license_key)
{
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  auto size = file.tellg();
  if (size <= 0 || size > 8L * 1024 * 1024) { return nullopt; }

  std::string json(static_cast<std::size_t>(size), '\0');
  if (!file.seekg(0) || !file.read(&json[0], static_cast<std::streamsize>(size))
      || file.peek() != std::char_traits<char>::eof() || file.bad()
      || json.find('\0') != std::string::npos) { return nullopt; }

  return verify_local_ml_dsa_license(json, trusted_publisher_key_pem, product_id, license_key);
}


struct MlDsaDelegatedApproval::State {
  State() : key(nullptr, EVP_PKEY_free) {}
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key;
  std::string url;
  std::string parent_token;
  std::string authorization;
  std::mutex lock;
  bool consumed = false;
};

namespace {
std::string encode_url_component(std::string const& value)
{
  const char* hex = "0123456789ABCDEF";
  std::string result;
  for (unsigned char ch : value) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '~') {
      result += static_cast<char>(ch);
    } else {
      result += '%';
      result += hex[ch >> 4];
      result += hex[ch & 15];
    }
  }
  return result;
}

std::string encode_base64(unsigned char const* data, int length)
{
  std::vector<unsigned char> encoded(4 * ((length + 2) / 3) + 1);
  int size = EVP_EncodeBlock(encoded.data(), data, length);
  return std::string(encoded.begin(), encoded.begin() + size);
}
} // namespace

MlDsaDelegatedApproval::MlDsaDelegatedApproval(std::shared_ptr<State> state) : state_(std::move(state)) {}

std::string const& MlDsaDelegatedApproval::url() const { return state_->url; }

optional<MlDsaDelegatedApproval> MlDsaDelegatedApproval::begin(std::string const& parent_token,
    std::string const& machine_code, std::string const& app_name, int expires)
{
  auto token = v20190401::internal::b64_decode(parent_token);
  ArduinoJson::JsonDocument parent;
  if (!token || token->empty() || machine_code.empty() || app_name.empty() || expires <= 0 ||
      deserializeJson(parent, reinterpret_cast<const char*>(token->data()), token->size()) ||
      !parent[0].is<const char*>()) { return nullopt; }
  auto token_id = parent[0].as<std::string>();
  if (token_id.empty() || token_id.find_first_not_of("0123456789") != std::string::npos ||
      token_id.size() > 10 || std::stoll(token_id) > INT_MAX || std::stoll(token_id) <= 0) { return nullopt; }

  auto state = std::make_shared<State>();
  state->key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-44"));
  unsigned char key[1312], nonce[30];
  std::size_t length = sizeof(key);
  if (!state->key || EVP_PKEY_get_raw_public_key(state->key.get(), key, &length) != 1
      || length != sizeof(key) || RAND_bytes(nonce, sizeof(nonce)) != 1) { return nullopt; }
  state->parent_token = parent_token;
  state->authorization = encode_base64(nonce, sizeof(nonce));
  state->url = "https://app.cryptolens.io/User/AuthorizeApp?Algorithm=1&TokenId=" + token_id +
      "&Expires=" + std::to_string(expires) + "&PublicKey=" + encode_url_component(encode_base64(key, sizeof(key))) +
      "&AuthorizationToken=" + encode_url_component(state->authorization) + "&MachineCode=" + encode_url_component(machine_code) +
      "&VendorAppName=" + encode_url_component(app_name) + "&Scope=%7B%22GetLicenseKeys%22%3Atrue%7D";
  return MlDsaDelegatedApproval(std::move(state));
}

optional<std::string> MlDsaDelegatedApproval::complete(MlDsaDelegatedRequest const& request)
{
  std::lock_guard<std::mutex> guard(state_->lock);
  if (state_->consumed || !request) { return nullopt; }
  MlDsaDelegatedParameters parameters{{"AuthorizationToken", state_->authorization}, {"token", state_->parent_token}};
  auto response = request("/api/auth/GetChallenge", parameters);
  ArduinoJson::JsonDocument challenge;
  if (!response || deserializeJson(challenge, *response) || !challenge["result"].is<int>()) { return nullopt; }
  if (challenge["result"].as<int>() == 1
      && challenge["message"].as<std::string>() == "The authorization request could not be found.") { return std::string{}; }
  if (challenge["result"].as<int>() != 0 || !challenge["algorithm"].is<int>() ||
      challenge["algorithm"].as<int>() != 1 || !challenge["challenge"].is<const char*>()) { return nullopt; }
  auto raw = v20190401::internal::b64_decode(challenge["challenge"].as<std::string>());
  auto now = std::time(nullptr);
  if (!raw || raw->size() != 30 || now == static_cast<std::time_t>(-1)) { return nullopt; }

  unsigned char payload[38], signature[2420];
  for (std::size_t i = 0; i < 30; ++i) { payload[i] = (*raw)[i]; }
  auto date = static_cast<std::uint64_t>(now);
  for (std::size_t i = 0; i < 8; ++i) { payload[i + 30] = static_cast<unsigned char>(date >> (8 * i)); }
  char context_name[] = "DevolensDelegatedAccessTokenV1";
  OSSL_PARAM options[] = { OSSL_PARAM_octet_string("context-string", context_name, sizeof(context_name) - 1), OSSL_PARAM_END };
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  std::size_t length = sizeof(signature);
  if (!context || EVP_DigestSignInit_ex(context.get(), nullptr, nullptr, nullptr, nullptr, state_->key.get(), options) != 1
      || EVP_DigestSign(context.get(), signature, &length, payload, sizeof(payload)) != 1
      || length != sizeof(signature)) { return nullopt; }

  parameters.emplace_back("Date", std::to_string(date));
  parameters.emplace_back("SignedChallenge", encode_base64(signature, sizeof(signature)));
  response = request("/api/auth/GetToken", parameters);
  ArduinoJson::JsonDocument issued;
  if (!response || deserializeJson(issued, *response) || !issued["result"].is<int>() ||
      issued["result"].as<int>() != 0 || !issued["token"].is<const char*>()) { return nullopt; }
  auto token = issued["token"].as<std::string>();
  if (token.empty()) { return nullopt; }
  state_->consumed = true;
  return token;
}

optional<std::string> verify_ml_dsa_delegated_licenses(std::string const& response,
    std::string const& publisher_pem, std::string const& machine_code)
{
  auto verified = verify_ml_dsa_envelope(response, publisher_pem, "MLDsaLicenseKeysV1");
  ArduinoJson::JsonDocument claims;
  if (!verified || deserializeJson(claims, *verified) || !claims["signDate"].is<std::int64_t>() ||
      !claims["activatedMachineCodes"].is<ArduinoJson::JsonArray>() ||
      !claims["licenses"].is<ArduinoJson::JsonArray>()) { return nullopt; }
  auto date = claims["signDate"].as<std::int64_t>();
  auto now = std::time(nullptr);
  if (now == static_cast<std::time_t>(-1) || date < now - 300 || date > now + 30) { return nullopt; }
  auto devices = claims["activatedMachineCodes"].as<ArduinoJson::JsonArray>();
  bool matches = devices.size() == 0;
  for (auto device : devices) {
    if (!device.is<const char*>()) { return nullopt; }
    matches |= device.as<std::string>() == machine_code;
  }
  if (!matches) { return nullopt; }

  auto licenses = claims["licenses"].as<ArduinoJson::JsonArray>();
  for (auto license : licenses) {
    if (!license["ProductId"].is<int>() || license["ProductId"].as<int>() <= 0 ||
        !license["Key"].is<const char*>() ||
        license["Key"].as<std::string>().find_first_not_of(" \t\r\n") == std::string::npos) { return nullopt; }
  }
  std::string result;
  serializeJson(licenses, result);
  return result;
}

optional<std::string> get_ml_dsa_delegated_licenses(MlDsaDelegatedRequest const& request,
    std::string const& token, std::string const& publisher_pem, std::string const& machine_code)
{
  if (!request) { return nullopt; }
  auto response = request("/api/user/GetLicenseKeys", {{"token", token},
      {"MachineCode", machine_code}, {"LicenseFormat", "MLDsaV1"}});
  if (!response) { return nullopt; }
  return verify_ml_dsa_delegated_licenses(*response, publisher_pem, machine_code);
}

} // namespace latest
} // namespace cryptolens_io
