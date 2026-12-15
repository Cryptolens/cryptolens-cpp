#include "LicenseServerMlDsa.hpp"

#include <climits>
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

using SigningKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

SigningKey read_signing_key(std::string const& text, bool ml_dsa)
{
  if (!ml_dsa || text.find("-----BEGIN ") != std::string::npos) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(text.data(), static_cast<int>(text.size())), BIO_free);
    return SigningKey(bio ? PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr) : nullptr, EVP_PKEY_free);
  }

  auto der = v20190401::internal::b64_decode(text);
  if (!der || der->size() != 1334) { return SigningKey(nullptr, EVP_PKEY_free); }
  auto first = static_cast<unsigned char const*>(der->data());
  SigningKey key(d2i_PUBKEY(nullptr, &first, static_cast<long>(der->size())), EVP_PKEY_free);
  if (first != der->data() + der->size()) { key.reset(); }
  return key;
}

} // namespace

static optional<std::string> verify_envelope(std::string const& response_json,
    std::string const& public_key, bool ml_dsa)
{
  ArduinoJson::JsonDocument response;
  if (deserializeJson(response, response_json) || public_key.size() > INT_MAX) { return nullopt; }

  auto status = response["result"].as<ArduinoJson::JsonVariant>();
  auto encoded_payload = response[ml_dsa ? "signedPayload" : "licenseKey"].as<ArduinoJson::JsonVariant>();
  auto encoded_signature = response["signature"].as<ArduinoJson::JsonVariant>();
  if (!ml_dsa) {
    // Local RSA responses retain the legacy PascalCase envelope.
    if (status.isNull()) { status = response["Result"].as<ArduinoJson::JsonVariant>(); }
    if (encoded_payload.isNull()) { encoded_payload = response["LicenseKey"].as<ArduinoJson::JsonVariant>(); }
    if (encoded_signature.isNull()) { encoded_signature = response["Signature"].as<ArduinoJson::JsonVariant>(); }
  }
  if (!status.is<int>() || status.as<int>() != 0 ||
      !encoded_payload.is<const char*>() || !encoded_signature.is<const char*>()) {
    return nullopt;
  }

  auto payload = v20190401::internal::b64_decode(encoded_payload.as<std::string>());
  auto signature = v20190401::internal::b64_decode(encoded_signature.as<std::string>());
  if (!payload || payload->empty() || !signature || (ml_dsa && signature->size() != 2420)) { return nullopt; }

  auto key = read_signing_key(public_key, ml_dsa);
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!key || !context || EVP_PKEY_is_a(key.get(), ml_dsa ? "ML-DSA-44" : "RSA") != 1
      || EVP_DigestVerifyInit(context.get(), nullptr, ml_dsa ? nullptr : EVP_sha256(), nullptr, key.get()) != 1
      || EVP_DigestVerify(context.get(), signature->data(), signature->size(),
                          payload->data(), payload->size()) != 1) {
    return nullopt;
  }

  ArduinoJson::JsonDocument signed_payload;
  if (deserializeJson(signed_payload, reinterpret_cast<const char*>(payload->data()), payload->size())) {
    return nullopt;
  }

  if (ml_dsa) {
    auto id = public_key_id(key.get());
    if (id.empty() || signed_payload["keyId"].as<std::string>() != id
        || signed_payload["format"].as<std::string>() != "MLDsaV1"
        || signed_payload["algorithm"].as<std::string>() != "ML-DSA-44") {
      return nullopt;
    }
  }

  std::string verified;
  serializeJson(signed_payload, verified);
  return verified;
}

optional<LicenseSignatureAlgorithm> detail::detect_signature_algorithm(std::string const& public_key)
{
  if (public_key.size() > INT_MAX) { return nullopt; }
  auto key = read_signing_key(public_key, true);
  if (!key) { return nullopt; }
  if (EVP_PKEY_is_a(key.get(), "RSA") == 1 && public_key.find("-----BEGIN ") != std::string::npos) {
    return LicenseSignatureAlgorithm::Rsa;
  }
  if (EVP_PKEY_is_a(key.get(), "ML-DSA-44") == 1) { return LicenseSignatureAlgorithm::MlDsa44; }
  return nullopt;
}

optional<std::string> detail::verify_configured_license(std::string const& response_json,
    LicenseOptions const& options, int product_id, std::string const& license_key)
{
  bool ml_dsa = options.signature_algorithm == LicenseSignatureAlgorithm::MlDsa44;
  auto verified = verify_envelope(response_json, options.public_key, ml_dsa);
  if (!verified || license_key.empty()) { return nullopt; }
  ArduinoJson::JsonDocument signed_payload;
  if (deserializeJson(signed_payload, *verified)) { return nullopt; }
  auto license = ml_dsa ? signed_payload["license"].as<ArduinoJson::JsonVariant>() : signed_payload.as<ArduinoJson::JsonVariant>();
  if (!license["ProductId"].is<int>() || license["ProductId"].as<int>() != product_id ||
      !license["Key"].is<const char*>() || license["Key"].as<std::string>() != license_key) {
    return nullopt;
  }
  std::string claims;
  serializeJson(license, claims);
  return claims;
}

optional<std::string> verify_local_ml_dsa_license(std::string const& response_json,
    std::string const& trusted_public_key_pem, int product_id, std::string const& license_key)
{
  LicenseOptions options;
  options.public_key = trusted_public_key_pem;
  options.signature_algorithm = LicenseSignatureAlgorithm::MlDsa44;
  return detail::verify_configured_license(response_json, options, product_id, license_key);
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

} // namespace latest
} // namespace cryptolens_io
