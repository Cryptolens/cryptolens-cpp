#include "LicenseServerMlDsa.hpp"

#include <climits>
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

optional<std::string> verify_local_ml_dsa_license(
    std::string const& response_json,
    std::string const& trusted_public_key_pem,
    int product_id,
    std::string const& license_key)
{
  ArduinoJson::JsonDocument response;
  if (deserializeJson(response, response_json) || !response["result"].is<int>()
      || response["result"].as<int>() != 0 || !response["signedPayload"].is<const char*>()
      || !response["signature"].is<const char*>() || license_key.empty()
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
  auto license = signed_payload["license"];
  if (id.empty() || signed_payload["keyId"].as<std::string>() != id
      || signed_payload["format"].as<std::string>() != "MLDsaV1"
      || signed_payload["algorithm"].as<std::string>() != "ML-DSA-44"
      || !license["ProductId"].is<int>() || license["ProductId"].as<int>() != product_id
      || !license["Key"].is<const char*>() || license["Key"].as<std::string>() != license_key) {
    return nullopt;
  }

  std::string verified;
  serializeJson(license, verified);
  return verified;
}

} // namespace latest
} // namespace cryptolens_io
