// Windows min/max macros disable ArduinoJson's std::string converters.
#if defined(_WIN32) && !defined(NOMINMAX)
#define NOMINMAX
#endif

#include "LicenseServerMlDsa.hpp"

#include <climits>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <memory>
#include <vector>
#ifdef CRYPTOLENS_ENABLE_ML_DSA
#include <openssl/evp.h>
#include <openssl/pem.h>
#endif

#include "RsaPublicKey.hpp"
#include "ActivationData.hpp"
#include "ResponseParser_ArduinoJson7.hpp"
#include "base64.hpp"
#include "cryptolens_internals.hpp"
#include "validators/CorrectKeyValidator.hpp"
#include "imports/ArduinoJson7/ArduinoJson.hpp"

namespace cryptolens_io {
namespace latest {

namespace {

using v20190401::internal::RsaPublicKey;

#ifdef CRYPTOLENS_ENABLE_ML_DSA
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

SigningKey read_ml_dsa_key(std::string const& text)
{
  if (text.empty() || text.size() > INT_MAX || text.find('\0') != std::string::npos) {
    return SigningKey(nullptr, EVP_PKEY_free);
  }
  if (text.find("-----BEGIN ") != std::string::npos) {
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
#endif

optional<RawLicenseKey> fail(basic_Error& error, int subsystem, int reason = 0)
{
  error.set(api::main(), subsystem, reason);
  return nullopt;
}

bool valid_activation(basic_Error& error, ArduinoJson::JsonVariantConst license,
                      std::string const& machine_code, bool floating, LicenseOptions const& options,
                      v20190401::internal::ActivationSource source)
{
  using namespace errors;
  if (!license["Block"].is<bool>()) {
    error.set(api::main(), Subsystem::Json);
    return false;
  }
  if (license["Block"].as<bool>()) {
    error.set(api::main(), Subsystem::Main, Main::KEY_BLOCKED);
    return false;
  }

  auto now = std::time(nullptr);
  if (options.check_expiry && !license["Expires"].is<std::uint64_t>()) {
    error.set(api::main(), Subsystem::Json);
    return false;
  }
  if (options.check_expiry && (now == std::time_t(-1) ||
      license["Expires"].as<std::uint64_t>() <= static_cast<std::uint64_t>(now))) {
    error.set(api::main(), Subsystem::Main, Main::KEY_EXPIRED);
    return false;
  }

  auto machines = license["ActivatedMachines"];
  if (!machines.isNull() && !machines.is<ArduinoJson::JsonArrayConst>()) {
    error.set(api::main(), Subsystem::Json);
    return false;
  }

  // Local named assignments still require a match when capacity is unlimited.
  // Hosted ML-DSA omits a hidden limit. Restricted RSA can represent it as zero.
  const bool trust_limit = options.trust_zero_machine_limit ||
                           options.signature_algorithm == LicenseSignatureAlgorithm::MlDsa44;
  auto limit = license["MaxNoOfMachines"];
  bool unlimited = detail::permits_unlimited_devices(options) &&
                   limit.is<int>() && limit.as<int>() == 0;
  const bool allow_overdraft = unlimited && trust_limit &&
                               source == v20190401::internal::ActivationSource::Hosted;

  for (auto machine : machines.as<ArduinoJson::JsonArrayConst>()) {
    // A restricted response may have a null entry before the floating seat.
    if (machine.isNull()) { continue; }
    // Older registrations can have a timestamp but no device ID. They never
    // match a device and still count as registrations for a restricted token.
    if (machine["Mid"].isNull() && machine["Time"].is<std::uint64_t>()) {
      if (!trust_limit) { unlimited = false; }
      continue;
    }
    if (!machine["Mid"].is<const char*>()) {
      error.set(api::main(), Subsystem::Json);
      return false;
    }

    auto mid = machine["Mid"].as<std::string>();
    const bool matches = v20190401::internal::matches_machine(mid, machine_code, floating, allow_overdraft);
    if (!trust_limit || v20190401::internal::requires_lease_check(mid, matches, floating, source)) {
      unlimited = false;
    }
    // A blank historical registration is never evidence of a device match.
    if (machine_code.empty() || !matches) { continue; }
    if (!v20190401::internal::is_floating_machine(mid)) { return true; }

    auto lease = machine["FloatingExpires"];
    if (now != std::time_t(-1) && lease.is<std::uint64_t>() &&
        lease.as<std::uint64_t>() > static_cast<std::uint64_t>(now)) { return true; }
  }

  if (unlimited) { return true; }

  error.set(api::main(), Subsystem::Main, Main::MACHINE_CODE_NOT_ACTIVATED_OR_NO_KEY_ACTIVATION);
  return false;
}

} // namespace

optional<LicenseSignatureAlgorithm> detail::select_algorithm(basic_Error& error,
                                                             LicenseOptions const& options)
{
  auto const& text = options.public_key;
  const auto requested = options.signature_algorithm;
  const bool automatic = requested == LicenseSignatureAlgorithm::Auto;
  if (automatic || requested == LicenseSignatureAlgorithm::Rsa) {
    basic_Error local;
    RsaPublicKey::Verifier verifier(local);
    if (!local && RsaPublicKey::load(verifier, text)) {
      return LicenseSignatureAlgorithm::Rsa;
    }
  }
#ifdef CRYPTOLENS_ENABLE_ML_DSA
  if (automatic || requested == LicenseSignatureAlgorithm::MlDsa44) {
    auto key = read_ml_dsa_key(text);
    if (key && EVP_PKEY_is_a(key.get(), "ML-DSA-44") == 1) {
      return LicenseSignatureAlgorithm::MlDsa44;
    }
  }
#endif
  error.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
  return nullopt;
}

optional<RawLicenseKey> detail::SignedLicenseReader::read(basic_Error& error,
    std::string const& response_json, LicenseOptions const& options, int product_id,
    std::string const* license_key, std::string const* machine_code, bool floating,
    v20190401::internal::ActivationSource source)
{
  using namespace errors;
  if (error) { return nullopt; }
  if ((license_key && (license_key->empty() || license_key->find('\0') != std::string::npos)) ||
      (!license_key && machine_code) || options.public_key.size() > INT_MAX ||
      options.signature_algorithm == LicenseSignatureAlgorithm::Auto) {
    return fail(error, Subsystem::Main, Main::INCORRECT_INPUT_PARAMETER);
  }

  bool ml_dsa = options.signature_algorithm == LicenseSignatureAlgorithm::MlDsa44;
  ArduinoJson::JsonDocument response;
  if (response_json.size() > 8u * 1024 * 1024 || response_json.find('\0') != std::string::npos) {
    return fail(error, Subsystem::Json);
  }

  // Existing C++ RSA files contain the exact encoded payload and signature.
  const std::string prefix = "v20180502-";
  if (!ml_dsa && response_json.compare(0, prefix.size(), prefix) == 0) {
    auto split = response_json.find('-', prefix.size());
    if (split == std::string::npos) { return fail(error, Subsystem::Json); }
    response["result"] = 0;
    response["licenseKey"] = response_json.substr(prefix.size(), split - prefix.size());
    response["signature"] = response_json.substr(split + 1);
  } else if (deserializeJson(response, response_json)) {
    return fail(error, Subsystem::Json);
  }

  auto status = response["result"].as<ArduinoJson::JsonVariant>();
  auto encoded_payload = response[ml_dsa ? "signedPayload" : "licenseKey"].as<ArduinoJson::JsonVariant>();
  auto encoded_signature = response["signature"].as<ArduinoJson::JsonVariant>();
  if (!ml_dsa) {
    // Local RSA responses retain the legacy PascalCase envelope.
    if (status.isNull()) { status = response["Result"].as<ArduinoJson::JsonVariant>(); }
    if (encoded_payload.isNull()) { encoded_payload = response["LicenseKey"].as<ArduinoJson::JsonVariant>(); }
    if (encoded_signature.isNull()) { encoded_signature = response["Signature"].as<ArduinoJson::JsonVariant>(); }
  }
  if (!status.is<int>() || status.as<int>() != 0) {
    auto message = response["message"].as<const char*>();
    if (!message) { message = response["Message"].as<const char*>(); }
    return fail(error, Subsystem::Main, v20190401::internal::activate_parse_server_error_message(message));
  }
  if (!encoded_payload.is<const char*>() || !encoded_signature.is<const char*>()) {
    return fail(error, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
  }

  auto payload_text = encoded_payload.as<std::string>();
  auto signature_text = encoded_signature.as<std::string>();
  if (payload_text.find('\0') != std::string::npos || signature_text.find('\0') != std::string::npos) {
    return fail(error, Subsystem::Base64);
  }
  auto payload = v20190401::internal::b64_decode(payload_text);
  if (!payload || payload->empty() || signature_text.empty()) {
    return fail(error, Subsystem::Base64);
  }

#ifdef CRYPTOLENS_ENABLE_ML_DSA
  std::string expected_key_id;
  if (ml_dsa) {
    auto key = read_ml_dsa_key(options.public_key);
    auto signature = v20190401::internal::b64_decode(signature_text);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !context || !signature || signature->size() != 2420 ||
        EVP_PKEY_is_a(key.get(), "ML-DSA-44") != 1 ||
        EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestVerify(context.get(), signature->data(), signature->size(),
                         payload->data(), payload->size()) != 1) {
      return fail(error, Subsystem::SignatureVerifier);
    }
    expected_key_id = public_key_id(key.get());
  } else
#endif
  {
    RsaPublicKey::Verifier verifier(error);
    if (options.signature_algorithm != LicenseSignatureAlgorithm::Rsa || error ||
        !RsaPublicKey::load(verifier, options.public_key) ||
        !verifier.verify_message(error, *payload, signature_text)) {
      return fail(error, Subsystem::SignatureVerifier);
    }
  }

  ArduinoJson::JsonDocument signed_payload;
  if (deserializeJson(signed_payload, reinterpret_cast<const char*>(payload->data()), payload->size())) {
    return fail(error, Subsystem::Json);
  }

#ifdef CRYPTOLENS_ENABLE_ML_DSA
  if (ml_dsa) {
    if (expected_key_id.empty() || signed_payload["keyId"].as<std::string>() != expected_key_id
        || signed_payload["format"].as<std::string>() != "MLDsaV1"
        || signed_payload["algorithm"].as<std::string>() != "ML-DSA-44") {
      return fail(error, Subsystem::SignatureVerifier);
    }
  }

#endif
  auto license = ml_dsa ? signed_payload["license"].as<ArduinoJson::JsonVariantConst>()
                        : signed_payload.as<ArduinoJson::JsonVariantConst>();
  if (!license["ProductId"].is<int>() || (license_key && license["ProductId"].as<int>() != product_id)) {
    return fail(error, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
  }
  if (license_key) {
    // Verified requests require a signed key, even with restricted RSA access tokens.
    if (license["Key"].isNull()) {
      return fail(error, Subsystem::Main, Main::ACCESS_DENIED);
    }
    if (!license["Key"].is<const char*>() ||
        !v20190401::internal::same_license_key(license["Key"].as<std::string>(), *license_key)) {
      return fail(error, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
    }
  }
  if (machine_code && !valid_activation(error, license, *machine_code, floating, options, source)) {
    return nullopt;
  }

  std::string claims;
  if (ml_dsa) {
    serializeJson(license, claims);
  } else {
    claims.assign(payload->begin(), payload->end());
  }
  RawLicenseKey raw(std::move(payload_text), std::move(signature_text), std::move(claims));
  if (ml_dsa) { raw.signed_response_ = response_json; }
  return raw;
}

optional<LicenseKey> detail::as_license_key(basic_Error& error, optional<RawLicenseKey> raw)
{
  if (error || !raw) { return nullopt; }
  ResponseParser_ArduinoJson7 parser(error);
  auto info = parser.make_license_key_information(error, *raw);
  if (error || !info) { return nullopt; }
  return LicenseKey(std::move(*info), std::move(*raw));
}

optional<LicenseKey> load_configured_license(basic_Error& error, LicenseOptions const& options,
    std::string const& response_json, int product_id, std::string const& license_key,
    std::string const& machine_code, int floating_time_interval)
{
  if (error) { return nullopt; }
  if (floating_time_interval < 0 ||
      !detail::valid_activation_code(options, machine_code, floating_time_interval)) {
    error.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
    return nullopt;
  }
  auto algorithm = detail::select_algorithm(error, options);
  if (!algorithm) { return nullopt; }
  auto selected = options;
  selected.signature_algorithm = *algorithm;

  // A saved RSA GetKey response can hide both the limit and the registrations.
  // Its zero alone cannot establish that this device is authorized offline.
  if (*algorithm == LicenseSignatureAlgorithm::Rsa && !options.trust_zero_machine_limit) {
    selected.require_machine_match = true;
  }

  auto raw = detail::SignedLicenseReader::read(error, response_json, selected, product_id,
                                               &license_key, &machine_code, floating_time_interval > 0);
  auto result = detail::as_license_key(error, std::move(raw));
  if (error) { error.set_call(api::main(), errors::Call::BASIC_CRYPTOLENS_MAKE_LICENSE_KEY); }
  return result;
}

#ifdef CRYPTOLENS_ENABLE_ML_DSA
optional<std::string> verify_local_ml_dsa_license(std::string const& response_json,
    std::string const& trusted_public_key_pem, int product_id, std::string const& license_key)
{
  LicenseOptions options;
  options.public_key = trusted_public_key_pem;
  options.signature_algorithm = LicenseSignatureAlgorithm::MlDsa44;
  basic_Error error;
  auto raw = detail::SignedLicenseReader::read(error, response_json, options, product_id,
                                               &license_key, nullptr, false);
  if (!raw) { return nullopt; }
  return raw->get_license();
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

#endif

} // namespace latest
} // namespace cryptolens_io
