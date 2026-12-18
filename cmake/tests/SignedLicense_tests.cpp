#include <devolens/Key.hpp>
#include <cryptolens/Key.hpp>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/bn.h>

#ifdef CRYPTOLENS_TEST_NATIVE_RSA
#include <devolens/Client.hpp>
#include <cryptolens/core.hpp>
#include <cryptolens/MachineCodeComputer_static.hpp>
#ifdef _WIN32
#include <cryptolens/Configuration_Windows.hpp>
#else
#include <cryptolens/Configuration_Unix.hpp>
#endif
#endif

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace cl = cryptolens_io::latest;

namespace {

void require(bool ok, const char* message)
{
  if (!ok) { throw std::runtime_error(message); }
}

std::string base64(const unsigned char* data, std::size_t length)
{
  std::vector<unsigned char> buffer(4 * ((length + 2) / 3) + 1);
  int size = EVP_EncodeBlock(buffer.data(), data, static_cast<int>(length));
  require(size > 0, "Base64 encoding failed");
  return std::string(reinterpret_cast<const char*>(buffer.data()), size);
}

// Generate a disposable signer so the tests need neither live credentials nor a clock fixture.
struct Signer {
  bool ml;
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key;
  std::string compact, pem, key_id;

  explicit Signer(bool ml_dsa) : ml(ml_dsa), key(nullptr, EVP_PKEY_free)
  {
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> generator(
        EVP_PKEY_CTX_new_from_name(nullptr, ml ? "ML-DSA-44" : "RSA", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* generated = nullptr;
    require(generator && EVP_PKEY_keygen_init(generator.get()) == 1 &&
            EVP_PKEY_generate(generator.get(), &generated) == 1, "Key generation failed");
    key.reset(generated);

    int size = i2d_PUBKEY(key.get(), nullptr);
    require(size > 0, "Missing public key");
    std::vector<unsigned char> der(size);
    auto out = der.data();
    require(i2d_PUBKEY(key.get(), &out) == size, "Public key encoding failed");
    compact = base64(der.data(), der.size());
    pem = "-----BEGIN PUBLIC KEY-----\n";
    for (std::size_t i = 0; i < compact.size(); i += 64) { pem += compact.substr(i, 64) + "\n"; }
    pem += "-----END PUBLIC KEY-----\n";

    unsigned char digest[32];
    unsigned int length = 0;
    require(EVP_Digest(der.data(), der.size(), digest, &length, EVP_sha256(), nullptr) == 1 &&
            length == sizeof(digest), "Digest failed");
    for (auto byte : digest) {
      key_id += "0123456789abcdef"[byte >> 4];
      key_id += "0123456789abcdef"[byte & 15];
    }
  }

  std::string sign(std::string const& license, bool corrupt = false) const
  {
    std::string payload = ml ? "{\"format\":\"MLDsaV1\",\"algorithm\":\"ML-DSA-44\",\"keyId\":\""
        + key_id + "\",\"license\":" + license + "}" : license;
    auto bytes = reinterpret_cast<const unsigned char*>(payload.data());
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(ctx && EVP_DigestSignInit(ctx.get(), nullptr, ml ? nullptr : EVP_sha256(),
                                     nullptr, key.get()) == 1, "Signing initialization failed");
    std::size_t length = 0;
    require(EVP_DigestSign(ctx.get(), nullptr, &length, bytes, payload.size()) == 1 && length > 0,
            "Missing signature length");
    std::vector<unsigned char> signature(length);
    require(EVP_DigestSign(ctx.get(), signature.data(), &length, bytes, payload.size()) == 1,
            "Signing failed");
    if (corrupt) { signature[0] ^= 1; }
    std::string field = ml ? "signedPayload" : "licenseKey";
    return "{\"result\":0,\"" + field + "\":\"" + base64(bytes, payload.size()) +
        "\",\"signature\":\"" + base64(signature.data(), length) + "\"}";
  }
};

struct Transport {
  Transport() = default;
  explicit Transport(cl::basic_Error&) {}
  std::string response;
  int calls = 0;
  bool offline = false;
  std::string model_version, format, fields, friendly_name, interval;
  std::string token, product_id, license_key, machine_code;
  std::string endpoint;
  bool sent_empty_code = false;
  struct Request {
    Transport& parent;
    Request& add_argument(cl::basic_Error&, const char* name, const char* value) {
      if (std::string(name) == "token") { parent.token = value; }
      if (std::string(name) == "ProductId") { parent.product_id = value; }
      if (std::string(name) == "Key") { parent.license_key = value; }
      if (std::string(name) == "LicenseFormat") { parent.format = value; }
      if (std::string(name) == "FieldsToReturn") { parent.fields = value; }
      if (std::string(name) == "FriendlyName") { parent.friendly_name = value; }
      if (std::string(name) == "FloatingTimeInterval") { parent.interval = value; }
      if (std::string(name) == "ModelVersion") { parent.model_version = value; }
      if (std::string(name) == "MachineCode") {
        parent.machine_code = value;
        parent.sent_empty_code = parent.machine_code.empty();
      }
      return *this;
    }
    std::string make(cl::basic_Error& error) {
      ++parent.calls;
      if (parent.offline) {
        error.set(cl::api::main(), cl::errors::Subsystem::RequestHandler);
        return {};
      }
      return parent.response;
    }
  };
  Request post_request(cl::basic_Error&, const char*, const char* path) {
    endpoint = path;
    sent_empty_code = false;
    token.clear();
    product_id.clear();
    license_key.clear();
    machine_code.clear();
    model_version.clear();
    format.clear();
    fields.clear();
    friendly_name.clear();
    interval.clear();
    return Request{*this};
  }
};

const std::string key_fields = R"({"ProductId":42,"Key":"AbC","Created":1,"Period":1,"SignDate":1,)"
    R"("TrialActivation":false,"ID":394,)"
    R"("F1":true,"F2":false,"F3":false,"F4":false,"F5":false,"F6":false,"F7":false,"F8":false,)";

const std::string unlimited_with_history = key_fields +
    R"("Expires":4102444800,"Block":false,"MaxNoOfMachines":0,)"
    R"("ActivatedMachines":[{"Mid":"A","Time":1},{"Mid":"B","Time":2}]})";

#ifdef CRYPTOLENS_TEST_NATIVE_RSA
// Use the platform RSA verifier and the normal validators. Only the HTTP request is simulated.
#ifdef _WIN32
using NativeConfiguration = cl::Configuration_Windows_CheckExpires<cl::MachineCodeComputer_static>;
#else
using NativeConfiguration = cl::Configuration_Unix_CheckExpires<cl::MachineCodeComputer_static>;
#endif

static_assert(std::is_same<devolens::Client, cl::basic_Cryptolens<NativeConfiguration>>::value,
              "The Devolens client must use the existing platform configuration");

struct LegacyConfiguration : NativeConfiguration {
  using RequestHandler = Transport;
};

std::string rsa_modulus(Signer const& signer)
{
  BIGNUM* n = nullptr;
  require(EVP_PKEY_get_bn_param(signer.key.get(), "n", &n) == 1, "Missing RSA modulus");
  std::unique_ptr<BIGNUM, decltype(&BN_free)> modulus(n, BN_free);
  std::vector<unsigned char> bytes(BN_num_bytes(n));
  require(BN_bn2bin(n, bytes.data()) == static_cast<int>(bytes.size()), "RSA modulus encoding failed");

  return base64(bytes.data(), bytes.size());
}

void exercise_legacy_rsa()
{
  Signer signer(false);
  cl::basic_Error error;
  cl::api::main api;
  cl::basic_Cryptolens<LegacyConfiguration> sdk(error);
  auto& http = sdk.request_handler;
  sdk.signature_verifier.set_modulus_base64(error, rsa_modulus(signer));
  require(!error, "Legacy RSA setup");

  for (const auto& code : {std::string(" \t"), std::string("Device\0X", 8)}) {
    error.reset(api);
    sdk.machine_code_computer.set_machine_code(error, code);
    require(!sdk.activate(error, "token", 42, "abc") && error, "Invalid legacy machine code");
    error.reset(api);
    require(!sdk.activate_floating(error, "token", 42, "abc", 120) && error, "Invalid legacy floating ID");
  }
  error.reset(api);
  sdk.machine_code_computer.set_machine_code(error, "Device");
  require(!sdk.activate_floating(error, "token", 42, "abc", 0) && error && http.calls == 0,
          "Invalid legacy activation must not register a device");

  const auto fields = key_fields + R"("Expires":4102444800,)";
  error.reset(api);
  sdk.machine_code_computer.set_machine_code(error, "");
  http.response = signer.sign(fields + R"("Block":false,"MaxNoOfMachines":0,"ActivatedMachines":[]})");
  auto unlimited = sdk.activate(error, "token", 42, "abc");
  require(unlimited && !error && http.calls == 1 && http.endpoint == "/api/key/Activate" &&
          http.sent_empty_code, "Unlimited legacy activation needs only Activate permission");
  require(sdk.make_license_key(error, unlimited->to_string()) && !error, "Saved unlimited RSA license");
  require(sdk.activate_raw(error, "token", 42, "abc") && !error, "Unlimited raw activation");
  require(!sdk.make_license_key(error, unlimited->to_string(), 42, "abc") && error,
          "Checked legacy RSA loading cannot infer unlimited access from a zero");
  error.reset(api);
  sdk.trust_zero_machine_limit = true;
  require(sdk.make_license_key(error, unlimited->to_string(), 42, "abc") && !error,
          "An explicitly trusted unlimited RSA file still works offline");
  sdk.require_machine_match = true;
  const auto calls_before_match = http.calls;
  require(!sdk.activate(error, "token", 42, "abc") && error && http.calls == calls_before_match,
          "Requiring a device rejects an empty legacy ID before activation");
  error.reset(api);
  sdk.machine_code_computer.set_machine_code(error, "Device");
  require(!sdk.make_license_key(error, unlimited->to_string(), 42, "abc") && error,
          "A required device overrides a trusted legacy limit");
  error.reset(api);
  sdk.machine_code_computer.set_machine_code(error, "");
  sdk.require_machine_match = false;
  sdk.trust_zero_machine_limit = false;

  const std::string prefix = fields + R"("MaxNoOfMachines":1,)";
  http.response = signer.sign(prefix + R"("Block":false,"ActivatedMachines":[{"Mid":"","Time":1}]})");
  auto locked = sdk.activate(error, "token", 42, "abc");
  require(locked && !error && http.sent_empty_code && locked->check().is_on_right_machine(""),
          "A registered empty ID works for legacy node-locked activation");
  auto saved_locked = sdk.make_license_key(error, locked->to_string());
  require(saved_locked && !error && saved_locked->check().is_on_right_machine("") &&
          !saved_locked->check().is_on_right_machine("Other"), "Saved legacy node lock");
  require(sdk.activate_raw(error, "token", 42, "abc") && !error, "Legacy raw activation with an empty ID");

  http.response = signer.sign(prefix + R"("Block":false,"ActivatedMachines":[{"Mid":null,"Time":1},{"Mid":"Other","Time":2}]})");
  require(!sdk.activate(error, "token", 42, "abc") && error, "An empty ID must have a matching registration");
  error.reset(api);
  http.response = signer.sign(prefix + R"("Block":false,"ActivatedMachines":[{"Mid":"floating:","Time":1,"FloatingExpires":4102444800}]})");
  auto floating = sdk.activate_floating(error, "token", 42, "abc", 120);
  require(floating && !error && http.sent_empty_code && http.model_version == "3" &&
          floating->check().is_on_right_machine("floating:"), "Legacy floating activation with an empty ID");
  auto saved_floating = sdk.make_license_key(error, floating->to_string());
  require(saved_floating && !error && saved_floating->check().is_on_right_machine("floating:") &&
          !saved_floating->check().is_on_right_machine(""), "Saved floating seat stays distinct from a node lock");

  http.response = signer.sign(prefix + R"("Block":false,"ActivatedMachines":[{"Mid":"floating:","Time":1,"FloatingExpires":1}]})");
  require(!sdk.activate_floating(error, "token", 42, "abc", 120) && error, "An empty ID cannot extend a lease");
  error.reset(api);
  http.response = signer.sign(prefix + R"("Block":true,"ActivatedMachines":[{"Mid":"","Time":1}]})");
  require(!sdk.activate(error, "token", 42, "abc") && error &&
          error.get_reason(api) == cl::errors::Main::KEY_BLOCKED, "Blocked licenses stay blocked with empty IDs");

  const std::string seat = R"("ActivatedMachines":[{"Mid":"floating:Device","Time":1,"FloatingExpires":4102444800}]})";
  error.reset(api);
  sdk.machine_code_computer.set_machine_code(error, "Device");
  http.response = signer.sign(fields + R"("Block":false,"MaxNoOfMachines":0,"ActivatedMachines":[null]})");
  auto inspected = sdk.get_key(error, "token", 42, "abc");
  require(inspected && !error && !sdk.make_license_key(error, inspected->to_string(), 42, "abc") && error,
          "The legacy RSA verifier cannot infer registration from a hidden list");
  error.reset(api);

  // The publisher removed a two-device limit. The current device is a third one.
  const auto old_devices = R"("Block":false,"ActivatedMachines":[{"Mid":"A","Time":1},{"Mid":"B","Time":2}]})";
  http.response = signer.sign(unlimited_with_history);
  auto third = sdk.activate(error, "token", 42, "abc");
  require(third && !error, "Legacy RSA allows a new device after removing the limit");
  require(sdk.activate_floating(error, "token", 42, "abc", 120) && !error,
          "Old registrations do not block unlimited legacy floating activation");
  require(!sdk.make_license_key(error, third->to_string(), 42, "abc") && error,
          "Legacy online compatibility does not grant offline access");
  error.reset(api);

  sdk.require_machine_match = true;
  require(!sdk.activate(error, "token", 42, "abc") && error,
          "An explicit match still takes priority over a zero limit");
  error.reset(api);
  sdk.require_machine_match = false;

  http.response = signer.sign(fields + R"("MaxNoOfMachines":2,)" + old_devices);
  require(!sdk.activate(error, "token", 42, "abc") && error, "A positive limit still requires registration");
  error.reset(api);
  http.response = signer.sign(fields +
      R"("Block":false,"MaxNoOfMachines":0,"ActivatedMachines":[{"Mid":"floating:Device","Time":1,"FloatingExpires":1}]})");
  require(!sdk.activate_floating(error, "token", 42, "abc", 120) && error,
          "A zero limit cannot extend an expired floating lease");
  error.reset(api);

  const auto registration = R"("Block":false,"ActivatedMachines":[{"Mid":"Device","Time":1}]})";
  auto hidden = prefix;
  const std::string visible_key = R"("AbC")";
  hidden.replace(hidden.find(visible_key), visible_key.size(), "null");
  http.response = signer.sign(hidden + registration);
  auto restricted = sdk.activate(error, "token", 42, "abc");
  require(restricted && !error && !restricted->get_key() &&
          sdk.make_license_key(error, restricted->to_string()) && !error,
          "Legacy online activation and signature-only inspection still allow a hidden key");
  require(!sdk.make_license_key(error, restricted->to_string(), 42, "abc") && error &&
          error.get_reason(api) == cl::errors::Main::ACCESS_DENIED,
          "A checked offline load needs the signed license key");
  error.reset(api);
  http.response = signer.sign(prefix + registration);
  auto registered = sdk.activate(error, "token", 42, "abc");
  require(registered && !error && sdk.make_license_key(error, registered->to_string(), 42, "ABC") && !error,
          "The checked legacy verifier accepts a matching registration and ignores key capitalization");
  require(!sdk.make_license_key(error, registered->to_string(), 42, "other") && error,
          "The checked legacy verifier must match the signed key");
  error.reset(api);

  http.response = signer.sign(prefix + R"("Block":false,)" + seat);
  auto license = sdk.get_key(error, "token", 42, "abc");
  require(license && !error && http.model_version == "3" &&
          license->check().is_on_right_machine("floating:Device"), "GetKey must request signed leases");
  require(sdk.activate_floating(error, "token", 42, "ABC", 120) && !error &&
          http.model_version == "3", "Legacy floating activation");
  auto saved = sdk.make_license_key(error, license->to_string());
  require(saved && !error && saved->check().has_feature(1) &&
          saved->check().is_on_right_machine("floating:Device"), "Legacy saved seat");

  http.response = signer.sign(prefix + R"("Block":true,)" + seat);
  require(sdk.get_key(error, "token", 42, "abc") && !error, "Blocked licenses remain inspectable");
  require(!sdk.activate_floating(error, "token", 42, "abc", 120) && error &&
          error.get_reason(api) == cl::errors::Main::KEY_BLOCKED, "Blocked floating license");
  error.reset(api);
  require(!sdk.activate(error, "token", 42, "abc") && error &&
          error.get_reason(api) == cl::errors::Main::KEY_BLOCKED, "Blocked activation");

  for (const auto& response : {std::string("invalid"), signer.sign("{}"), signer.sign("{}", true),
                               std::string(R"({"result":0,"licenseKey":"e30=","signature":" "})")}) {
    error.reset(api);
    auto result = cryptolens_io::v20190401::handle_activate(
        error, sdk.response_parser, sdk.signature_verifier, response);
    require(!result && error, "Legacy failures return an empty optional");
  }
  error.reset(api);
  sdk.signature_verifier.set_modulus_base64(error, "");
  require(static_cast<bool>(error), "Empty RSA modulus");
}

void exercise_public_key()
{
  // Compile and link the public six-argument call with the real platform client.
  // An invalid public key stops before any HTTP request can be sent.
  using devolens::Key;
  using devolens::Error;

  Error invalid;
  require(!Key::Activate(invalid, "token", "invalid", 42, "abc", "Device") &&
          invalid.get_reason() == cl::errors::Main::INCORRECT_INPUT_PARAMETER,
          "Default Key::Activate rejects an invalid public key");
  invalid.reset();
  cl::LicenseOptions invalid_options;
  require(!cl::Key::Activate(invalid, "token", invalid_options, 42, "abc", "Device") && invalid,
          "Default Key::Activate also validates the key supplied in LicenseOptions");

  Signer rsa(false), ml(true);
  const auto modulus = rsa_modulus(rsa);
  const auto xml = "<RSAKeyValue><Modulus>" + modulus +
                   "</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";

  cl::basic_Error error;
  cl::api::main api;
  cl::basic_Cryptolens<LegacyConfiguration> sdk(error);
  auto& http = sdk.request_handler;
  sdk.machine_code_computer.set_machine_code(error, "Device");
  const auto fields = key_fields + R"("Expires":4102444800,"MaxNoOfMachines":1,)";
  const auto locked = fields + R"("Block":false,"ActivatedMachines":[{"Mid":"Device","Time":1}],)"
      R"("GlobalId":4294967299,"DataObjects":[)"
      R"({"Id":4294967300,"Name":"large","StringValue":"test","IntValue":1},)"
      R"({"Id":7,"Name":"cryptolens_features","StringValue":"[\"reports\"]","IntValue":0}]})";
  std::string previous;

  for (auto signer : {&rsa, &ml}) {
    error.reset(api);
    sdk.set_public_key(error, signer->ml ? signer->compact : xml);
    require(!error, "Set the trusted public key");
    http.response = signer->sign(locked);
    cl::optional<cl::LicenseKey> license = sdk.activate(error, "token", 42, "abc", 13, "Laptop");
    require(license && !error && license->check().has_feature(1).has_not_feature(2) &&
            license->get_id() && *license->get_id() == 394, "Same handle, same typed license");
    require(http.fields == "13" && http.friendly_name == "Laptop" &&
            (signer->ml ? http.format == "MLDsaV1" && http.model_version.empty()
                        : http.format.empty() && http.model_version == "3"), "Activation request format");
    require(license->get_global_id64() && *license->get_global_id64() == 4294967299LL &&
            !license->get_global_id() && license->get_data_objects() &&
            license->get_data_objects()->size() == 2 &&
            license->get_data_objects()->front().get_id64() == 4294967300LL &&
            sdk.license_key_has_template_feature(error, *license, "reports") && !error,
            "A signed 64-bit ID must not disable template features");
    auto saved = license->to_string();
    require(signer->ml ? saved == http.response : saved.find("v20180502-") == 0, "Saved license format");
    if (!signer->ml) {
      cl::basic_Cryptolens<LegacyConfiguration> legacy(error);
      legacy.signature_verifier.set_modulus_base64(error, modulus);
      auto old = legacy.make_license_key(error, saved);
      require(old && !error && sdk.make_license_key(error, old->to_string(), 42, "abc"),
              "Legacy and unified RSA handles read each other's files");
    }
    require(sdk.activate_raw(error, "token", 42, "abc") && !error, "Raw activation");
    auto retrieved = sdk.get_key(error, "token", 42, "ABC", 13);
    require(retrieved && !error && retrieved->get_f1() && http.fields == "13" &&
            http.endpoint == "/api/key/GetKey", "GetKey uses the selected algorithm");
    auto calls = http.calls;
    auto restored = sdk.make_license_key(error, saved);
    require(restored && !error && restored->to_string() == saved && restored->get_f1(),
            "Original offline workflow");
    auto offline = sdk.make_license_key(error, saved, 42, "ABC");
    require(offline && !error && http.calls == calls &&
            offline->get_global_id64() && *offline->get_global_id64() == 4294967299LL &&
            sdk.license_key_has_template_feature(error, *offline, "reports") && !error,
            "Checked offline workflow preserves IDs and template features");
    require(!sdk.make_license_key(error, saved, 43, "ABC") && error, "Offline product mismatch");
    error.reset(api);
    require(!sdk.make_license_key(error, saved, 42, "other") && error, "Offline key mismatch");
    error.reset(api);
    sdk.machine_code_computer.set_machine_code(error, "Other");
    require(!sdk.make_license_key(error, saved, 42, "abc") && error, "Offline machine mismatch");
    error.reset(api);
    sdk.machine_code_computer.set_machine_code(error, "Device");

    if (!previous.empty()) {
      require(!sdk.make_license_key(error, previous) && error, "No fallback to a previous RSA key");
      error.reset(api);
    }
    previous = saved;
    sdk.set_public_key(error, signer->pem);
    require(sdk.make_license_key(error, saved, 42, "abc") && !error, "PEM and dashboard key agree");
    require(!sdk.activate(error, "token", 43, "abc") && error, "Wrong product");
    error.reset(api);
    require(!sdk.get_key(error, "token", 42, "other") && error, "Wrong key");
    error.reset(api);
    http.response = signer->sign(locked, true);
    require(!sdk.make_license_key(error, http.response) && error, "Signature check on saved response");
    error.reset(api);
    http.response = signer->sign(fields + R"("Block":true,"ActivatedMachines":[{"Mid":"Device","Time":1}]})");
    auto blocked = sdk.get_key(error, "token", 42, "abc");
    require(blocked && !error && blocked->get_block(), "A blocked license remains inspectable");
    require(!sdk.make_license_key(error, blocked->to_string(), 42, "abc") && error, "Blocked offline");
    error.reset(api);
    http.response = signer->sign(key_fields + R"("Expires":1,"Block":false,"MaxNoOfMachines":0})");
    require(!sdk.activate(error, "token", 42, "abc") && error &&
            error.get_reason(api) == cl::errors::Main::KEY_EXPIRED, "Handle checks expiry");
    error.reset(api);
    http.response = signer->sign(fields +
        R"("Block":false,"ActivatedMachines":[{"Mid":"floating:Device","Time":1,"FloatingExpires":4102444800}]})");
    auto seat = sdk.activate_floating(error, "token", 42, "abc", 120);
    require(seat && !error && http.interval == "120" &&
            sdk.make_license_key(error, seat->to_string(), 42, "abc", 120), "Floating round trip");
    http.response = signer->sign(fields +
        R"("Block":false,"ActivatedMachines":[{"Mid":"floating:Device","Time":1,"FloatingExpires":1}]})");
    require(!sdk.make_license_key(error, http.response, 42, "abc", 120) && error, "Expired lease");
    error.reset(api);
    sdk.machine_code_computer.set_machine_code(error, "");
    http.response = signer->sign(key_fields + R"("Expires":4102444800,"Block":false,"MaxNoOfMachines":0})");
    require(sdk.activate(error, "token", 42, "abc") && !error, "Unlimited activation without a device");
    sdk.machine_code_computer.set_machine_code(error, "Device");
    http.response = signer->sign(key_fields +
        R"("Expires":4102444800,"Block":false,"MaxNoOfMachines":0,"ActivatedMachines":[null]})");
    auto inspected = sdk.get_key(error, "token", 42, "abc");
    require(inspected && !error, "GetKey can inspect a license with a null device placeholder");
    auto checked = sdk.make_license_key(error, inspected->to_string(), 42, "abc");
    if (signer->ml) {
      require(checked && !error, "An explicit ML-DSA zero is authoritative");
    } else {
      require(!checked && error, "An ambiguous RSA GetKey response is not proof of activation");
      error.reset(api);
      http.response = signer->sign(unlimited_with_history);
      auto third = sdk.activate(error, "token", 42, "abc");
      require(third && !error, "RSA set_public_key accepts old registrations online");
      require(sdk.activate_raw(error, "token", 42, "abc") && !error, "Raw RSA activation accepts old registrations");
      require(sdk.activate_floating(error, "token", 42, "abc", 120) && !error,
              "Old device registrations are not floating leases");
      require(!sdk.make_license_key(error, third->to_string(), 42, "abc") && error,
              "Online activation must not enable offline trust on the handle");
      error.reset(api);

      sdk.require_machine_match = true;
      require(!sdk.activate(error, "token", 42, "abc") && error, "An explicit device match remains mandatory");
      error.reset(api);
      sdk.require_machine_match = false;
    }
    sdk.trust_zero_machine_limit = true;
    require(sdk.make_license_key(error, inspected->to_string(), 42, "abc") && !error,
            "The handle accepts a confirmed unlimited license offline");
    sdk.require_machine_match = true;
    require(!sdk.make_license_key(error, inspected->to_string(), 42, "abc") && error,
            "A mandatory match overrides the handle's trusted limit");
    error.reset(api);
    sdk.require_machine_match = false;
    sdk.trust_zero_machine_limit = false;
    calls = http.calls;
    sdk.set_public_key(error, "invalid");
    require(static_cast<bool>(error), "Reject an invalid replacement key");
    error.reset(api);
    require(!sdk.activate(error, "token", 42, "abc") && error && http.calls == calls,
            "Invalid replacement disables the previous key before HTTP");
  }
}

#endif

void exercise(bool ml)
{
  Signer signer(ml);
  devolens::LicenseOptions options;
  options.public_key = ml ? signer.compact : signer.pem;
  devolens::Error error;
  cl::api::main api;
  Transport handler;
  std::string saved;
  auto activate = [&](int interval, std::string const& machine = "Device") -> cl::optional<cl::LicenseKey> {
    error.reset(api);
    return cl::activate_configured(error, handler, options, "token", 42, "aBc", machine, interval, &saved);
  };
  auto get = [&]() -> cl::optional<cl::LicenseKey> {
    error.reset(api);
    return cl::get_key_configured(error, handler, options, "token", 42, "aBc", &saved);
  };
  auto load = [&](std::string const& data, std::string const& machine, int interval = 0) -> cl::optional<cl::LicenseKey> {
    error.reset(api);
    return devolens::load_configured_license(error, options, data, 42, "ABC", machine, interval);
  };

  const std::string identity = key_fields + R"("Block":false,)";
  const std::string locked = R"("MaxNoOfMachines":1,"ActivatedMachines":[{"Mid":"Device","Time":1}]})";
  const std::string valid = identity + R"("Expires":4102444800,)" + locked;
  handler.response = signer.sign(identity +
      R"("Expires":4891363200,"MaxNoOfMachines":1,"ActivatedMachines":[{"Mid":"Device","Time":1,"FriendlyName":"Laptop"}]})");

  cl::optional<cl::LicenseKey> license = devolens::Key::Activate(
      error, handler, "token", options.public_key, 42, "aBc", "Device");
  require(license && !error && license->get_f1() && license->check().is_on_right_machine("Device"),
          "Key::Activate returns a verified LicenseKey");
  require(handler.calls == 1 && handler.endpoint == "/api/key/Activate" &&
          handler.token == "token" && handler.product_id == "42" &&
          handler.license_key == "aBc" && handler.machine_code == "Device" &&
          (ml ? handler.format == "MLDsaV1" : handler.model_version == "3"),
          "Key::Activate forwards the supplied values and selects the signature algorithm");
  auto restored = load(license->to_string(), "Device");
  require(restored && !error && restored->get_expires() == 4891363200ULL &&
          restored->get_activated_machines() && restored->get_activated_machines()->size() == 1 &&
          restored->get_activated_machines()->front().get_friendly_name() &&
          *restored->get_activated_machines()->front().get_friendly_name() == "Laptop",
          "Key::Activate preserves a post-2106 expiry and signed friendly name offline");
  require(!cl::Key::Activate(error, handler, "token", options.public_key, 43, "aBc", "Device") && error,
          "Key::Activate rejects a different signed product");
  const auto calls = handler.calls;
  require(!cl::Key::Activate(error, handler, "token", options.public_key, 42, "aBc", "Device") &&
          handler.calls == calls, "Key::Activate respects an existing error");
  error.reset(api);
  require(!cl::Key::Activate(error, handler, "token", options.public_key, 42, "aBc", "Other") && error,
          "Key::Activate enforces the device registration");
  error.reset(api);
  require(!cl::Key::Activate(error, handler, "token", options.public_key, 42, "Wrong", "Device") && error,
          "Key::Activate rejects a different signed license key");

  handler.response = signer.sign(valid);
  auto claims = activate(0);
  require(claims && !error && claims->get_key() && *claims->get_key() == "AbC" &&
          claims->get_f1() && !claims->get_f2() && claims->check().is_on_right_machine("Device"),
          "Case-insensitive activation returns a typed license");
  auto reloaded = load(claims->to_string(), "Device");
  require(reloaded && !error && reloaded->get_id() && *reloaded->get_id() == 394,
          "Configured loading accepts LicenseKey::to_string");
  require(ml || handler.model_version == "3", "RSA must request the signed lease expiration");
  require(saved == handler.response && load(saved, "Device") && !error, "Activation round trip");
  require(!load(saved, "device") && error, "Machine codes must remain case-sensitive");
  require(get() && !error && saved == handler.response, "GetKey round trip");
  const auto cached = saved;
  handler.response = signer.sign(R"({"ProductId":42,"Key":"AbC","Block":false,"Expires":4102444800,"MaxNoOfMachines":0})");
  require(!activate(0) && error && saved == cached, "Incomplete typed license cannot replace saved data");
  handler.response = cached;
  error.reset(api);
  int initial_calls = handler.calls;
  const std::string truncated("abc\0other", 9);
  require(!cl::activate_configured(error, handler, options, "token", 42, truncated, "Device") && error,
          "Do not send a truncated license key");
  error.reset(api);
  require(!cl::get_key_configured(error, handler, options, truncated, 42, "abc") && error,
          "Do not send a truncated token");
  const auto original_url = options.server_url;
  options.server_url += std::string("\0ignored", 8);
  require(!activate(0) && error && handler.calls == initial_calls, "Do not send a truncated server URL");
  options.server_url = original_url;
  for (const auto& code : {std::string(), std::string(" \t"), std::string("Device\0X", 8)}) {
    error.reset(api);
    require(!cl::activate_configured(error, handler, options, "token", 42, "aBc", code, 120, &saved)
            && error && error.get_reason(api) == cl::errors::Main::INCORRECT_INPUT_PARAMETER,
            "Invalid machine code");
    if (!code.empty()) {
      require(!activate(0, code) && error, "Reject malformed codes during ordinary activation");
    }
    require(handler.calls == initial_calls && saved == cached, "Invalid codes must not reach the server");
    require(!load(saved, code) && error, "Locked licenses require a valid machine code offline");
  }
  handler.offline = true;
  require(!activate(0) && error && saved == cached, "Failed activation keeps the saved response");
  require(!get() && error && saved == cached, "Failed GetKey keeps the saved response");
  require(load(saved, "Device") && !error, "The original response can still be verified offline");
  handler.offline = false;
  if (ml) {
    require(cl::verify_local_ml_dsa_license(saved, signer.compact, 42, "aBc") &&
            !cl::verify_local_ml_dsa_license(saved, signer.compact + std::string("\0x", 2), 42, "aBc"),
            "The local verifier must read the entire trusted key");
    options.public_key = signer.pem;
    require(activate(0) && !error, "ML-DSA PEM");
    auto original_id = signer.key_id;
    signer.key_id[0] = signer.key_id[0] == '0' ? '1' : '0';
    handler.response = signer.sign(valid);
    require(!activate(0) && error, "Mismatched signed key ID");
    signer.key_id = original_id;
  }

  handler.response = signer.sign(identity + R"("Expires":1,)" + locked);
  require(!activate(0) && error && saved == cached &&
          error.get_reason(api) == cl::errors::Main::KEY_EXPIRED, "Expired activation");
  require(get() && !error && saved == handler.response && !load(saved, "Device") && error,
          "A successful GetKey replaces the saved response, even for an expired license");
  if (ml) {
    error.reset(api);
    require(!cl::activate_hosted_ml_dsa_license(error, handler, "token", signer.compact,
                                                42, "abc", "Device") && error, "Hosted expiry");
  }
  options.check_expiry = false;
  require(activate(0) && !error && load(saved, "Device"), "Explicit expiry opt-out");
  require(!load(saved, "Other") && error, "Ignoring expiry still checks the machine");
  options.check_expiry = true;

  handler.response = signer.sign(identity + locked);
  require(!activate(0) && error, "Missing expiry");
  for (const auto& field : {"", "\"Block\":null,", "\"Block\":0,", "\"Block\":\"false\","}) {
    handler.response = signer.sign(key_fields + field + R"("Expires":4102444800,)" + locked);
    require(!activate(0) && error && error.get_subsystem(api) == cl::errors::Subsystem::Json,
            "Block must be a signed Boolean");
    require(!load(handler.response, "Device") && error, "Invalid Block rejected offline");
  }
  handler.response = signer.sign(key_fields + R"("Expires":4102444800,"Block":true,)" + locked);
  require(!activate(0) && error && get() && !error && !load(saved, "Device") && error,
          "GetKey can inspect a blocked license without authorizing activation");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"ActivatedMachines":[{"Mid":"Device","Time":1}]})");
  require(activate(0) && !error, "Restricted machine limit");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":2,"ActivatedMachines":[{"Mid":null,"Time":1},{"Mid":"Device","Time":2}]})");
  require(activate(0) && load(saved, "Device") && !error, "A missing historical ID cannot hide the current device");
  require(!load(saved, "Other") && error, "A missing historical ID cannot authorize another device");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":1,"ActivatedMachines":[{"Mid":"Other","Time":1}]})");
  require(!activate(0) && error, "Wrong machine");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0})");
  require(activate(0) && !error, "Unlimited devices");
  const int before_empty = handler.calls;
  require(activate(0, "") && !error && handler.calls == before_empty + 1 &&
          handler.endpoint == "/api/key/Activate" && handler.sent_empty_code,
          "An empty machine code still uses Activate and sends exactly one request");
  if (!ml) {
    require(!load(saved, "") && error, "An ambiguous RSA zero cannot authorize an empty ID offline");
    options.trust_zero_machine_limit = true;
  }
  require(load(saved, "") && !error, "A confirmed unlimited license works offline without a machine code");
  options.trust_zero_machine_limit = false;
  require(!load(saved, "", 120) && error, "Floating use always needs a machine code");
  if (ml) {
    error.reset(api);
    require(cl::activate_hosted_ml_dsa_license(error, handler, "token", signer.compact,
                                              42, "abc", "") && !error, "Unlimited hosted ML-DSA activation");
  }

  const auto unlimited = saved;
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":1,"ActivatedMachines":[{"Mid":"","Time":1}]})");
  require(!activate(0, "") && error && !load(handler.response, "") && error && saved == unlimited,
          "A blank registration cannot satisfy a device lock or replace the saved license");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"ActivatedMachines":[]})");
  require(!activate(0, "") && error && !load(handler.response, "") && error,
          "An omitted limit cannot authorize an empty code");
  handler.response = signer.sign(key_fields + R"("Block":true,"Expires":4102444800,"MaxNoOfMachines":0})");
  require(!activate(0, "") && error && !load(handler.response, "") && error && saved == unlimited,
          "An unlimited license must still be unblocked");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[]})");
  require(activate(120) && !error, "Unlimited license with a requested floating interval");
  if (!ml) {
    require(!load(saved, "Other", 120) && error, "A hidden RSA limit does not grant a floating seat");
    options.trust_zero_machine_limit = true;
  }
  require(load(saved, "Other", 120) && !error, "A confirmed unlimited license has no lease to renew");
  options.trust_zero_machine_limit = false;
  options.require_machine_match = true;
  const int before_strict = handler.calls;
  require(!activate(0, "") && error && handler.calls == before_strict && !load(saved, "") && error,
          "Mandatory device checks reject empty IDs before activation and offline");
  require(!activate(120) && error && !load(saved, "Device") && error,
          "A registration is required when the application explicitly requests one");
  options.require_machine_match = false;

  // A locally managed license can have unlimited capacity but require an assignment.
  const auto hosted_url = options.server_url;
  options.server_url = "https://licenses.internal/";
  const int before_local = handler.calls;
  require(!activate(0, "") && error && handler.calls == before_local && !load(saved, "") && error,
          "Local named licenses require an ID before activation and offline");
  require(!activate(0) && error && !load(handler.response, "Device") && error,
          "A local license with no assignments cannot authorize a device");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[{"Mid":"Device","Time":1}]})");
  require(activate(0) && load(saved, "Device") && !error, "Local named assignment");
  require(!load(saved, "Other") && error, "A local assignment cannot be moved offline");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[{"Mid":"Other","Time":1}]})");
  require(!activate(0) && error, "A different local assignment cannot authorize activation");
  options.trust_zero_machine_limit = true;
  require(activate(0) && load(saved, "Device") && !error, "Explicitly trusted publisher response through a proxy");
  options.require_machine_match = true;
  require(!activate(0) && error && !load(saved, "Device") && error, "Named assignments take priority");
  options.trust_zero_machine_limit = false;
  options.require_machine_match = false;
  options.server_url = hosted_url + "/";

  // A restricted GetKey response can be signed correctly without proving activation.
  if (!ml) {
    for (const auto& devices : {"null", "[]", "[null]"}) {
      handler.response = signer.sign(identity +
          R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":)" + devices + "}");
      auto inspected = get();
      require(inspected && !error, "Inspection remains available with a hidden device list");
      require(!load(saved, "Device") && error && !load(inspected->to_string(), "Device") && error,
              "Neither the RSA response nor its compact file can grant unverified unlimited access");
    }
  }

  // A restricted RSA token can hide the real limit by returning zero.
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[{"Mid":"Device","Time":1}]})");
  require(activate(0) && !error && load(saved, "Device"), "Zero limit with a matching registration");
  if (!ml) {
    require(!load(saved, "Other") && error, "A hidden RSA limit must not override a registration");
  }

  // Devices A and B remain listed after the publisher removes the limit.
  handler.response = signer.sign(unlimited_with_history);
  error.reset(api);
  auto third = devolens::Key::Activate(error, handler, "token", options.public_key, 42, "abc", "C");
  require(third && !error && !third->check().is_on_right_machine("C"),
          "Unlimited activation succeeds without adding C to the signed registrations");
  auto with_options = cl::Key::Activate(error, handler, "token", options, 42, "abc", "C");
  require(with_options && !error && !options.trust_zero_machine_limit,
          "Key::Activate accepts old registrations without changing the caller's options");
  require(activate(120) && !error, "Old registrations do not require a new floating seat");
  require(activate(0) && !error, "Hosted activation accepts an unlimited license with old registrations");
  if (!ml) {
    require(!load(saved, "Device") && error && !load(with_options->to_string(), "C") && error,
            "The same RSA response and its saved file still require a matching device offline");
    require(activate(0, "") && !error && !load(saved, "") && error,
            "An unlimited online activation with an empty ID cannot grant offline RSA access");
    options.trust_zero_machine_limit = true;
  }
  require(load(with_options->to_string(), "C") && !error, "A confirmed zero permits offline use on C");
  options.require_machine_match = true;
  require(!cl::Key::Activate(error, handler, "token", options, 42, "abc", "Device") && error,
          "A mandatory device match takes priority in Key::Activate");
  options.require_machine_match = false;
  require(activate(0) && !error && load(saved, "Device"),
          "A confirmed unlimited license can retain old registrations");
  require(activate(0, "") && load(saved, "") && !error,
          "A trusted zero allows an empty ID even with old registrations");

  options.require_machine_match = true;
  require(!activate(0) && error && !load(saved, "Device") && error,
          "Explicit registration requirements take precedence over a trusted limit");
  options.require_machine_match = false;
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":1,"ActivatedMachines":[{"Mid":"Other","Time":1}]})");
  require(!activate(0) && error, "Trusting zero cannot override a positive limit");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"ActivatedMachines":[]})");
  require(!activate(120) && error, "An omitted limit is not an unlimited license");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[null,{"Mid":"floating:Device","Time":1,"FloatingExpires":1}]})");
  require(!activate(120) && error && !load(handler.response, "Other", 120) && error,
          "A zero limit must not override an expired seat for floating requests");
  require(!load(handler.response, "floating:Device") && error, "A direct seat match must still check expiry");
  require(load(handler.response, "Other") && !error,
          "An old lease expiring cannot disable ordinary use of a confirmed unlimited license");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[null,{"Mid":"floating:Device","Time":1,"FloatingExpires":4102444800}]})");
  require(activate(0) && load(saved, "Other") && !error, "Ordinary use can ignore a previous floating seat");
  require(activate(120) && !error, "A matching floating seat with a zero limit");
  require(!cl::load_configured_license(error, options, saved, 42, "aBc", "Other", 120) && error,
          "A floating seat with a zero limit remains bound to the machine");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[{"Mid":"floating:Other","Time":1,"FloatingExpires":4102444800}]})");
  require(activate(0) && load(saved, "Device") && !error, "An unrelated seat cannot block ordinary activation");
  require(!activate(120) && error && !load(saved, "Device", 120) && error, "Floating use still needs its own seat");
  options.trust_zero_machine_limit = false;
  require(activate(0) && !error, "An unrelated floating seat cannot block ordinary hosted activation");
  if (!ml) {
    require(!load(saved, "Device") && error, "A zero RSA limit cannot override a different seat offline");
  }
  options.server_url = "https://licenses.internal";
  require(!activate(0) && error && !load(handler.response, "Device") && error, "Local seats remain mandatory");
  require(load(handler.response, "Other", 120) && !error, "A local floating lease still works on its device");
  options.server_url = hosted_url;
  handler.response = signer.sign(identity + R"("Expires":4102444800,"ActivatedMachines":[null,{"Mid":"floating:Device","Time":1,"FloatingExpires":4102444800}]})");
  require(activate(120) && !error, "Floating activation");
  require(cl::load_configured_license(error, options, saved, 42, "aBc", "Device", 120) && !error,
          "Floating license round trip");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"ActivatedMachines":[{"Mid":"floating:Device","Time":1,"FloatingExpires":1}]})");
  require(!activate(120) && error, "Expired floating lease");
  error.reset(api);
  require(!cl::load_configured_license(error, options, handler.response, 42, "aBc", "Device", 120) && error,
          "The same device cannot reuse an expired lease offline");
  handler.response = signer.sign(identity + R"("Expires":4102444800,"MaxNoOfMachines":0,"ActivatedMachines":[{"Mid":"floating:Device","Time":4102444800}]})");
  options.check_expiry = false;
  require(!activate(120) && error, "Time cannot replace a signed lease expiry");
  error.reset(api);
  require(!cl::load_configured_license(error, options, handler.response, 42, "abc", "Device", 120) && error,
          "Offline loading cannot reconstruct or extend a missing lease");
  options.check_expiry = true;
  options.trust_zero_machine_limit = false;

  handler.response = signer.sign(R"({"ProductId":43,"Key":"AbC"})");
  require(!get() && error, "Wrong product");
  handler.response = signer.sign(R"({"ProductId":42,"Key":"Other"})");
  require(!get() && error, "Wrong key");
  handler.response = signer.sign(R"({"ProductId":42,"Key":null})");
  require(!get() && error && error.get_reason(api) == cl::errors::Main::ACCESS_DENIED, "Hidden key");
  const auto last_verified = saved;
  handler.response = signer.sign(valid, true);
  require(!activate(0) && error && !load(handler.response, "Device") && error, "Invalid signature");
  handler.response = R"({"result":1,"message":"Access denied."})";
  require(!get() && error && error.get_reason(api) == cl::errors::Main::ACCESS_DENIED, "Server error");
  handler.response = "invalid";
  require(!get() && error && saved == last_verified, "Verification failures keep the last signed response");

  handler.response = signer.sign(identity + "\"Notes\":\"" + std::string(70000, 'x') +
                                 R"(","Expires":4102444800,)" + locked);
  require(activate(0) && load(saved, "Device") && !error, "Large signed license");
  const auto last_activation = saved;
  int before = handler.calls;
  options.signature_algorithm = ml ? cl::LicenseSignatureAlgorithm::Rsa : cl::LicenseSignatureAlgorithm::MlDsa44;
  require(!activate(0) && error && handler.calls == before, "Mismatched algorithm must stop before activation");
  options.signature_algorithm = cl::LicenseSignatureAlgorithm::Auto;
  options.public_key = "invalid";
  require(!activate(0) && error && handler.calls == before && saved == last_activation,
          "Invalid key must stop before activation without clearing the saved response");
}

} // namespace

int main()
{
  try {
#ifdef CRYPTOLENS_TEST_NATIVE_RSA
    exercise_legacy_rsa();
    exercise_public_key();
#endif
    exercise(false);
    exercise(true);
    return 0;
  } catch (std::exception const& error) {
    std::cerr << error.what() << std::endl;
    return 1;
  }
}
