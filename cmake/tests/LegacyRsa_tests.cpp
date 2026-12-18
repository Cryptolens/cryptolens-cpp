#include "LicenseTestSupport.hpp"

#include <iostream>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include <algorithm>
#include <vector>
#else
#include "OpenSslTestSigner.hpp"
#endif

namespace {

#ifdef _WIN32
// Sign test responses in memory with the same Windows APIs available to an
// RSA-only build. No key container or OpenSSL installation is needed.
std::string base64(const BYTE* data, DWORD size)
{
  const DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
  DWORD length = 0;
  require(CryptBinaryToStringA(data, size, flags, nullptr, &length), "Base64 size");
  std::vector<char> encoded(length);
  require(CryptBinaryToStringA(data, size, flags, encoded.data(), &length), "Base64 encoding");
  return std::string(encoded.data());
}

struct WindowsRsaSigner {
  HCRYPTPROV provider = 0;
  HCRYPTKEY key = 0;

  WindowsRsaSigner()
  {
    require(CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
            "Create temporary RSA provider");
    if (!CryptGenKey(provider, AT_SIGNATURE, 2048u << 16, &key)) {
      CryptReleaseContext(provider, 0);
      throw std::runtime_error("Generate temporary RSA key");
    }
  }

  WindowsRsaSigner(const WindowsRsaSigner&) = delete;
  WindowsRsaSigner& operator=(const WindowsRsaSigner&) = delete;
  ~WindowsRsaSigner()
  {
    CryptDestroyKey(key);
    CryptReleaseContext(provider, 0);
  }

  std::string modulus() const
  {
    DWORD length = 0;
    require(CryptExportKey(key, 0, PUBLICKEYBLOB, 0, nullptr, &length), "Size of public key");
    std::vector<BYTE> blob(length);
    require(CryptExportKey(key, 0, PUBLICKEYBLOB, 0, blob.data(), &length), "Export public key");
    const DWORD offset = sizeof(BLOBHEADER) + sizeof(RSAPUBKEY);
    require(length > offset, "Missing RSA modulus");
    std::reverse(blob.begin() + offset, blob.end());
    return base64(blob.data() + offset, length - offset);
  }

  std::string sign(const std::string& payload, bool corrupt = false) const
  {
    auto data = reinterpret_cast<const BYTE*>(payload.data());
    auto size = static_cast<DWORD>(payload.size());
    std::vector<BYTE> signature(256); // 2048-bit RSA
    auto length = static_cast<DWORD>(signature.size());
    HCRYPTHASH hash = 0;
    require(CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash), "Create SHA-256 hash");
    bool ok = CryptHashData(hash, data, size, 0) &&
              CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, signature.data(), &length);
    CryptDestroyHash(hash);
    require(ok && length == signature.size(), "Sign RSA response");
    std::reverse(signature.begin(), signature.end());
    if (corrupt) { signature[0] ^= 1; }
    return R"({"result":0,"licenseKey":")" + base64(data, size) +
           R"(","signature":")" + base64(signature.data(), length) + R"("})";
  }
};
#endif

void exercise_legacy_rsa()
{
#ifdef _WIN32
  WindowsRsaSigner signer;
  const auto modulus = signer.modulus();
#else
  Signer signer(false);
  const auto modulus = rsa_modulus(signer);
#endif
  cl::basic_Error error;
  cl::api::main api;
  cl::basic_Cryptolens<LegacyConfiguration> sdk(error);
  auto& http = sdk.request_handler;
  sdk.signature_verifier.set_public_key_base64(error, modulus, "AQAB");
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

  http.response = signer.sign(unlimited_with_previous_seats);
  auto after_removal = sdk.activate_floating(error, "token", 42, "abc", 120);
  require(after_removal && !error && !after_removal->check().is_on_right_machine("floating:Device"),
          "Other leases cannot delay online use after the limit is removed");
  sdk.trust_zero_machine_limit = true;
  require(!sdk.make_license_key(error, after_removal->to_string(), 42, "abc", 120) && error,
          "The same file cannot transfer another computer's lease offline");
  error.reset(api);
  sdk.trust_zero_machine_limit = false;
  sdk.require_machine_match = true;
  require(!sdk.activate_floating(error, "token", 42, "abc", 120) && error,
          "Requiring a seat still takes priority");
  error.reset(api);
  sdk.require_machine_match = false;
  http.response = signer.sign(unlimited_with_overdraft);
  auto overdraft = sdk.activate_floating(error, "token", 42, "abc", 120);
  require(overdraft && !error && overdraft->check().is_on_right_machine("floating-overdraft:Device"),
          "A current overdraft lease must not block hosted activation after removing the limit");
  sdk.trust_zero_machine_limit = true;
  require(!sdk.make_license_key(error, overdraft->to_string(), 42, "abc", 120) && error,
          "The hosted overdraft exception does not apply to a saved file");
  sdk.trust_zero_machine_limit = false;
  error.reset(api);
  http.response = signer.sign(expired_overdraft);
  require(!sdk.activate_floating(error, "token", 42, "abc", 120) && error,
          "An expired overdraft lease cannot authorize its device");
  error.reset(api);

  http.response = signer.sign(fields + R"("Block":false,"MaxNoOfMachines":2,)" + previous_seats);
  require(!sdk.activate_floating(error, "token", 42, "abc", 120) && error,
          "A positive limit still requires the requesting computer's seat");
  error.reset(api);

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
  for (const auto& empty : {"", " \t\r\n"}) {
    error.reset(api);
    sdk.signature_verifier.set_modulus_base64(error, empty);
    require(error && error.get_subsystem(api) == cl::errors::Subsystem::Base64, "Empty RSA modulus");
#ifndef _WIN32
    error.reset(api);
    sdk.signature_verifier.set_public_key_base64(error, modulus, empty);
    require(error && error.get_subsystem(api) == cl::errors::Subsystem::Base64, "Empty RSA exponent");
#endif
  }
}

} // namespace

int main()
{
  try {
    exercise_legacy_rsa();
    return 0;
  } catch (std::exception const& error) {
    std::cerr << error.what() << std::endl;
    return 1;
  }
}
