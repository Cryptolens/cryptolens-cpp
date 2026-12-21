#pragma once

#include <devolens/Key.hpp>
#include <cryptolens/core.hpp>
#include <cryptolens/Error.hpp>
#ifdef CRYPTOLENS_TEST_NATIVE_RSA
#include <cryptolens/MachineCodeComputer_static.hpp>
#ifdef _WIN32
#include <cryptolens/Configuration_Windows.hpp>
#else
#include <cryptolens/Configuration_Unix.hpp>
#endif
#endif

#include <stdexcept>
#include <string>

namespace cl = cryptolens_io::latest;

namespace {

void require(bool ok, const char* message)
{
  if (!ok) { throw std::runtime_error(message); }
}

struct Transport {
  Transport() = default;
  explicit Transport(cl::basic_Error&) {}
  std::string response;
  int calls = 0;
  bool offline = false;
  std::string model_version, format, fields, friendly_name, interval;
  std::string token, product_id, license_key, machine_code;
  std::string server, endpoint;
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
  Request post_request(cl::basic_Error&, const char* host, const char* path) {
    server = host;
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

// Two leases issued before the limit changed. The new device has no seat.
const std::string previous_seats =
    R"("ActivatedMachines":[{"Mid":"floating:A","Time":1,"FloatingExpires":4102444800},)"
    R"({"Mid":"floating:B","Time":2,"FloatingExpires":4102444800}]})";
const std::string unlimited_with_previous_seats = key_fields +
    R"("Expires":4102444800,"Block":false,"MaxNoOfMachines":0,)" + previous_seats;

const std::string overdraft_seat =
    R"("ActivatedMachines":[{"Mid":"floating-overdraft:Device","Time":1,"FloatingExpires":4102444800}]})";
const std::string unlimited_with_overdraft = key_fields +
    R"("Expires":4102444800,"Block":false,"MaxNoOfMachines":0,)" + overdraft_seat;
const std::string expired_overdraft = key_fields +
    R"("Expires":4102444800,"Block":false,"MaxNoOfMachines":0,)"
    R"("ActivatedMachines":[{"Mid":"floating-overdraft:Device","Time":1,"FloatingExpires":1}]})";

// Run the same public operations with each signer and no network access.
template<class TestSigner>
void exercise_key_methods(const TestSigner& signer, const std::string& public_key)
{
  using devolens::Key;
  devolens::Error error;
  Transport http;
  devolens::LicenseOptions options;
  options.public_key = public_key;
  options.server_url = "https://licenses.internal";
  options.require_machine_match = true;

  http.response = signer.sign(key_fields + R"("Block":true,"Expires":4102444800,"MaxNoOfMachines":1})");
  auto details = Key::GetKey(error, http, "token", public_key, 42, "abc");
  require(details && !error && details->get_block() && http.endpoint == "/api/key/GetKey" &&
          http.token == "token" && http.product_id == "42" && http.license_key == "abc" &&
          http.machine_code.empty() && !http.sent_empty_code && http.interval.empty(),
          "GetKey inspects a blocked license without activating a device");
  require(!Key::LoadFromString(error, details->to_string(), public_key, 42, "abc", "Device") &&
          error.get_reason() == cl::errors::Main::KEY_BLOCKED, "Inspection cannot authorize a blocked license");
  error.reset();

  require(!Key::GetKey(error, http, "token", options, 42, "wrong") && error &&
          http.server == options.server_url, "GetKey verifies the requested key on the configured server");
  error.reset();

  const int before = http.calls;
  for (int interval : {0, -1}) {
    require(!Key::ActivateFloating(error, http, "token", public_key, 42, "abc", "Device", interval) &&
            error.get_reason() == cl::errors::Main::INCORRECT_INPUT_PARAMETER && http.calls == before,
            "An invalid floating interval must not register a device");
    error.reset();
  }

  http.response = signer.sign(key_fields + R"("Block":false,"Expires":4102444800,"MaxNoOfMachines":1,)"
      R"("ActivatedMachines":[{"Mid":"floating:Device","Time":1,"FloatingExpires":4102444800}]})");
  auto seat = Key::ActivateFloating(error, http, "", options, 42, "abc", "Device", 120);
  require(seat && !error && http.calls == before + 1 && http.server == options.server_url &&
          http.endpoint == "/api/key/Activate" && http.token.empty() && http.machine_code == "Device" &&
          http.interval == "120", "ActivateFloating requests a seat from the configured server");

  const auto saved = seat->to_string();
  require(Key::LoadFromString(error, saved, options, 42, "abc", "Device", 120) && !error,
          "LoadFromString verifies a saved floating seat");
  require(!Key::LoadFromString(error, saved, options, 42, "abc", "Other", 120) && error,
          "A saved seat belongs to its registered device");
  error.reset();

  require(!Key::LoadFromString(error, saved, options, 42, "abc", "Device") && error,
          "A floating seat cannot be loaded as a node-locked activation");
  error.reset();

  http.response = signer.sign(key_fields + R"("Block":false,"Expires":4102444800,"MaxNoOfMachines":1,)"
      R"("ActivatedMachines":[{"Mid":"floating:Device","Time":1,"FloatingExpires":1}]})");
  require(!Key::ActivateFloating(error, http, "token", public_key, 42, "abc", "Device", 120) && error &&
          http.calls == before + 2, "ActivateFloating rejects expired seats");
  error.reset();
  require(!Key::LoadFromString(error, http.response, public_key, 42, "abc", "Device", 120) && error,
          "Loading cannot renew an expired seat");
}

#ifdef CRYPTOLENS_TEST_NATIVE_RSA
// Use the platform RSA verifier and the normal validators. Only the HTTP request is simulated.
#ifdef _WIN32
using NativeConfiguration = cl::Configuration_Windows_CheckExpires<cl::MachineCodeComputer_static>;
#else
using NativeConfiguration = cl::Configuration_Unix_CheckExpires<cl::MachineCodeComputer_static>;
#endif

struct LegacyConfiguration : NativeConfiguration {
  using RequestHandler = Transport;
};
#endif

} // namespace
