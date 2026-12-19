#include <iostream>
#include <string>

#include <cryptolens/Error.hpp>
#include <cryptolens/basic_Cryptolens.hpp>
#include <cryptolens/validators/OnValidMachineValidator.hpp>
#include <cryptolens/ResponseParser_ArduinoJson7.hpp>
#ifdef _WIN32
#include <cryptolens/RequestHandler_WinHTTP.hpp>
#endif

namespace cryptolens = cryptolens_io::latest;

namespace {

int failures = 0;

void expect(bool condition, char const* message)
{
  if (!condition) {
    std::cerr << message << std::endl;
    ++failures;
  }
}

std::string license_json(std::string const& f5_member,
                         std::string const& objects = R"([{"Id":1,"Name":"quota","StringValue":"","IntValue":-9}])")
{
  return std::string(
      "{"
      "\"ProductId\":1,"
      "\"Created\":1,"
      "\"Expires\":1,"
      "\"Period\":-7,"
      "\"Block\":false,"
      "\"TrialActivation\":false,"
      "\"SignDate\":1,"
      "\"F1\":false,"
      "\"F2\":false,"
      "\"F3\":false,"
      "\"F4\":false,")
    + f5_member
    + "\"F6\":false,"
      "\"F7\":false,"
      "\"F8\":false,"
      "\"DataObjects\":" + objects + "}";
}

void check_machine_registration()
{
  using Environment = cryptolens_io::v20190401::internal::ActivateEnvironment;
  cryptolens::Error error;
  cryptolens::ResponseParser_ArduinoJson7 parser(error);
  cryptolens::OnValidMachineValidator_<Environment> validator(error);
  bool trust_limit = false;
  auto accepts = [&](const std::string& devices, const std::string& machine, bool floating) -> bool {
    error.reset();
    auto license = parser.make_license_key_information_unsafe(error,
        license_json("\"F5\":true,\"MaxNoOfMachines\":0,\"ActivatedMachines\":" + devices + ","));
    if (!license || error) { return false; }
    const std::string key = "ABC";
    Environment env(*license, 1, key, machine, 0, floating, trust_limit);
    validator.validate(error, env);
    return !error;
  };

  const std::string registered = R"([{"Mid":"Device","IP":null,"Time":10}])";
  const std::string seat = R"([null,{"Mid":"floating:Device","Time":10,"FloatingExpires":4102444800}])";
  const std::string expired = R"([{"Mid":"floating:Device","Time":10,"FloatingExpires":1}])";
  const std::string missing = R"([{"Mid":"floating:Device","Time":10}])";
  const std::string historical = R"([{"Mid":null,"Time":10},{"Mid":"Device","Time":20}])";
  expect(accepts(historical, "Device", false), "A missing historical ID cannot hide a valid registration.");
  expect(!accepts(R"([{"Mid":null,"Time":10}])", "Other", false), "A missing ID cannot authorize a device.");
  expect(accepts("[]", "", false), "Ordinary unlimited activation does not need a device ID.");
  expect(accepts(R"([{"Mid":"","Time":10}])", "", false), "An explicit empty ID can match a legacy registration.");
  expect(!accepts(R"([{"Mid":null,"Time":10}])", "", false), "A null ID cannot match an empty code.");
  expect(!accepts(R"([{"Time":10}])", "", false), "An omitted ID cannot match an empty code.");
  expect(accepts(R"([{"Mid":"floating:","Time":10,"FloatingExpires":4102444800}])", "", true),
         "An empty code can match a current legacy floating seat.");
  expect(!accepts(R"([{"Mid":"floating:","Time":10}])", "", true), "An empty code still needs a signed lease.");
  expect(!accepts(seat, "", true), "An empty code cannot claim another device's seat.");
  expect(!accepts(registered, "", false), "An empty ID cannot override a restricted RSA registration.");
  expect(accepts(registered, "Device", false), "A hidden limit can still have a matching device.");
  expect(!accepts(registered, "Other", false), "Zero must not override a signed registration.");
  expect(accepts(seat, "Device", true), "Keep a floating seat after a null entry.");
  expect(!accepts(seat, "Other", true), "Keep the floating seat bound to its machine.");
  expect(!accepts(seat, "Other", false), "A hidden limit cannot ignore a seat.");
  expect(accepts("[]", "Other", true), "An unlimited license needs no floating seat.");
  expect(!accepts("[{}]", "Other", false), "Invalid entries must not look like unlimited access.");
  expect(!accepts(expired, "Device", true), "Reject expired leases.");
  expect(!accepts(missing, "Device", true), "Reject seats without a signed expiry.");

  trust_limit = true;
  expect(accepts(registered, "", false), "A trusted zero permits empty IDs with historical registrations.");
  expect(accepts(registered, "Other", false), "A confirmed unlimited license can retain old registrations.");
  expect(accepts(registered, "Other", true), "Old registrations do not require a new lease.");
  expect(accepts(seat, "Other", false), "Old seats cannot block ordinary activation on an unlimited license.");
  expect(accepts(expired, "Other", false), "Expired historical seats cannot block ordinary activation.");
  expect(!accepts(expired, "floating:Device", false), "A direct seat match must still check expiry.");
  expect(!accepts(expired, "Device", true), "A trusted zero cannot extend an expired lease.");
  expect(!accepts(seat, "Other", true), "A trusted zero cannot transfer a floating seat.");

  auto check_saved = [&](const std::string& devices) -> bool {
    error.reset();
    auto license = parser.make_license_key_information_unsafe(error,
        license_json("\"F5\":true,\"ActivatedMachines\":" + devices + ","));
    return license && !error && license->check().is_on_right_machine("floating:Device");
  };
  error.reset();
  auto old = parser.make_license_key_information_unsafe(error,
      license_json(R"("F5":true,"ActivatedMachines":[{"Mid":null,"Time":10}],)"));
  expect(old && !error && !old->check().is_on_right_machine(""), "A missing ID cannot match an empty code.");
  error.reset();
  auto oversized = parser.make_license_key_information_unsafe(error,
      license_json(R"("F5":true,"MaxNoOfMachines":4294967296,)"));
  expect(oversized && !error && !oversized->get_maxnoofmachines(),
         "An out-of-range limit must stay unknown instead of wrapping to zero.");
  expect(check_saved(seat), "Allow an active saved lease.");
  expect(!check_saved(expired), "Reject an expired saved lease.");
  expect(!check_saved(missing), "Reject a missing saved lease expiry.");
}

void check_signed_identifiers()
{
  cryptolens::Error error;
  cryptolens::ResponseParser_ArduinoJson7 parser(error);
  auto data = license_json(R"("F5":true,"Key":"abc\u0000xyz","ID":4294967297,"GlobalId":4294967298,)");
  auto license = parser.make_license_key_information_unsafe(error, data);
  expect(license && !error && license->get_key() && *license->get_key() == std::string("abc\0xyz", 7),
         "The signed key must retain its entire value.");
  expect(license && !license->get_id() && !license->get_global_id(),
         "Out-of-range IDs must not turn into other IDs.");
  expect(license && license->get_global_id64() && *license->get_global_id64() == 4294967298LL,
         "Keep the full global ID when the legacy accessor cannot represent it.");

  const std::string product = R"("ProductId":1)";
  data.replace(data.find(product), product.size(), R"("ProductId":4294967297)");
  error.reset();
  expect(!parser.make_license_key_information_unsafe(error, data) && error,
         "Reject a product ID that would wrap to another product.");
}

void check_id_ranges()
{
  cryptolens::Error error;
  cryptolens::ResponseParser_ArduinoJson7 parser(error);
  auto data = license_json(R"("F5":true,"GlobalId":2147483647,)",
      R"([{"Id":9223372036854775807,"Name":"extra","StringValue":"x","IntValue":1},)"
      R"({"Id":2147483647,"Name":"quota","StringValue":"","IntValue":-9}])");
  auto license = parser.make_license_key_information_unsafe(error, data);
  expect(license && !error && license->get_global_id() && license->get_global_id64() &&
         *license->get_global_id() == 2147483647 && *license->get_global_id64() == 2147483647,
         "Both global ID accessors agree on a value that fits in int.");
  if (!license) { return; }
  const auto& objects = license->get_data_objects();
  expect(objects && objects->size() == 2, "A large data object ID must not hide other objects.");
  if (!objects || objects->size() != 2) { return; }
  expect(objects->front().get_id64() == INT64_MAX && objects->front().get_id() == -1,
         "The full ID is available without narrowing the legacy ID.");
  expect(objects->back().get_id() == 2147483647 && objects->back().get_id64() == 2147483647,
         "Both data object ID accessors agree on a value that fits in int.");

  auto hidden = parser.make_license_key_information_unsafe(error,
      license_json(R"("F5":true,"GlobalId":-1,)"));
  expect(hidden && !error && !hidden->get_global_id() && !hidden->get_global_id64(),
         "A restricted global ID must remain absent.");
}

void check_expiration_boundary()
{
  cryptolens::Error error;
  cryptolens::ResponseParser_ArduinoJson7 parser(error);
  auto license = parser.make_license_key_information_unsafe(error, license_json(R"("F5":true,)"));
  expect(license && !error, "Parse the license for the expiry boundary test.");
  if (!license) { return; }

  const auto expires = license->get_expires();
  expect(!license->check().has_expired(expires - 1) && license->check().has_not_expired(expires - 1),
         "Valid immediately before expiry.");
  expect(license->check().has_expired(expires) && !license->check().has_not_expired(expires),
         "Expired at the signed timestamp.");
  expect(license->check().has_expired(expires + 1) && !license->check().has_not_expired(expires + 1),
         "Expired immediately after expiry.");
}

void check_timestamps_and_friendly_names()
{
  cryptolens::Error error;
  cryptolens::ResponseParser_ArduinoJson7 parser(error);
  auto license = parser.make_license_key_information_unsafe(error, R"({
    "ProductId":1,"Created":4294967296,"Expires":4891363200,"SignDate":4294967297,
    "Period":1,"Block":false,"TrialActivation":false,
    "F1":true,"F2":false,"F3":false,"F4":false,"F5":false,"F6":false,"F7":false,"F8":false,
    "Customer":{"Id":1,"Created":4294967298},
    "ActivatedMachines":[
      {"Mid":"A","Time":4294967299,"FriendlyName":"Laptop"},
      {"Mid":"B","Time":1,"FriendlyName":null},
      {"Mid":"C","Time":1},
      {"Mid":"D","Time":1,"FriendlyName":""}
    ]})");
  expect(license && !error, "Accept timestamps beyond the Windows unsigned long range.");
  if (!license) { return; }
  expect(license->get_created() == 4294967296ULL && license->get_expires() == 4891363200ULL &&
         license->get_sign_date() == 4294967297ULL && license->get_customer() &&
         license->get_customer()->get_created() == 4294967298ULL, "Preserve 64-bit timestamps.");

  const auto& machines = license->get_activated_machines();
  expect(machines && machines->size() == 4, "Keep all device records.");
  if (!machines || machines->size() != 4) { return; }
  expect(machines->at(0).get_time() == 4294967299ULL && machines->at(0).get_friendly_name() &&
         *machines->at(0).get_friendly_name() == "Laptop", "Keep device time and friendly name.");
  expect(!machines->at(1).get_friendly_name() && !machines->at(2).get_friendly_name(),
         "Missing and null friendly names are absent.");
  expect(machines->at(3).get_friendly_name() && machines->at(3).get_friendly_name()->empty(),
         "An explicitly empty friendly name is preserved.");
}

void signed_integer_values_are_preserved()
{
  cryptolens::Error error;
  cryptolens::ResponseParser_ArduinoJson7 parser(error);
  auto license = parser.make_license_key_information_unsafe(
      error, license_json("\"F5\":true,"));

  expect(!error, "A license with signed integer values should parse.");
  expect(static_cast<bool>(license), "The parsed license should be present.");
  if (!license) {
    return;
  }

  expect(license->get_period() == -7, "The negative Period should be preserved.");
  expect(license->get_f5(), "F5 should be parsed as true.");

  auto const& data_objects = license->get_data_objects();
  expect(static_cast<bool>(data_objects), "DataObjects should be present.");
  if (!data_objects) {
    return;
  }

  expect(data_objects->size() == 1, "Exactly one DataObject should be parsed.");
  if (data_objects->size() == 1) {
    expect(
        data_objects->front().get_int_value() == -9,
        "The negative DataObject IntValue should be preserved.");
  }
}

void invalid_f5_is_rejected(std::string const& f5_member, char const* message)
{
  cryptolens::Error error;
  cryptolens::ResponseParser_ArduinoJson7 parser(error);
  auto license =
      parser.make_license_key_information_unsafe(error, license_json(f5_member));

  expect(static_cast<bool>(error), message);
  expect(!license, "An invalid F5 value should not produce a license.");
  expect(
      error.get_subsystem() == cryptolens::errors::Subsystem::Json,
      "An invalid F5 value should report the JSON subsystem.");
}

} // namespace

int main()
{
#ifdef _WIN32
  // Exercise the WinHTTP encoder with the default COM option off. Do not send a request.
  cryptolens::Error error;
  cryptolens::RequestHandler_WinHTTP http(error);
  auto request = http.post_request(error, "localhost", "/api/key/Activate");
  request.add_argument(error, "MachineCode", "a b");
  expect(!error, "The WinHTTP request builder should work independently of COM.");
#endif
  check_machine_registration();
  check_signed_identifiers();
  check_id_ranges();
  check_expiration_boundary();
  check_timestamps_and_friendly_names();
  signed_integer_values_are_preserved();
  invalid_f5_is_rejected("", "A missing F5 field should be rejected.");
  invalid_f5_is_rejected(
      "\"F5\":\"true\",", "A non-Boolean F5 field should be rejected.");

  return failures == 0 ? 0 : 1;
}
