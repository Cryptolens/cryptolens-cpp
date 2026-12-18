#include "imports/ArduinoJson7/ArduinoJson.hpp"

#include <algorithm>

#include "api.hpp"
#include "cryptolens_internals.hpp"
#include "LicenseKeyInformation.hpp"
#include "ResponseParser_ArduinoJson7.hpp"

namespace cryptolens_io {

namespace v20190401 {

optional<LicenseKeyInformation>
ResponseParser_ArduinoJson7::make_license_key_information(basic_Error & e, RawLicenseKey const& raw_license_key) const
{
  if (e) { return nullopt; }

  return ResponseParser_ArduinoJson7::make_license_key_information_unsafe(e, raw_license_key.get_license());
}

optional<LicenseKeyInformation>
ResponseParser_ArduinoJson7::make_license_key_information(basic_Error & e, optional<RawLicenseKey> const& raw_license_key) const
{
  if (e) { return nullopt; }

  if (!raw_license_key) { return nullopt; }

  return ResponseParser_ArduinoJson7::make_license_key_information(e, *raw_license_key);
}

optional<LicenseKeyInformation>
ResponseParser_ArduinoJson7::make_license_key_information_unsafe(basic_Error & e, std::string const& license_key) const
{
  if (e) { return nullopt; }

  using namespace ArduinoJson;
  JsonDocument j;
  DeserializationError jsonError = deserializeJson(j, license_key.c_str()); 

  if (jsonError) { e.set(api::main(), errors::Subsystem::Json); return nullopt; }

  if (!j.is<JsonObject>()) { e.set(api::main(), errors::Subsystem::Json); return nullopt; }

  // Only GlobalId and data object IDs use the API's 64-bit identifier type.
  // Never narrow a product ID or wrap a machine limit to zero (unlimited).
  auto nonnegative_int = [](JsonVariantConst value) {
    return value.is<int>() && value.as<int>() >= 0;
  };

  auto nonnegative_id64 = [](JsonVariantConst value) {
    return value.is<std::int64_t>() && value.as<std::int64_t>() >= 0;
  };

  bool mandatory_missing =
      !( nonnegative_int(j["ProductId"])
      && j["Created"].is<std::uint64_t>()
      && j["Expires"].is<std::uint64_t>()
      && j["Period"].is<int>()
      && j["Block"].is<bool>()
      && j["TrialActivation"].is<bool>()
      && j["SignDate"].is<std::uint64_t>()
      && j["F1"].is<bool>()
      && j["F2"].is<bool>()
      && j["F3"].is<bool>()
      && j["F4"].is<bool>()
      && j["F5"].is<bool>()
      && j["F6"].is<bool>()
      && j["F7"].is<bool>()
      && j["F8"].is<bool>()
       );

  if (mandatory_missing) { e.set(api::main(), errors::Subsystem::Json); return nullopt; }

  optional<int>                         id;
  optional<std::string>                 key;
  optional<std::string>                 notes;
  optional<std::int64_t>                global_id;
  optional<Customer>                    customer;
  optional<std::vector<ActivationData>> activated_machines;
  optional<int>                         maxnoofmachines;
  optional<std::string>                 allowed_machines;
  optional<std::vector<DataObject>>     data_objects;

  // Idea: Refactor all of these if-blocks to separate functions which takes the
  //       json object by reference and which immediately returns the optional
  if (nonnegative_int(j["ID"])) {
    id = j["ID"].as<int>();
  }

  if (j["Key"].is<const char*>()) {
    key = j["Key"].as<std::string>();
  }

  if (j["Notes"].is<const char*>() && j["Notes"].as<const char*>() != NULL) {
    std::string x(j["Notes"].as<const char*>());
    notes = std::move(x);
  }

  if (nonnegative_id64(j["GlobalId"])) {
    global_id = j["GlobalId"].as<std::int64_t>();
  }

  if (j["Customer"].is<JsonObject>()) {
    JsonObject const& c = j["Customer"].as<JsonObject>();

    bool valid =
         nonnegative_int(c["Id"])
      && c["Created"].is<std::uint64_t>();

    if (valid) {
      customer = Customer(
          c["Id"].as<int>()
        , c["Name"].is<const char*>()        && c["Name"].as<const char*>() != NULL        ?  c["Name"].as<const char*>()        : ""
        , c["Email"].is<const char*>()       && c["Email"].as<const char*>() != NULL       ?  c["Email"].as<const char*>()       : ""
        , c["CompanyName"].is<const char*>() && c["CompanyName"].as<const char*>() != NULL ?  c["CompanyName"].as<const char*>() : ""
        , c["Created"].as<std::uint64_t>()
        );
    }
  }

  if (!j["ActivatedMachines"].isNull()) {
    if (!j["ActivatedMachines"].is<JsonArray>()) {
      e.set(api::main(), errors::Subsystem::Json);
      return nullopt;
    }
    std::vector<ActivationData> v;
    for (auto machine : j["ActivatedMachines"].as<JsonArrayConst>()) {
      // Restricted floating responses can contain a null placeholder.
      if (machine.isNull()) { continue; }
      auto mid = machine["Mid"];
      if ((!mid.isNull() && !mid.is<const char*>()) || !machine["Time"].is<std::uint64_t>()) {
        e.set(api::main(), errors::Subsystem::Json);
        return nullopt;
      }
      auto lease = machine["FloatingExpires"];
      std::uint64_t floating_expires = lease.is<std::uint64_t>() ? lease.as<std::uint64_t>() : 0;

      optional<std::string> friendly_name;
      if (machine["FriendlyName"].is<const char*>()) {
        friendly_name = machine["FriendlyName"].as<std::string>();
      }

      // Keep registrations with no ID for restricted RSA limits, but distinguish
      // them from an explicit empty ID used by older applications.
      const bool has_mid = !mid.isNull();
      v.emplace_back(has_mid ? mid.as<std::string>() : std::string(), machine["IP"] | "",
                     machine["Time"].as<std::uint64_t>(), std::move(friendly_name), floating_expires, has_mid);
    }
    activated_machines = std::move(v);
  }

  if (nonnegative_int(j["MaxNoOfMachines"])) {
    maxnoofmachines = j["MaxNoOfMachines"].as<int>();
  }

  if (j["AllowedMachines"].is<const char*>() && j["AllowedMachines"].as<const char*>() != NULL) {
    std::string x = j["AllowedMachines"].as<const char*>();
    allowed_machines = std::move(x);
  }

  if (j["DataObjects"].is<JsonArray>()) {
    bool valid = true;
    std::vector<DataObject> v;
    JsonArray array = j["DataObjects"].as<JsonArray>();
    for (auto const& x : array) {
      if (!x.is<JsonObject>()) {
        valid = false;
        break;
      }

      JsonObject dataobject = x.as<JsonObject>();

      if (  nonnegative_id64(dataobject["Id"])
         && dataobject["Name"].is<const char*>() && dataobject["Name"].as<const char*>() != NULL
         && dataobject["StringValue"].is<const char*>() && dataobject["StringValue"].as<const char*>() != NULL
         && dataobject["IntValue"].is<int>()
         )
      {
        v.emplace_back( dataobject["Id"].as<std::int64_t>()
                      , dataobject["Name"].as<std::string>()
                      , dataobject["StringValue"].as<std::string>()
                      , dataobject["IntValue"].as<int>()
                      );
      } else {
        valid = false;
        break;
      }
    }

    if (valid) {
      data_objects = std::move(v);
    }
  }

  return make_optional(LicenseKeyInformation(
    api::internal::main(),
    j["ProductId"].as<int>(),
    j["Created"].as<std::uint64_t>(),
    j["Expires"].as<std::uint64_t>(),
    j["Period"].as<int>(),
    j["Block"].as<bool>(),
    j["TrialActivation"].as<bool>(),
    j["SignDate"].as<std::uint64_t>(),
    j["F1"].as<bool>(),
    j["F2"].as<bool>(),
    j["F3"].as<bool>(),
    j["F4"].as<bool>(),
    j["F5"].as<bool>(),
    j["F6"].as<bool>(),
    j["F7"].as<bool>(),
    j["F8"].as<bool>(),
    std::move(id),
    std::move(key),
    std::move(notes),
    std::move(global_id),
    std::move(customer),
    std::move(activated_machines),
    std::move(maxnoofmachines),
    std::move(allowed_machines),
    std::move(data_objects)
  ));
}

optional<std::pair<std::string, std::string>>
ResponseParser_ArduinoJson7::parse_activate_response(basic_Error & e, std::string const& server_response) const
{
  using namespace errors;
  api::main api;

  using namespace ArduinoJson;
  JsonDocument j;
  DeserializationError jsonError = deserializeJson(j, server_response.c_str()); 

  if (jsonError) { e.set(api::main(), errors::Subsystem::Json); return nullopt; }
  if (!j.is<JsonObject>()) { e.set(api::main(), errors::Subsystem::Json); return nullopt; }

  if (!j["result"].is<int>() || j["result"].as<int>() != 0) {
    if (!j["message"].is<const char*>() || j["message"].as<char const*>() == NULL) {
      e.set(api, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
      return nullopt;
    }

    int reason = internal::activate_parse_server_error_message(j["message"].as<char const*>());
    e.set(api, Subsystem::Main, reason);
    return nullopt;
  }

  if (!j["licenseKey"].is<char const*>() || j["licenseKey"].as<char const*>() == NULL) {
    e.set(api, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
    return nullopt;
  }

  if (!j["signature"].is<char const*>() || j["signature"].as<char const*>() == NULL) {
    e.set(api, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
    return nullopt;
  }

  return make_optional(std::make_pair(j["licenseKey"].as<char const*>(), j["signature"].as<char const*>()));
}


std::string
ResponseParser_ArduinoJson7::parse_create_trial_key_response(basic_Error & e, std::string const& server_response) const
{
  if (e) { return ""; }

  using namespace ::cryptolens_io::latest::errors;
  api::main api;

  using namespace ArduinoJson;
  JsonDocument j;
  DeserializationError jsonError = deserializeJson(j, server_response.c_str()); 

  if (jsonError) { e.set(api::main(), errors::Subsystem::Json); return ""; }
  if (!j.is<JsonObject>()) { e.set(api::main(), errors::Subsystem::Json); return ""; }

  if (!j["result"].is<int>() || j["result"].as<int>() != 0) {
    if (!j["message"].is<const char*>() || j["message"].as<char const*>() == NULL) {
      e.set(api, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
      return "";
    }

    int reason = internal::activate_parse_server_error_message(j["message"].as<char const*>());
    e.set(api, Subsystem::Main, reason);
    return "";
  }

  if (!j["key"].is<char const*>()) { e.set(api, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY); return ""; }

  char const* key = j["key"].as<char const*>();

  return key ? key : "";
}

void
ResponseParser_ArduinoJson7::parse_deactivate_response(basic_Error & e, std::string const& server_response) const
{
  using namespace errors;
  api::main api;

  using namespace ArduinoJson;
  JsonDocument j;
  DeserializationError jsonError = deserializeJson(j, server_response.c_str()); 

  if (jsonError) { e.set(api::main(), errors::Subsystem::Json); return; }
  if (!j.is<JsonObject>()) { e.set(api::main(), errors::Subsystem::Json); return; }

  if (!j["result"].is<int>() || j["result"].as<int>() != 0) {
    if (!j["message"].is<const char*>() || j["message"].as<char const*>() == NULL) {
      e.set(api, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
      return;
    }

    int reason = internal::activate_parse_server_error_message(j["message"].as<char const*>());
    e.set(api, Subsystem::Main, reason);
    return;
  }
}

std::string
ResponseParser_ArduinoJson7::parse_last_message_response(basic_Error & e, std::string const& server_response) const
{
  if (e) { return ""; }

  using namespace ::cryptolens_io::latest::errors;
  api::main api;

  using namespace ArduinoJson;
  JsonDocument j;
  DeserializationError jsonError = deserializeJson(j, server_response.c_str()); 

  if (jsonError) { e.set(api::main(), errors::Subsystem::Json); return ""; }
  if (!j.is<JsonObject>()) { e.set(api::main(), errors::Subsystem::Json); return ""; }

  if (!j["result"].is<int>() || j["result"].as<int>() != 0) {
    if (!j["message"].is<const char*>() || j["message"].as<char const*>() == NULL) {
      e.set(api, Subsystem::Main, Main::UNKNOWN_SERVER_REPLY);
      return "";
    }

    int reason = internal::activate_parse_server_error_message(j["message"].as<char const*>());
    e.set(api, Subsystem::Main, reason);
    return "";
  }

  if (!j["messages"].is<const JsonArray&>()) { return ""; }

  JsonArray array = j["messages"].as<JsonArray>();
  bool found = false;
  size_t i_max = 0;
  int created_max = -1;
  for (size_t i = 0; i < array.size(); ++i) {
    if (!array[i].is<JsonObject>()) { continue; }

    JsonObject msg = array[i].as<JsonObject>();
    if (msg["created"].is<int>() &&
        msg["content"].is<char const*>() && msg["content"].as<char const*>() != NULL)
    {
      if (msg["created"].as<int>() > created_max) { found = true; i_max = i; created_max = msg["created"].as<int>(); }
    }
  }

  if (found) { JsonObject msg = array[i_max].as<JsonObject>(); return msg["content"].as<char const*>(); }

  return "";
}

bool
ResponseParser_ArduinoJson7::has_template_feature(basic_Error & err, std::string const& features_json, std::string const& feature) const
{
  if (err) { return false; }

  using namespace ::cryptolens_io::latest::errors;
  using namespace ::ArduinoJson;
  api::main api;

  JsonDocument doc;
  DeserializationError json_error = deserializeJson(doc, features_json);
  if (json_error) { err.set(api, Subsystem::Json); return false; }

  if (!doc.is<JsonArray>()) { err.set(api, Subsystem::Json); return false; }

  JsonArray j = doc.as<JsonArray>();

  using string_const_iterator = std::string::const_iterator;

  string_const_iterator p = feature.cbegin();
  string_const_iterator const e = feature.cend();
  while (p != e && !j.isNull()) {
    string_const_iterator q = std::find(p, e, '.');

    bool found = false;
    for (JsonVariant const elem : j) {
      char const* cc = nullptr;
      JsonArray jj;
      if (elem.is<char const*>()) {
        cc = elem.as<char const*>();
      } else if (elem.is<JsonArray>()) {
        JsonArray a = elem.as<JsonArray>();

        if (a.size() >= 2 && a[0].is<char const*>() && a[1].is<JsonArray>()) {
          cc = a[0].as<char const*>();
          jj = a[1].as<JsonArray>();;
        }
      }

      if (cc == nullptr) { continue; }

      string_const_iterator pp = p;
      while (pp != q && *cc != '\0') {
        if (*pp != *cc) {
          break;
        }

        ++pp;
        ++cc;
      }

      if (pp == q && *cc == '\0') {
        if (pp != e) { ++pp; }

        found = true;
        p = pp;
        j = jj;
        break;
      }
    }

    if (!found) { break; }
  }

  return p == e;
}

} // namespace v20190401

} // namespace cryptolens_io
