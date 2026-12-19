#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <sstream>

#include "imports/std/optional"

#include "ActivateError.hpp"
#include "api.hpp"
#include "basic_Error.hpp"
#include "cryptolens_internals.hpp"
#include "LicenseKey.hpp"
#include "LicenseKeyChecker.hpp"
#include "LicenseKeyInformation.hpp"
#include "Message.hpp"
#include "RawLicenseKey.hpp"
#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
#include "LicenseServerMlDsa.hpp"
#endif

#ifdef CRYPTOLENS_INCLUDE_METHODS_WITHOUT_RESPONSE_PARSER
#include "ResponseParser_ArduinoJson7.hpp"
#endif

namespace cryptolens_io {

namespace v20190401 {

namespace internal {

template<typename ResponseParser, typename SignatureVerifier>
optional<RawLicenseKey>
handle_activate
  ( basic_Error & e
  , ResponseParser const& response_parser
  , SignatureVerifier const& signature_verifier
  , std::string const& response
  );

// A custom response parser may return an empty optional without setting an error.
template<typename ResponseParser>
optional<LicenseKeyInformation>
parse_verified_license(basic_Error& e, ResponseParser& parser, optional<RawLicenseKey>& raw)
{
  if (e) { return nullopt; }
  if (!raw) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::UNKNOWN_SERVER_REPLY);
    return nullopt;
  }

  auto info = parser.make_license_key_information(e, raw);
  if (!e && !info) { e.set(api::main(), errors::Subsystem::Json); }
  return info;
}

class ActivateEnvironment {
public:
  ActivateEnvironment
    ( LicenseKeyInformation const& license_key_information
    , int product_id
    , std::string const& key
    , std::string const& machine_code
    , int fields_to_return
    , bool floating
    , bool trust_zero_machine_limit = false
    , bool require_machine_match = false
    , ActivationSource source = ActivationSource::Offline
    )
  : license_key_information_(&license_key_information)
  , product_id_(product_id), key_(&key), machine_code_(&machine_code)
  , fields_to_return_(fields_to_return), floating_(floating)
  , trust_zero_machine_limit_(trust_zero_machine_limit)
  , require_machine_match_(require_machine_match)
  , source_(source)
  {}

  LicenseKeyInformation const&
  get_license_key_information() const {
    return *license_key_information_;
  }

  int
  get_product_id() const
  {
    return product_id_;
  }

  std::string const&
  get_key() const
  {
    return *key_;
  }

  std::string const&
  get_machine_code() const
  {
    return *machine_code_;
  }

  int
  get_fields_to_return() const
  {
    return fields_to_return_;
  }

  bool
  get_floating() const
  {
    return floating_;
  }

  bool trust_zero_machine_limit() const { return trust_zero_machine_limit_; }
  bool require_machine_match() const { return require_machine_match_; }
  ActivationSource source() const { return source_; }

private:
  LicenseKeyInformation const* license_key_information_;
  int product_id_;
  std::string const* key_;
  std::string const* machine_code_;
  int fields_to_return_;
  bool floating_;
  bool trust_zero_machine_limit_;
  bool require_machine_match_;
  ActivationSource source_;
};

class GetKeyEnvironment {
public:
  GetKeyEnvironment
    ( LicenseKeyInformation const& license_key_information
    , int product_id
    , std::string const& key
    , int fields_to_return
    )
  : license_key_information_(&license_key_information)
  , product_id_(product_id), key_(&key)
  , fields_to_return_(fields_to_return)
  {}

  LicenseKeyInformation const&
  get_license_key_information() const {
    return *license_key_information_;
  }

  int
  get_product_id() const
  {
    return product_id_;
  }

  std::string const&
  get_key() const
  {
    return *key_;
  }

  int
  get_fields_to_return() const
  {
    return fields_to_return_;
  }

private:
  LicenseKeyInformation const* license_key_information_;
  int product_id_;
  std::string const* key_;
  int fields_to_return_;
};

} // namespace internal
  //

template<typename ResponseParser, typename SignatureVerifier>
optional<RawLicenseKey>
handle_activate_raw
  ( basic_Error & e
  , ResponseParser const& response_parser
  , SignatureVerifier const& signature_verifier
  , std::string const& response
  )
{
  if (e) { return nullopt; }

  auto x = internal::handle_activate(e, response_parser, signature_verifier, response);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_HANDLE_ACTIVATE_RAW); }
  return x;
}

#ifdef CRYPTOLENS_INCLUDE_METHODS_WITHOUT_RESPONSE_PARSER
template<typename SignatureVerifier>
optional<RawLicenseKey>
handle_activate_raw
  ( basic_Error & e
  , SignatureVerifier const& signature_verifier
  , std::string const& response
  )
{
  if (e) { return nullopt; }

  ResponseParser_ArduinoJson7 response_parser(e);
  // TODO If constructor fails call might not be set
  return handle_activate_raw(e, response_parser, signature_verifier, response);
}

template<typename SignatureVerifier>
RawLicenseKey
handle_activate_raw_exn
  ( api::experimental_v1 experimental
  , SignatureVerifier const& signature_verifier
  , std::string const& response
  )
{
  basic_Error e;
  optional<RawLicenseKey> raw_license_key =
    handle_activate(e, signature_verifier, response);

  if (raw_license_key && !e) { return *raw_license_key; }

  throw ActivateError::from_server_response(NULL);
}
#endif

template<typename ResponseParser, typename SignatureVerifier>
optional<LicenseKey>
handle_activate
  ( basic_Error & e
  , ResponseParser const& response_parser
  , SignatureVerifier const& signature_verifier
  , std::string const& response
  )
{
  if (e) { return nullopt; }

  optional<RawLicenseKey> x = internal::handle_activate(e, response_parser, signature_verifier, response);
  auto y = internal::parse_verified_license(e, response_parser, x);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_HANDLE_ACTIVATE); return nullopt; }

  return LicenseKey(std::move(*y), std::move(*x));
}

#ifdef CRYPTOLENS_INCLUDE_METHODS_WITHOUT_RESPONSE_PARSER
template<typename SignatureVerifier>
optional<LicenseKey>
handle_activate
  ( basic_Error & e
  , SignatureVerifier const& signature_verifier
  , std::string const& response
  )
{
  if (e) { return nullopt; }

  ResponseParser_ArduinoJson7 response_parser(e);
  // TODO If constructor fails call might not be set
  return handle_activate(e, response_parser, signature_verifier, response);
}
#endif

/**
 * This class makes it possible to interact with the Cryptolens Web API. Among the
 * various methods available in the Web API the only ones currently supported
 * in the C++ API are Activate and Deactivate.
 *
 * This class uses two policy classes, SignatureVerifier and RequestHandler,
 * which are responsible for handling verification of signatures and making
 * requests to the Web API, respectivly. Consult the documentation for the
 * chosen policy classes since in some cases special initialization may be
 * neccessary.
 */
template<typename Configuration>
class basic_Cryptolens
{
public:
#ifndef CRYPTOLENS_20190701_ALLOW_IMPLICIT_CONSTRUCTORS
  explicit
#endif
  basic_Cryptolens(basic_Error & e)
  : response_parser(e), request_handler(e), signature_verifier(e), machine_code_computer(e)
  , activate_validator(e), get_key_validator(e)
  { }

#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
  // Set a trusted RSA or ML-DSA-44 key once. An invalid replacement must never
  // leave the previous public key (or a legacy RSA verifier) in use.
  void set_public_key(basic_Error& e, std::string const& public_key)
  {
    if (e) { return; }
    signing_ = latest::LicenseOptions{};
    signing_->public_key = public_key;
    auto algorithm = latest::detail::select_algorithm(e, *signing_);
    if (algorithm) { signing_->signature_algorithm = *algorithm; }
    // The handle's configured ActivateValidator controls license expiry.
    signing_->check_expiry = false;
  }
#endif

  // Verify a saved activation against the expected identity and the current device.
  optional<LicenseKey> make_license_key(basic_Error& e, std::string const& saved,
      int product_id, std::string const& key, int floating_time_interval = 0);

  optional<LicenseKey>
  activate
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , int fields_to_return = 0
    , char const* friendly_name = NULL
    );

  optional<RawLicenseKey>
  activate_raw
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , int fields_to_return = 0
    );

  optional<LicenseKey>
  activate_floating
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , long floating_time_interval
    , int fields_to_return = 0
    , char const* friendly_name = NULL
    );

  RawLicenseKey
  activate_raw_exn
    ( api::experimental_v1 experimental
    , std::string token
    , int product_id
    , std::string key
    , int fields_to_return = 0
    );

  std::string
  create_trial_key
    ( basic_Error & e
    , std::string token
    , int product_id
    );

  void
  deactivate
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , bool floating = false
    );

  void
  deactivate
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , std::string machine_code
    , bool floating = false
    );

  optional<LicenseKey>
  get_key
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , int fields_to_return = 0
    );

  std::vector<Message>
  get_messages
    ( basic_Error & e
    , std::string token
    , std::string channel
    , int since_unix_timestamp
    );

  std::string
  last_message
    ( basic_Error & e
    , std::string token
    , std::string channel
    , int since_unix_timestamp
    );

  optional<LicenseKey>
  make_license_key(basic_Error & e, std::string const& s);

  bool
  license_key_has_template_feature
    ( basic_Error & e
    , LicenseKey const& license_key
    , std::string const& feature
    );

  // Checked offline loading requires a device match for RSA by default.
  // Opt in only when all accepted RSA responses expose the real machine limit.
  bool trust_zero_machine_limit = false;
  // Require a nonempty registered ID even on licenses with unlimited capacity.
  bool require_machine_match = false;

  typename Configuration::ResponseParser response_parser;
  typename Configuration::RequestHandler request_handler;
  typename Configuration::SignatureVerifier signature_verifier;
  typename Configuration::MachineCodeComputer machine_code_computer;

  typename Configuration::template ActivateValidator<internal::ActivateEnvironment> activate_validator;
  // TODO: Add environment
  typename Configuration::template GetKeyValidator<internal::GetKeyEnvironment> get_key_validator;

private:
#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
  optional<latest::LicenseOptions> signing_;

  latest::LicenseOptions signing_options() const
  {
    auto options = *signing_;
    options.trust_zero_machine_limit = trust_zero_machine_limit;
    options.require_machine_match = require_machine_match;
    return options;
  }
#endif

  bool valid_device_id(std::string const& machine_code) const
  {
    return require_machine_match ? internal::valid_machine_code(machine_code)
                                 : internal::valid_legacy_machine_code(machine_code);
  }

  bool trust_zero_for_activation() const
  {
    // Both online methods use hosted Activate, including after set_public_key().
    return !require_machine_match;
  }

  bool trusted_machine_limit() const
  {
#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
    if (signing_ && signing_->signature_algorithm == latest::LicenseSignatureAlgorithm::MlDsa44) {
      return true; // Hidden ML-DSA machine limits are omitted, never encoded as zero.
    }
#endif
    return trust_zero_machine_limit;
  }

  optional<RawLicenseKey>
  activate_
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , std::string machine_code
    , int fields_to_return = 0
    , char const* friendly_name = NULL
    );

  optional<RawLicenseKey>
  activate_floating_
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , std::string machine_code
    , long floating_time_interval
    , int fields_to_return = 0
    , char const* friendly_name = NULL
    );

  std::string
  create_trial_key_
    ( basic_Error & e
    , std::string token
    , int product_id
    );

  void
  deactivate_
    ( basic_Error & e
    , std::string & token
    , int product_id
    , std::string & key
    , std::string & machine_code
    , bool floating
    );

  optional<LicenseKey>
  get_key_
    ( basic_Error & e
    , std::string token
    , int product_id
    , std::string key
    , int fields_to_return = 0
    );

  std::vector<Message>
  get_messages_
    ( basic_Error & e
    , std::string token
    , std::string channel
    , int since_unix_timestamp
    );

  std::string
  last_message_
    ( basic_Error & e
    , std::string token
    , std::string channel
    , int since_unix_timestamp
    );
};

/**
 * Make an Activate request to the Cryptolens Web API
 *
 * Arguments:
 *   token - acces token to use
 *   product_id - the product id
 *   key - the serial key string, e.g. ABCDE-EFGHI-JKLMO-PQRST
 *
 * Returns:
 *   An optional with a RawLicenseKey representing if the request was
 *   successful or not.
 */
template<typename Configuration>
optional<LicenseKey>
basic_Cryptolens<Configuration>::activate
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , int fields_to_return
  , char const* friendly_name
  )
{
  if (e) { return nullopt; }

  std::string machine_code = machine_code_computer.get_machine_code(e);

  optional<RawLicenseKey> x = this->activate_
      ( e
      , std::move(token)
      , product_id
      , key // NOTE: Copy is performed here
      , machine_code // NOTE: Copy is performed here
      , fields_to_return
      , friendly_name
      );
  auto y = internal::parse_verified_license(e, response_parser, x);
  if (!e && y->get_block()) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::KEY_BLOCKED);
  }
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_ACTIVATE); return nullopt; }

  typename internal::ActivateEnvironment env(*y, product_id, key, machine_code,
                                            fields_to_return, false, trust_zero_for_activation(),
                                            require_machine_match, internal::ActivationSource::Hosted);
  activate_validator.validate(e, env);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_ACTIVATE); return nullopt; }

  return LicenseKey(std::move(*y), std::move(*x));
}

template<typename Configuration>
void
basic_Cryptolens<Configuration>::deactivate
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , bool floating
  )
{
  if (e) { return; }

  std::string machine_code = machine_code_computer.get_machine_code(e);

  deactivate_(e, token, product_id, key, machine_code, floating);

  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_DEACTIVATE); return; }
}

template<typename Configuration>
void
basic_Cryptolens<Configuration>::deactivate
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , std::string machine_code
  , bool floating
  )
{
  if (e) { return; }

  deactivate_(e, token, product_id, key, machine_code, floating);

  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_DEACTIVATE); return; }
}

/**
 * Make an Activate request to the Cryptolens Web API
 *
 * Arguments:
 *   token - acces token to use
 *   product_id - the product id
 *   key - the serial key string, e.g. ABCDE-EFGHI-JKLMO-PQRST
 *
 * Returns:
 *   An optional with a RawLicenseKey representing if the request was
 *   successful or not.
 */
template<typename Configuration>
optional<RawLicenseKey>
basic_Cryptolens<Configuration>::activate_raw
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , int fields_to_return
  )
{
  if (e) { return nullopt; }

  std::string machine_code = machine_code_computer.get_machine_code(e);

  auto x = this->activate_( e
                          , std::move(token)
                          , std::move(product_id)
                          , std::move(key)
                          , std::move(machine_code)
                          , fields_to_return
                          );
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_ACTIVATE_RAW); return nullopt; }
  return x;
}

/**
 * Make a floating Activate request to the Cryptolens Web API
 *
 * A standard and a floating activate request differs in how the
 * number of machine codes for the license is computed. The standard request
 * computes the number of machine codes in the entire history. The floating
 * request instead just computes the machine codes that have been activated
 * recently, where the length of the interval is given by the
 * floating_time_interval.
 *
 * Arguments:
 *   token - acces token to use
 *   product_id - the product id
 *   key - the serial key string, e.g. ABCDE-EFGHI-JKLMO-PQRST
 *   floating_time_interval - we count machine codes that were created after
 *                            current_time - floating_time_interval, where
 *                            floating_time_interval is given in seconds.
 *
 * Returns:
 *   An optional with a RawLicenseKey representing if the request was
 *   successful or not.
 */
template<typename Configuration>
optional<LicenseKey>
basic_Cryptolens<Configuration>::activate_floating
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , long floating_time_interval
  , int fields_to_return
  , char const* friendly_name
  )
{
  if (e) { return nullopt; }

  std::string machine_code = machine_code_computer.get_machine_code(e);

  optional<RawLicenseKey> x = this->activate_floating_
      ( e
      , std::move(token)
      , std::move(product_id)
      , key // NOTE: Copy is performed here
      , machine_code // NOTE: Copy is performed here
      , floating_time_interval
      , fields_to_return
      , friendly_name
      );
  auto y = internal::parse_verified_license(e, response_parser, x);
  if (!e && y->get_block()) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::KEY_BLOCKED);
  }
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_ACTIVATE_FLOATING); return nullopt; }

  typename internal::ActivateEnvironment env(*y, product_id, key, machine_code,
                                            fields_to_return, true, trust_zero_for_activation(),
                                            require_machine_match, internal::ActivationSource::Hosted);
  activate_validator.validate(e, env);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_ACTIVATE_FLOATING); return nullopt; }

  return LicenseKey(std::move(*y), std::move(*x));
}

template<typename Configuration>
std::string
basic_Cryptolens<Configuration>::create_trial_key
  ( basic_Error & e
  , std::string token
  , int product_id
  )
{
  if (e) { return ""; }

  std::string key = create_trial_key_(e, token, product_id);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_CREATE_TRIAL_KEY); return ""; }
  return key;
}

template<typename Configuration>
bool
basic_Cryptolens<Configuration>::license_key_has_template_feature
  ( basic_Error & e
  , LicenseKey const& license_key
  , std::string const& feature
  )
{
  if (e) { return false; }

  optional<std::vector<DataObject>> const& data_objects = license_key.get_data_objects();

  if (!data_objects) { return false; }

  for (DataObject const& data_object : *data_objects) {
    if (data_object.get_name() == "cryptolens_features") {
      return this->response_parser.has_template_feature(e, data_object.get_string_value(), feature);
    }
  }

  return false;
}

template<typename Configuration>
optional<RawLicenseKey>
basic_Cryptolens<Configuration>::activate_
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , std::string machine_code
  , int fields_to_return
  , char const* friendly_name
  )
{
  if (e) { return nullopt; }

#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
  if (signing_) {
    return latest::detail::request_signed_license(e, request_handler, signing_options(), token,
        product_id, key, &machine_code, 0, nullptr, fields_to_return, friendly_name);
  }
#endif

  if (!internal::valid_key_arguments(token, key) || !valid_device_id(machine_code)) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
    return nullopt;
  }

  auto request = request_handler.post_request(e, "api.cryptolens.io", "/api/key/Activate");

  std::ostringstream product_id_; product_id_ << product_id;
  std::ostringstream fields_to_return_; fields_to_return_ << fields_to_return;

  request.add_argument(e, "token"         , token.c_str())
         .add_argument(e, "ProductId"     , product_id_.str().c_str())
         .add_argument(e, "Key"           , key.c_str())
         .add_argument(e, "Sign"          , "true")
         .add_argument(e, "MachineCode"   , machine_code.c_str())
         .add_argument(e, "FieldsToReturn", fields_to_return_.str().c_str())
         .add_argument(e, "SignMethod"    , "1")
         .add_argument(e, "ModelVersion"  , "3")
         .add_argument(e, "v"             , "1");

  if (friendly_name != NULL) {
    request.add_argument(e, "FriendlyName", friendly_name);
  }

  std::string response = request.make(e);

  return handle_activate_raw(e, this->response_parser, this->signature_verifier, response);
}

template<typename Configuration>
void
basic_Cryptolens<Configuration>::deactivate_
  ( basic_Error & e
  , std::string & token
  , int product_id
  , std::string & key
  , std::string & machine_code
  , bool floating
  )
{
  if (e) { return; }

  auto request = request_handler.post_request(e, "api.cryptolens.io", "/api/key/Deactivate");

  std::ostringstream product_id_; product_id_ << product_id;
  std::ostringstream floating_; floating_ << (floating ? "true" : "false");

  std::string response =
    request.add_argument(e, "token"       , token.c_str())
           .add_argument(e, "ProductId"   , product_id_.str().c_str())
           .add_argument(e, "Key"         , key.c_str())
           .add_argument(e, "MachineCode" , machine_code.c_str())
           .add_argument(e, "Floating"    , floating_.str().c_str())
           .add_argument(e, "v"           , "1")
           .make(e);

  response_parser.parse_deactivate_response(e, response);
}

template<typename Configuration>
optional<RawLicenseKey>
basic_Cryptolens<Configuration>::activate_floating_
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , std::string machine_code
  , long floating_time_interval
  , int fields_to_return
  , char const* friendly_name
  )
{
  if (e) { return nullopt; }

  if (!internal::valid_key_arguments(token, key) || !valid_device_id(machine_code)
      || floating_time_interval <= 0 || floating_time_interval > INT32_MAX) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
    return nullopt;
  }

#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
  if (signing_) {
    return latest::detail::request_signed_license(e, request_handler, signing_options(), token,
        product_id, key, &machine_code, static_cast<int>(floating_time_interval), nullptr,
        fields_to_return, friendly_name);
  }
#endif

  auto request = request_handler.post_request(e, "api.cryptolens.io", "/api/key/Activate");

  std::ostringstream product_id_; product_id_ << product_id;
  std::ostringstream fields_to_return_; fields_to_return_ << fields_to_return;
  std::ostringstream floating_time_interval_; floating_time_interval_ << floating_time_interval;

  request.add_argument(e, "token"               , token.c_str())
         .add_argument(e, "ProductId"           , product_id_.str().c_str())
         .add_argument(e, "Key"                 , key.c_str())
         .add_argument(e, "Sign"                , "true")
         .add_argument(e, "MachineCode"         , machine_code.c_str())
         .add_argument(e, "FieldsToReturn"      , fields_to_return_.str().c_str())
         .add_argument(e, "SignMethod"          , "1")
         .add_argument(e, "ModelVersion"        , "3")
         .add_argument(e, "v"                   , "1")
         .add_argument(e, "FloatingTimeInterval", floating_time_interval_.str().c_str());

  if (friendly_name != NULL) {
    request.add_argument(e, "FriendlyName", friendly_name);
  }

  std::string response = request.make(e);

  return handle_activate_raw(e, this->response_parser, this->signature_verifier, response);
}

/**
 * Make an Activate request to the Cryptolens Web API
 *
 * Arguments:
 *   token - acces token to use
 *   product_id - the product id
 *   key - the serial key string, e.g. ABCDE-EFGHI-JKLMO-PQRST
 *   machine_code - the machine code, i.e. a string that identifies a device
 *                  for activation.
 *
 * Returns:
 *   A RawLicenseKey. If the request is unsuecessful an ActivateError is thrown.
 */
template<typename Configuration>
RawLicenseKey
basic_Cryptolens<Configuration>::activate_raw_exn
  ( api::experimental_v1 experimental
  , std::string token
  , int product_id
  , std::string key
  , int fields_to_return
  )
{
  basic_Error e;

  auto raw_license_key = activate_raw(e, std::move(token), product_id, std::move(key), fields_to_return);

  if (!e) { return *raw_license_key; }
  throw ActivateError::from_server_response(NULL);
}

template<typename Configuration>
std::vector<Message>
basic_Cryptolens<Configuration>::get_messages
  ( basic_Error & e
  , std::string token
  , std::string channel
  , int since_unix_timestamp
  )
{
  if (e) { return std::vector<Message>(); }

  std::vector<Message> messages = get_messages_(e, token, channel, since_unix_timestamp);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_CRYPTOLENS_GET_MESSAGES); return std::vector<Message>(); }
  return messages;
}

template<typename Configuration>
std::string
basic_Cryptolens<Configuration>::last_message
  ( basic_Error & e
  , std::string token
  , std::string channel
  , int since_unix_timestamp
  )
{
  if (e) { return ""; }

  std::string message = last_message_(e, token, channel, since_unix_timestamp);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_LAST_MESSAGE); return ""; }
  return message;
}

template<typename Configuration>
std::string
basic_Cryptolens<Configuration>::create_trial_key_
  ( basic_Error & e
  , std::string token
  , int product_id
  )
{
  if (e) { return ""; }

  std::string machine_code = machine_code_computer.get_machine_code(e);

  auto request = request_handler.post_request(e, "api.cryptolens.io", "/api/Key/CreateTrialKey");

  std::ostringstream product_id_; product_id_ << product_id;

  std::string response =
    request.add_argument(e, "token"      , token.c_str())
           .add_argument(e, "ProductId"  , product_id_.str().c_str())
           .add_argument(e, "MachineCode", machine_code.c_str())
           .make(e);

  if (e) { return ""; }

  return response_parser.parse_create_trial_key_response(e, response);
}

template<typename Configuration>
optional<LicenseKey>
basic_Cryptolens<Configuration>::get_key
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , int fields_to_return
  )
{
  if (e) { return nullopt; }

  optional<LicenseKey> license_key = get_key_(e, std::move(token), product_id, std::move(key), fields_to_return);

  if (e) { e.set_call(api::main(), errors::Call::BASIC_CRYPTOLENS_GET_KEY); return nullopt; }

  return license_key;
}

template<typename Configuration>
optional<LicenseKey>
basic_Cryptolens<Configuration>::get_key_
  ( basic_Error & e
  , std::string token
  , int product_id
  , std::string key
  , int fields_to_return
  )
{
  if (e) { return nullopt; }

  if (!internal::valid_key_arguments(token, key)) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
    return nullopt;
  }

  optional<RawLicenseKey> raw_license_key;
#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
  if (signing_) {
    raw_license_key = latest::detail::request_signed_license(e, request_handler, signing_options(),
        token, product_id, key, nullptr, 0, nullptr, fields_to_return);
  } else
#endif
  {
    auto request = request_handler.post_request(e, "api.cryptolens.io", "/api/key/GetKey");

    std::ostringstream product_id_; product_id_ << product_id;
    std::ostringstream fields_to_return_; fields_to_return_ << fields_to_return;

    std::string response =
      request.add_argument(e, "token"         , token.c_str())
             .add_argument(e, "ProductId"     , product_id_.str().c_str())
             .add_argument(e, "Key"           , key.c_str())
             .add_argument(e, "Sign"          , "true")
             .add_argument(e, "FieldsToReturn", fields_to_return_.str().c_str())
             .add_argument(e, "SignMethod"    , "1")
             .add_argument(e, "ModelVersion"  , "3")
             .add_argument(e, "v"             , "1")
             .make(e);

    raw_license_key = handle_activate_raw(e, this->response_parser, this->signature_verifier, response);
  }
  auto y = internal::parse_verified_license(e, response_parser, raw_license_key);
  if (e) { return nullopt; }

  typename internal::GetKeyEnvironment env(*y, product_id, key, fields_to_return);
  get_key_validator.validate(e, env);

  if (e) { return nullopt; }

  return LicenseKey(std::move(*y), std::move(*raw_license_key));
}

template<typename Configuration>
std::vector<Message>
basic_Cryptolens<Configuration>::get_messages_
  ( basic_Error & e
  , std::string token
  , std::string channel
  , int since_unix_timestamp
  )
{
  if (e) { return std::vector<Message>(); }

  auto request = request_handler.post_request(e, "api.cryptolens.io", "/api/message/GetMessages");

  std::ostringstream stm; stm << since_unix_timestamp;

  std::string response =
    request.add_argument(e, "token"  , token.c_str())
           .add_argument(e, "Channel", channel.c_str())
           .add_argument(e, "Time"   , stm.str().c_str())
           .make(e);

  if (e) { return std::vector<Message>(); }

  return response_parser.parse_get_messages_response(e, response);
}

template<typename Configuration>
std::string
basic_Cryptolens<Configuration>::last_message_
  ( basic_Error & e
  , std::string token
  , std::string channel
  , int since_unix_timestamp
  )
{
  if (e) { return ""; }

  auto request = request_handler.post_request(e, "api.cryptolens.io", "/api/message/GetMessages");

  std::ostringstream stm; stm << since_unix_timestamp;

  std::string response =
    request.add_argument(e, "token"  , token.c_str())
           .add_argument(e, "Channel", channel.c_str())
           .add_argument(e, "Time"   , stm.str().c_str())
           .make(e);

  if (e) { return ""; }

  return response_parser.parse_last_message_response(e, response);
}

template<typename Configuration>
optional<LicenseKey>
basic_Cryptolens<Configuration>::make_license_key(basic_Error & e, std::string const& s)
{
  if (e) { return nullopt; }

#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
  if (signing_) {
    auto raw = latest::detail::SignedLicenseReader::read(e, s, *signing_, 0, nullptr, nullptr, false);
    auto info = internal::parse_verified_license(e, response_parser, raw);
    if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_MAKE_LICENSE_KEY); return nullopt; }
    return LicenseKey(std::move(*info), std::move(*raw));
  }
#endif

  optional<RawLicenseKey> raw_license_key;

  raw_license_key =
    ::cryptolens_io::v20190401::internal::handle_activate(e, this->response_parser, this->signature_verifier, s);

  if (e) {
    if (e.get_subsystem(api::main()) != errors::Subsystem::Json) {
      e.set_call(api::main(), errors::Call::BASIC_SKM_MAKE_LICENSE_KEY);
      return nullopt;
    }

    e.reset(api::main());

    size_t k = s.find('-');
    if (k == std::string::npos) {
      e.set(api::main(), errors::Subsystem::Main, errors::Main::UNKNOWN_SERVER_REPLY);
      e.set_call(api::main(), errors::Call::BASIC_SKM_MAKE_LICENSE_KEY);
      return nullopt;
    }

    std::string version = s.substr(0, k);
    std::string rem = s.substr(k+1, std::string::npos);
    // NOTE: s.substr(s.size(), _) returns empty string, thus the previous line does never throw

    k = rem.find('-');
    if (k == std::string::npos) {
      e.set(api::main(), errors::Subsystem::Main, errors::Main::UNKNOWN_SERVER_REPLY);
      e.set_call(api::main(), errors::Call::BASIC_SKM_MAKE_LICENSE_KEY);
      return nullopt;
    }

    std::string license = rem.substr(0, k);
    std::string signature = rem.substr(k+1, std::string::npos); // k+1 is fine, see comment above

    raw_license_key =
        RawLicenseKey::make
             ( e
             , signature_verifier
             , license
             , signature
             );
  }

  auto license_key_information = internal::parse_verified_license(e, response_parser, raw_license_key);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_MAKE_LICENSE_KEY); return nullopt; }
  return LicenseKey(std::move(*license_key_information), std::move(*raw_license_key));
}

template<typename Configuration>
optional<LicenseKey>
basic_Cryptolens<Configuration>::make_license_key(basic_Error& e, std::string const& saved,
    int product_id, std::string const& key, int floating_time_interval)
{
  if (e) { return nullopt; }

  auto machine = machine_code_computer.get_machine_code(e);
  if (e) { return nullopt; }
  if (floating_time_interval < 0 || !internal::valid_key_arguments("", key) ||
      !valid_device_id(machine)) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::INCORRECT_INPUT_PARAMETER);
    return nullopt;
  }

#ifdef CRYPTOLENS_HAS_LICENSE_VERIFIER
  auto license = signing_
      ? latest::load_configured_license(e, signing_options(), saved, product_id, key,
                                        machine, floating_time_interval)
      : make_license_key(e, saved);
#else
  auto license = make_license_key(e, saved);
#endif
  if (e || !license) { return nullopt; }

  // The legacy online validator permits restricted tokens that hide the key.
  // A checked file load needs a signed key to compare with the caller's key.
  if (!license->get_key()) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::ACCESS_DENIED);
    return nullopt;
  }

  if (license->get_block()) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::KEY_BLOCKED);
    return nullopt;
  }

  // Match the checked loader's policy when using the legacy RSA verifier too.
  const bool trust_limit = trusted_machine_limit();
  internal::ActivateEnvironment env(license->get_license_key_information(), product_id, key,
                                    machine, 0, floating_time_interval > 0, trust_limit,
                                    require_machine_match || !trust_limit);
  activate_validator.validate(e, env);
  if (e) { e.set_call(api::main(), errors::Call::BASIC_SKM_MAKE_LICENSE_KEY); return nullopt; }
  return license;
}

namespace internal {

template<typename ResponseParser, typename SignatureVerifier>
optional<RawLicenseKey>
handle_activate
  ( basic_Error & e
  , ResponseParser const& response_parser
  , SignatureVerifier const& signature_verifier
  , std::string const& response
  )
{
  if (e) { return nullopt; }

  optional<std::pair<std::string, std::string>> x = response_parser.parse_activate_response(e, response);
  if (e) { return nullopt; }
  if (!x) {
    e.set(api::main(), errors::Subsystem::Main, errors::Main::UNKNOWN_SERVER_REPLY);
    return nullopt;
  }

  return RawLicenseKey::make
           ( e
           , signature_verifier
           , x->first
           , x->second
           );
}

} // namespace internal

} // namespace v20190401

namespace latest {

template<typename Configuration>
using basic_Cryptolens = ::cryptolens_io::v20190401::basic_Cryptolens<Configuration>;

} // namespace latest

} // namespace cryptolens_io
