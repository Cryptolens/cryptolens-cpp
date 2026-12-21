add_executable (
  cryptolens_response_parser_tests
  "ResponseParser_ArduinoJson7_tests.cpp"
)

target_link_libraries (cryptolens_response_parser_tests PRIVATE cryptolens)

add_test (
  NAME cryptolens_response_parser_tests
  COMMAND cryptolens_response_parser_tests
)

# Exercise the original and unified RSA APIs in both builds. Windows signs fixtures with
# CryptoAPI. The Unix test signer also supports the pre-1.1 EVP API.
if (WIN32 OR (CURL_FOUND AND OPENSSL_FOUND AND NOT OPENSSL_VERSION VERSION_LESS "1.0.0"))
  add_executable(cryptolens_legacy_rsa_tests LegacyRsa_tests.cpp)
  target_compile_definitions(cryptolens_legacy_rsa_tests PRIVATE CRYPTOLENS_TEST_NATIVE_RSA)
  target_link_libraries(cryptolens_legacy_rsa_tests PRIVATE cryptolens)
  if (WIN32)
    target_link_libraries(cryptolens_legacy_rsa_tests PRIVATE crypt32)
  else()
    target_link_libraries(cryptolens_legacy_rsa_tests PRIVATE OpenSSL::Crypto)
  endif()
  add_test(NAME cryptolens_legacy_rsa_tests COMMAND cryptolens_legacy_rsa_tests)
endif()

if (CRYPTOLENS_ENABLE_ML_DSA)
  add_executable(cryptolens_signed_license_tests SignedLicense_tests.cpp)
  target_link_libraries(cryptolens_signed_license_tests PRIVATE cryptolens OpenSSL::Crypto)
  # Configuration_Unix includes the optional libcurl headers, even with a mock transport.
  if (WIN32 OR CURL_FOUND)
    target_compile_definitions(cryptolens_signed_license_tests PRIVATE CRYPTOLENS_TEST_NATIVE_RSA)
  endif()
  add_test(NAME cryptolens_signed_license_tests COMMAND cryptolens_signed_license_tests)
endif()

# Exercise the public Key examples without credentials or network access.
if (WIN32 OR (CURL_FOUND AND (OPENSSL_FOUND OR OpenSSL_FOUND)))
  foreach(example offline-licensing air-gapped-floating)
    add_executable(cryptolens_sample_${example} "../../examples/${example}/main.cpp")
    target_link_libraries(cryptolens_sample_${example} PRIVATE cryptolens)
    add_test(NAME cryptolens_sample_${example}_help COMMAND cryptolens_sample_${example} --help)
  endforeach()
endif()

# Compile and link the activation examples without making any online requests.
if (WIN32)
  foreach(name Activate External Floating Offline)
    add_executable(cryptolens_sample_${name} "../../examples/VisualStudio/Example_${name}/Example_${name}.cpp")
    target_link_libraries(cryptolens_sample_${name} PRIVATE cryptolens)
  endforeach()
elseif (CURL_FOUND AND OpenSSL_FOUND)
  foreach(name activate create_trial_key external floating offline)
    add_executable(cryptolens_sample_${name} "../../examples/unix/example_${name}.cpp")
    target_link_libraries(cryptolens_sample_${name} PRIVATE cryptolens)
  endforeach()
endif()
