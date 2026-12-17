add_executable (
  cryptolens_response_parser_tests
  "ResponseParser_ArduinoJson7_tests.cpp"
)

target_link_libraries (cryptolens_response_parser_tests PRIVATE cryptolens)

add_test (
  NAME cryptolens_response_parser_tests
  COMMAND cryptolens_response_parser_tests
)

if (CRYPTOLENS_ENABLE_ML_DSA)
  add_executable(cryptolens_signed_license_tests SignedLicense_tests.cpp)
  target_link_libraries(cryptolens_signed_license_tests PRIVATE cryptolens OpenSSL::Crypto)
  # Configuration_Unix includes the optional libcurl headers, even with a mock transport.
  if (WIN32 OR CURL_FOUND)
    target_compile_definitions(cryptolens_signed_license_tests PRIVATE CRYPTOLENS_TEST_NATIVE_RSA)
  endif()
  add_test(NAME cryptolens_signed_license_tests COMMAND cryptolens_signed_license_tests)
endif()
