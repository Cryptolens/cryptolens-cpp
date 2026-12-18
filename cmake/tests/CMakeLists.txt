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
