cmake_minimum_required (VERSION 3.5.0)
project (cryptolens)

set (CRYPTOLENS_BUILD_TESTS OFF CACHE BOOL "build tests?")
set (CRYPTOLENS_CURL_EMBED_CACERTS OFF CACHE BOOL "embed the ca certs in the library instead of using system default files?")
set(CRYPTOLENS_LIBRARY_TYPE "STATIC" CACHE STRING "Type of library to be created. Must be STATIC, SHARED or MODULE.")

set (SRC "src/ActivateError.cpp" "src/DataObject.cpp" "src/LicenseKey.cpp" "src/LicenseKeyChecker.cpp" "src/LicenseKeyInformation.cpp" "src/MachineCodeComputer_static.cpp" "src/RawLicenseKey.cpp" "src/ResponseParser_ArduinoJson7.cpp" "src/basic_SKM.cpp" "src/cryptolens_internals.cpp" "third_party/base64_OpenBSD/base64.cpp")

option(CRYPTOLENS_ENABLE_ML_DSA "Enable ML-DSA-44 in addition to RSA (requires OpenSSL 3.5+)" OFF)
if(CRYPTOLENS_ENABLE_ML_DSA)
  find_package(OpenSSL 3.5 REQUIRED)
elseif(NOT WIN32)
  find_package(OpenSSL)
endif()

if(NOT WIN32)
  set (LIBS "pthread" "dl")

  if(OPENSSL_FOUND OR OpenSSL_FOUND)
    if (${OPENSSL_VERSION} VERSION_LESS "3.0.0")
      set (SRC  ${SRC} "src/SignatureVerifier_OpenSSL.cpp")
    else ()
      set (SRC  ${SRC} "src/SignatureVerifier_OpenSSL3.cpp")
    endif ()

    if(TARGET OpenSSL::Crypto)
      list(APPEND LIBS OpenSSL::Crypto)
    else()
      list(APPEND LIBS ${OPENSSL_CRYPTO_LIBRARY})
    endif()
  endif ()

  find_package(CURL)
  if (${CURL_FOUND})
    set (SRC ${SRC} "src/RequestHandler_curl.cpp")
    if(TARGET CURL::libcurl)
      list(APPEND LIBS CURL::libcurl)
    else()
      list(APPEND LIBS ${CURL_LIBRARIES})
    endif()
    if(TARGET OpenSSL::SSL)
      list(APPEND LIBS OpenSSL::SSL OpenSSL::Crypto)
    else()
      list(APPEND LIBS ssl crypto)
    endif()

    if ((${CRYPTOLENS_CURL_EMBED_CACERTS}) OR (${SKM_CURL_EMBED_CACERTS}))
      add_definitions (-DCRYPTOLENS_CURL_EMBED_CACERTS)
      set (SRC ${SRC} "src/RequestHandler_curl_cacerts.cpp")
    endif ()
  endif ()

  set (CRYPTOLENS_BUILD_MACHINE_CODE_SYSTEMDDBUSINODES OFF CACHE BOOL "build with MachineCodeComputer_SystemdDBusInodes_SHA256?")
  if (CRYPTOLENS_BUILD_MACHINE_CODE_SYSTEMDDBUSINODES)
    list (APPEND SRC "src/MachineCodeComputer_SystemdDBusInodes_SHA256.cpp")
  endif()
else()
    add_definitions (-DUNICODE -D_UNICODE)

    # Windows specific source files
    list (APPEND SRC "src/RequestHandler_WinHTTP.cpp" "src/SignatureVerifier_CryptoAPI.cpp"
         "third_party/curl/isunreserved.cpp")
    list (APPEND LIBS "winhttp" "crypt32")

    set (CRYPTOLENS_BUILD_MACHINE_CODE_COM OFF CACHE BOOL "build with MachineCodeComputer_COM?")
    if (CRYPTOLENS_BUILD_MACHINE_CODE_COM)
        list (APPEND SRC "src/MachineCodeComputer_COM.cpp")
        list (APPEND LIBS "Iphlpapi")
    endif()
endif()



add_library (cryptolens ${CRYPTOLENS_LIBRARY_TYPE} ${SRC})
target_link_libraries (cryptolens ${LIBS})
target_include_directories (cryptolens PRIVATE "${cryptolens_SOURCE_DIR}/include/cryptolens")
target_include_directories (cryptolens PRIVATE "${cryptolens_SOURCE_DIR}/third_party/ArduinoJson7")
target_include_directories (cryptolens PUBLIC "${cryptolens_SOURCE_DIR}/include")
if(NOT WIN32 AND CURL_FOUND AND NOT TARGET CURL::libcurl)
  target_include_directories(cryptolens PUBLIC ${CURL_INCLUDE_DIRS})
endif()

# The unified API uses the same RSA provider as the original platform client.
# Keep custom-verifier builds possible on Unix without OpenSSL.
if(WIN32 OR OPENSSL_FOUND OR OpenSSL_FOUND)
  target_sources(cryptolens PRIVATE src/LicenseServerMlDsa.cpp)
  target_compile_definitions(cryptolens PUBLIC CRYPTOLENS_HAS_LICENSE_VERIFIER)
  if(NOT WIN32 AND NOT TARGET OpenSSL::Crypto)
    target_include_directories(cryptolens PUBLIC ${OPENSSL_INCLUDE_DIR})
  endif()

  if(WIN32 OR CURL_FOUND)
    target_sources(cryptolens PRIVATE src/Key.cpp)
    target_compile_definitions(cryptolens PUBLIC CRYPTOLENS_HAS_DEFAULT_TRANSPORT)
  endif()
endif()

if(CRYPTOLENS_ENABLE_ML_DSA)
  target_compile_definitions(cryptolens PUBLIC CRYPTOLENS_ENABLE_ML_DSA)
  if(WIN32)
    target_link_libraries(cryptolens OpenSSL::Crypto)
  endif()
endif()

if (${CRYPTOLENS_BUILD_TESTS})
  enable_testing ()
  add_subdirectory (cmake/tests)
endif ()
