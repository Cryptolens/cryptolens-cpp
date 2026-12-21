#include <fstream>
#include <iostream>
#include <iterator>
#include <stdlib.h>
#include <unistd.h>

#include <curl/curl.h>

#include <cryptolens/core.hpp>
#include <cryptolens/Error.hpp>
#include <cryptolens/Configuration_Unix.hpp>
#include <cryptolens/MachineCodeComputer_static.hpp>

namespace cryptolens = ::cryptolens_io::v20190401;

// Check the signed expiry against the system clock. Replace the sample device
// identifier with a stable ID from the current machine in your application.
using Cryptolens = cryptolens::basic_Cryptolens<cryptolens::Configuration_Unix_CheckExpires<cryptolens::MachineCodeComputer_static>>;

// Use the same trusted inputs for online activation and offline verification.
const int product_id = 3646;
const std::string key = "MPDWY-PQAOW-FKSCH-SGAAU";

void configure(cryptolens::Error& e, Cryptolens& cryptolens_handle)
{
  cryptolens_handle.signature_verifier.set_public_key_base64(e, "khbyu3/vAEBHi339fTuo2nUaQgSTBj0jvpt5xnLTTF35FLkGI+5Z3wiKfnvQiCLf+5s4r8JB/Uic/i6/iNjPMILlFeE0N6XZ+2pkgwRkfMOcx6eoewypTPUoPpzuAINJxJRpHym3V6ZJZ1UfYvzRcQBD/lBeAYrvhpCwukQMkGushKsOS6U+d+2C9ZNeP+U+uwuv/xu8YBCBAgGb8YdNojcGzM4SbCtwvJ0fuOfmCWZvUoiumfE4x7rAhp1pa9OEbUe0a5HL+1v7+JLBgkNZ7Z2biiHaM6za7GjHCXU8rojatEQER+MpgDuQV3ZPx8RKRdiJgPnz9ApBHFYDHLDzDw==", "AQAB");
  cryptolens_handle.machine_code_computer.set_machine_code(e, "5bccbfb6567abdcf998b7c74190183ac315720a4fd4da56bac4f31be571bbb30");
}

int write_license_key_to_file(char const* file_name);
int read_license_key_from_file(char const* file_name);

int main()
{
  if (curl_global_init(CURL_GLOBAL_SSL) != CURLE_OK) { return 1; }

  char file_name[] = "/tmp/cryptolens_example4_license_key_XXXXXX";
  const int fd = mkstemp(file_name);
  if (fd == -1) {
    std::cerr << "Could not create a temporary license file." << std::endl;
    curl_global_cleanup();
    return 1;
  }
  close(fd);

  const bool failed = write_license_key_to_file(file_name) || read_license_key_from_file(file_name);
  curl_global_cleanup();
  if (failed) {
    unlink(file_name);
    return 1;
  }

  std::cout << "Saved activation file " << file_name << std::endl;
  return 0;
}

int write_license_key_to_file(char const* file_name)
{
  /*
   * Standard code for performing online activation similar to example_activate.cpp
   */
  cryptolens::Error e;
  Cryptolens cryptolens_handle(e);

  configure(e, cryptolens_handle);

  cryptolens::optional<cryptolens::LicenseKey> license_key =
    cryptolens_handle.activate(
      e, // Object used for reporting if an error occured
      "WyI0NjUiLCJBWTBGTlQwZm9WV0FyVnZzMEV1Mm9LOHJmRDZ1SjF0Vk52WTU0VzB2Il0=", // Cryptolens Access Token
      product_id,
      key
    );

  if (e || !license_key) {
    // Activation failed.
    using namespace cryptolens::errors;

    if (e.get_subsystem() == Subsystem::Main) {
      // Handle errors from the Cryptolens API
      std::cout << "Cryptolens error: " << e.get_reason() << std::endl;
    } else if (e.get_subsystem() == Subsystem::RequestHandler && e.get_reason() == RequestHandler_curl::PERFORM) {
      int curlcode = e.get_extra();
      std::cout << "Error connecting to the server: curlcode: " << curlcode << std::endl;
    } else {
      std::cout << "Unhandled error: " << e.get_subsystem() << " " << e.get_reason() << " " << e.get_extra() << std::endl;
    }
    return 1;
  }

  std::ofstream out(file_name, std::ios::binary);
  out << license_key->to_string();
  out.close();
  if (!out) {
    std::cerr << "Could not save the activation." << std::endl;
    return 1;
  }
  return 0;
}

int read_license_key_from_file(char const* file_name)
{
  cryptolens::Error e;
  Cryptolens cryptolens_handle(e);
  configure(e, cryptolens_handle);

  std::ifstream in(file_name, std::ios::binary);
  const std::string saved{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  if (!in || saved.empty()) {
    std::cerr << "Could not read the saved activation." << std::endl;
    return 1;
  }

  // Verify the signature, product, key, block status, expiry and device locally.
  auto license_key = cryptolens_handle.make_license_key(e, saved, product_id, key);
  if (e || !license_key) {
    std::cerr << "The saved activation is invalid for this license or device, blocked or expired." << std::endl;
    return 1;
  }

  if (license_key->check().has_feature(1)) { std::cout << "Welcome! Pro version enabled!" << std::endl; }
  else                                     { std::cout << "Welcome!" << std::endl; }

  return 0;
}
