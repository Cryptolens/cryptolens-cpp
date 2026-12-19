#include <fstream>
#include <iostream>
#include <iterator>

#include <Windows.h>

#include <cryptolens/core.hpp>
#include <cryptolens/Error.hpp>
#include <cryptolens/Configuration_Windows.hpp>
#include <cryptolens/MachineCodeComputer_static.hpp>

namespace cryptolens = ::cryptolens_io::v20190401;

// Check the signed expiry against the system clock. Replace the sample device
// identifier with a stable ID from the current machine in your application.
using Cryptolens = cryptolens::basic_Cryptolens<cryptolens::Configuration_Windows_CheckExpires<cryptolens::MachineCodeComputer_static>>;

// Use the same trusted inputs for online activation and offline verification.
const int product_id = 3646;
const std::string key = "MPDWY-PQAOW-FKSCH-SGAAU";

void configure(cryptolens::Error& e, Cryptolens& cryptolens_handle)
{
  cryptolens_handle.signature_verifier.set_modulus_base64(e, "khbyu3/vAEBHi339fTuo2nUaQgSTBj0jvpt5xnLTTF35FLkGI+5Z3wiKfnvQiCLf+5s4r8JB/Uic/i6/iNjPMILlFeE0N6XZ+2pkgwRkfMOcx6eoewypTPUoPpzuAINJxJRpHym3V6ZJZ1UfYvzRcQBD/lBeAYrvhpCwukQMkGushKsOS6U+d+2C9ZNeP+U+uwuv/xu8YBCBAgGb8YdNojcGzM4SbCtwvJ0fuOfmCWZvUoiumfE4x7rAhp1pa9OEbUe0a5HL+1v7+JLBgkNZ7Z2biiHaM6za7GjHCXU8rojatEQER+MpgDuQV3ZPx8RKRdiJgPnz9ApBHFYDHLDzDw==");
  cryptolens_handle.signature_verifier.set_exponent_base64(e, "AQAB");
  cryptolens_handle.machine_code_computer.set_machine_code(e, "5bccbfb6567abdcf998b7c74190183ac315720a4fd4da56bac4f31be571bbb30");
}

int write_license_key_to_file(LPCWSTR file_name);
int read_license_key_from_file(LPCWSTR file_name);

int main()
{
  wchar_t temp_dir[MAX_PATH];
  wchar_t file_name[MAX_PATH];
  const DWORD size = GetTempPathW(MAX_PATH, temp_dir);
  if (size == 0 || size >= MAX_PATH || !GetTempFileNameW(temp_dir, L"cl", 0, file_name)) {
    std::cerr << "Could not create a temporary license file." << std::endl;
    return 1;
  }

  if (write_license_key_to_file(file_name) || read_license_key_from_file(file_name)) {
    DeleteFileW(file_name);
    return 1;
  }

  std::wcout << L"Saved activation file " << file_name << std::endl;
  return 0;
}

int write_license_key_to_file(LPCWSTR file_name)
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
    } else if (e.get_subsystem() == Subsystem::RequestHandler) {
      size_t code = e.get_extra();
      std::cout << "Error connecting to the server: error code: " << code << std::endl;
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

int read_license_key_from_file(LPCWSTR file_name)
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
