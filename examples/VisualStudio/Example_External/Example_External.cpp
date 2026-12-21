#include <iostream>
#include <iterator>

#include <cryptolens/core.hpp>
#include <cryptolens/Error.hpp>
#include <cryptolens/Configuration_Windows.hpp>
#include <cryptolens/MachineCodeComputer_static.hpp>

namespace cryptolens = ::cryptolens_io::v20190401;

// Check the signed expiry against the system clock. Replace the sample device
// identifier with a stable ID from the current machine in your application.
using Cryptolens = cryptolens::basic_Cryptolens<cryptolens::Configuration_Windows_CheckExpires<cryptolens::MachineCodeComputer_static>>;

// Supply a signed activation response on standard input, for example
// example_external < activation.json. These expected values belong to the app.
int main()
{
  const int product_id = 3646;
  const std::string key = "MPDWY-PQAOW-FKSCH-SGAAU";

  cryptolens::Error e;
  Cryptolens cryptolens_handle(e);

  // Setting up the cryptographic keys needed to verify the server response.
  // These values are different for different accounts and can be found under "Security Settings" on cryptolens.io.
  cryptolens_handle.signature_verifier.set_modulus_base64(e, "khbyu3/vAEBHi339fTuo2nUaQgSTBj0jvpt5xnLTTF35FLkGI+5Z3wiKfnvQiCLf+5s4r8JB/Uic/i6/iNjPMILlFeE0N6XZ+2pkgwRkfMOcx6eoewypTPUoPpzuAINJxJRpHym3V6ZJZ1UfYvzRcQBD/lBeAYrvhpCwukQMkGushKsOS6U+d+2C9ZNeP+U+uwuv/xu8YBCBAgGb8YdNojcGzM4SbCtwvJ0fuOfmCWZvUoiumfE4x7rAhp1pa9OEbUe0a5HL+1v7+JLBgkNZ7Z2biiHaM6za7GjHCXU8rojatEQER+MpgDuQV3ZPx8RKRdiJgPnz9ApBHFYDHLDzDw==");
  cryptolens_handle.signature_verifier.set_exponent_base64(e, "AQAB");

  cryptolens_handle.machine_code_computer.set_machine_code(e, "5bccbfb6567abdcf998b7c74190183ac315720a4fd4da56bac4f31be571bbb30");

  const std::string response{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
  if (std::cin.bad() || response.empty()) {
    std::cerr << "Provide a signed activation response on standard input." << std::endl;
    return 1;
  }

  auto license_key = cryptolens_handle.make_license_key(e, response, product_id, key);
  if (e || !license_key) {
    std::cerr << "The response is invalid for this license or device, blocked or expired." << std::endl;
    return 1;
  }

  if (license_key->check().has_feature(1)) { std::cout << "Welcome! Pro version enabled!" << std::endl; }
  else                                     { std::cout << "Welcome!" << std::endl; }

  return 0;
}
