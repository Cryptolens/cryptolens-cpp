# Devolens C++ SDK for Software Licensing

[![Build and tests](https://github.com/Cryptolens/cryptolens-cpp/actions/workflows/cpp.yml/badge.svg)](https://github.com/Cryptolens/cryptolens-cpp/actions/workflows/cpp.yml)

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you manage software licenses for your C++ applications on Windows, Linux and macOS.

You can use the SDK to activate license keys, restrict a license to a specific number of computers and enable individual features depending on what your customer has purchased.

For example, if your customer installs your application on ten computers but only needs to use three at a time, you can use [floating licenses](#floating-licenses).

If your customers work without an internet connection, you can [verify a previously activated license offline](#offline-activation). For customers who operate entirely within an air-gapped network, you can also run a [License Server](#license-server) on their premises.

We've included examples below to help you get started.

**Already using Cryptolens?** You can continue using your existing RSA integration. We've kept the [original documentation and examples](docs/legacy-rsa.md) available if you're maintaining an existing application.

[Installation](#installation) · [Key Verification](#key-verification) · [License Lookup](#license-lookup) · [Offline Activation](#offline-activation) · [Floating Licenses](#floating-licenses) · [License Server](#license-server) · [Post-Quantum Cryptography](#post-quantum-cryptography) · [Example Projects](#example-projects)

<a id="rsa-and-ml-dsa-44"></a>
<a id="getting-started-with-rsa"></a>

## Installation

You'll need CMake and a C++11 compiler for this example. If you've already built the SDK, go straight to [Key Verification](#key-verification).

- **Windows** — The SDK uses CryptoAPI and WinHTTP, which are included in Windows. You don't need OpenSSL for RSA. You can also use [Visual Studio without CMake](docs/legacy-rsa.md#visual-studio).
- **Linux and macOS** — Please install the OpenSSL and libcurl development files.

Download the [C++ SDK](https://github.com/Cryptolens/cryptolens-cpp) into a folder called `cryptolens-cpp`. Next to this folder, create `main.cpp` and `CMakeLists.txt`. Add the following to `CMakeLists.txt`.

```cmake
cmake_minimum_required(VERSION 3.5)
project(license_example LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 11)
add_subdirectory(cryptolens-cpp)
add_executable(license_example main.cpp)
target_link_libraries(license_example PRIVATE cryptolens)
```

Copy the [key verification example](#key-verification) into `main.cpp`. From the folder containing `CMakeLists.txt`, run the following commands.

```sh
mkdir build
cd build
cmake ..
cmake --build . --config Release
```

If you'd like to use ML-DSA-44, please see [Post-Quantum Cryptography](#post-quantum-cryptography).

<a id="activate-a-license"></a>

## Key Verification

Let's say you have two versions of your application, Basic and Pro. In the example below, we activate the customer's license and check if Feature 1 is enabled. If it is, we give the customer access to the Pro version.

```cpp
#include <devolens/Key.hpp>

using devolens::Key;
using devolens::Error;

int main()
{
    Error error;
    const std::string token = "YOUR_ACCESS_TOKEN";
    const std::string publicKey = "YOUR_PUBLIC_KEY";
    const int productId = 3646;
    const std::string key = "YOUR_LICENSE_KEY";
    const std::string machineCode = "YOUR_MACHINE_CODE";

    auto license = Key::Activate(error, token, publicKey, productId, key, machineCode);
    if (error || !license) { return 1; }

    if (license->get_f1()) {
        // Enable feature 1.
    }

    std::string saved = license->to_string();
    // Store saved for offline verification.
    return 0;
}
```

To try the example with your own product, please change the following values.

- `token` - An [access token](https://app.cryptolens.io/User/AccessToken/) with the **Activate** permission. Make sure it allows the API to return the license key (`Key`).
- `publicKey` - Copy your RSA public key from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). Include the entire XML string, from `<RSAKeyValue>` to `</RSAKeyValue>`. You can also use a PEM public key.
- `productId` - The ID of your product. You can find it on the [product page](https://app.cryptolens.io/Product). In our example, it's `3646`.
- `key` - The license key you'd like to verify. You would normally ask the customer to enter it the first time they start your application.
- `machineCode` - A unique ID for the device. Use the same ID each time you start the application, including the capitalization.

`Key::Activate` sends the license key, product ID and machine code to Devolens. If you've enabled node-locking, the server registers the device on the first activation.

The SDK verifies the signature and checks that the product ID and license key match. It also checks whether the license has expired or been blocked and, for node-locked licenses, whether the device is registered. Please check both `error` and `license` before using any features.

<a id="retrieving-a-license"></a>

## License Lookup

Use `Key::GetKey` to read license details without registering a device or reserving a floating seat. In the [key verification example](#key-verification), use a token with **GetKey** permission that allows the API to return `Key`. Replace the activation call and the rest of the function body with the following code.

```cpp
auto details = Key::GetKey(error, token, publicKey, productId, key);
if (error || !details) { return 1; }

const auto expires = details->get_expires();
const bool blocked = details->get_block();
// Display the expiry date and block status.
return 0;
```

A successful lookup can return a blocked or expired license. Use `Key::Activate` or `Key::ActivateFloating` to decide whether to start the application.

## Offline Activation

<a id="verifying-a-saved-activation"></a>
<a id="using-a-saved-license"></a>

If the customer needs to use your application without an Internet connection, save the string returned by `license->to_string()` in the [example above](#key-verification) to a file, e.g. `licensefile.skm`.

The next time the application starts, read the file into `saved`. As before, supply your public key and product ID, the license key the customer entered and the current device's machine code.

```cpp
devolens::Error offlineError;
auto loaded = Key::LoadFromString(offlineError, saved, publicKey, productId, key, machineCode);
if (offlineError || !loaded) { return 1; }

if (loaded->get_f1()) {
    // Enable feature 1.
}
```

For RSA, `Key::LoadFromString` requires a matching device registration by default. If **Maximum Number of Machines** is `0`, online activation can succeed without registering the device. To allow unlimited use offline, pass `LicenseOptions` with `trust_zero_machine_limit = true` only if every RSA response your application accepts exposes the actual machine limit. A restricted token can also return `0` for a hidden limit. Keep the default for locally managed seats.

A saved license won't reflect any changes you make afterwards. We recommend checking the license online from time to time. If the server rejects the license, don't fall back to the saved file.

## Floating Licenses

<a id="using-an-sdk-handle"></a>

Suppose a customer installs your application on ten computers and wants to use it on any three at a time. Set **Maximum Number of Machines** to `3`. In the [key verification example](#key-verification), replace the activation call and error check with the following code.

```cpp
const int leaseSeconds = 120;
auto license = Key::ActivateFloating(error, token, publicKey, productId, key, machineCode, leaseSeconds);
if (error || !license) { return 1; }
```

Here, `120` reserves a seat for two minutes. Use a positive interval and call `Key::ActivateFloating` once a minute to renew the seat. Stop licensed work when the lease expires, even if a renewal is pending.

To verify a saved floating activation, pass the same interval as the last argument to `Key::LoadFromString`. The SDK checks the signed lease expiry. Loading a saved license never renews the seat.

```cpp
devolens::Error offlineError;
auto seat = Key::LoadFromString(offlineError, saved, publicKey, productId, key, machineCode, leaseSeconds);
if (offlineError || !seat) { return 1; }
```

<a id="license-server-and-custom-requests"></a>
<a id="using-a-local-license-server"></a>

## License Server

If your customer uses a local License Server to assign licenses to devices, replace the call to `Key::Activate` in the [first example](#key-verification) with the code below. Use the server's address and its **response public key**.

```cpp
devolens::LicenseOptions options;
options.server_url = "https://licenses.internal";
options.public_key = "YOUR_LICENSE_SERVER_RESPONSE_PUBLIC_KEY";
options.require_machine_match = true;
auto license = Key::Activate(error, token, options, productId, key, machineCode);
if (error || !license) { return 1; }
```

All four `Key` methods accept `options` in place of `publicKey`. Use the same options when you [load a saved license](#offline-activation). If the server simply forwards a response signed by Devolens, use your publisher public key.

If you supply your own HTTP request handler, pass it immediately after `error` in `Key::Activate`, `Key::ActivateFloating` or `Key::GetKey`. See the [air-gapped floating example](examples/air-gapped-floating/main.cpp) for a custom timeout. `Key::LoadFromString` works offline without a request handler or token.

<a id="using-ml-dsa-44-optional"></a>

## Post-Quantum Cryptography

If you'd like to use ML-DSA-44, install OpenSSL 3.5 or later, including on Windows. Run the following commands from the `build` folder you created during [installation](#installation).

```sh
cmake -DCRYPTOLENS_ENABLE_ML_DSA=ON ..
cmake --build . --config Release
```

In the [key verification example](#key-verification), replace `publicKey` with the one-line **ML-DSA Publisher Public Key** from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). You can also use the PEM version. The SDK selects the signature algorithm based on the public key.

Keep your RSA public key if you need to verify previously saved RSA licenses.

## Example Projects

We've put together two examples that you can build and run with CMake.

- [Offline license verification in C++](examples/offline-licensing/) - Activate a license once and verify it later without an internet connection.
- [Floating licenses on an air-gapped network](examples/air-gapped-floating/) - Share three concurrent licenses across ten computers using a local License Server.

<a id="cmake"></a>
<a id="visual-studio"></a>
<a id="library-overview"></a>
<a id="error-handling"></a>
<a id="https-requests-outside-the-library"></a>

The following projects use the original RSA implementation.

- [Unix examples](examples/unix/) and [CMake instructions](docs/legacy-rsa.md#cmake)
- [Windows examples](examples/VisualStudio/) and [Visual Studio instructions](docs/legacy-rsa.md#visual-studio)

<a id="upgrading-an-existing-application"></a>

If you're updating an existing application, please rebuild the SDK and your application together. See the [upgrade instructions](docs/legacy-rsa.md#upgrading-an-existing-application) if you'd like to start using your full public key.

<a id="custom-http-requests"></a>
<a id="license-and-data-object-ids"></a>

For 64-bit IDs, use `license->get_global_id64()` and `object.get_id64()`. The [C++ SDK guide](https://help.cryptolens.io/libraries/cpp) also covers existing integrations.

## Need help?

If you're unsure how to handle licensing in your application, feel free to [get in touch with us](https://devolens.com/contact-us).

