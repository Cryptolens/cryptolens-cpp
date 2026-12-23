# Devolens C++ SDK for Software Licensing

[![Build and tests](https://github.com/Cryptolens/cryptolens-cpp/actions/workflows/cpp.yml/badge.svg)](https://github.com/Cryptolens/cryptolens-cpp/actions/workflows/cpp.yml)

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you manage software licenses for your C++ applications on Windows, Linux and macOS.

You can use the SDK to activate license keys, restrict a license to specific computers and enable individual features depending on what your customer has purchased.

You can [verify a previously activated license offline](#offline-activation). For example, an engineer can activate your application in the office and then use it at a customer site without internet access.

With [floating licenses](#floating-licenses), you can limit the number of people who use your application at the same time. If your customer operates in an air-gapped network, you can run a [License Server](#license-server) on their premises.

You can also use the Devolens Web API to implement [usage-based licensing](#usage-based-licensing-and-feature-tracking) and collect statistics about which features your customers use.

[Installation](#installation) | [Key verification](#key-verification) | [Offline activation](#offline-activation) | [Example projects](#example-projects)

> If you're already using the Cryptolens C++ SDK, you can continue using your existing RSA integration. We've kept the [original documentation and examples](docs/legacy-rsa.md) available for existing applications.

<a id="rsa-and-ml-dsa-44"></a>
<a id="getting-started-with-rsa"></a>

## Installation

You'll need CMake and a C++11 compiler for this example. If you've already built the SDK, you can go straight to [Key Verification](#key-verification).

Windows includes CryptoAPI and WinHTTP, so you don't need to install OpenSSL for RSA. You can also use [Visual Studio without CMake](docs/legacy-rsa.md#visual-studio).

On Linux and macOS, install the OpenSSL and libcurl development files.

From your application's project folder, run the following command to download the SDK.

```sh
git clone https://github.com/Cryptolens/cryptolens-cpp.git
```

Create `main.cpp` and `CMakeLists.txt` in the same folder, next to the `cryptolens-cpp` directory. Add the following to `CMakeLists.txt`.

```cmake
cmake_minimum_required(VERSION 3.5)
project(license_example LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 11)
add_subdirectory(cryptolens-cpp)
add_executable(license_example main.cpp)
target_link_libraries(license_example PRIVATE cryptolens)
```

Open your [product](https://app.cryptolens.io/Product), choose **Quick Start** and select **C++**. The example there already includes your product ID and public key. Copy it into `main.cpp`, or use the [key verification example](#key-verification) below and replace the sample values.

From the folder containing `CMakeLists.txt`, run the following commands.

```sh
mkdir build
cd build
cmake ..
cmake --build . --config Release
```

If you'd like to use ML-DSA-44, please see [Post-Quantum Cryptography](#post-quantum-cryptography).

<a id="activate-a-license"></a>

## Key Verification

Suppose you sell two editions of your application, Basic and Pro. You can enable Feature 1 on licenses for the Pro edition. In the example below, we activate the customer's license and use `get_f1()` to check whether they have access to the Pro features.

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

To try the example, replace `3646` with your [product ID](https://app.cryptolens.io/Product) and `YOUR_LICENSE_KEY` with a license key for that product. You would normally ask the customer to enter their license key the first time they start your application.

Create an [access token](https://app.cryptolens.io/User/AccessToken/) with the **Activate** permission and paste it in place of `YOUR_ACCESS_TOKEN`. If you restrict which fields the access token can retrieve, include `Key` so the SDK can compare the key in the signed response with the one your customer entered.

You can find your public key under **License Signing Keys** in [Account Security](https://app.cryptolens.io/Security#license-signing-keys). For RSA, copy the entire XML key, including the `<RSAKeyValue>` and `</RSAKeyValue>` tags, into `publicKey`. You can also use a PEM public key. For [ML-DSA-44](#post-quantum-cryptography), use the **ML-DSA Publisher Public Key** from the same section.

For `machineCode`, use a [unique ID for the computer](https://help.cryptolens.io/faq#machine-code-generation). Use the same ID each time the application starts, including the capitalization. If you've enabled node-locked licensing, Devolens registers the computer on the first activation.

`Key::Activate` verifies the signature and checks the product ID, expiration date and block status. For node-locked licenses, it also checks that the computer is registered. Check both `error` and `license` before enabling any features.

<a id="retrieving-a-license"></a>

## License Lookup

To retrieve information about a license without registering a device or reserving a floating seat, use `Key::GetKey`. You'll need an access token with the **Get Key** permission.

In the [key verification example](#key-verification), replace the call to `Key::Activate` and the rest of `main` with the following code.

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

After a successful activation, save the string returned by `license->to_string()` to a file, for example `licensefile.skm`. The [offline verification project](examples/offline-licensing/) shows how to save the license and check it later without an internet connection.

The next time your customer starts the application, read the file into `saved`. Use the same public key, product ID and license key, and get the machine code from the current computer.

```cpp
devolens::Error offlineError;
auto loaded = Key::LoadFromString(offlineError, saved, publicKey, productId, key, machineCode);
if (offlineError || !loaded) { return 1; }

if (loaded->get_f1()) {
    // Enable feature 1.
}
```

For RSA, `Key::LoadFromString` requires a matching device registration by default. If **Maximum Number of Machines** is `0`, online activation can succeed without registering the computer. This is why a license that works online may fail the offline check.

An access token that hides the machine limit can also return `0` in an RSA response. Only set `trust_zero_machine_limit = true` in `LicenseOptions` if you want to allow unlimited devices offline and every RSA response your application accepts includes the actual limit. Keep the default for seats managed by a local License Server.

If you block a license after the customer has saved it, the file won't reflect that change. We recommend checking the license online from time to time. If the server rejects the license, don't fall back to the saved file.

## Floating Licenses

<a id="using-an-sdk-handle"></a>

Suppose a customer installs your application on ten computers and wants to use it on any three at a time. Set **Maximum Number of Machines** to `3`. In the [key verification example](#key-verification), replace the activation call and error check with the following code.

```cpp
const int leaseSeconds = 120;
auto license = Key::ActivateFloating(error, token, publicKey, productId, key, machineCode, leaseSeconds);
if (error || !license) { return 1; }
```

The interval must be a positive number of seconds. Here, `120` reserves a seat for two minutes. To renew it, call `Key::ActivateFloating` once a minute. If the lease expires, stop using the licensed features even if a renewal is still pending.

The [air-gapped floating license example](examples/air-gapped-floating/) shows how to renew a seat using a local License Server and how to test what happens when a fourth user starts the application.

To verify a saved floating activation, pass the same interval as the last argument to `Key::LoadFromString`. The SDK checks the signed lease expiry. Loading a saved license never renews the seat.

```cpp
devolens::Error offlineError;
auto seat = Key::LoadFromString(offlineError, saved, publicKey, productId, key, machineCode, leaseSeconds);
if (offlineError || !seat) { return 1; }
```

<a id="license-server-and-custom-requests"></a>
<a id="using-a-local-license-server"></a>

## License Server

If your customer manages device assignments on a local License Server, use the server's address and its **response public key**. You can find this key on the [License Server configuration page](https://app.cryptolens.io/Extensions/LicenseServer).

When the server uses an imported license file, set `token` to `""` in the [key verification example](#key-verification). Replace the activation call and the error check with the following code.

```cpp
devolens::LicenseOptions options;
options.server_url = "https://licenses.internal";
options.public_key = "YOUR_LICENSE_SERVER_RESPONSE_PUBLIC_KEY";
options.require_machine_match = true;
auto license = Key::Activate(error, token, options, productId, key, machineCode);
if (error || !license) { return 1; }
```

If the License Server refreshes a hosted ML-DSA license before assigning a seat locally, use an access token with the **Get Key** permission. If the server simply forwards a response signed by Devolens, use your **publisher public key** and an access token with permission to call the requested method.

All four `Key` methods accept `options` in place of `publicKey`. Use the same options when you [load a saved license](#offline-activation).

If you supply your own HTTP request handler, pass it immediately after `error` in `Key::Activate`, `Key::ActivateFloating` or `Key::GetKey`. See the [air-gapped floating example](examples/air-gapped-floating/main.cpp) for a custom timeout. `Key::LoadFromString` works offline without a request handler or token.

<a id="using-ml-dsa-44-optional"></a>

## Post-Quantum Cryptography

If you'd like to use ML-DSA-44, install OpenSSL 3.5 or later, including on Windows. Run the following commands from the `build` folder you created during [installation](#installation).

```sh
cmake -DCRYPTOLENS_ENABLE_ML_DSA=ON ..
cmake --build . --config Release
```

The SDK selects the signature algorithm based on the public key you pass to `Key::Activate`. In the [key verification example](#key-verification), set `publicKey` to the one-line **ML-DSA Publisher Public Key** from [Account Security](https://app.cryptolens.io/Security#license-signing-keys) or its PEM equivalent.

Keep your RSA public key if you need to verify previously saved RSA licenses.

## Usage-based licensing and feature tracking

Suppose you sell rendering software and your customer has paid for 100 renders in advance. You can store the number of remaining renders in an integer data object on the license, with an initial value of `100`.

Each time your customer requests a render, your backend can call `Data/DecrementIntValueToKey` to deduct one credit. Set the lower bound to `0` and only start the render if the call succeeds. The [usage-based licensing guide](https://help.cryptolens.io/licensing-models/usage-based) explains how to set up the counter.

You can also [collect statistics about which features your customers use](https://help.cryptolens.io/examples/data-collection). For example, call `AI/RegisterEvent` with `FeatureName` set to `Rendering` and `EventName` set to `RenderCompleted` each time a render finishes. Recording an event doesn't deduct any credits.

Both methods are available through the Devolens Web API.

## Example Projects

You can build both examples with CMake and try them with a test license.

- [Offline license verification in C++](examples/offline-licensing/). Save a license on one computer and check what happens when you copy it to another.
- [Floating licenses on an air-gapped network](examples/air-gapped-floating/). Share seats through a local License Server and see what happens if the server becomes unavailable.

<a id="cmake"></a>
<a id="visual-studio"></a>
<a id="library-overview"></a>
<a id="error-handling"></a>
<a id="https-requests-outside-the-library"></a>

The following projects use the original RSA implementation.

- [Unix examples](examples/unix/) and [CMake instructions](docs/legacy-rsa.md#cmake)
- [Windows examples](examples/VisualStudio/) and [Visual Studio instructions](docs/legacy-rsa.md#visual-studio)

<a id="upgrading-an-existing-application"></a>

### Updating an existing application

If you already use the [original RSA implementation](docs/legacy-rsa.md), you can continue using it. When you update the SDK, please rebuild the library and your application together. See the [upgrade instructions](docs/legacy-rsa.md#upgrading-an-existing-application) if you'd like to start using your full public key.

<a id="custom-http-requests"></a>
<a id="license-and-data-object-ids"></a>

For 64-bit IDs, use `license->get_global_id64()` and `object.get_id64()`. The [C++ SDK guide](https://help.cryptolens.io/libraries/cpp) also covers existing integrations.

## AI-assisted integration

Use the [Devolens skills](https://help.cryptolens.io/getting-started/build-with-ai) with your coding assistant to add license activation to a CMake project or check a saved license at startup. The [Devolens MCP server](https://help.cryptolens.io/getting-started/mcp) lets an assistant work with your account using the permissions you grant.

## Need help?

If you're unsure how to handle licensing in your application, feel free to [get in touch with us](https://devolens.com/contact-us).
