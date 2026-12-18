# Existing C++ Applications Using RSA

If your application calls `set_modulus_base64` and `set_exponent_base64`, you can keep
using `basic_Cryptolens`. The default build supports this API without enabling ML-DSA-44.
For a new integration, see [RSA and ML-DSA-44 with Key::Activate](../README.md#rsa-and-ml-dsa-44).

- [Build the examples](#example-projects)
- [Activate a license](#library-overview)
- [Verify a saved activation](#offline-activation)
- [Handle errors](#error-handling)
- [Upgrade an existing application](#upgrading-an-existing-application)

## Example Projects

### CMake

For the [Unix examples](../examples/unix/), install the OpenSSL and libcurl development
packages. On Debian or Ubuntu, use `apt-get install libcurl4-openssl-dev libssl-dev`.
On Fedora or Red Hat, use `dnf install libcurl-devel openssl-devel`.

From the root of your SDK checkout, build the examples with CMake 3.13 or later.

```sh
cmake -S examples/unix/cmake -B build-rsa
cmake --build build-rsa --target example_activate
```

The example project declares support for older CMake versions. With CMake 4, add
`-DCMAKE_POLICY_VERSION_MINIMUM=3.5` to the first command. To use the library in your
own project, add `add_subdirectory(cryptolens-cpp)` and link your target to `cryptolens`.

### Visual Studio

1. Open [Cryptolens.sln](../vsprojects/Cryptolens.sln). Choose the platform and configuration, for example **x64** and **Debug**, and build the library.
2. Check that `vsprojects/Output/x64/Debug/Cryptolens.lib` exists for that configuration.
3. Open [VisualStudio.sln](../examples/VisualStudio/VisualStudio.sln). Use the same platform and configuration to build the examples.

See [adding the library to a Windows project](../tutorials/add-to-project-windows.md)
for the include and linker settings.

## Library Overview

In [Account Security](https://app.cryptolens.io/Security#license-signing-keys), find the RSA public
key. Copy the text inside `<Modulus>` and `<Exponent>` separately. Use `AQAB` only if it matches
your exponent. Keep your existing machine code provider and the device ID used at activation.

```cpp
#include <cryptolens/core.hpp>
#include <cryptolens/Error.hpp>
#include <cryptolens/MachineCodeComputer_static.hpp>
#ifdef _WIN32
#include <cryptolens/Configuration_Windows.hpp>
#else
#include <cryptolens/Configuration_Unix.hpp>
#endif

namespace cl = cryptolens_io::latest;
#ifdef _WIN32
using Config = cl::Configuration_Windows<cl::MachineCodeComputer_static>;
#else
using Config = cl::Configuration_Unix<cl::MachineCodeComputer_static>;
#endif

int main()
{
    cl::Error error;
    cl::basic_Cryptolens<Config> sdk(error);
    sdk.signature_verifier.set_modulus_base64(error, "YOUR_RSA_MODULUS");
    sdk.signature_verifier.set_exponent_base64(error, "AQAB");
    sdk.machine_code_computer.set_machine_code(error, "YOUR_MACHINE_CODE");
    if (error) { return 1; }

    const std::string token = "YOUR_ACCESS_TOKEN";
    const int productId = 3646;
    const std::string key = "MPDWY-PQAOW-FKSCH-SGAAU";
    auto license = sdk.activate(error, token, productId, key);
    if (error || !license) { return 1; }

    if (license->get_f1()) {
        // Enable feature 1.
    }

    std::string saved = license->to_string();
    // Write the complete string to a file.
    return 0;
}
```

Replace the example product ID `3646` and license key with your product ID and the
customer's license key. Use an [access token](https://app.cryptolens.io/User/AccessToken/)
with the **Activate** permission. Supply the actual device ID in place of `YOUR_MACHINE_CODE`.

### Choosing a Configuration

| Configuration | RSA and HTTP Libraries |
| --- | --- |
| `Configuration_Unix` or `Configuration_Unix_CheckExpires` | OpenSSL and libcurl |
| `Configuration_Windows` or `Configuration_Windows_CheckExpires` | CryptoAPI and WinHTTP |

Both configurations check expiry using the system clock. Use `Configuration_Unix_IgnoreExpires`
or `Configuration_Windows_IgnoreExpires` only if your application handles license expiry itself.

`MachineCodeComputer_static` lets you set the machine code yourself. Existing applications
can keep `MachineCodeComputer_COM` on Windows or `MachineCodeComputer_SystemdDBusInodes_SHA256`
on Linux. Changing how you compute the ID can register an existing device again.

## Offline Activation

At startup, set up the handle with the same RSA public key and the current device ID.
Read `saved` from the file and supply the expected product ID and the customer's license
key from your application.

```cpp
auto loaded = sdk.make_license_key(error, saved, productId, key);
if (error || !loaded) { return 1; }

if (loaded->get_f1()) {
    // Enable feature 1.
}
```

The checked overload verifies the signature, product, license key, block status,
expiry and device with the default configuration. The two-argument overload
`sdk.make_license_key(error, saved)` verifies the signature for inspection only.

An access token that hides `Key` can still work with the original online RSA activation.
Checked loading with an expected key needs the signed `Key` and returns `ACCESS_DENIED`
if it is missing. In that case, allow the access token to return `Key` and activate again.

### Unlimited Devices

A restricted RSA access token can report `MaxNoOfMachines` as zero even for a
node-locked license. By default, checked offline loading requires a matching registration,
including when online activation succeeded with a zero limit and an empty device list.

If **every RSA response you accept includes the actual limit**, you can set
`sdk.trust_zero_machine_limit = true` before both activation and checked loading.
This also allows ordinary unlimited licenses that retain older device registrations.
Keep this setting in your application. If a device must always be registered, set
`sdk.require_machine_match = true` instead.

### Floating Licenses

Request a 120-second lease with `sdk.activate_floating(error, token, productId, key, 120)`.
Load a saved floating activation with `sdk.make_license_key(error, saved, productId, key, 120)`.
The matching seat needs a signed `FloatingExpires` in the future, even with `IgnoreExpires`.
This also applies to `is_on_right_machine` for a `floating:` ID. Activate again to renew an
expired lease or replace an older file without a signed lease expiry.

## HTTPS Requests Outside the Library

If another component makes the activation request, pass its complete signed response
to the same checked overload. Configure the trusted public key and device ID independently.

```cpp
auto loaded = sdk.make_license_key(error, webApiResponse, productId, key);
if (error || !loaded) { return 1; }
```

The [offline example](../examples/unix/example_offline.cpp) saves a verified activation.
The [external response example](../examples/unix/example_external.cpp) reads the saved
activation or a signed response from standard input. Use the same license and device settings.

## Error Handling

### Error Classes

Use `cl::Error` from `<cryptolens/Error.hpp>` to read diagnostic information without
passing an API version. The SDK methods accept its base class, `cl::basic_Error`.

### Interface Overview

Check `if (error || !license)` before accessing the result. With `cl::Error`, use
`error.get_subsystem()` to identify the source, `error.get_reason()` for the reason
within that subsystem and `error.get_extra()` for details from the underlying library.

<a id="behavior-when-error-has-occured"></a>

### Behavior After an Error

Subsequent calls that receive the same error object can return early. Handle the failure
and use a fresh error object or `error.reset()` before retrying. Repeat any setup that failed.

### Error Codes

#### Subsystem Overview

The constants are in `cl::errors::Subsystem`.

| Subsystem | Value | Meaning |
| --- | --- | --- |
| `Ok` | 0 | No error |
| `Main` | 1 | Server response or license validation |
| `Json` | 2 | JSON parsing |
| `Base64` | 3 | Base64 decoding |
| `RequestHandler` | 4 | HTTP request |
| `SignatureVerifier` | 5 | Public key or signature verification |

#### Subsystems

When the subsystem is `Main`, look up `error.get_reason()` in `cl::errors::Main`.

| Reason | Value | What to Check |
| --- | --- | --- |
| `UNKNOWN_SERVER_REPLY` | 1 | Response format and whether the license matches the request |
| `INVALID_ACCESS_TOKEN` | 2 | Access token |
| `ACCESS_DENIED` | 3 | Permissions and whether the signed response includes the required fields |
| `INCORRECT_INPUT_PARAMETER` | 4 | Request parameters |
| `PRODUCT_NOT_FOUND` | 5 | Product ID |
| `KEY_NOT_FOUND` | 6 | License key |
| `KEY_BLOCKED` | 7 | Block status |
| `DEVICE_LIMIT_REACHED` | 8 | Available activations |
| `KEY_EXPIRED` | 9 | License expiry |
| `MACHINE_CODE_NOT_ACTIVATED_OR_NO_KEY_ACTIVATION` | 10 | Registration for this device |

For `RequestHandler`, compare `error.get_extra()` with the
[libcurl error codes](https://help.cryptolens.io/libraries/cpp/libcurl-errors)
or [WinHTTP errors](https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages).
Keep detailed signature verification diagnostics private.

## Upgrading an Existing Application

Rebuild your application and the library together. The SDK now stores floating lease
expiry and wider IDs. See [64-bit license and data object IDs](../README.md#license-and-data-object-ids).

The original activation methods still accept an empty machine code when it matches the
signed registration. Use a stable, nonempty ID for new device registrations. Whitespace-only
codes and embedded null characters are invalid. Signed licenses need a Boolean `Block` field.

To use one public key string for either algorithm, follow the
[OpenSSL 3.5 and CMake instructions](../README.md#rsa-and-ml-dsa-44). Replace the two
signature verifier calls with `sdk.set_public_key(error, publicKey)`. Keep your activation
calls and machine code provider. Allow the access token to return `Key`. With this setup
only ordinary unlimited licenses can use an empty machine code. Retain the RSA public key
for saved RSA files. To activate without a handle, use [Key::Activate](../README.md#activate-a-license).
