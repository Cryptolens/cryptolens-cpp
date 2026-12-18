# Existing C++ Applications Using RSA

If you already use `set_modulus_base64` and `set_exponent_base64` to specify your RSA public key, you can continue using the library as before. We've collected the examples for this version of `basic_Cryptolens` here. They work with the default build, without enabling ML-DSA-44.

If you're just getting started, we recommend using [Key::Activate](../README.md#activate-a-license) instead. It lets you copy the entire public key in one go. It works with the same RSA libraries as the examples on this page.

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

Once you've installed both packages, open the folder where you downloaded the SDK and run the following commands with CMake 3.13 or later.

```sh
cmake -S examples/unix/cmake -B build-rsa
cmake --build build-rsa --target example_activate
```

If you're using CMake 4, please add `-DCMAKE_POLICY_VERSION_MINIMUM=3.5` to the first command. The example project was originally written for an earlier version of CMake.

To use the library in your own project, add `add_subdirectory(cryptolens-cpp)` to your `CMakeLists.txt` and link your application to `cryptolens`.

### Visual Studio

1. Open [Cryptolens.sln](../vsprojects/Cryptolens.sln). Choose the platform and configuration, for example **x64** and **Debug**, and build the library.
2. Check that `vsprojects/Output/x64/Debug/Cryptolens.lib` exists for that configuration.
3. Open [VisualStudio.sln](../examples/VisualStudio/VisualStudio.sln). Use the same platform and configuration to build the examples.

See [adding the library to a Windows project](../tutorials/add-to-project-windows.md)
for the include and linker settings.

If you'd like to use `Key::Activate` or `sdk.set_public_key` with the supplied Visual Studio project, add `CRYPTOLENS_HAS_LICENSE_VERIFIER` and `CRYPTOLENS_HAS_DEFAULT_TRANSPORT` to your application's preprocessor definitions in all configurations. The CMake target sets these for you. Windows uses CryptoAPI for RSA in both cases.

## Library Overview

Let's say you've enabled Feature 1 for customers who purchased the Pro version of your application. The code below shows how to activate a license and check if the customer has access to this feature.

Copy your RSA public key from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). Pass the value between `<Modulus>` and `</Modulus>` to `set_modulus_base64`.

The two calls below use `AQAB` (65537) on Windows CryptoAPI and OpenSSL 3. On these platforms, `set_exponent_base64` has no effect. If your key uses a different exponent, pass the full XML key to [`Key::Activate`](../README.md#activate-a-license).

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

To try this out, create an [access token](https://app.cryptolens.io/User/AccessToken/) with the **Activate** permission. Replace `3646` with your product ID and `MPDWY-PQAOW-FKSCH-SGAAU` with a license key for that product. For `YOUR_MACHINE_CODE`, use the ID of the device where the application is running.

### Choosing a Configuration

| Configuration | RSA and HTTP Libraries |
| --- | --- |
| `Configuration_Unix` or `Configuration_Unix_CheckExpires` | OpenSSL and libcurl |
| `Configuration_Windows` or `Configuration_Windows_CheckExpires` | CryptoAPI and WinHTTP |

In both cases, the library checks the expiry date using the clock on the customer's computer. If you already handle this in your application, you can use `Configuration_Unix_IgnoreExpires` or `Configuration_Windows_IgnoreExpires`.

In the example above, we used `MachineCodeComputer_static` since we already have a machine code. If you use `MachineCodeComputer_COM` on Windows or `MachineCodeComputer_SystemdDBusInodes_SHA256` on Linux, we recommend keeping the same method. Otherwise, a customer who updates your application may end up registering the same computer twice.

## Offline Activation

Once you've activated the license, you can save the string returned by `license->to_string()` to a file. The next time your customer starts the application, read the file into `saved` and use the code below.

Set up `sdk` as in the activation example, using your RSA public key and the current device's machine code. Use your product ID and the license key the customer entered.

```cpp
auto loaded = sdk.make_license_key(error, saved, productId, key);
if (error || !loaded) { return 1; }

if (loaded->get_f1()) {
    // Enable feature 1.
}
```

By supplying `productId` and `key`, we can check that the file belongs to the license we're expecting. With the default configuration, the library also verifies the signature and checks the machine code, expiry date and block status.

If you only call `sdk.make_license_key(error, saved)`, the library verifies the signature and lets you read the license. Use the example above when deciding whether to give the customer access.

If activation works but you get `ACCESS_DENIED` when loading the file, check whether your access token hides `Key`. The original RSA activation method can work without it. To compare the two license keys offline, the library needs `Key` in the signed file. Allow the access token to return it and activate the license again.

### Unlimited Devices

Suppose a customer has activated a license on two computers. You then set **Maximum Number of Machines** to `0`. With the original RSA setup, the customer can activate a third computer online even if the first two are still listed. You don't need to change your code.

An RSA file can also contain `MaxNoOfMachines = 0` when the access token hides the actual limit. That's why `sdk.make_license_key(error, saved, productId, key)` still looks for the current machine by default.

If you're sure that **all the RSA files you accept show the actual limit**, you can set `sdk.trust_zero_machine_limit = true` before loading the file.

If you always want to check that the device is registered, use `sdk.require_machine_match = true`.

### Floating Licenses

For a floating license, use `sdk.activate_floating(error, token, productId, key, 120)`. In this example, the customer can use the seat for two minutes. To keep it, call the same method again before the two minutes are up.

If you save the license, pass the same interval to `sdk.make_license_key(error, saved, productId, key, 120)`. Loading the file won't renew the seat. The library checks `FloatingExpires` even if you use `IgnoreExpires`. This also applies when you call `is_on_right_machine` with a `floating:` ID. If it has passed or is missing from an older file, please activate again.

## HTTPS Requests Outside the Library

You may already be making the HTTPS request yourself. In this case, you can pass the entire signed response to `make_license_key` just as you did with the saved file. As before, use your own public key and the current device's machine code.

```cpp
auto loaded = sdk.make_license_key(error, webApiResponse, productId, key);
if (error || !loaded) { return 1; }
```

The [offline example](../examples/unix/example_offline.cpp) saves a verified activation.
The [external response example](../examples/unix/example_external.cpp) reads the saved
activation or a signed response from standard input. Use the same license and device settings.

## Error Handling

### Error Classes

In the activation example, we used `cl::Error`. It inherits from `cl::basic_Error` and lets us retrieve more information about an error without specifying the API version. To use it, include `<cryptolens/Error.hpp>`.

### Interface Overview

We check `if (error || !license)` before accessing the license. If an error occurred, `error.get_subsystem()` tells us which part of the library reported it. We can then use `error.get_reason()` and `error.get_extra()` to find out what happened.

<a id="behavior-when-error-has-occured"></a>

### Behavior After an Error

For example, if setting the RSA public key fails, calling `activate` with the same error object can return immediately. Once you've handled the error, call `error.reset()` or create a new error object and repeat the step that failed.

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

If you're updating the SDK, please rebuild both the library and your application. We've added the expiry time of a floating seat and support for [64-bit license and data object IDs](../README.md#license-and-data-object-ids).

If an existing registration has an empty machine code, the original activation methods can still match it. For new registrations, we recommend using a unique ID for each device. A machine code can't consist entirely of whitespace or contain a null character. The signed response needs to include `Block` (`true` or `false`).

To use your full RSA public key, replace the two calls to `set_modulus_base64` and `set_exponent_base64` with `sdk.set_public_key(error, publicKey)`. You can keep calling `sdk.activate` and `sdk.activate_floating` as before. You only need OpenSSL 3.5 or later if you want to [enable ML-DSA-44](../README.md#using-ml-dsa-44-optional).

Please make sure your access token allows the API to return `Key`. With `set_public_key`, you can leave the machine code empty only for a regular activation of an unlimited license. Keep your RSA public key if you still need to verify existing RSA files.
