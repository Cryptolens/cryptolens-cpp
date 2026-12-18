# Cryptolens Client API for C++

On this page, we have outlined several examples of how to get started with the Cryptolens Client API for C++.

> **Note**, Cryptolens Client API for C++ currently supports a subset of the full Cryptolens Web API. Please contact us if you need something in particular.

You can find the API documentation here: [https://help.cryptolens.io/api/cpp/](https://help.cryptolens.io/api/cpp/).

If you are already familiar with the .NET version of the library, we have summarized key differences in an [announcement](https://cryptolens.io/2017/08/new-client-api-for-c/) on our blog.

## Table of contents

- [RSA and ML-DSA-44](#rsa-and-ml-dsa-44)
- [Example projects](#example-projects)
  - [CMake](#cmake) (for Linux)
  - [Visual Studio](#visual-studio) (for Windows)
- [Library overview](#library-overview)
- [Error handling](#error-handling)
- [Offline activation](#offline-activation)
- [HTTPS requests outside the library](#https-requests-outside-the-library)
- [License Server and custom requests](#license-server-and-custom-requests)

## RSA and ML-DSA-44

Use `Key::Activate` to activate a license in one call. It selects the signature algorithm
from your public key and returns the same `optional<LicenseKey>` for RSA and ML-DSA-44.

Build with CMake, OpenSSL 3.5 or later and `-DCRYPTOLENS_ENABLE_ML_DSA=ON`, then link
your application to the `cryptolens` target. Rebuild the library and application together.
The default HTTP client uses WinHTTP on Windows and libcurl on Unix. Install the libcurl
development files before configuring CMake on Unix.

Copy the RSA public key (the full `<RSAKeyValue>...</RSAKeyValue>` string) or the one-line
ML-DSA publisher public key from [Account Security](https://app.cryptolens.io/Security#license-signing-keys).
Both algorithms also accept a PEM public key. To switch algorithms, replace the trusted
public key in your application. Keep it separate from the license file.

```cpp
#include <cryptolens/Key.hpp>

namespace cl = cryptolens_io::latest;
using cl::Key;

int main()
{
    cl::basic_Error error;
    const std::string token = "YOUR_ACCESS_TOKEN";
    const std::string publicKey = "YOUR_PUBLIC_KEY";
    const int productId = 1234;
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

Use a stable machine code and a token that permits activation and returning the license key.
With `Key::Activate` and `set_public_key`, only ordinary
[unlimited licenses](#changing-a-license-to-unlimited-devices) can use an empty code.
To reuse an HTTP request handler, pass it immediately after `error` in the same call.
You can also pass [`LicenseOptions`](#changing-a-license-to-unlimited-devices) in place of
`publicKey` to configure the machine check.

### Using an SDK handle

Use a handle for floating licenses, custom settings or repeated requests. The same
handle can [verify a saved activation](#verifying-a-saved-activation) from `Key::Activate`.

```cpp
#include <cryptolens/core.hpp>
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
    cl::basic_Error error;
    cl::basic_Cryptolens<Config> sdk(error);
    sdk.set_public_key(error, "YOUR_PUBLIC_KEY");
    sdk.machine_code_computer.set_machine_code(error, "YOUR_MACHINE_CODE");

    const std::string token = "YOUR_ACCESS_TOKEN";
    const int product_id = 1234;
    const std::string key = "YOUR_LICENSE_KEY";
    auto license = sdk.activate(error, token, product_id, key);
    if (error || !license) { return 1; }

    if (license->get_f1()) {
        // Enable feature 1.
    }

    std::string saved = license->to_string();
    // Store saved for offline use.
    return 0;
}
```

For a floating license, use
`sdk.activate_floating(error, token, product_id, key, 120)`, where 120 is the lease interval in seconds.
To inspect a license without activating, use `sdk.get_key(error, token, product_id, key)`.
It can return a blocked or expired license.

### Verifying a saved activation

On startup, initialize the handle with the same trusted key and the current device ID.
Read the saved string from disk, then check it against the expected product and license key.

```cpp
auto license = sdk.make_license_key(error, saved, product_id, key);
if (error || !license) { return 1; }
if (license->check().has_feature(1)) {
    // Enable feature 1.
}
```

**RSA offline verification requires a matching registration by default.** A restricted
token can hide the real machine limit behind a zero. This also affects genuine unlimited
RSA licenses with no matching registration, even after successful online activation.
See [how to configure unlimited RSA licenses](#changing-a-license-to-unlimited-devices).

For floating licenses, pass the same interval as the last argument. Loading cannot renew
a lease. The two-argument `sdk.make_license_key(error, saved)` verifies the signature and
loads the license for inspection. Use the overload above for activation checks.

Existing RSA applications can keep the modulus and exponent setup below, including
with the ML-DSA build option off. If upgrading to `set_public_key`, replace those two
setup calls and keep using the same activation methods. Keep your RSA key to verify
older RSA files. The SDK never falls back to another key automatically.

## Example projects

[This repository](https://github.com/Cryptolens/cryptolens-cpp) contains some example projects using the library in the `examples/` directory. The directory contains examples for Unix and Windows. The Unix example projects use CMake as the build system and depend on OpenSSL and libcurl. The Windows example projects are built using Visual Studio and depend on WinHTTP and CryptoAPI. The rest of this section contains instructions for how to build the example projects.

### CMake

First we need to install libcurl and OpenSSL, including the header files, unless that has
already been done.

```shellscript
Debian/Ubuntu:
$ apt-get install libcurl4-openssl-dev libssl-dev
Fedora/Red Hat:
$ yum install libcurl-devel openssl-devel
```

Next, clone the repository and build the examples

```shellscript
$ git clone https://github.com/Cryptolens/cryptolens-cpp.git
$ cd cryptolens-cpp/examples/unix/cmake
$ mkdir build
$ cd build
$ cmake ..
$ make -j8
$ ./example_activate
```

### Visual Studio

Getting started with the example project for Visual Studio requires two steps. First we
build the library file the example project will statically link against, then we build
the example project.

The following steps build the library:

- Open the solution file _vsprojects/Cryptolens.sln_ in Visual Studio.
- Set platform and configuration as appropriate, e.g. _x64_ and _Debug_
- Build the project in Visual Studio
- Now the folder _vsprojects/Output/Platform/Configuration/_ contains the _Cryptolens.lib_ file. With platform set to "x64" and configuration set to "Debug", the file is _vsprojects/Output/x64/Debug/Cryptolens.lib_

Now we can build the example project:

- Open _examples/VisualStudio/VisualStudio.sln_
- Set configuration and platform in the same way as when building the library
- Build and run the project.

Instructions for how to add the library to your own Visual Studio project can be found [here](/tutorials/add-to-project-windows.md).

## Library overview

This section contains an overview of the standard way to implement the library in an
application. The first step is to include the appropriate headers:

```cpp
#include <cryptolens/core.hpp>
#include <cryptolens/Error.hpp>
#include <cryptolens/Configuration_XXX.hpp>
#include <cryptolens/MachineCodeComputer_YYY.hpp>

namespace cryptolens = ::cryptolens_io::v20190401;
```

Besides including headers the above code sets up a namespace alias for the api version of the C++
library we are using.

The `Configuration` class allows for using different libraries for parsing JSON, making HTTPS
requests, performing cryptographic operations as well as minor changes in the behaviour of the
library. We currently support the following `Configurations` and `MachineCodeComputers`:

| Configuration                         | Description                                           |
| -----------------------------------   | ----------------------------------------------------- |
| `Configuration_Unix` or `Configuration_Unix_CheckExpires` | Uses libcurl and OpenSSL. Checks expiry using the system clock. |
| `Configuration_Windows` or `Configuration_Windows_CheckExpires` | Uses WinHTTP and CryptoAPI. Checks expiry using the system clock. |
| `Configuration_Unix_IgnoreExpires` or `Configuration_Windows_IgnoreExpires` | Skips the expiry check for applications that handle expiry themselves. |

| MachineCodeComputer                            | Description                                     |
| ---------------------------------------------- | ----------------------------------------------- |
| `MachineCodeComputer_COM`                      | Works on Windows and computes a machine code using functionallity provided through COM. |
| `MachineCodeComputer_static`                   | Does not automatically compute a machine code, instead the machine code is set by calling `set_machine_code()`. |
| `MachineCodeComputer_SystemdDBusInodes_SHA256` | Works on Linux systems and computes a machine code based on information provided by Systemd, DBus and the filesystem. |

The next step is to create and set up a handle class responsible for making requests
to the Cryptolens Web API.

```cpp
using Cryptolens = cryptolens::basic_Cryptolens
                     <cryptolens::Configuration_XXX<cryptolens::MachineCodeComputer_static>>;

cryptolens::Error e;
Cryptolens cryptolens_handle(e);

cryptolens_handle.signature_verifier.set_modulus_base64(e, "ABCDEFGHI1234");
cryptolens_handle.signature_verifier.set_exponent_base64(e, "ABCD");

// This line is only for MachineCodeComputer_static and sets the machine code to a static value
cryptolens_handle.machine_code_computer.set_machine_code(e, "289jf2afs3");
```

Replace `"ABCDEFGHI1234"` and `"ABCD"` with the modulus and exponent of the RSA public key
from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). The example
above corresponds to the following value on the website

```
<RSAKeyValue><Modulus>ABCDEFGHI1234</Modulus><Exponent>ABCD</Exponent></RSAKeyValue>
```

In this example we set the machine code to `"289jf2afs3"`. Replace it with a stable
ID for the current device. For `activate_floating`, supply a positive interval in seconds.

For compatibility, the original RSA API also accepts `""` as a machine code. A node-locked
license must list that exact empty ID. A floating license must list `floating:` with a
valid signed lease. A missing or null ID cannot match. Devices that use the same empty
code can share a registration or seat, so use a unique device ID for new integrations.

Now that the handle class has been set up, we can attempt to activate a license key

```cpp
cryptolens::optional<cryptolens::LicenseKey> license_key =
  cryptolens_handle.activate
    ( e, // Object used for reporting if an error occured
      "WyI0NjUiLCJBWTBGTlQwZm9WV0FyVnZzMEV1Mm9LOHJmRDZ1SjF0Vk52WTU0VzB2Il0=", // Cryptolens Access Token
      3646, // Product id
      "MPDWY-PQAOW-FKSCH-SGAAU" // License Key
    );

if (e) {
  // An error occured. Handle it.
  handle_error(e);
  return 1;
}
```

The `activate` method takes several arguments:

1. The first argument is used to indicate if an error occured, and if so can provide additional
   information. For more details see the section _Error handling_ below.
2. We need an access token with the `Activate` scope. Access tokens can be created at
   https://app.cryptolens.io/User/AccessToken/.
3. The third argument is the product id, this can be found at the page for the corresponding product at
   https://app.cryptolens.io/Product.
4. The fourth argument is a string containing the license key string, in most cases this will be
   input by the user of the application in some application dependent fashion.

After the `activate` call we check if an error occurred by converting `e` to bool. If an error
occured this returns true. If an error occurs, the optional containing the `LicenseKey` object
will be empty, and dereferencing it will result in undefined behaviour.

If no error occurs we can inspect the `LicenseKey` object for information as follows

```cpp
// Include <ctime> for std::time.
const auto now = std::time(nullptr);
if (now == std::time_t(-1) || license_key->check().has_expired(now)) {

  std::cout << "Your subscription has expired." << std::endl;
  return 1;
}

if (license_key->check().has_feature(1)) { std::cout << "Welcome! Pro version enabled!" << std::endl; }
else                                      { std::cout << "Welcome!" << std::endl; }
```

## Error Handling

This section explains how the Cryptolens C++ library handles errors. The library adopts an exceptionless design, using return values with optionals to handle cases where a value might be absent. Many functions accept a reference to a `cryptolens::basic_Error` object as their first argument, which is used to report errors and provide detailed error information.

### Error Classes

The library defines two key classes for error handling:

- `cryptolens::basic_Error`: An abstract base class that defines the interface for error handling. It specifies the required methods for error reporting.
- `cryptolens::Error`: A concrete implementation of the `cryptolens::basic_Error` interface. This is the error class used in our examples and by most users of the library.

This design allows users to create custom error classes by subclassing `cryptolens::basic_Error` instead of using the provided `cryptolens::Error`. Details on subclassing `cryptolens::basic_Error` are provided in the section [Custom error class](#custom-error-class) below.

### Interface Overview

The `cryptolens::basic_Error` interface provides detailed information about errors through several methods. Errors are categorized by subsystem (e.g., API, networking, or cryptographic operations), allowing precise identification of the error’s origin.

The error information consists of three components:

- **Subsystem**: Identifies the subsystem (e.g., API, networking, cryptography) where the error occurred, accessible via the `get_subsystem()` method.
- **Reason**: Describes the specific cause of the error within the subsystem, accessible via the `get_reason()` method.
- **Extra**: Provides additional details, such as error codes from underlying libraries (e.g., OpenSSL, WinHTTP), accessible via the `get_extra()` method.

> Note: Dividing errors into subsystems ensures that error codes from different libraries (e.g., HTTP or cryptographic libraries) do not conflict, enabling clear and unambiguous error reporting.

To check if an error has occured, the error class allows an implicit conversion to a boolean. This allows for checking if an error has occured using a standard if-statement. For example:

```cpp
cryptolens::Error e;

f(e);

if (e) {
  // Error has occured. Handle it!
}
```

Additionally, the `get_call()` method indicates which method call triggered the error. How this method can be used is described in more detail below in section [Behaviour When Error Has Occured](#behaviour-when-error-has-occured).

The following table summarizes the key methods of the `cryptolens::basic_Error` interface:

| **Method**        | **Description**                                                   |
| ----------------- | ----------------------------------------------------------------- |
| `get_subsystem()` | Returns the subsystem where the error occurred.                   |
| `get_reason()`    | Returns the specific reason for the error.                        |
| `get_extra()`     | Returns additional details, such as library-specific error codes. |
| `get_call()`      | Returns the method call that triggered the error.                 |

### Behavior When Error Has Occured

If an error occurs during a method call, the `cryptolens::basic_Error` object is updated to reflect the error. In this case, subsequent calls to methods that accept a reference to a `cryptolens::basic_Error` object then become no-ops and return default values. This design simplifies error handling by allowing users to defer error checks until after multiple method calls, rather than checking after each method call.

For example:

```cpp
cryptolens::Error e;

f1(e);
f2(e);

if (e) {
  // Handle error from f1 or f2
}
```

To identify which method caused the error, the `get_call()` method can be used.

### Error codes

#### Subsystem overview

Errors from the library are divided into multiple subsystems to allow identifying the origin of an error. As described above, this information is available through the `get_subsystem()` method on the error class.

Constants indicating in which subsystem an error occured are available in the namespace `::cryptolens_io::v20190401::errors::Subsystem` and are included by the file `cryptolens/core.hpp`.

The possible values are as follows:

| **Subsystem**                  | **Numeric value** | **Description**                                                                                |
| ------------------------------ | ----------------- | ---------------------------------------------------------------------------------------------- |
| `Subsystem::Ok`                | 0                 | Indicates that no error has occured.                                                           |
| `Subsystem::Main`              | 1                 | Indicates that a request was made to the server and the server returned an error.              |
| `Subsystem::Json`              | 2                 | Indicates that an error occured when dealing with JSON.                                        |
| `Subssytem::Base64`            | 3                 | Indicates that an error occured when dealing with Base64 encoded data.                         |
| `Subsystem:: RequestHandler`   | 4                 | Indicates that an error occured when connecting to the server.                                 |
| `Subsystem::SignatureVerifier` | 5                 | Indicates that an error occured when checking cryptographic signatures in the server response. |

#### Subsystems

**Main subssystem**

The main subsystem consists of errors where the request was made successfully to the server and the server returned an error.

The main subsystem uses the reason field for communicating more information about what went wrong, but does not use the extra field.

Constants for the possible values for the reason field are available in the namespace `::cryptolens_io::v20190401::errors::Main` and are included by the file `cryptolens/core.hpp`.

The possible values for the reason field are as follows:

| **Reason**                                              | **Numeric value** | **Description**                                                                                                                                                                                                                 |
| ------------------------------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Main::UNKNOWN_SERVER_REPLY`                            | 1                 | General error that indicates that the reply from the server was not in format expected by the library. This error should not happen in general but can occur if there is e.g. a proxy that alters the response from the server. |
| `Main::INVALID_ACCESS_TOKEN`                            | 2                 | Indicates that the access token used is not a valid access token for this user.                                                                                                                                                 |
| `Main::ACCESS_DENIED`                                   | 3                 | Indicates that the the access token used does not have permission to perform the requested operation.                                                                                                                           |
| `Main::INCORRECT_INPUT_PARAMETER`                       | 4                 | Indicates that a parameter was incorrect.                                                                                                                                                                                       |
| `Main::PRODUCT_NOT_FOUND`                               | 5                 | Indicates that the product parameter was incorrect.                                                                                                                                                                             |
| `Main::KEY_NOT_FOUND`                                   | 6                 | Indicates that the key could not be found.                                                                                                                                                                                      |
| `Main::KEY_BLOCKED`                                     | 7                 | Indicates that the operation could not be performed because the key was blocked.                                                                                                                                                |
| `Main::DEVICE_LIMIT_REACHED`                            | 8                 | Indicates that the operation could not be performed because the maximum number of activated machines was reached.                                                                                                               |
| `Main::KEY_EXPIRED`                                     | 9                 | Indicates that the operation could not be performed because the key has expired.                                                                                                                                                |
| `Main::MACHINE_CODE_NOT_ACTIVATED_OR_NO_KEY_ACTIVATION` | 10                | Indicates that XXX                                                                                                                                                                                                              |

**Json subsystem**

Indicates that an error occured when processing a Json value. This subsystem does currently not provide more information about the exact reason for why the error occured.

**Base64 subsystem**

Indicates that an error occured when decodring a Base64 value. This subsystem does currently not provide more information about the exact reason for why the error occured.

**RequestHandler subsystem**

Indicates that en error occured when making a network connection to the server.

This subsystem uses the reason value to provide a more detailed location in the code where the error occured, to aid debugging, and uses the extra field to propagate the error from the underlying library used for making network connections.

_Curl_

The value of the extra field is a CURLcode error code. The possible values, what causes them and what can be done to resolve the problem is available in [Curls documentation](https://curl.se/libcurl/c/libcurl-errors.html) and also mirrored in [our documentation](/libraries/cpp/libcurl-errors).

_WinHTTP_

The value of the extra field is a debug system error code, and the full list of possible values can be found in Microsoft's documentation about [Debug system error codes](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes).

In most cases the code will be from WinHTTP itself, and those values are described in Microsoft's documentation about [Error Messages (Winhttp.h)](https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages).

**SignatureVerifier subsystem**

This subsystem uses the reason value to indicate where the error occured. Sometimes additional information is provided in the extra field.

Note we recommend using these values only for debugging purpuses, and do not recommend giving access to them in an automated way where e.g. another computer program can read the value. The values may reveal information about precisely where a cryptographic operation failed, which may be useful for circumventing the cryptographic protections.

## Offline activation

One way to support activation while offline is to initially make one activation request
while connected to the internet and then saving this response. By then reading the saved
response and performing the cryptographic checks it is not necessary to make another
request to the Web API in the future. Thus we can proceed as during online activation
but save the response as a string:

```cpp
cryptolens::Error e;
Cryptolens cryptolens_handle(e);

cryptolens_handle.signature_verifier.set_modulus_base64(e, "ABCDEFGHI1234");
cryptolens_handle.signature_verifier.set_exponent_base64(e, "ABCD");

// When using MachineCodeComputer_static, supply the current device ID.
cryptolens_handle.machine_code_computer.set_machine_code(e, "YOUR_MACHINE_CODE");

cryptolens::optional<cryptolens::LicenseKey> license_key =
  cryptolens_handle.activate
    ( e, // Object used for reporting if an error occured
      "WyI0NjUiLCJBWTBGTlQwZm9WV0FyVnZzMEV1Mm9LOHJmRDZ1SjF0Vk52WTU0VzB2Il0=", // Cryptolens Access Token
      3646, // Product id
      "MPDWY-PQAOW-FKSCH-SGAAU" // License Key
    );
if (e) { handle_error(e); return 1; }

std::string s = license_key->to_string();
```

The string `s` can now be saved to a file or similar, in an application dependent manner. In order
to check the license later when offline, load the string `s` and recover the license key as follows:

```cpp
cryptolens::Error e;
Cryptolens cryptolens_handle(e);

cryptolens_handle.signature_verifier.set_modulus_base64(e, "ABCDEFGHI1234");
cryptolens_handle.signature_verifier.set_exponent_base64(e, "ABCD");

cryptolens::optional<cryptolens::LicenseKey> license_key =
  cryptolens_handle.make_license_key(e, s);
if (e) { handle_error(e); return 1; }
```

`make_license_key` verifies the signature and parses the license. Check the expected
product, license key, block status, expiry and device before granting access. For a
floating seat, check `license_key->check().is_on_right_machine("floating:" + machine_code)`
with the current device's `std::string` ID. The signed lease must still be valid.

A full working version of the code above can be found as _example_offline.cpp_ among the examples.

## HTTPS requests outside the library

In some cases it may be needlessly complex to have the Cryptolens library be responsible
for initiating the HTTPS request to the Web API, instead it might be easier to have some
other part of the application that does the HTTPS request, and then only use this library
for making sure that the cryptographic signatures are valid. This can be accomplished
by using `make_license_key()` as follows

```cpp
std::string web_api_response; // Some other part of the code creates and populates this object

cryptolens::Error e;
Cryptolens cryptolens_handle(e);

cryptolens_handle.signature_verifier.set_modulus_base64(e, "ABCDEFGHI1234");
cryptolens_handle.signature_verifier.set_exponent_base64(e, "ABCD");

cryptolens::optional<cryptolens::LicenseKey> license_key =
  cryptolens_handle.make_license_key(e, web_api_response);
if (e) { handle_error(e); return 1; }
```

This code is also applicable to the case where one wants a completly air-gapped offline activation.
In this case the `web_api_response` string would be prepared and delivered one for example an USB
thumb drive, and the application then reads this response from the device and stores it in
the `web_api_response` string.

## License Server and custom requests

For a custom server or HTTP transport, the optional functions below also return
`optional<LicenseKey>`. They use the same public key formats and build option as the
[standard handle](#rsa-and-ml-dsa-44). Here, `transport` is a `cl::RequestHandler_WinHTTP`
or `cl::RequestHandler_curl` initialized with `error`.

```cpp
cl::LicenseOptions options;
options.public_key = "YOUR_PUBLIC_KEY";
std::string saved;
auto license = cl::activate_configured(
    error, transport, options, token, product_id, key, machine_code, 0, &saved);
if (error || !license) { return 1; }
if (license->get_f1()) {
    // Enable feature 1.
}
```

For [unlimited licenses](#changing-a-license-to-unlimited-devices), you can pass `""`
to `activate_configured` with a zero floating interval. To load that license offline
with an empty code, RSA requires explicit trust in the signed zero limit.
With the configured API, node-locked licenses, floating requests and named assignments
require a nonempty ID. Both APIs reject whitespace-only codes and codes containing
a null character.
The access token needs permission to activate the license and return its key.
For a token that hides the key, original RSA activation and two-argument inspection
still work. The configured methods and checked offline loading with an expected key
return `ACCESS_DENIED` when the signed key is missing.

Activation and offline loading check the product ID, license key, block status, expiry and
machine registration. Both require a signed Boolean `Block` field. License keys ignore ASCII
letter case. Machine codes are case-sensitive. If you previously used `IgnoreExpires`, set
`options.check_expiry = false` to skip the license expiry check.

For floating licenses, replace `0` with the lease interval in seconds. A floating seat
requires a signed `FloatingExpires` timestamp in the future, even with `IgnoreExpires`.
This also applies to the original RSA `activate_floating` method and to
`is_on_right_machine` when checking a saved `floating:` machine ID. Rebuild applications
and the library together when upgrading because `ActivationData` now stores the lease expiry.

### Changing a license to unlimited devices

For unlimited licenses, both APIs accept an empty machine code for ordinary activation.
The SDK sends the usual `Activate` request and checks the signed limit in the response.
No `GetKey` permission is needed. If a license might be node-locked, supply a device ID.
Otherwise the server may register an empty code even if the configured API rejects the response.

Devolens can retain old device registrations when you set **Maximum Number of Machines**
to zero. ML-DSA omits a hidden limit, so an explicit zero lets new devices activate even
when old registrations remain. Devolens issues no floating seat for an unlimited license.

A restricted RSA response can contain a zero limit and no visible devices, just like
a genuine unlimited license. Online activation still accepts a zero with no registrations.
By default, checked offline loading requires a matching registration for RSA, even
when the device list is empty or missing. A floating seat must also have a valid lease.

Only trust a zero when **every RSA response your application accepts** exposes the real
limit. Configure this in the application, never from a saved file. For example, to
accept confirmed unlimited licenses even if they retain old registrations, use the
same options for `Key::Activate` and `cl::load_configured_license`.

```cpp
cl::LicenseOptions options;
options.public_key = publicKey;
options.trust_zero_machine_limit = true;
auto license = Key::Activate(error, token, options, productId, key, machineCode);
if (error || !license) { return 1; }
```

With a handle, set `sdk.trust_zero_machine_limit = true` before activation and
checked offline loading. An old floating seat does not block ordinary use of a
confirmed unlimited license on another device. A floating request still requires
a matching, unexpired lease whenever the response contains seats.

If your application always requires a device registration, including for local named
assignments, set `options.require_machine_match = true` or `sdk.require_machine_match = true`.
This takes precedence over `trust_zero_machine_limit` and requires a nonempty machine code.

### Retrieving a license

To inspect a license without activating it, call
`cl::get_key_configured(error, transport, options, token, product_id, key)`.
This can return an expired or blocked license.

### Using a saved license

Save the contents of `saved` to a file after a successful activation. When the application
starts offline, read the file back into `saved` and use the same trusted key and machine code.
If a request fails, `saved` keeps its previous value. Check the error before deciding whether
to use the saved license. A server rejection, such as a blocked key, should deny access.

```cpp
cl::basic_Error offline_error;
auto license = cl::load_configured_license(
    offline_error, options, saved, product_id, key, machine_code);

if (offline_error || !license) {
    return 1;
}
```

This verifies the signature and repeats the activation checks locally. The signed response
can be up to 8 MiB. For floating licenses, pass the original interval after `machine_code`.
You can also pass the result of `license->to_string()` to `load_configured_license`.
Loading the file cannot extend the lease.
Reconnect periodically to pick up changes such as a license being blocked.

### Using a local License Server

For locally managed assignments, use the License Server's response public key.
Keep these settings for both activation and offline loading.

```cpp
cl::LicenseOptions options;
options.server_url = "https://licenses.internal";
options.public_key = "YOUR_LICENSE_SERVER_RESPONSE_PUBLIC_KEY";
options.require_machine_match = true;
```

With a custom server URL, the SDK requires a matching assignment by default, even
when the machine limit is zero. For named assignments, zero means unlimited capacity.
Each device still needs its own assignment.

If the server only forwards publisher-signed responses from Devolens, use the
publisher public key. To allow unlimited licenses through that proxy, set
`options.trust_zero_machine_limit = true` only if the token exposes the actual limit
and leave `options.require_machine_match` false. Never enable this exception for
locally managed seats.
