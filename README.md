# Cryptolens Client API for C++

Use `Key::Activate` to activate a license with RSA or ML-DSA-44. The SDK selects the
algorithm from your public key and returns the same `optional<LicenseKey>` for both.

> **Already using RSA with a modulus and exponent?** Keep your existing setup.
> The [guide for existing RSA applications](docs/legacy-rsa.md) covers the original
> `basic_Cryptolens` examples, Visual Studio projects, offline files and upgrading.

[Build](#rsa-and-ml-dsa-44) · [Activate](#activate-a-license) · [Work offline](#offline-activation) · [Floating licenses](#floating-licenses) · [License Server](#license-server-and-custom-requests)

## RSA and ML-DSA-44

`Key::Activate` and `set_public_key` require **OpenSSL 3.5 or later** and
`CRYPTOLENS_ENABLE_ML_DSA=ON` for both RSA and ML-DSA-44. The default HTTP client uses
WinHTTP on Windows and libcurl on Unix. On Unix, install the libcurl development files
before running CMake. Rebuild the library and your application together when upgrading.

Place the [C++ SDK](https://github.com/Cryptolens/cryptolens-cpp) in a folder named
`cryptolens-cpp` next to your application's `main.cpp`. Save the following as `CMakeLists.txt`.

```cmake
cmake_minimum_required(VERSION 3.15)
project(license_example LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
add_subdirectory(cryptolens-cpp)
add_executable(license_example main.cpp)
target_link_libraries(license_example PRIVATE cryptolens)
```

Save the activation example below as `main.cpp`, then build from your application folder.

```sh
cmake -S . -B build -DCRYPTOLENS_ENABLE_ML_DSA=ON
cmake --build build --config Release
```

### Activate a License

```cpp
#include <cryptolens/Key.hpp>

namespace cl = cryptolens_io::latest;
using cl::Key;

int main()
{
    cl::basic_Error error;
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

- `token` is an [access token](https://app.cryptolens.io/User/AccessToken/) with the **Activate** permission. Allow it to return the license key (`Key`).
- `publicKey` is the full RSA XML string (`<RSAKeyValue>...</RSAKeyValue>`) or the one-line ML-DSA publisher public key from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). Both algorithms also accept a PEM public key.
- `productId` is the ID on your [product page](https://app.cryptolens.io/Product). Replace `3646` with your product ID.
- `key` is the license key entered by your customer.
- `machineCode` is a stable identifier for the current device. Keep the same value and capitalization when you verify a saved activation.

`Key::Activate` verifies the signature and checks the product ID, license key, block status,
expiry and machine registration when required. License keys ignore ASCII letter case.
The signed `Block` field must be a Boolean. The license expires at the signed `Expires`
timestamp. If your application manages license expiry itself, pass `LicenseOptions` with
`check_expiry = false`. Floating leases still expire.

## Offline Activation

<a id="verifying-a-saved-activation"></a>
<a id="using-a-saved-license"></a>

After a successful activation, write the complete result of `license->to_string()` to a file.
At startup, read it back into `saved`. Supply your trusted public key, the expected product ID,
the customer's license key and the current device ID independently of the file.

```cpp
cl::LicenseOptions options;
options.public_key = publicKey;
cl::basic_Error offlineError;
auto loaded = cl::load_configured_license(
    offlineError, options, saved, productId, key, machineCode);
if (offlineError || !loaded) { return 1; }

if (loaded->get_f1()) {
    // Enable feature 1.
}
```

This repeats the activation checks without a network request. The signed response can be
up to 8 MiB. Keep your RSA public key to
verify existing RSA files after switching to ML-DSA-44. The SDK does not try another key
automatically. Reconnect periodically to learn about changes. If the server explicitly
rejects the license, stop using it.

**RSA requires a matching device registration by default when loading a saved license.**
For unlimited licenses, see [when to trust a zero machine limit](#changing-a-license-to-unlimited-devices).

## Floating Licenses

<a id="using-an-sdk-handle"></a>

Use a `basic_Cryptolens` handle for floating licenses or repeated requests.
This example requests a 120-second lease.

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
    const int productId = 3646;
    const std::string key = "YOUR_LICENSE_KEY";
    auto license = sdk.activate_floating(error, token, productId, key, 120);
    if (error || !license) { return 1; }

    std::string saved = license->to_string();
    // Store saved for offline verification.
    return 0;
}
```

<a id="retrieving-a-license"></a>

The interval is in seconds. Renew the lease by activating again before it expires.
To check a saved floating activation, initialize the same handle with the current device ID
and call `sdk.make_license_key(error, saved, productId, key, 120)`. Loading a file cannot
renew a seat. A floating seat needs a signed `FloatingExpires` in the future, even with
`IgnoreExpires`. Reactivate if an older file lacks it.

For ordinary activation, call `sdk.activate(error, token, productId, key)` and omit the
interval when loading. To inspect a license without activating it, use `sdk.get_key(error, token, productId, key)`
with the **GetKey** permission. It can return a blocked or expired license.
The two-argument `sdk.make_license_key(error, saved)` verifies the signature for inspection only.

## Changing a License to Unlimited Devices

When you set **Maximum Number of Machines** to zero, Devolens can retain earlier
registrations. For hosted ML-DSA-44 licenses, a signed zero means unlimited devices.
If the access token hides the limit, the server omits the field.

For RSA, a restricted access token can return zero even when a limit exists.
Online activation accepts a signed zero with no registrations. Older registrations can
still require a match. Checked offline loading requires a match even with an empty list.

Trust a signed zero for activation and offline use only if **every RSA response your
application accepts exposes the actual limit**. Set this in your application
and pass the same options to `Key::Activate` and `cl::load_configured_license`.

```cpp
cl::LicenseOptions options;
options.public_key = publicKey;
options.trust_zero_machine_limit = true;
auto license = Key::Activate(error, token, options, productId, key, machineCode);
if (error || !license) { return 1; }
```

With a handle, set `sdk.trust_zero_machine_limit = true` under the same conditions.
To always require a matching registration, set `options.require_machine_match = true`
or `sdk.require_machine_match = true`. This takes precedence over `trust_zero_machine_limit`.

Use a nonempty machine code for node-locked licenses, floating requests and named assignments.
Only ordinary activation of an unlimited license can use an empty code with `Key::Activate`
or `set_public_key`. The SDK sends the activation request before it knows the signed limit,
so the server could register an empty code if the license is actually node-locked.
Whitespace-only codes and codes containing a null character are invalid.

## License Server and Custom Requests

### Using a Local License Server

For locally managed assignments, use the License Server's **response public key**.
Pass the same options to `Key::Activate` and `cl::load_configured_license`.

```cpp
cl::LicenseOptions options;
options.server_url = "https://licenses.internal";
options.public_key = "YOUR_LICENSE_SERVER_RESPONSE_PUBLIC_KEY";
options.require_machine_match = true;
auto license = Key::Activate(error, token, options, productId, key, machineCode);
if (error || !license) { return 1; }
```

A custom server URL requires a matching assignment by default. A zero limit for named
assignments means unlimited capacity. Each device still needs its own assignment.

If the server only forwards publisher-signed responses, use your publisher public key.
For unlimited licenses through that proxy, leave `require_machine_match` false and set
`trust_zero_machine_limit` only if the access token exposes the actual limit. Never use
this exception for locally managed seats.

### Custom HTTP Requests

To reuse a request handler, pass it after `error` in `Key::Activate`. For example, use
`cl::RequestHandler_WinHTTP` on Windows or `cl::RequestHandler_curl` on Unix, constructed
with `error`. For a floating request or to capture the signed response directly, use
`activate_configured` with the same handler and options.

```cpp
std::string saved;
auto license = cl::activate_configured(
    error, transport, options, token, productId, key, machineCode, 0, &saved);
if (error || !license) { return 1; }
```

Replace `0` with the interval in seconds for a floating license. Pass that interval after
`machineCode` when loading the saved response. On failure, `saved` retains its previous value.
To inspect a license, use `cl::get_key_configured(error, transport, options, token, productId, key)`.

## License and Data Object IDs

Use `license->get_global_id64()` for the optional global license ID and
`object.get_id64()` for data object IDs. Both preserve the full 64-bit value.
For an ID larger than `INT_MAX`, the existing `get_global_id()` returns an empty
optional and `DataObject::get_id()` returns `-1`. The data object remains available
for feature checks.

## Example Projects

<a id="cmake"></a>
<a id="visual-studio"></a>
<a id="library-overview"></a>
<a id="error-handling"></a>
<a id="https-requests-outside-the-library"></a>

See the [Unix](examples/unix/) and [Visual Studio](examples/VisualStudio/) projects for
the original RSA API. The [RSA guide](docs/legacy-rsa.md#example-projects) includes
build instructions, [error codes](docs/legacy-rsa.md#error-handling) and
[verification of responses from another HTTP client](docs/legacy-rsa.md#https-requests-outside-the-library).
