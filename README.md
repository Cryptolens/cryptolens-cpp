# Devolens C++ SDK

The easiest way to verify a license key in your C++ application is to use `Key::Activate`. If you use RSA, you can get started with the default build. On Windows, you don't need to install OpenSSL.

> If you're already using `set_modulus_base64` and `set_exponent_base64`, you can continue using them as before. We've kept the examples for the original RSA implementation in a [separate guide](docs/legacy-rsa.md).

[Build](#rsa-and-ml-dsa-44) · [Activate](#activate-a-license) · [Work offline](#offline-activation) · [Floating licenses](#floating-licenses) · [License Server](#license-server-and-custom-requests)

## RSA and ML-DSA-44

### Getting started with RSA

On Windows, the SDK uses CryptoAPI and WinHTTP, which are included in Windows. On Linux and macOS, you'll need the OpenSSL and libcurl development files. If you're already using the C++ SDK with RSA, you can keep your existing libraries. Our C++11 tests cover both RSA interfaces with OpenSSL 1.1.1. We also check signature verification with OpenSSL 1.0.2 separately, using simulated server responses.

The example below uses CMake and C++11. If you're upgrading, please rebuild the library and your application together. If you're using Visual Studio without CMake, see the [Visual Studio instructions](docs/legacy-rsa.md#visual-studio).

Download the [C++ SDK](https://github.com/Cryptolens/cryptolens-cpp) into a folder called `cryptolens-cpp`. Next to this folder, create two files, `main.cpp` and `CMakeLists.txt`. Add the following to `CMakeLists.txt`.

```cmake
cmake_minimum_required(VERSION 3.5)
project(license_example LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 11)
add_subdirectory(cryptolens-cpp)
add_executable(license_example main.cpp)
target_link_libraries(license_example PRIVATE cryptolens)
```

Copy the [activation example below](#activate-a-license) into `main.cpp` and run the following commands from the same directory.

```sh
mkdir build
cd build
cmake ..
cmake --build . --config Release
```

### Using ML-DSA-44 (optional)

If you'd like to use ML-DSA-44, you'll need OpenSSL 3.5 or later, including on Windows. From the `build` folder, run the following commands.

```sh
cmake -DCRYPTOLENS_ENABLE_ML_DSA=ON ..
cmake --build . --config Release
```

You can now use either RSA or ML-DSA-44 with the same code. Simply change the public key in the example below. If you supply an ML-DSA key to an RSA-only build, the SDK returns an error before contacting the server.

### Activate a License

Let's say you have two versions of your application, Basic and Pro. In the example below, we activate the license and check if Feature 1 is enabled. If it is, we give the customer access to the Pro version.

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
- `publicKey` - For RSA, copy the entire XML string, including `<RSAKeyValue>` and `</RSAKeyValue>`. For ML-DSA-44, copy the one-line **ML-DSA Publisher Public Key** from [Account Security](https://app.cryptolens.io/Security#license-signing-keys). You can also use PEM for either key.
- `productId` - The ID of your product. You can find it on the [product page](https://app.cryptolens.io/Product). In our example, it's `3646`.
- `key` - The license key you'd like to verify. You would normally ask the customer to enter it the first time they start your application.
- `machineCode` - A unique ID for the device. If you've already activated the license on this device, use the same ID, including the capitalization.

`Key::Activate` verifies the signature and checks that the product ID and the license key match the ones you supplied. For example, if the customer types the key in lowercase, it will still work. This applies to letters A to Z. The machine code is case-sensitive.

The library also checks if the license has expired or been blocked. If you've enabled node-locking, it checks that the license is activated on this device. For both RSA and ML-DSA-44, the result is an `optional<LicenseKey>`. This is why we check `error` and `license` before calling `license->get_f1()`.

The signed response needs to include `Block` (`true` or `false`). By default, the license expires at `Expires`. If you check the expiry date yourself, you can pass `LicenseOptions` with `check_expiry = false`. Floating leases still expire.

## Offline Activation

<a id="verifying-a-saved-activation"></a>
<a id="using-a-saved-license"></a>

What if a customer activates the license today and wants to use your application on a flight tomorrow?

In the last part of the example above, we used `license->to_string()`. Save the entire string to a file, e.g. `licensefile.skm`. The next time the application starts, read the file into `saved` and use the code below. As before, get the public key, product ID, customer's license key and current machine code independently of the file.

```cpp
devolens::LicenseOptions options;
options.public_key = publicKey;
devolens::Error offlineError;
auto loaded = devolens::load_configured_license(
    offlineError, options, saved, productId, key, machineCode);
if (offlineError || !loaded) { return 1; }

if (loaded->get_f1()) {
    // Enable feature 1.
}
```

You can verify a saved license of up to 8 MiB without an Internet connection.

If you block a license today, a file saved yesterday won't reflect this change. We therefore recommend checking the license online from time to time. If the server rejects the license, don't fall back to the saved file.

If you switch to ML-DSA-44, keep your RSA public key. You'll still need to pass it when loading an RSA file.

If you're using RSA and have set **Maximum Number of Machines** to zero, you may find that activation works online but the saved license fails to load. See [why this happens and how to handle it](#changing-a-license-to-unlimited-devices).

## Floating Licenses

<a id="using-an-sdk-handle"></a>

A customer may want to install your application on ten computers and use it on any three at a time. To do this, set **Maximum Number of Machines** to `3` and call `activate_floating`.

In this example, we reuse the same `devolens::Client` object each time we renew the seat.

```cpp
#include <devolens/Client.hpp>

using devolens::Client;
using devolens::Error;

int main()
{
    Error error;
    Client sdk(error);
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

In this example, `120` means that we reserve a seat for two minutes. While the application is running, call `sdk.activate_floating` again before the two minutes are up, e.g. once a minute. When the customer closes the application and you stop renewing the seat, it becomes available to someone else once the lease expires.

To load a saved floating license, set up `sdk` with your public key and the current machine code, then call `sdk.make_license_key(error, saved, productId, key, 120)`. Reading the file won't give you another two minutes. The seat expires at `FloatingExpires`, even with `IgnoreExpires`. If an older file doesn't include this value, please activate again.

You can use the same object for a regular license by calling `sdk.activate(error, token, productId, key)` and leaving out `120` when loading the file.

If you only want to retrieve license information, use `sdk.get_key(error, token, productId, key)` with the **GetKey** permission. This can return a blocked or expired license. Similarly, `sdk.make_license_key(error, saved)` lets you inspect a file after verifying its signature. To check whether the customer can use the application, see [Offline Activation](#offline-activation).

## Changing a License to Unlimited Devices

If your customer has activated a license on two computers and you later set **Maximum Number of Machines** to `0`, both computers may still appear on the license. Can the customer use it on a third computer?

Yes. Your customer can activate the third computer online with either RSA or ML-DSA-44. This works with `Key::Activate`, `sdk.set_public_key` and the [original RSA setup](docs/legacy-rsa.md#unlimited-devices). You don't need to remove the old registrations or change your code.

If you use `sdk.activate_floating`, your customer can also activate the third computer online straight away. There's no need to wait for the other two computers' leases to expire. Saving this response won't let the third computer use another computer's lease offline.

If you also call `license->check().is_on_right_machine(machineCode)`, keep in mind that it checks whether the computer is registered. It can return `false` on the third computer even though activation succeeded.

**What happens offline?**

With ML-DSA-44, a zero in `MaxNoOfMachines` means unlimited devices. If your access token hides the limit, Devolens leaves the field out of the signed response.

With RSA, the saved license can also contain a zero when the access token hides the limit. The library can't tell from the file alone whether the customer can use a third computer. That's why `devolens::load_configured_license` looks for the current machine by default.

If you're sure that **all the RSA files you accept show the actual limit**, add `options.trust_zero_machine_limit = true` to the [offline example](#offline-activation) before loading the file.

If you're using `devolens::Client`, the corresponding setting is `sdk.trust_zero_machine_limit = true`.

If you always want to check that the machine is registered, set `options.require_machine_match = true` or `sdk.require_machine_match = true`. This takes precedence over `trust_zero_machine_limit`.

**Can I leave the machine code empty?** With `Key::Activate` or `set_public_key`, you can do this for a regular activation if you know the license is unlimited. For node-locked licenses, floating licenses and named assignments, please supply a machine code.

If you're unsure, supply the machine code anyway. The server may register an empty code before the library receives the response and can check the limit. Machine codes containing only whitespace or an embedded null character are invalid.

## License Server and Custom Requests

### Using a Local License Server

Which public key should you use if your customer runs a License Server on their own network?

If the License Server manages the assignments, use its **response public key**. Replace `https://licenses.internal` with the address of the server. Pass the same `options` to `Key::Activate` and `devolens::load_configured_license`.

```cpp
devolens::LicenseOptions options;
options.server_url = "https://licenses.internal";
options.public_key = "YOUR_LICENSE_SERVER_RESPONSE_PUBLIC_KEY";
options.require_machine_match = true;
auto license = Key::Activate(error, token, options, productId, key, machineCode);
if (error || !license) { return 1; }
```

With a custom server URL, the library looks for a matching device by default. For named assignments, a limit of zero lets you assign as many devices as you like. You still need to assign each device.

If the server simply forwards a response signed by Devolens, use your publisher public key. To allow unlimited licenses in this case, leave `require_machine_match` set to `false` and enable `trust_zero_machine_limit` only if the access token returns the actual limit. Please keep this option off for locally managed seats.

### Custom HTTP Requests

If you already have a request handler, pass it to `Key::Activate` just after `error`. The platform handlers are available through `<devolens/Client.hpp>`. For example, you can create `transport` by passing `error` to `devolens::RequestHandler_WinHTTP` on Windows or `devolens::RequestHandler_curl` on Unix.

You can also use `activate_configured` to save the complete signed response in `saved`.

```cpp
std::string saved;
auto license = devolens::activate_configured(
    error, transport, options, token, productId, key, machineCode, 0, &saved);
if (error || !license) { return 1; }
```

For a floating license, replace `0` with the number of seconds you'd like to reserve the seat for. When loading the file, pass the same value after `machineCode`. Please check for errors before saving the response. If the call fails, `saved` still contains its previous value.

To retrieve the license without activating it, call `devolens::get_key_configured(error, transport, options, token, productId, key)`.

## License and Data Object IDs

If you store IDs in your own database, use `license->get_global_id64()` for the optional global license ID and `object.get_id64()` for a data object. Both preserve the full 64-bit value.

For IDs larger than `INT_MAX`, the older `get_global_id()` returns an empty optional and `DataObject::get_id()` returns `-1`. You can still use the data object when checking features.

## Example Projects

<a id="cmake"></a>
<a id="visual-studio"></a>
<a id="library-overview"></a>
<a id="error-handling"></a>
<a id="https-requests-outside-the-library"></a>

If you're using the original RSA implementation, you can find working examples for [Unix](examples/unix/) and [Visual Studio](examples/VisualStudio/). We've described [how to build them](docs/legacy-rsa.md#example-projects), [how to handle errors](docs/legacy-rsa.md#error-handling) and [how to verify a response if you make the HTTPS request yourself](docs/legacy-rsa.md#https-requests-outside-the-library).
