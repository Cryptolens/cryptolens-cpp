# Offline license verification in C++

Suppose an engineer activates your application in the office and then takes
their laptop to a customer site without internet access. This example shows
how to save the signed license and verify it locally the next time they start
your application.

This example uses a node-locked test license. In Devolens (formerly Cryptolens),
set **Maximum Number of Machines** to `1`. Use a test key with
a free activation and an access token with **Activate** permission. 

## Build and run

Follow the [SDK prerequisites](../../README.md#installation). Run these commands
from the repository root in PowerShell. Use your publisher's RSA public key
from [Account Security](https://app.cryptolens.io/Security). The sample values below are placeholders.

```powershell
cmake -S examples/offline-licensing -B build/offline
cmake --build build/offline --config Release
$exe = './build/offline/Release/offline_license.exe'
# With a single-configuration Unix build, use ./build/offline/offline_license

$env:DEVOLENS_PRODUCT_ID = '1234'
$env:DEVOLENS_LICENSE_KEY = 'YOUR_TEST_LICENSE_KEY'
$env:DEVOLENS_MACHINE_ID = 'field-laptop-01'
$env:DEVOLENS_PUBLISHER_KEY = 'YOUR_PUBLISHER_RSA_PUBLIC_KEY_XML'
$env:DEVOLENS_ACTIVATE_TOKEN = 'YOUR_ACTIVATE_ONLY_TOKEN'
$file = Join-Path $HOME 'devolens-demo.skm'

& $exe activate $file
if ($LASTEXITCODE -ne 0) { throw 'Activation failed' }
Remove-Item Env:DEVOLENS_ACTIVATE_TOKEN
& $exe verify $file
```

The activation command registers the laptop and writes a signed response to the
specified file, replacing its previous contents. Use a private test path.
The verification command checks the saved response without making a network request.
It reports whether Feature 1 is enabled.

## What happens if someone copies the license file?

Change the machine ID and run the offline check again.

```powershell
$env:DEVOLENS_MACHINE_ID = 'another-laptop'
& $exe verify $file
```

Verification should fail because this example requires a matching registration.

## What happens if I block a license?

A saved file cannot reflect a change made later on the server. Decide how
often the device must reconnect and enforce that policy in your application.
If activation is rejected, do not fall back to an older file.

Use a stable device ID and a trusted publisher key. Keep tokens, license keys
and activation files out of source control.

For shared seats on an isolated network, see
[floating licensing with a local License Server](../air-gapped-floating/).

## Further reading

- [Devolens C++ SDK](../../README.md)
- [Offline software licensing](https://devolens.com/solutions/offline-software-licensing)
- [Devolens License Server](https://github.com/Cryptolens/license-server)
