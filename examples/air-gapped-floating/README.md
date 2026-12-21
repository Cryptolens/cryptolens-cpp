# C++ floating licenses on an air-gapped network

Suppose a lab has ten workstations and three concurrent licenses. Each
workstation can reach the same local Devolens License Server over the LAN.
Neither the server nor the workstations need internet access during the demo.

## Set up the local server

1. Set **Maximum Number of Machines** to 3 on a test license.
2. Follow the [offline floating setup](https://github.com/Cryptolens/license-server#floating-licenses-offline).
   On the [configuration page](https://app.cryptolens.io/Extensions/LicenseServer),
   choose Offline, RSA, a positive cache length and local floating licensing.
3. Transfer the signed configuration and activation file to the isolated site.
   Start the server and confirm that the license appears on its Licenses page.
4. Copy the local server's **response public key** from the configuration
   page. This is the key used to verify locally issued leases.

## Build and run

Follow the [SDK prerequisites](../../README.md#installation). Run from the
repository root in PowerShell. Replace the example settings before starting.
Use your own trusted server address. The loopback URL below is for a local
test on the server itself. For the LAN, use an HTTPS endpoint with a trusted
certificate, such as a reverse proxy in front of the server.

```powershell
cmake -S examples/air-gapped-floating -B build/floating
cmake --build build/floating --config Release
$exe = './build/floating/Release/floating_license.exe'
# With a single-configuration Unix build, use ./build/floating/floating_license

$env:DEVOLENS_PRODUCT_ID = '1234'
$env:DEVOLENS_LICENSE_KEY = 'YOUR_TEST_LICENSE_KEY'
$env:DEVOLENS_MACHINE_ID = 'lab-01'
$env:DEVOLENS_SERVER_URL = 'http://localhost:8080'
$env:DEVOLENS_SERVER_KEY = 'YOUR_LOCAL_SERVER_RSA_PUBLIC_KEY_XML'
& $exe run
```

The program requests a two-minute lease and renews it every minute.
It sends no cloud token. A failed request or an invalid response stops
the program. There is no fallback to a cloud endpoint or a cached seat.

## Try the three-seat limit

Run the client in four terminals with different IDs, `lab-01` through
`lab-04`. Use the same server and license in each. With three free seats
and no overdraft, the first three clients should renew successfully and the
fourth should be denied. Stop one client with Ctrl+C. Its seat becomes
available when the last lease expires. Run the fourth client again.

## What happens if the local network becomes unavailable?

You can also stop the test server. Each client should exit on its next
failed renewal. In a real application, stop licensed work when the lease
expires, even if a renewal is still pending. Use a stable ID for each device
and protect the server address and response key from unauthorized changes.

## Further reading

- [Devolens C++ SDK](../../README.md)
- [Offline license verification in C++](../offline-licensing/)
- [Devolens License Server](https://github.com/Cryptolens/license-server)
- [Floating licensing](https://devolens.com/capability-guides/floating-licensing)
