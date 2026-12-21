#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

#include <devolens/Key.hpp>

#ifdef _WIN32
#include <cryptolens/RequestHandler_WinHTTP.hpp>
using Transport = devolens::RequestHandler_WinHTTP;
#else
#include <cryptolens/RequestHandler_curl.hpp>
using Transport = devolens::RequestHandler_curl;
#endif

static std::string setting(const char* name)
{
    const char* value = std::getenv(name);
    if (!value || !*value) {
        throw std::runtime_error(std::string("Missing setting ") + name);
    }
    return value;
}

static int product_id()
{
    const std::string text = setting("DEVOLENS_PRODUCT_ID");
    std::size_t end = 0;
    int id = std::stoi(text, &end);
    if (id <= 0 || end != text.size()) {
        throw std::runtime_error("Invalid product ID");
    }
    return id;
}

static int rejected(const char* operation, const devolens::Error& error)
{
    std::cerr << operation << " failed (SDK subsystem " << error.get_subsystem()
              << ", reason " << error.get_reason() << ")\n";
    return 1;
}

int main(int argc, char** argv) try
{
    if (argc != 2 || std::string(argv[1]) != "run") {
        std::cerr << "Usage: floating_license run\n";
        return argc == 2 && std::string(argv[1]) == "--help" ? 0 : 2;
    }

    const int product = product_id();
    const auto key = setting("DEVOLENS_LICENSE_KEY");
    const auto machine = setting("DEVOLENS_MACHINE_ID");
    devolens::LicenseOptions options;
    options.server_url = setting("DEVOLENS_SERVER_URL");
    options.public_key = setting("DEVOLENS_SERVER_KEY");
    options.require_machine_match = true;

    const int leaseSeconds = 120;
    for (;;) {
        devolens::Error error;
        Transport transport(error);
        transport.set_timeout(error, 10000L);
        if (error) return rejected("Transport setup", error);

        // A locally managed seat needs no hosted access token.
        auto license = devolens::Key::ActivateFloating(
            error, transport, "", options, product, key, machine, leaseSeconds);
        if (error || !license) return rejected("Floating seat request", error);

        std::cout << "Seat verified. Renewing in 60 seconds. Press Ctrl+C to stop."
                  << std::endl;
        std::this_thread::sleep_for(std::chrono::seconds(60));
    }
}
catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 2;
}
