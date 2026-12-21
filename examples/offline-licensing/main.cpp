#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

#include <devolens/Key.hpp>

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
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "--help" || argc != 3 || (mode != "activate" && mode != "verify")) {
        std::cerr << "Usage: offline_license activate|verify FILE\n";
        return mode == "--help" ? 0 : 2;
    }

    const int product = product_id();
    const auto key = setting("DEVOLENS_LICENSE_KEY");
    const auto machine = setting("DEVOLENS_MACHINE_ID");
    devolens::LicenseOptions options;
    options.public_key = setting("DEVOLENS_PUBLISHER_KEY");
    options.require_machine_match = true;
    devolens::Error error;

    if (mode == "activate") {
        const auto token = setting("DEVOLENS_ACTIVATE_TOKEN");
        auto license = devolens::Key::Activate(error, token, options, product, key, machine);
        if (error || !license) return rejected("Online activation", error);

        const auto signedLicense = license->to_string();
        std::ofstream file(argv[2], std::ios::binary);
        file << signedLicense;
        file.close();
        if (!file) throw std::runtime_error("Could not save activation file");
        std::cout << "Activation saved. Run verify on this device.\n";
        return 0;
    }

    // This path uses no access token and never contacts the server.
    std::ifstream file(argv[2], std::ios::binary | std::ios::ate);
    if (!file) throw std::runtime_error("Could not open activation file");
    const std::streamoff size = file.tellg();
    if (size <= 0 || size > 8 * 1024 * 1024) {
        throw std::runtime_error("Unexpected activation file size");
    }
    std::string saved(static_cast<std::size_t>(size), '\0');
    file.seekg(0);
    if (!file.read(&saved[0], static_cast<std::streamsize>(size))) {
        throw std::runtime_error("Could not read activation file");
    }

    auto license = devolens::load_configured_license(error, options, saved, product, key, machine);
    if (error || !license) return rejected("Offline verification", error);

    std::cout << "License verified offline. Feature 1 is "
              << (license->get_f1() ? "enabled" : "disabled") << ".\n";
    return 0;
}
catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 2;
}
