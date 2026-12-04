#pragma once

#include <string>
#include "imports/std/optional"

namespace cryptolens_io {
namespace latest {

#ifdef CRYPTOLENS_ENABLE_ML_DSA
// Returns verified license claims as JSON. Apply machine, expiry and lease policy before use.
optional<std::string> verify_local_ml_dsa_license(
    std::string const& response_json,
    std::string const& trusted_public_key_pem,
    int product_id,
    std::string const& license_key);
#endif

} // namespace latest
} // namespace cryptolens_io
