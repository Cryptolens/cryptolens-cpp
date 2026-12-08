#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include "basic_Error.hpp"
#include "imports/std/optional"

namespace cryptolens_io {
namespace latest {

#ifdef CRYPTOLENS_ENABLE_ML_KEM
struct OfflineUsageEntry {
  std::int64_t data_object_id;
  std::int32_t increment;
};

struct OfflineUsageUpload {
  std::int32_t product_id;
  std::string license_key;
  std::string data;
};

// Retain the prepared upload to retry a batch.
optional<OfflineUsageUpload> create_ml_kem_usage_upload(
    std::string const& public_key_pem, std::int32_t product_id, std::string const& license_key,
    std::string const& batch_id, std::vector<OfflineUsageEntry> const& entries);

// The request handler must validate TLS and keep requests on the supplied host.
template<typename RequestHandler>
optional<std::string> submit_ml_kem_usage_upload(basic_Error& error, RequestHandler& request_handler,
    std::string const& token, OfflineUsageUpload const& upload)
{
  if (error) { return nullopt; }
  auto request = request_handler.post_request(error, "api.cryptolens.io", "/api/data/UploadValuesToKey");
  auto product = std::to_string(upload.product_id);
  request.add_argument(error, "token", token.c_str())
         .add_argument(error, "ProductId", product.c_str())
         .add_argument(error, "Key", upload.license_key.c_str())
         .add_argument(error, "DataFormat", "MLKem768Aes256GcmV1")
         .add_argument(error, "Data", upload.data.c_str());
  auto response = request.make(error);
  if (error) { return nullopt; }
  return response;
}
#endif

} // namespace latest
} // namespace cryptolens_io
