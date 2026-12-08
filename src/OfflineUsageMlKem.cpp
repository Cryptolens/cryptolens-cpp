#include "OfflineUsageMlKem.hpp"
#include "offline_usage_mlkem.h"
#include <cstdlib>
#include <memory>

namespace cryptolens_io {
namespace latest {

optional<OfflineUsageUpload> create_ml_kem_usage_upload(
    std::string const& public_key_pem, std::int32_t product_id, std::string const& license_key,
    std::string const& batch_id, std::vector<OfflineUsageEntry> const& entries)
{
  if (entries.empty() || entries.size() > 1000 || license_key.find('\0') != std::string::npos
      || batch_id.size() != 36) {
    return nullopt;
  }
  std::vector<cryptolens_offline_usage_entry_t> native;
  native.reserve(entries.size());
  for (auto const& entry : entries) {
    native.push_back({entry.data_object_id, entry.increment});
  }
  std::unique_ptr<char, decltype(&std::free)> data(
      cryptolens_create_ml_kem_usage_upload(
          public_key_pem.c_str(), product_id, license_key.c_str(), batch_id.c_str(),
          native.data(), native.size()), &std::free);
  if (!data) { return nullopt; }
  return OfflineUsageUpload{product_id, license_key, data.get()};
}

} // namespace latest
} // namespace cryptolens_io
