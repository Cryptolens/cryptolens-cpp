#pragma once

#include <cstdint>
#include <ctime>
#include <string>
#include <utility>

#include "imports/std/optional"

namespace cryptolens_io {

namespace v20190401 {

namespace internal {

inline bool is_floating_machine(std::string const& mid)
{
  return mid.find("floating:") == 0 || mid.find("floating-overdraft:") == 0;
}

enum class ActivationSource { Hosted, CustomServer, Offline };

// A hosted activation can still list this computer's overdraft seat after
// the limit is removed. Both kinds of seat need a valid signed expiry.
inline bool matches_machine(std::string const& mid, std::string const& machine_code,
                            bool floating, bool allow_overdraft)
{
  if (!floating) { return mid == machine_code; }
  if (mid.find("floating:") != 0 &&
      !(allow_overdraft && mid.find("floating-overdraft:") == 0)) { return false; }
  // Keep the entire device ID, including any colons in it.
  return mid.compare(mid.find(':') + 1, std::string::npos, machine_code) == 0;
}

// A saved file or a local server must still prove a seat even when only
// other computers' leases are listed.
inline bool requires_lease_check(std::string const& mid, bool matches,
                                 bool floating, ActivationSource source)
{
  return is_floating_machine(mid) && (matches || (floating && source != ActivationSource::Hosted));
}

} // namespace internal

// An immutable class representing an activated machine
// for a given serial key
class ActivationData {
private:
  std::string mid_;
  std::string ip_;
  std::uint64_t time_;
  optional<std::string> friendly_name_;
  std::uint64_t floating_expires_;
  bool has_mid_;
public:
  ActivationData
    ( std::string mid
    , std::string ip
    , std::uint64_t time
    )
  : ActivationData(std::move(mid), std::move(ip), time, nullopt, 0)
  { }

  ActivationData
    ( std::string mid
    , std::string ip
    , std::uint64_t time
    , std::string friendly_name
    )
  : ActivationData(std::move(mid), std::move(ip), time, std::move(friendly_name), 0)
  { }

  ActivationData
    ( std::string mid
    , std::string ip
    , std::uint64_t time
    , optional<std::string> friendly_name
    , std::uint64_t floating_expires
    , bool has_mid = true
    )
  : mid_(std::move(mid))
  , ip_(std::move(ip))
  , time_(time)
  , friendly_name_(std::move(friendly_name))
  , floating_expires_(floating_expires)
  , has_mid_(has_mid)
  { }

  // Returns the machine id
  std::string const& get_mid() const { return mid_; }

  // Returns the IP when the machine was activated the first time
  std::string const& get_ip() const { return ip_; }

  // Returns the time the machine was activated the first time
  std::uint64_t get_time() const { return time_; }

  // A floating seat is valid only until the signed Unix timestamp, even
  // when the application opts out of checking the license's own expiry.
  std::uint64_t get_floating_expires() const { return floating_expires_; }

  bool is_active() const {
    // A missing ID must never match a deliberately empty legacy machine code.
    if (!has_mid_) { return false; }
    if (!internal::is_floating_machine(mid_)) { return true; }
    auto now = std::time(nullptr);
    return now != std::time_t(-1) && floating_expires_ > static_cast<std::uint64_t>(now);
  }

  // Returns an optional with the friendly name for the machine. If the machine does not have a friendly name, the optional is empty and otherwise contains a string with the friendly name
  optional<std::string> const& get_friendly_name() const { return friendly_name_; }
};

} // namespace v20190401

namespace v20180502 {

using ::cryptolens_io::v20190401::ActivationData;

} // namespace v20180502

namespace latest {

using ::cryptolens_io::v20190401::ActivationData;

} // namespace latest

} // namespace cryptolens_io
