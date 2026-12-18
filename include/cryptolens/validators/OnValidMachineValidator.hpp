#pragma once

#include "../ActivationData.hpp"
#include "../basic_Error.hpp"

namespace cryptolens_io {

namespace v20190401 {

template<typename Env>
class OnValidMachineValidator_ {
public:
#ifndef CRYPTOLENS_20190701_ALLOW_IMPLICIT_CONSTRUCTORS
  explicit
#endif
  OnValidMachineValidator_(basic_Error & e) {}

  void
  validate(basic_Error & e, Env & env) {
    if (e) { return; }

    auto const& license_key_information = env.get_license_key_information();
    auto const& expected_machine_code = env.get_machine_code();
    bool floating = env.get_floating();

    auto const& machines = license_key_information.get_activated_machines();
    auto const& maxnoofmachines = license_key_information.get_maxnoofmachines();
    bool unlimited = !env.require_machine_match() && maxnoofmachines && *maxnoofmachines == 0;
    if (machines) {
      const bool allow_overdraft = unlimited && env.trust_zero_machine_limit() &&
                                   env.source() == internal::ActivationSource::Hosted;
      for (auto const& machine : *machines) {
        const auto& mid = machine.get_mid();
        const bool matches = internal::matches_machine(mid, expected_machine_code, floating, allow_overdraft);
        if (!env.trust_zero_machine_limit() ||
            internal::requires_lease_check(mid, matches, floating, env.source())) {
          unlimited = false;
        }
        if (matches && machine.is_active()) {
          return;
        }
      }
    }

    if (!unlimited) {
      e.set(api::main(), errors::Subsystem::Main, errors::Main::UNKNOWN_SERVER_REPLY);
    }
  }
};

} // namespace v20190401

namespace latest {

template<typename Env>
using OnValidMachineValidator_ = ::cryptolens_io::v20190401::OnValidMachineValidator_<Env>;

} // namespace latest

} // namespace cryptolens_io
