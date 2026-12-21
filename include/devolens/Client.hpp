#pragma once

#include "Key.hpp"

#ifdef CRYPTOLENS_HAS_DEFAULT_TRANSPORT
#include <cryptolens/core.hpp>
#include <cryptolens/MachineCodeComputer_static.hpp>
#ifdef _WIN32
#include <cryptolens/Configuration_Windows.hpp>
#else
#include <cryptolens/Configuration_Unix.hpp>
#endif

namespace cryptolens_io {
namespace latest {

// Use the platform HTTP client and let the application supply its machine code.
#ifdef _WIN32
using Client = basic_Cryptolens<Configuration_Windows<MachineCodeComputer_static>>;
#else
using Client = basic_Cryptolens<Configuration_Unix<MachineCodeComputer_static>>;
#endif

} // namespace latest
} // namespace cryptolens_io
#endif
