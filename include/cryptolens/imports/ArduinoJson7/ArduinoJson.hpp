#pragma once

// A Base64-encoded signed license can exceed ArduinoJson's 16-bit string limit.
#ifndef ARDUINOJSON_STRING_LENGTH_SIZE
#define ARDUINOJSON_STRING_LENGTH_SIZE 4
#endif

#ifdef CRYPTOLENS_SHORT_INCLUDE_PATHS

#include <ArduinoJson.hpp>

#else

#include "../../../../third_party/ArduinoJson7/ArduinoJson.hpp"

#endif
