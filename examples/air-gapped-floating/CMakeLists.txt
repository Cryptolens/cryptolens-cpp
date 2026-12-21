cmake_minimum_required(VERSION 3.15)
project(floating_license LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT TARGET cryptolens)
    # The SDK still declares CMake 3.5 as its minimum.
    set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
    add_subdirectory("../.." sdk EXCLUDE_FROM_ALL)
endif()

add_executable(floating_license main.cpp)
target_link_libraries(floating_license PRIVATE cryptolens)
enable_testing()
add_test(NAME floating_license_help COMMAND floating_license --help)
