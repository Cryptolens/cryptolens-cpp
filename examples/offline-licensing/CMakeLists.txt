cmake_minimum_required(VERSION 3.15)
project(offline_license LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT TARGET cryptolens)
    # The SDK still declares CMake 3.5 as its minimum.
    set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
    add_subdirectory("../.." sdk EXCLUDE_FROM_ALL)
endif()

add_executable(offline_license main.cpp)
target_link_libraries(offline_license PRIVATE cryptolens)
enable_testing()
add_test(NAME offline_license_help COMMAND offline_license --help)
