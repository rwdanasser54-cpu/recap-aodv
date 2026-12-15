cmake_minimum_required(VERSION 3.16)
project(recap_crypto LANGUAGES CXX)

# Mennah's crypto module (contract sections 5 and 9), built on its own so the
# module can be compiled, reviewed and tested without the rest of the node.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)

add_executable(test_crypto
    src/crypto.cpp
    src/message_codec.cpp
    tests/test_crypto.cpp
)
target_include_directories(test_crypto PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(test_crypto PRIVATE cxx_std_17)
target_compile_options(test_crypto PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_crypto PRIVATE OpenSSL::Crypto)
set_target_properties(test_crypto PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)
