cmake_minimum_required(VERSION 3.16)
project(recap_aodv LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Builds ./build/recap_test alongside ./build/recap_node (Rwda's test harness)
add_subdirectory(tests/scenarios)

find_package(OpenSSL REQUIRED)

set(RECAP_CORE_SOURCES
    src/logger.cpp
    src/udp_transport.cpp
    src/message_codec.cpp
    src/node.cpp
    src/aodv_rreq.cpp
    src/aodv_rrep.cpp
)

# Automatically pick up remaining teammate modules once merged into src/
set(RECAP_OPTIONAL_SOURCES
    src/crypto.cpp
    src/epoch.cpp
    src/storage.cpp
    src/route_table.cpp
    src/data_forward.cpp
    src/neighbor.cpp
    src/recovery.cpp
    src/gbrc.cpp
    src/rerr.cpp
)

foreach(opt_src IN LISTS RECAP_OPTIONAL_SOURCES)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${opt_src}")
        list(APPEND RECAP_CORE_SOURCES "${opt_src}")
    endif()
endforeach()

add_library(recap_core STATIC ${RECAP_CORE_SOURCES})
target_include_directories(recap_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(recap_core PUBLIC cxx_std_17)
target_compile_options(recap_core PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(recap_core PUBLIC OpenSSL::Crypto)

add_executable(recap_node src/main.cpp)
target_compile_features(recap_node PRIVATE cxx_std_17)
target_compile_options(recap_node PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(recap_node PRIVATE recap_core OpenSSL::Crypto)
set_target_properties(recap_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_crypto.cpp")
    add_executable(test_crypto tests/test_crypto.cpp)
    target_compile_features(test_crypto PRIVATE cxx_std_17)
    target_compile_options(test_crypto PRIVATE -Wall -Wextra -Wpedantic)
    target_link_libraries(test_crypto PRIVATE recap_core OpenSSL::Crypto)
    set_target_properties(test_crypto PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    )
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_aodv.cpp")
    add_executable(test_aodv tests/test_aodv.cpp)
    target_compile_features(test_aodv PRIVATE cxx_std_17)
    target_compile_options(test_aodv PRIVATE -Wall -Wextra -Wpedantic)
    target_link_libraries(test_aodv PRIVATE recap_core OpenSSL::Crypto)
    set_target_properties(test_aodv PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    )
endif()
