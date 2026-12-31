cmake_minimum_required(VERSION 3.20)
project(warden VERSION 1.1.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(WARDEN_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

find_package(PkgConfig REQUIRED)
find_package(ZLIB REQUIRED)
find_package(BZip2 REQUIRED)
find_package(CURL REQUIRED)

pkg_check_modules(PCRE2 REQUIRED IMPORTED_TARGET libpcre2-8)
pkg_check_modules(LIBLZMA IMPORTED_TARGET liblzma)

# Generate embedded fallback copy of config/rules.toml
set(EMBEDDED_RULES_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/embedded_rules.hpp")
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
add_custom_command(
    OUTPUT "${EMBEDDED_RULES_HEADER}"
    COMMAND ${CMAKE_COMMAND}
        -DINPUT_FILE="${CMAKE_CURRENT_SOURCE_DIR}/config/rules.toml"
        -DOUTPUT_FILE="${EMBEDDED_RULES_HEADER}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_rules.cmake"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/config/rules.toml"
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_rules.cmake"
    COMMENT "Embedding config/rules.toml into generated header"
)

add_library(warden_lib STATIC
    "${EMBEDDED_RULES_HEADER}"
    src/util/json.cpp
    src/util/toml.cpp
    src/util/regex.cpp
    src/util/bencode.cpp
    src/archive/zip.cpp
    src/archive/tar.cpp
    src/core/models.cpp
    src/core/rules.cpp
    src/core/common.cpp
    src/core/config.cpp
    src/core/reputation.cpp
    src/core/engine.cpp
    src/core/sanitize.cpp
    src/core/cli.cpp
    src/analyzers/pdf.cpp
    src/analyzers/epub_zip.cpp
    src/analyzers/tarball.cpp
    src/analyzers/media.cpp
    src/analyzers/torrent.cpp
)

target_include_directories(warden_lib PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_BINARY_DIR}/generated"
)

target_compile_definitions(warden_lib PUBLIC
    WARDEN_VERSION="${PROJECT_VERSION}"
)

target_compile_options(warden_lib PRIVATE
    -Wall -Wextra -Wpedantic -Wno-unused-parameter
    -fstack-protector-strong
)

if(CMAKE_BUILD_TYPE STREQUAL "Release" OR CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    target_compile_definitions(warden_lib PRIVATE _FORTIFY_SOURCE=2)
endif()

if(WARDEN_ENABLE_SANITIZERS)
    target_compile_options(warden_lib PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(warden_lib PUBLIC -fsanitize=address,undefined)
endif()

target_link_libraries(warden_lib PUBLIC
    ZLIB::ZLIB
    BZip2::BZip2
    CURL::libcurl
    PkgConfig::PCRE2
)

if(LIBLZMA_FOUND)
    target_compile_definitions(warden_lib PUBLIC WARDEN_HAS_LZMA=1)
    target_link_libraries(warden_lib PUBLIC PkgConfig::LIBLZMA)
endif()

if(APPLE)
    find_library(COREFOUNDATION_FRAMEWORK CoreFoundation REQUIRED)
    target_link_libraries(warden_lib PUBLIC ${COREFOUNDATION_FRAMEWORK})
endif()

add_executable(warden src/main.cpp)
target_link_libraries(warden PRIVATE warden_lib)
target_compile_options(warden PRIVATE -Wall -Wextra -Wpedantic)

enable_testing()
add_executable(warden_tests tests/test_warden.cpp)
target_link_libraries(warden_tests PRIVATE warden_lib)
target_compile_options(warden_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME warden_tests COMMAND warden_tests)
