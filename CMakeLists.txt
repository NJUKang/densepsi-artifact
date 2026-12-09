cmake_minimum_required(VERSION 3.13)
project(PSIArtifact LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PSI_ENABLE_NATIVE_OPTIMIZATIONS
       "Enable host-specific compiler optimizations" OFF)

# This artifact is deliberately self-contained. Disable package discovery for
# vendored libraries and all download-capable SEAL options. A missing vendored
# source tree is an error rather than a reason to access the network.
set(CMAKE_DISABLE_FIND_PACKAGE_Git TRUE CACHE BOOL "" FORCE)
set(CMAKE_DISABLE_FIND_PACKAGE_ENCRYPTO_utils TRUE CACHE BOOL "" FORCE)
set(CMAKE_DISABLE_FIND_PACKAGE_OTExtension TRUE CACHE BOOL "" FORCE)
set(CMAKE_DISABLE_FIND_PACKAGE_RELIC TRUE CACHE BOOL "" FORCE)
set(FETCHCONTENT_FULLY_DISCONNECTED ON CACHE BOOL "" FORCE)
set(FETCHCONTENT_UPDATES_DISCONNECTED ON CACHE BOOL "" FORCE)

set(SEAL_BUILD_DEPS OFF CACHE BOOL "" FORCE)
set(SEAL_USE_MSGSL OFF CACHE BOOL "" FORCE)
# SEAL serialization compression. "none" keeps the build free of extra
# system packages. "zstd" or "zlib" use the system library (libzstd-dev or
# zlib1g-dev), never a download.
set(PSI_SEAL_COMPRESSION "none" CACHE STRING
    "SEAL serialization compression: none, zstd or zlib")
set_property(CACHE PSI_SEAL_COMPRESSION PROPERTY STRINGS none zstd zlib)
if(PSI_SEAL_COMPRESSION STREQUAL "zstd")
    set(SEAL_USE_ZLIB OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_ZSTD ON CACHE BOOL "" FORCE)
elseif(PSI_SEAL_COMPRESSION STREQUAL "zlib")
    set(SEAL_USE_ZLIB ON CACHE BOOL "" FORCE)
    set(SEAL_USE_ZSTD OFF CACHE BOOL "" FORCE)
elseif(PSI_SEAL_COMPRESSION STREQUAL "none")
    set(SEAL_USE_ZLIB OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_ZSTD OFF CACHE BOOL "" FORCE)
else()
    message(FATAL_ERROR "PSI_SEAL_COMPRESSION must be none, zstd or zlib")
endif()
message(STATUS "SEAL serialization compression: ${PSI_SEAL_COMPRESSION}")
set(SEAL_USE_INTEL_HEXL OFF CACHE BOOL "" FORCE)
set(SEAL_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SEAL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SEAL_BUILD_BENCH OFF CACHE BOOL "" FORCE)
set(SEAL_THROW_ON_TRANSPARENT_CIPHERTEXT OFF CACHE BOOL "" FORCE)

set(ABY_BUILD_EXE OFF CACHE BOOL "" FORCE)
set(ENCRYPTO_UTILS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(OTEXTENSION_BUILD_EXE OFF CACHE BOOL "" FORCE)
set(DOCUM OFF CACHE BOOL "" FORCE)
set(TESTS 0 CACHE STRING "" FORCE)
set(BENCH 0 CACHE STRING "" FORCE)

set(REQUIRED_VENDORED_FILES
    extern/SEAL/CMakeLists.txt
    extern/ABY/CMakeLists.txt
    extern/ABY/extern/ENCRYPTO_utils/CMakeLists.txt
    extern/ABY/extern/ENCRYPTO_utils/extern/relic/CMakeLists.txt
    extern/ABY/extern/OTExtension/CMakeLists.txt
    extern/ABY/src/abycore/ot/arithmtmasking.h)

foreach(REQUIRED_FILE IN LISTS REQUIRED_VENDORED_FILES)
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${REQUIRED_FILE}")
        message(FATAL_ERROR
                "Required vendored source is missing: ${REQUIRED_FILE}. "
                "Use a complete artifact copy; no dependency will be downloaded.")
    endif()
endforeach()

find_package(OpenMP REQUIRED)
find_package(OpenSSL REQUIRED)

message(STATUS "Using vendored Microsoft SEAL")
add_subdirectory(extern/SEAL)

message(STATUS "Using vendored ABY and its vendored dependencies")
add_subdirectory(extern/ABY)

function(add_psi_target TARGET_NAME PSI_MODE_VALUE)
    # Optional third argument: the driver source (default src/main.cpp).
    set(SOURCE_FILE src/main.cpp)
    if(ARGC GREATER 2)
        set(SOURCE_FILE "${ARGV2}")
    endif()
    add_executable("${TARGET_NAME}" "${SOURCE_FILE}")
    target_compile_definitions("${TARGET_NAME}" PRIVATE
                               PSI_MODE=${PSI_MODE_VALUE})
    target_include_directories("${TARGET_NAME}" PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/permute_share"
        "${CMAKE_CURRENT_SOURCE_DIR}/extern/SEAL/native/src"
        "${CMAKE_CURRENT_SOURCE_DIR}/extern/ABY/src/abycore")
    target_link_libraries("${TARGET_NAME}" PRIVATE
        ABY::aby
        ENCRYPTO_utils::encrypto_utils
        seal
        OpenSSL::Crypto
        OpenMP::OpenMP_CXX
        Threads::Threads)

    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options("${TARGET_NAME}" PRIVATE -O3)
        if(PSI_ENABLE_NATIVE_OPTIMIZATIONS)
            target_compile_options("${TARGET_NAME}" PRIVATE -march=native)
        endif()
    endif()
endfunction()

find_package(Threads REQUIRED)

add_psi_target(DensePSI 0)
add_psi_target(DensePSI+ 1)
add_psi_target(DensePSI_sparse 2)
# [Rebuttal, Nov 2026] SparsePSI with the PermuteShare output phase
# (oblivious switching network + response flooding), added during the rebuttal.
add_psi_target(SparsePSI_PermuteShare 2 src/permute_share/permute_share_main.cpp)

include(CTest)
if(BUILD_TESTING)
    add_executable(CryptoHashTests tests/crypto_hash_test.cpp)
    target_link_libraries(CryptoHashTests PRIVATE
        ENCRYPTO_utils::encrypto_utils OpenSSL::Crypto Threads::Threads)
    add_test(NAME crypto_hash_concurrency COMMAND CryptoHashTests)
    set_tests_properties(crypto_hash_concurrency PROPERTIES TIMEOUT 60)

    add_executable(ChannelFinTests tests/channel_fin_test.cpp)
    target_link_libraries(ChannelFinTests PRIVATE
        ENCRYPTO_utils::encrypto_utils Threads::Threads)
    # Deterministic scheduling hooks only in this test executable. Production
    # libraries are linked unchanged and contain no injection hooks.
    target_link_options(ChannelFinTests PRIVATE
        "-Wl,--wrap=_ZN9RcvThread12add_listenerEhP6CEventS1_"
        "-Wl,--wrap=_ZNK6CEvent5IsSetEv")
    add_test(NAME channel_fin_order COMMAND ChannelFinTests)
    set_tests_properties(channel_fin_order PROPERTIES TIMEOUT 30)

    add_executable(SparseProtocolTests tests/sparse_protocol_test.cpp)
    target_compile_definitions(SparseProtocolTests PRIVATE PSI_MODE=2)
    target_include_directories(SparseProtocolTests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(SparseProtocolTests PRIVATE OpenSSL::Crypto)
    add_test(NAME sparse_protocol_unit COMMAND SparseProtocolTests)

    # [Rebuttal, Nov 2026] Checks for the PermuteShare components added during
    # the rebuttal: Waksman network routing, public flooding bounds, HE noise
    # bounds of the flooded responses, and the two-process OSN (the latter is
    # driven by scripts/check_permute_share.py, not by ctest).
    add_psi_target(PermuteShareWaksmanTests 2 tests/permute_share_waksman_test.cpp)
    add_psi_target(PermuteShareFloodBoundsTests 2 tests/permute_share_flood_bounds_test.cpp)
    add_psi_target(PermuteShareHEBoundTests 2 tests/permute_share_he_bound_test.cpp)
    add_psi_target(PermuteShareOSNTests 2 tests/permute_share_osn_test.cpp)
    add_test(NAME permute_share_waksman COMMAND PermuteShareWaksmanTests)
    add_test(NAME permute_share_flood_bounds COMMAND PermuteShareFloodBoundsTests)
    add_test(NAME permute_share_he_bound COMMAND PermuteShareHEBoundTests)
    set_tests_properties(permute_share_waksman permute_share_flood_bounds
                         permute_share_he_bound PROPERTIES TIMEOUT 180)
endif()
