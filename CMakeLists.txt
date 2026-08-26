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
set(SEAL_USE_ZLIB OFF CACHE BOOL "" FORCE)
set(SEAL_USE_ZSTD OFF CACHE BOOL "" FORCE)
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
    add_executable("${TARGET_NAME}" src/main.cpp)
    target_compile_definitions("${TARGET_NAME}" PRIVATE
                               PSI_MODE=${PSI_MODE_VALUE})
    target_include_directories("${TARGET_NAME}" PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${CMAKE_CURRENT_SOURCE_DIR}/extern/SEAL/native/src"
        "${CMAKE_CURRENT_SOURCE_DIR}/extern/ABY/src/abycore")
    target_link_libraries("${TARGET_NAME}" PRIVATE
        ABY::aby
        ENCRYPTO_utils::encrypto_utils
        seal
        OpenSSL::Crypto
        OpenMP::OpenMP_CXX)

    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options("${TARGET_NAME}" PRIVATE -O3)
        if(PSI_ENABLE_NATIVE_OPTIMIZATIONS)
            target_compile_options("${TARGET_NAME}" PRIVATE -march=native)
        endif()
    endif()
endfunction()

add_psi_target(DensePSI 0)
add_psi_target(DensePSI+ 1)
add_psi_target(DensePSI_sparse 2)

include(CTest)
if(BUILD_TESTING)
    add_executable(SparseProtocolTests tests/sparse_protocol_test.cpp)
    target_compile_definitions(SparseProtocolTests PRIVATE PSI_MODE=2)
    target_include_directories(SparseProtocolTests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(SparseProtocolTests PRIVATE OpenSSL::Crypto)
    add_test(NAME sparse_protocol_unit COMMAND SparseProtocolTests)
endif()
