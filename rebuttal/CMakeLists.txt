find_package(Threads REQUIRED)

function(add_rebuttal_target TARGET_NAME PSI_MODE_VALUE SOURCE_FILE)
    add_executable("${TARGET_NAME}" "${SOURCE_FILE}")
    target_compile_definitions("${TARGET_NAME}" PRIVATE PSI_MODE=${PSI_MODE_VALUE})
    target_include_directories("${TARGET_NAME}" PRIVATE
        "${PROJECT_SOURCE_DIR}/extern/SEAL/native/src"
        "${PROJECT_SOURCE_DIR}/extern/ABY/src/abycore")
    target_link_libraries("${TARGET_NAME}" PRIVATE
        ABY::aby ENCRYPTO_utils::encrypto_utils seal
        OpenSSL::Crypto OpenMP::OpenMP_CXX Threads::Threads)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options("${TARGET_NAME}" PRIVATE -O3)
        if(PSI_ENABLE_NATIVE_OPTIMIZATIONS)
            target_compile_options("${TARGET_NAME}" PRIVATE -march=native)
        endif()
    endif()
endfunction()

add_rebuttal_target(RebuttalDensePSI 0 dense/main.cpp)
add_rebuttal_target(RebuttalDensePSI+ 1 dense/main.cpp)
add_rebuttal_target(RebuttalSparsePSI 2 sparse/ps-main.cpp)

if(BUILD_TESTING)
    add_rebuttal_target(RebuttalNetworkTests 2 sparse/test-network.cpp)
    add_rebuttal_target(RebuttalBoundsTests 2 sparse/test-bounds.cpp)
    add_rebuttal_target(RebuttalHEBoundTests 2 sparse/test-he-bound.cpp)
    add_rebuttal_target(RebuttalOSNTests 2 sparse/test-osn.cpp)
    add_test(NAME rebuttal_network COMMAND RebuttalNetworkTests)
    add_test(NAME rebuttal_bounds COMMAND RebuttalBoundsTests)
    add_test(NAME rebuttal_he_bound COMMAND RebuttalHEBoundTests)
    set_tests_properties(rebuttal_network rebuttal_bounds rebuttal_he_bound
                         PROPERTIES TIMEOUT 180)
endif()
