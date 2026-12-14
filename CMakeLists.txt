cmake_minimum_required(VERSION 3.16)

project(FinShield LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_executable(finshield_core core.cpp)

target_link_libraries(
    finshield_core PRIVATE OpenSSL::Crypto
)

include(CTest)

if(BUILD_TESTING)

    add_executable(finshield_tests test_core.cpp)

    target_link_libraries(
        finshield_tests PRIVATE OpenSSL::Crypto
    )

    add_test(
        NAME FinShieldTests
        COMMAND finshield_tests
    )

endif()

if(MSVC)

    target_compile_options(
        finshield_core PRIVATE /W4 /utf-8
    )

    if(BUILD_TESTING)
        target_compile_options(
            finshield_tests PRIVATE /W4 /utf-8
        )
    endif()

else()

    target_compile_options(
        finshield_core PRIVATE -Wall -Wextra -Wpedantic
    )

    if(BUILD_TESTING)
        target_compile_options(
            finshield_tests PRIVATE -Wall -Wextra -Wpedantic
        )
    endif()

endif()
