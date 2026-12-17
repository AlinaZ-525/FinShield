# Минимальная версия CMake
cmake_minimum_required(VERSION 3.16)

# Название проекта и язык программирования
project(FinShield VERSION 1.1 LANGUAGES CXX)

# СТАНДАРТ ЯЗЫКА

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ПОДКЛЮЧЕНИЕ OPENSSL

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# СБОРКА ОСНОВНОГО ЯДРА

add_executable(finshield_core core.cpp)

target_link_libraries(finshield_core PRIVATE OpenSSL::Crypto)

# Включение предупреждений компилятора
target_compile_options(finshield_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

# АВТОМАТИЧЕСКОЕ ТЕСТИРОВАНИЕ

include(CTest)

if(BUILD_TESTING)

    # Создание исполняемого файла тестов
    add_executable(finshield_tests test_core.cpp)

    # Подключение криптографической библиотеки
    target_link_libraries(finshield_tests PRIVATE OpenSSL::Crypto)

    target_compile_options(finshield_tests PRIVATE
        -Wall
        -Wextra
        -Wpedantic
    )

    # Регистрация автоматических тестов
    add_test(
        NAME FinShieldTests
        COMMAND finshield_tests
    )

endif()
