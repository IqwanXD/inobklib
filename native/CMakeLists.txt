# libbkcrack.so untuk Android (NDK). Dibangun dari src/ milik bkcrack (core) + native/src (API, brute force, JNI).
cmake_minimum_required(VERSION 3.22)
project(bkcrack_native LANGUAGES CXX)

set(BK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")

set(bkcrack_VERSION "1.8.1")
set(bkcrack_VERSION_DATE "2025-10-25")
configure_file("${BK_ROOT}/include/bkcrack/version.hpp.in"
               "${CMAKE_CURRENT_BINARY_DIR}/gen/bkcrack/version.hpp" @ONLY)

file(GLOB BK_CORE_SOURCES "${BK_ROOT}/src/bkcrack/*.cpp")

add_library(bkcrack SHARED
    src/api.cpp
    src/brute.cpp
    src/jni.cpp
    ${BK_CORE_SOURCES})

target_include_directories(bkcrack
    PUBLIC  include
    PRIVATE src
            "${BK_ROOT}/include"
            "${CMAKE_CURRENT_BINARY_DIR}/gen")

target_compile_features(bkcrack PRIVATE cxx_std_20)
target_compile_options(bkcrack PRIVATE -fexceptions -frtti)

find_package(Threads REQUIRED)
# zlib dipakai untuk verifikasi hasil brute force pada entry deflate (NDK menyediakan libz)
target_link_libraries(bkcrack PRIVATE Threads::Threads z)
