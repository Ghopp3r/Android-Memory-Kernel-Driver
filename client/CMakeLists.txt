# SPDX-License-Identifier: GPL-2.0
# my-driver-client — userspace driver for my-driver.ko. Android arm64 only.
# Build: cmake -S client -B build -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-30 && cmake --build build -j
cmake_minimum_required(VERSION 3.16)

project(my-driver-client LANGUAGES CXX DESCRIPTION "Userspace driver for my-driver.ko (Android arm64)")

if (NOT ANDROID)
	message(FATAL_ERROR "my-driver-client is Android-only. Configure with the Android NDK toolchain: -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-30")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if (NOT CMAKE_BUILD_TYPE)
	set(CMAKE_BUILD_TYPE Release)
endif()

message(STATUS "Building for Android (ABI=${ANDROID_ABI}, platform=${ANDROID_PLATFORM})")

add_executable(my-driver-client src/Driver.cpp src/Main.cpp)

target_include_directories(my-driver-client PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/../driver/include)

target_compile_options(my-driver-client PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter -fno-exceptions -fno-rtti)

# Aggressive strip for /data/local/tmp — every kilobyte matters.
if (CMAKE_BUILD_TYPE STREQUAL "Release")
	target_compile_options(my-driver-client PRIVATE -Os -ffunction-sections -fdata-sections)
	target_link_options(my-driver-client PRIVATE -Wl,--gc-sections -s)
endif()

install(TARGETS my-driver-client RUNTIME DESTINATION bin)

# --- memory_scanner: kernel-level memory search tool ---------------------
add_executable(memory_scanner src/memory_scanner.cpp src/Driver.cpp)

target_include_directories(memory_scanner PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/../driver/include)
target_compile_options(memory_scanner PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter -fno-exceptions -fno-rtti)
if (CMAKE_BUILD_TYPE STREQUAL "Release")
	target_compile_options(memory_scanner PRIVATE -Os -ffunction-sections -fdata-sections)
	target_link_options(memory_scanner PRIVATE -Wl,--gc-sections -s)
endif()

# --- test_all: autonomous feature-verification binary --------------------
# Exercises every feature the plan added and prints PASS/FAIL summaries to
# stdout so CI + adb + human eyes can all consume it. Exit code is non-zero
# on any FAIL.
add_executable(my-driver-test tests/test_all.cpp src/Driver.cpp)

target_include_directories(my-driver-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/../driver/include)
target_compile_options(my-driver-test PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter)
if (CMAKE_BUILD_TYPE STREQUAL "Release")
	target_compile_options(my-driver-test PRIVATE -Os -ffunction-sections -fdata-sections)
	target_link_options(my-driver-test PRIVATE -Wl,--gc-sections -s)
endif()

install(TARGETS my-driver-test RUNTIME DESTINATION bin)

# --- hook_demo: end-to-end userspace integration example -----------------
# Exercises the whole Driver surface: handshake, memory, hwbp, pteHook,
# hidePid/hideName, touch, gyro. Read-only where needed; restores what it writes.
add_executable(hook_demo examples/hook_demo.cpp src/Driver.cpp)

target_include_directories(hook_demo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/../driver/include)
target_compile_options(hook_demo PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter -fno-exceptions -fno-rtti)
if (CMAKE_BUILD_TYPE STREQUAL "Release")
	target_compile_options(hook_demo PRIVATE -Os -ffunction-sections -fdata-sections)
	target_link_options(hook_demo PRIVATE -Wl,--gc-sections -s)
endif()

install(TARGETS hook_demo RUNTIME DESTINATION bin)
