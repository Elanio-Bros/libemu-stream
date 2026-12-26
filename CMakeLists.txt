cmake_minimum_required(VERSION 3.21)
project(libemu_stream VERSION 0.6.1 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if (MSVC)
    add_compile_options(/EHsc /utf-8)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX)
endif()

# Third-party static C libraries: cgutman/enet & sleepybishop/nanors
file(GLOB ENET_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/enet/*.c"
)
add_library(emu_enet STATIC ${ENET_SOURCES})
target_include_directories(emu_enet PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/enet/include")
if (WIN32)
    target_link_libraries(emu_enet PUBLIC ws2_32 winmm)
else()
    target_compile_definitions(emu_enet PRIVATE
        HAS_FCNTL=1 HAS_POLL=1 HAS_GETADDRINFO=1 HAS_GETNAMEINFO=1
        HAS_GETHOSTBYNAME_R=1 HAS_GETHOSTBYADDR_R=1 HAS_INET_PTON=1
        HAS_INET_NTOP=1 HAS_MSGHDR_FLAGS=1 HAS_SOCKLEN_T=1
    )
endif()

add_library(emu_nanors STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nanors/rs.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nanors/deps/obl/oblas_lite.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nanors/deps/obl/oblas_common.c"
)
target_include_directories(emu_nanors PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nanors"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nanors/deps/obl"
)

# Dependencies: Windows uses local vcpkg static prefix; Linux uses system pkg-config / CMake packages
if (WIN32)
    set(VCPKG_PREFIX "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg_installed/x64-windows-static")
    list(PREPEND CMAKE_PREFIX_PATH "${VCPKG_PREFIX}")
    list(PREPEND CMAKE_MODULE_PATH "${VCPKG_PREFIX}/share/ffmpeg")

    find_package(OpenSSL REQUIRED)
    find_package(Opus CONFIG REQUIRED)
    find_package(nlohmann_json CONFIG REQUIRED)
    find_package(FFMPEG REQUIRED)
else()
    find_package(OpenSSL REQUIRED)
    find_package(nlohmann_json REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(FFMPEG REQUIRED IMPORTED_TARGET libavcodec libavutil libswscale)
    pkg_check_modules(OPUS REQUIRED IMPORTED_TARGET opus)
endif()

add_library(emu-stream SHARED
    include/emu_stream.h
    src/crypto_util.h
    src/crypto_util.cpp
    src/mdns_advertiser.h
    src/mdns_advertiser.cpp
    src/nvhttp_server.h
    src/nvhttp_server.cpp
    src/rtsp_server.h
    src/rtsp_server.cpp
    src/video_encoder.h
    src/video_encoder.cpp
    src/audio_encoder.h
    src/audio_encoder.cpp
    src/stream_session.h
    src/stream_session.cpp
    src/emu_stream_host.cpp
)

target_include_directories(emu-stream
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mdns"
        ${FFMPEG_INCLUDE_DIRS}
)

set_target_properties(emu-stream PROPERTIES
    PREFIX "lib"
    OUTPUT_NAME "emu-stream"
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
)

if (MSVC)
    set_property(TARGET emu-stream PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set_property(TARGET emu_enet PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set_property(TARGET emu_nanors PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

if (WIN32)
    target_link_directories(emu-stream PRIVATE ${FFMPEG_LIBRARY_DIRS})
    target_link_libraries(emu-stream PRIVATE
        emu_enet
        emu_nanors
        OpenSSL::SSL
        OpenSSL::Crypto
        Opus::opus
        nlohmann_json::nlohmann_json
        ${FFMPEG_LIBRARIES}
        ws2_32 winmm iphlpapi crypt32 bcrypt secur32 strmiids mfplat mfuuid
    )
else()
    target_link_libraries(emu-stream PRIVATE
        emu_enet
        emu_nanors
        OpenSSL::SSL
        OpenSSL::Crypto
        PkgConfig::OPUS
        nlohmann_json::nlohmann_json
        PkgConfig::FFMPEG
        pthread
    )
endif()

include(CTest)
if (BUILD_TESTING)
    add_executable(test_abi tests/test_abi.c)
    target_include_directories(test_abi PRIVATE include)
    if (UNIX AND NOT APPLE)
        target_link_libraries(test_abi PRIVATE dl)
    endif()
    add_test(NAME abi_contract_test
        COMMAND test_abi $<TARGET_FILE:emu-stream> "${CMAKE_CURRENT_BINARY_DIR}/abi_test_out"
    )
endif()
