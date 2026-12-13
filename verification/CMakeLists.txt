cmake_minimum_required(VERSION 3.20)
project(vm_audit LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(vm-audit
    src/main.cpp
    src/checks_cpuid.cpp
    src/checks_timing.cpp
    src/checks_firmware.cpp
    src/checks_hardware.cpp
    src/checks_os_artifacts.cpp
    src/common.hpp
    src/checks.hpp
)

set_target_properties(vm-audit PROPERTIES
    OUTPUT_NAME "vm-audit"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}"
)

if(MSVC)
    # The guest may not have the Visual C++ redistributable installed.
    set_property(TARGET vm-audit PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_options(vm-audit PRIVATE
        /W4
        /WX
        /EHsc
        /utf-8
        /permissive-
    )
    target_compile_definitions(vm-audit PRIVATE
        UNICODE
        _UNICODE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
    )
endif()

target_link_libraries(vm-audit PRIVATE
    setupapi
    iphlpapi
    dxgi
    advapi32
    user32
    kernel32
)
