cmake_minimum_required(VERSION 3.20)
project(anti_debug_audit LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(anti-debug-audit
    src/main.cpp
    src/checks_debugger.cpp
    src/common.hpp
    src/checks.hpp
)

set_target_properties(anti-debug-audit PROPERTIES
    OUTPUT_NAME "anti-debug-audit"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}"
)

if(MSVC)
    # Static CRT (/MT) so the binary runs standalone inside clean lab VMs without VC++ redistributables.
    set_property(TARGET anti-debug-audit PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_options(anti-debug-audit PRIVATE
        /W4
        /WX
        /EHsc
        /utf-8
        /permissive-
    )
    target_compile_definitions(anti-debug-audit PRIVATE
        UNICODE
        _UNICODE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
    )
endif()

target_link_libraries(anti-debug-audit PRIVATE
    kernel32
    user32
    advapi32
)
