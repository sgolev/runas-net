cmake_minimum_required(VERSION 3.15)
project(runas-net C)

# Hybrid CRT: vcruntime is linked statically, UCRT (part of Windows 10+)
# dynamically, so the binary is small and needs no redistributable.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS src/*.c src/*.h)
add_executable(runas-net ${SOURCES})
set_target_properties(runas-net PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
target_compile_definitions(runas-net PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
target_compile_options(runas-net PRIVATE /W4 /utf-8)
target_link_libraries(runas-net PRIVATE wldap32 netapi32)
target_link_options(runas-net PRIVATE
    $<$<NOT:$<CONFIG:Debug>>:/NODEFAULTLIB:libucrt.lib /DEFAULTLIB:ucrt.lib>)
