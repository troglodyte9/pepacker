cmake_minimum_required(VERSION 3.15)
project(packer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_program(NASM_EXECUTABLE nasm REQUIRED)

set(GEN_DIR "${CMAKE_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${GEN_DIR}")

# Assemble one stub source and turn the raw bytes into a header we can #include.
function(add_stub name varname)
    set(asm_in  "${CMAKE_SOURCE_DIR}/stub/${name}.asm")
    set(bin_out "${GEN_DIR}/${name}.bin")
    set(inc_out "${GEN_DIR}/${name}.inc")
    add_custom_command(
        OUTPUT "${inc_out}"
        COMMAND "${NASM_EXECUTABLE}" -f bin -o "${bin_out}" "${asm_in}"
        COMMAND "${CMAKE_COMMAND}"
                -DINPUT=${bin_out}
                -DOUTPUT=${inc_out}
                -DVARNAME=${varname}
                -P "${CMAKE_SOURCE_DIR}/cmake/bin2h.cmake"
        DEPENDS "${asm_in}" "${CMAKE_SOURCE_DIR}/cmake/bin2h.cmake"
        VERBATIM
    )
endfunction()

add_stub(stub_x86 k_stub_x86)
add_stub(stub_x64 k_stub_x64)

add_executable(packer
    src/main.cpp
    src/pe.cpp
    src/protect.cpp
    "${GEN_DIR}/stub_x86.inc"
    "${GEN_DIR}/stub_x64.inc"
)

target_include_directories(packer PRIVATE src "${GEN_DIR}")

if(MSVC)
    target_compile_options(packer PRIVATE /W4 /permissive-)
else()
    target_compile_options(packer PRIVATE -Wall -Wextra -Wpedantic)
endif()
