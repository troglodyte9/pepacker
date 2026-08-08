# Turn a binary blob into a C++ header with a std::array<uint8_t, N>.
# Inputs (all via -D on the cmake command line):
#   INPUT   - source binary file
#   OUTPUT  - destination header file
#   VARNAME - identifier of the emitted std::array

file(READ "${INPUT}" hex HEX)
string(LENGTH "${hex}" hex_len)
math(EXPR byte_count "${hex_len} / 2")

string(REGEX MATCHALL ".." bytes "${hex}")

set(body "")
set(col 0)
foreach(b ${bytes})
    if(col EQUAL 0)
        set(body "${body}    ")
    endif()
    set(body "${body}0x${b},")
    math(EXPR col "${col} + 1")
    if(col EQUAL 16)
        set(body "${body}\n")
        set(col 0)
    else()
        set(body "${body} ")
    endif()
endforeach()

file(WRITE "${OUTPUT}"
"// Auto-generated from ${INPUT}. Do not edit.
#pragma once

#include <array>
#include <cstdint>

inline constexpr std::array<std::uint8_t, ${byte_count}> ${VARNAME} = {
${body}
};
")
