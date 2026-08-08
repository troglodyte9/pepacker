#pragma once

#include <cstdint>
#include <string>

namespace packer {

    struct Options
    {
        std::string   input;
        std::string   output;
        std::uint32_t seed = 0;
        bool          encrypt_data = false;
        bool          encrypt_rdata = false;
        bool          anti_disasm = false;
    };

    void pack( const Options & opts );

}  // namespace packer
