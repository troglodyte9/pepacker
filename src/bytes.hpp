#pragma once

#include <cstdint>
#include <cstring>

namespace packer {

    template <class T>
    inline T read_at( const std::uint8_t * p )
    {
        T v;
        std::memcpy( &v, p, sizeof( T ) );
        return v;
    }

    template <class T>
    inline void write_at( std::uint8_t * p, T v )
    {
        std::memcpy( p, &v, sizeof( T ) );
    }

    inline std::uint32_t align_up( std::uint32_t x, std::uint32_t a )
    {
        return ( x + a - 1u ) & ~( a - 1u );
    }

}  // namespace packer
