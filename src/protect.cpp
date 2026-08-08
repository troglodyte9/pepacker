#include "protect.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <random>
#include <stdexcept>
#include <vector>

#include "bytes.hpp"
#include "pe.hpp"

#include "stub_x64.inc"
#include "stub_x86.inc"

namespace packer {

    constexpr std::uint64_t MAGIC_STUB_RVA = 0xA1A2A3A4A5A6A7A8ull;

    constexpr std::uint32_t STUB_CHARS  = PeFile::SCN_CODE | PeFile::SCN_EXECUTE | PeFile::SCN_READ;
    constexpr std::size_t   MAX_REGIONS = 64;

    constexpr std::uint8_t ANTI_DISASM_PREAMBLE[] = {
        0xEB, 0x02, 0xE8, 0xFF,
        0xEB, 0x02, 0x0F, 0xFF,
    };

    struct Region
    {
        std::uint32_t rva, size;
    };

    namespace detail {

        void xor_stream( std::uint8_t * data, std::size_t n, std::uint32_t seed )
        {
            for ( std::size_t i = 0; i < n; ++i ) {
                seed = seed * 0x08088405u + 1u;
                data[ i ] ^= static_cast< std::uint8_t >( seed >> 24 );
            }
        }

        std::uint32_t pick_seed( std::uint32_t requested )
        {
            if ( requested ) return requested;
            std::mt19937 rng( static_cast< std::uint32_t >(
                std::chrono::steady_clock::now( ).time_since_epoch( ).count( ) ) );
            const auto s = rng( );
            return s ? s : 0xDEADBEEFu;
        }

        bool should_encrypt( const PeFile::Section & s, const Options & o )
        {
            if ( s.is_code( ) ) return true;
            if ( o.encrypt_rdata && std::strcmp( s.name, ".rdata" ) == 0 ) return true;
            if ( o.encrypt_data  && std::strcmp( s.name, ".data"  ) == 0 ) return true;
            return false;
        }

        std::vector<Region> encrypt_sections( PeFile & pe, const Options & opts,
                                              std::uint32_t seed )
        {
            std::vector<Region> regions;
            for ( std::size_t i = 0; i < pe.section_count( ); ++i ) {
                const auto s = pe.section( i );
                if ( !should_encrypt( s, opts ) || s.rsize == 0 ) continue;

                xor_stream( pe.section_bytes( i ), s.rsize, seed );
                pe.set_section_writable( i );
                regions.push_back( { s.rva, s.rsize } );
                std::printf( "  encrypt %-8s rva=0x%08X size=0x%08X\n",
                             s.name, s.rva, s.rsize );
            }
            return regions;
        }

        std::uint32_t find_magic( const std::uint8_t * data, std::size_t n,
                                  std::uint64_t magic )
        {
            for ( std::size_t i = 0; i + sizeof( magic ) <= n; ++i )
                if ( read_at<std::uint64_t>( data + i ) == magic )
                    return static_cast< std::uint32_t >( i );
            throw std::runtime_error( "stub magic not found — stub build out of sync" );
        }

        void patch_table( std::uint8_t * base,
                          std::uint64_t stub_rva, std::uint32_t oep,
                          std::uint32_t seed,
                          const std::vector<Region> & regions )
        {
            auto * p = base;
            write_at<std::uint64_t>( p, stub_rva );          p += 8;
            write_at<std::uint64_t>( p, oep );               p += 8;
            write_at<std::uint32_t>( p, seed );              p += 4;
            for ( const auto & r : regions ) {
                write_at<std::uint32_t>( p, r.rva  );        p += 4;
                write_at<std::uint32_t>( p, r.size );        p += 4;
            }
        }

    }  // namespace detail

    void pack( const Options & opts )
    {
        using namespace detail;

        auto pe = PeFile::load( opts.input );
        const auto original_oep = pe.entry_rva( );
        const auto seed         = pick_seed( opts.seed );

        const auto regions = encrypt_sections( pe, opts, seed );
        if ( regions.empty( ) )
            throw std::runtime_error( "nothing to encrypt (no matching sections)" );
        if ( regions.size( ) > MAX_REGIONS )
            throw std::runtime_error( "stub has room for only 64 encrypted regions" );

        const bool is_x64 = pe.arch( ) == Arch::X64;
        const std::uint8_t * stub_data = is_x64 ? k_stub_x64.data( ) : k_stub_x86.data( );
        const std::size_t    stub_size = is_x64 ? k_stub_x64.size( ) : k_stub_x86.size( );

        std::vector<std::uint8_t> blob;
        if ( opts.anti_disasm ) blob.insert( blob.end( ),
                                             std::begin( ANTI_DISASM_PREAMBLE ),
                                             std::end( ANTI_DISASM_PREAMBLE ) );
        const auto stub_off = static_cast< std::uint32_t >( blob.size( ) );
        blob.insert( blob.end( ), stub_data, stub_data + stub_size );

        const auto patch_off = stub_off + find_magic( stub_data, stub_size, MAGIC_STUB_RVA );
        const auto stub      = pe.append_section( ".pkr", blob, 0, STUB_CHARS );

        patch_table( pe.section_bytes( stub.index ) + patch_off,
                     stub.rva + stub_off, original_oep, seed, regions );

        pe.set_entry_rva( stub.rva );
        pe.disable_relocations( );
        pe.save( opts.output );

        std::printf( "  seed  = 0x%08X\n", seed );
        std::printf( "  stub  @ rva 0x%08X (%zu bytes%s)\n",
                     stub.rva, blob.size( ),
                     opts.anti_disasm ? ", +anti-disasm" : "" );
        std::printf( "  oep   = 0x%08X\n", original_oep );
    }

}  // namespace packer
