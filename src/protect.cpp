#include "protect.hpp"

#include <algorithm>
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

    constexpr std::size_t LOADER_DIRS[] = {
        1,   // import
        2,   // resource
        3,   // exception
        6,   // debug
        9,   // tls
        10,  // load config
        11,  // bound import
        12,  // iat
        13,  // delay import
        14,  // com descriptor
    };

    struct Region
    {
        std::uint32_t rva, size;
    };

    struct Range
    {
        std::uint32_t start, end;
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

        void add_clipped( std::vector<Range> & out,
                          std::uint32_t sec_start, std::uint32_t sec_end,
                          std::uint32_t rva, std::uint32_t size )
        {
            if ( size == 0 ) return;
            const auto s = std::max( rva, sec_start );
            const auto e = std::min( rva + size, sec_end );
            if ( s < e ) out.push_back( { s, e } );
        }

        void chase_imports( const PeFile & pe, PeFile::DataDir dir,
                            std::uint32_t sec_start, std::uint32_t sec_end,
                            std::vector<Range> & out )
        {
            const std::uint32_t thunk_size  = pe.pointer_size( );
            const std::uint64_t ordinal_bit = pe.arch( ) == Arch::X64
                ? 0x8000000000000000ull : 0x80000000ull;

            for ( std::uint32_t rva = dir.va; rva + 20 <= dir.va + dir.size; rva += 20 ) {
                const auto oft      = pe.read_at_rva<std::uint32_t>( rva + 0 );
                const auto name_rva = pe.read_at_rva<std::uint32_t>( rva + 12 );
                const auto ft       = pe.read_at_rva<std::uint32_t>( rva + 16 );
                if ( oft == 0 && name_rva == 0 && ft == 0 ) break;

                if ( name_rva ) {
                    const auto len = pe.strlen_at_rva( name_rva );
                    add_clipped( out, sec_start, sec_end, name_rva,
                                 static_cast< std::uint32_t >( len + 1 ) );
                }

                const auto thunks = oft ? oft : ft;
                if ( !thunks ) continue;

                std::uint32_t t = thunks;
                for ( ; ; t += thunk_size ) {
                    const auto v = pe.read_ptr_at_rva( t );
                    if ( v == 0 ) break;
                    if ( t - thunks > 0x10000 ) break;

                    if ( v & ordinal_bit ) continue;

                    const auto iibn = static_cast< std::uint32_t >( v );
                    const auto len  = pe.strlen_at_rva( iibn + 2 );  // skip hint
                    add_clipped( out, sec_start, sec_end, iibn,
                                 static_cast< std::uint32_t >( 2 + len + 1 ) );
                }
                add_clipped( out, sec_start, sec_end, thunks, ( t - thunks ) + thunk_size );
            }
        }

        void chase_tls( const PeFile & pe, PeFile::DataDir dir,
                        std::uint32_t sec_start, std::uint32_t sec_end,
                        std::vector<Range> & out )
        {
            const std::uint32_t ptr_size = pe.pointer_size( );

            const auto start_va = pe.read_ptr_at_rva( dir.va + 0 * ptr_size );
            const auto end_va   = pe.read_ptr_at_rva( dir.va + 1 * ptr_size );
            const auto index_va = pe.read_ptr_at_rva( dir.va + 2 * ptr_size );
            const auto cb_va    = pe.read_ptr_at_rva( dir.va + 3 * ptr_size );

            if ( start_va && end_va > start_va )
                add_clipped( out, sec_start, sec_end,
                             pe.va_to_rva( start_va ),
                             static_cast< std::uint32_t >( end_va - start_va ) );

            if ( index_va )
                add_clipped( out, sec_start, sec_end, pe.va_to_rva( index_va ), 4 );

            if ( cb_va ) {
                const auto cb_rva = pe.va_to_rva( cb_va );
                for ( std::uint32_t off = 0; off < 0x1000; off += ptr_size ) {
                    const auto v = pe.read_ptr_at_rva( cb_rva + off );
                    if ( v == 0 ) {
                        add_clipped( out, sec_start, sec_end, cb_rva, off + ptr_size );
                        break;
                    }
                }
            }
        }

        // coalesce ranges that are within `gap_tolerance` bytes of each other,
        // absorbing small alignment padding between them.
        std::vector<Range> merge( std::vector<Range> in, std::uint32_t gap_tolerance = 0 )
        {
            std::sort( in.begin( ), in.end( ),
                       []( Range a, Range b ) { return a.start < b.start; } );
            std::vector<Range> out;
            for ( auto r : in ) {
                if ( !out.empty( ) && r.start <= out.back( ).end + gap_tolerance )
                    out.back( ).end = std::max( out.back( ).end, r.end );
                else
                    out.push_back( r );
            }
            return out;
        }

        std::vector<Range> subtract( Range whole, const std::vector<Range> & protected_ )
        {
            std::vector<Range> out;
            auto cursor = whole.start;
            for ( const auto & p : protected_ ) {
                if ( p.end <= cursor ) continue;
                if ( p.start >= whole.end ) break;
                if ( cursor < p.start ) out.push_back( { cursor, p.start } );
                cursor = std::max( cursor, p.end );
            }
            if ( cursor < whole.end ) out.push_back( { cursor, whole.end } );
            return out;
        }

        std::vector<Range> plan_encrypt_ranges( const PeFile & pe, const PeFile::Section & s )
        {
            const auto sec_start = s.rva;
            const auto sec_end   = s.rva + s.rsize;

            std::vector<Range> protected_;
            for ( auto idx : LOADER_DIRS ) {
                const auto d = pe.data_dir( idx );
                add_clipped( protected_, sec_start, sec_end, d.va, d.size );
            }

            const auto import_dir = pe.data_dir( 1 );
            if ( import_dir.size ) chase_imports( pe, import_dir, sec_start, sec_end, protected_ );

            const auto tls_dir = pe.data_dir( 9 );
            if ( tls_dir.size ) chase_tls( pe, tls_dir, sec_start, sec_end, protected_ );

            return subtract( { sec_start, sec_end }, merge( std::move( protected_ ), 16 ) );
        }

        std::vector<Region> encrypt_sections( PeFile & pe, const Options & opts,
                                              std::uint32_t seed )
        {
            std::vector<Region> regions;
            for ( std::size_t i = 0; i < pe.section_count( ); ++i ) {
                const auto s = pe.section( i );
                if ( !should_encrypt( s, opts ) || s.rsize == 0 ) continue;

                auto * base = pe.section_bytes( i );
                bool   any  = false;
                for ( const auto & r : plan_encrypt_ranges( pe, s ) ) {
                    const auto size = r.end - r.start;
                    xor_stream( base + ( r.start - s.rva ), size, seed );
                    regions.push_back( { r.start, size } );
                    std::printf( "  encrypt %-8s rva=0x%08X size=0x%08X\n",
                                 s.name, r.start, size );
                    any = true;
                }
                if ( any ) pe.set_section_writable( i );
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
