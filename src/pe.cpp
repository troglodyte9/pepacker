#include "pe.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace packer {

    constexpr std::uint16_t DOS_MAGIC         = 0x5A4D;
    constexpr std::uint32_t PE_MAGIC          = 0x00004550;
    constexpr std::uint16_t OPT_32            = 0x010B;
    constexpr std::uint16_t OPT_64            = 0x020B;
    constexpr std::uint16_t DLL_DYNAMIC_BASE  = 0x0040;
    constexpr std::uint32_t DIR_RELOC         = 5;

    constexpr std::uint32_t OPT_ENTRY         = 0x10;
    constexpr std::uint32_t OPT_IMAGE_BASE_32 = 0x1C;
    constexpr std::uint32_t OPT_IMAGE_BASE_64 = 0x18;
    constexpr std::uint32_t OPT_SEC_ALIGN     = 0x20;
    constexpr std::uint32_t OPT_FILE_ALIGN    = 0x24;
    constexpr std::uint32_t OPT_SIZE_OF_IMAGE = 0x38;
    constexpr std::uint32_t OPT_SIZE_OF_HDRS  = 0x3C;
    constexpr std::uint32_t OPT_DLL_CHARS     = 0x46;
    constexpr std::uint32_t OPT_DATA_DIR_32   = 0x60;
    constexpr std::uint32_t OPT_DATA_DIR_64   = 0x70;

    constexpr std::uint32_t FILE_HEADER_SIZE      = 20;
    constexpr std::uint32_t SECTION_HDR_SIZE      = 40;
    constexpr std::uint32_t FILE_HDR_SIZE_OF_OPT  = 16;
    constexpr std::uint32_t FILE_HDR_CHARS        = 18;
    constexpr std::uint16_t FILE_RELOCS_STRIPPED  = 0x0001;

    PeFile::PeFile( std::vector<std::uint8_t> bytes ) : bytes_( std::move( bytes ) )
    {
        parse_headers( );
        load_sections( );
    }

    PeFile PeFile::load( const std::string & path )
    {
        std::ifstream in( path, std::ios::binary | std::ios::ate );
        if ( !in ) throw std::runtime_error( "cannot open input: " + path );
        const auto size = static_cast< std::streamsize >( in.tellg( ) );
        std::vector<std::uint8_t> bytes( static_cast< std::size_t >( size ) );
        in.seekg( 0 );
        in.read( reinterpret_cast< char * >( bytes.data( ) ), size );
        return PeFile( std::move( bytes ) );
    }

    void PeFile::save( const std::string & path ) const
    {
        std::ofstream out( path, std::ios::binary );
        if ( !out ) throw std::runtime_error( "cannot open output: " + path );
        out.write( reinterpret_cast< const char * >( bytes_.data( ) ),
                   static_cast< std::streamsize >( bytes_.size( ) ) );
    }

    void PeFile::parse_headers( )
    {
        if ( bytes_.size( ) < 0x40 || read_at<std::uint16_t>( &bytes_[ 0 ] ) != DOS_MAGIC )
            throw std::runtime_error( "not a PE file (bad DOS header)" );

        nt_off_ = read_at<std::uint32_t>( &bytes_[ 0x3C ] );
        if ( nt_off_ + 24 > bytes_.size( ) ||
             read_at<std::uint32_t>( &bytes_[ nt_off_ ] ) != PE_MAGIC )
            throw std::runtime_error( "not a PE file (bad NT signature)" );

        opt_off_  = nt_off_ + 4 + FILE_HEADER_SIZE;
        opt_size_ = read_at<std::uint16_t>( &bytes_[ nt_off_ + 4 + FILE_HDR_SIZE_OF_OPT ] );

        switch ( read_at<std::uint16_t>( &bytes_[ opt_off_ ] ) ) {
            case OPT_32:
                arch_       = Arch::X86;
                image_base_ = read_at<std::uint32_t>( &bytes_[ opt_off_ + OPT_IMAGE_BASE_32 ] );
                break;
            case OPT_64:
                arch_       = Arch::X64;
                image_base_ = read_at<std::uint64_t>( &bytes_[ opt_off_ + OPT_IMAGE_BASE_64 ] );
                break;
            default:
                throw std::runtime_error( "unknown optional header magic" );
        }

        sec_off_ = opt_off_ + opt_size_;
    }

    void PeFile::load_sections( )
    {
        const auto count = read_at<std::uint16_t>( &bytes_[ nt_off_ + 4 + 2 ] );
        sections_.reserve( count );
        for ( std::size_t i = 0; i < count; ++i ) {
            const auto * p = &bytes_[ sec_off_ + i * SECTION_HDR_SIZE ];
            Section s{};
            std::memcpy( s.name, p, 8 );
            s.name[ 8 ] = '\0';
            s.vsize = read_at<std::uint32_t>( p + 8 );
            s.rva   = read_at<std::uint32_t>( p + 12 );
            s.rsize = read_at<std::uint32_t>( p + 16 );
            s.rptr  = read_at<std::uint32_t>( p + 20 );
            s.chars = read_at<std::uint32_t>( p + 36 );
            sections_.push_back( s );
        }
    }

    std::uint32_t PeFile::section_alignment( ) const
    {
        return read_at<std::uint32_t>( &bytes_[ opt_off_ + OPT_SEC_ALIGN ] );
    }

    std::uint32_t PeFile::file_alignment( ) const
    {
        return read_at<std::uint32_t>( &bytes_[ opt_off_ + OPT_FILE_ALIGN ] );
    }

    std::uint32_t PeFile::entry_rva( ) const
    {
        return read_at<std::uint32_t>( &bytes_[ opt_off_ + OPT_ENTRY ] );
    }

    void PeFile::set_entry_rva( std::uint32_t rva )
    {
        write_at<std::uint32_t>( &bytes_[ opt_off_ + OPT_ENTRY ], rva );
    }

    void PeFile::set_section_writable( std::size_t i )
    {
        auto * p = &bytes_[ sec_off_ + i * SECTION_HDR_SIZE + 36 ];
        write_at<std::uint32_t>( p, read_at<std::uint32_t>( p ) | SCN_WRITE );
        sections_[ i ].chars |= SCN_WRITE;
    }

    std::uint8_t * PeFile::section_bytes( std::size_t i )
    {
        return &bytes_[ sections_[ i ].rptr ];
    }

    PeFile::Appended PeFile::append_section( const char * name,
                                             const std::vector<std::uint8_t> & data,
                                             std::uint32_t vsize,
                                             std::uint32_t chars )
    {
        const auto sec_align  = section_alignment( );
        const auto file_align = file_alignment( );
        const auto count      = sections_.size( );

        const auto hdr_room = read_at<std::uint32_t>( &bytes_[ opt_off_ + OPT_SIZE_OF_HDRS ] );
        if ( sec_off_ + ( count + 1 ) * SECTION_HDR_SIZE > hdr_room )
            throw std::runtime_error( "no room in header for another section entry" );

        std::uint32_t max_rva_end = 0;
        for ( const auto & s : sections_ ) {
            const auto end = align_up( s.rva + std::max( s.vsize, s.rsize ), sec_align );
            if ( end > max_rva_end ) max_rva_end = end;
        }
        const auto new_rva   = max_rva_end;
        const auto new_rptr  = align_up( static_cast< std::uint32_t >( bytes_.size( ) ), file_align );
        const auto new_rsize = align_up( static_cast< std::uint32_t >( data.size( ) ), file_align );
        const auto new_vsize = align_up(
            std::max<std::uint32_t>( vsize, static_cast< std::uint32_t >( data.size( ) ) ), sec_align );

        bytes_.resize( new_rptr + new_rsize, 0 );
        std::memcpy( &bytes_[ new_rptr ], data.data( ), data.size( ) );

        auto * hdr = &bytes_[ sec_off_ + count * SECTION_HDR_SIZE ];
        std::memset( hdr, 0, SECTION_HDR_SIZE );
        std::memcpy( hdr, name, std::min<std::size_t>( 8, std::strlen( name ) ) );
        write_at<std::uint32_t>( hdr + 8,  new_vsize );
        write_at<std::uint32_t>( hdr + 12, new_rva );
        write_at<std::uint32_t>( hdr + 16, new_rsize );
        write_at<std::uint32_t>( hdr + 20, new_rptr );
        write_at<std::uint32_t>( hdr + 36, chars );

        write_at<std::uint16_t>( &bytes_[ nt_off_ + 4 + 2 ], static_cast< std::uint16_t >( count + 1 ) );
        write_at<std::uint32_t>( &bytes_[ opt_off_ + OPT_SIZE_OF_IMAGE ], new_rva + new_vsize );

        Section s{};
        std::memcpy( s.name, name, std::min<std::size_t>( 8, std::strlen( name ) ) );
        s.rva = new_rva; s.vsize = new_vsize; s.rsize = new_rsize; s.rptr = new_rptr; s.chars = chars;
        sections_.push_back( s );

        return { new_rva, count };
    }

    std::uint32_t PeFile::data_dir_offset( std::size_t index ) const
    {
        return opt_off_ + ( arch_ == Arch::X64 ? OPT_DATA_DIR_64 : OPT_DATA_DIR_32 ) + index * 8;
    }

    PeFile::DataDir PeFile::data_dir( std::size_t index ) const
    {
        const auto * p = &bytes_[ data_dir_offset( index ) ];
        return { read_at<std::uint32_t>( p ), read_at<std::uint32_t>( p + 4 ) };
    }

    std::uint32_t PeFile::rva_to_fo( std::uint32_t rva ) const
    {
        for ( const auto & s : sections_ ) {
            const auto span = std::max( s.vsize, s.rsize );
            if ( rva >= s.rva && rva < s.rva + span )
                return s.rptr + ( rva - s.rva );
        }
        return 0;
    }

    std::size_t PeFile::strlen_at_rva( std::uint32_t rva ) const
    {
        const auto fo = rva_to_fo( rva );
        if ( fo == 0 || fo >= bytes_.size( ) ) return 0;
        const auto max = bytes_.size( ) - fo;
        const auto * base = &bytes_[ fo ];
        const auto * end = static_cast< const std::uint8_t * >( std::memchr( base, 0, max ) );
        return end ? static_cast< std::size_t >( end - base ) : max;
    }

    void PeFile::disable_relocations( )
    {
        const auto reloc_off = data_dir_offset( DIR_RELOC );
        write_at<std::uint32_t>( &bytes_[ reloc_off     ], 0 );
        write_at<std::uint32_t>( &bytes_[ reloc_off + 4 ], 0 );

        auto * dc = &bytes_[ opt_off_ + OPT_DLL_CHARS ];
        write_at<std::uint16_t>( dc, static_cast< std::uint16_t >(
            read_at<std::uint16_t>( dc ) & ~DLL_DYNAMIC_BASE ) );

        auto * fc = &bytes_[ nt_off_ + 4 + FILE_HDR_CHARS ];
        write_at<std::uint16_t>( fc, static_cast< std::uint16_t >(
            read_at<std::uint16_t>( fc ) | FILE_RELOCS_STRIPPED ) );
    }

}  // namespace packer
