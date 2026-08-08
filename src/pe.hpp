#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "bytes.hpp"

namespace packer {

    enum class Arch
    {
        X86, X64
    };

    class PeFile
    {
    public:
        static constexpr std::uint32_t SCN_CODE    = 0x00000020u;
        static constexpr std::uint32_t SCN_EXECUTE = 0x20000000u;
        static constexpr std::uint32_t SCN_READ    = 0x40000000u;
        static constexpr std::uint32_t SCN_WRITE   = 0x80000000u;

        struct Section
        {
            char           name[ 9 ];
            std::uint32_t  rva;
            std::uint32_t  vsize;
            std::uint32_t  rsize;
            std::uint32_t  rptr;
            std::uint32_t  chars;

            bool is_code( ) const { return ( chars & SCN_CODE ) != 0; }
        };

        struct Appended
        {
            std::uint32_t rva;
            std::size_t   index;
        };

        struct DataDir
        {
            std::uint32_t va, size;
        };

        static PeFile load( const std::string & path );
        void          save( const std::string & path ) const;

        Arch          arch( )         const { return arch_; }
        std::uint32_t pointer_size( ) const { return arch_ == Arch::X64 ? 8u : 4u; }
        std::uint32_t entry_rva( )    const;
        void          set_entry_rva( std::uint32_t rva );

        std::size_t          section_count( )               const { return sections_.size( ); }
        const Section &      section( std::size_t i )       const { return sections_[ i ]; }
        void                 set_section_writable( std::size_t i );
        std::uint8_t *       section_bytes( std::size_t i );

        DataDir       data_dir( std::size_t index ) const;
        std::uint32_t rva_to_fo( std::uint32_t rva ) const;
        std::size_t   strlen_at_rva( std::uint32_t rva ) const;
        std::uint32_t va_to_rva( std::uint64_t va ) const { return static_cast< std::uint32_t >( va - image_base_ ); }

        template <class T>
        T read_at_rva( std::uint32_t rva ) const
        {
            const auto fo = rva_to_fo( rva );
            if ( fo == 0 || fo + sizeof( T ) > bytes_.size( ) ) return 0;
            return read_at<T>( &bytes_[ fo ] );
        }

        std::uint64_t read_ptr_at_rva( std::uint32_t rva ) const
        {
            return arch_ == Arch::X64
                ? read_at_rva<std::uint64_t>( rva )
                : read_at_rva<std::uint32_t>( rva );
        }

        Appended append_section( const char * name,
                                 const std::vector<std::uint8_t> & data,
                                 std::uint32_t vsize,
                                 std::uint32_t chars );

        void disable_relocations( );

    private:
        explicit PeFile( std::vector<std::uint8_t> bytes );

        void          parse_headers( );
        void          load_sections( );
        std::uint32_t data_dir_offset( std::size_t index ) const;
        std::uint32_t section_alignment( ) const;
        std::uint32_t file_alignment( )    const;

        std::vector<std::uint8_t> bytes_;
        std::vector<Section>      sections_;
        Arch                      arch_;
        std::uint64_t             image_base_;
        std::uint32_t             nt_off_;
        std::uint32_t             opt_off_;
        std::uint32_t             opt_size_;
        std::uint32_t             sec_off_;
    };

}  // namespace packer
