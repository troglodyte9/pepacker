#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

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

        static PeFile load( const std::string & path );
        void          save( const std::string & path ) const;

        Arch          arch( )      const { return arch_; }
        std::uint32_t entry_rva( ) const;
        void          set_entry_rva( std::uint32_t rva );

        std::size_t   section_count( ) const;
        Section       section( std::size_t i ) const;
        void          set_section_writable( std::size_t i );
        std::uint8_t * section_bytes( std::size_t i );

        Appended      append_section( const char * name,
                                      const std::vector<std::uint8_t> & data,
                                      std::uint32_t vsize,
                                      std::uint32_t chars );

        void disable_relocations( );

    private:
        explicit PeFile( std::vector<std::uint8_t> bytes );

        void          parse_headers( );
        std::uint32_t section_alignment( ) const;
        std::uint32_t file_alignment( )    const;

        std::vector<std::uint8_t> bytes_;
        Arch                      arch_;
        std::uint32_t             nt_off_;
        std::uint32_t             opt_off_;
        std::uint32_t             opt_size_;
        std::uint32_t             sec_off_;
    };

}  // namespace packer
