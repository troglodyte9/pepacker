#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string_view>

#include "protect.hpp"

using packer::Options;

namespace cli {

    void usage( const char * argv0 )
    {
        std::fprintf( stderr,
                      "usage: %s <input.exe> <output.exe> [options]\n"
                      "\n"
                      "options:\n"
                      "  -s, --strings       also encrypt .rdata (string literals)\n"
                      "      --data          also encrypt .data (may break .bss usage)\n"
                      "  -a, --antidis       prepend anti-disassembly bytes to the stub\n"
                      "  -k, --key <hex>     32-bit seed for the XOR stream (default: random)\n"
                      "  -h, --help          this message\n",
                      argv0 );
    }

}  // namespace cli

int main( int argc, char ** argv )
{
    Options opts;

    for ( int i = 1; i < argc; ++i ) {
        const std::string_view a = argv[ i ];
        auto next = [ & ]( const char * flag ) -> const char * {
            if ( i + 1 >= argc ) {
                std::fprintf( stderr, "%s requires a value\n", flag );
                std::exit( 2 );
            }
            return argv[ ++i ];
        };

        if ( a == "-h" || a == "--help" ) {
            cli::usage( argv[ 0 ] ); return 0;
        }
        else if ( a == "-s" || a == "--strings" ) {
            opts.encrypt_rdata = true;
        }
        else if ( a == "--data" ) {
            opts.encrypt_data = true;
        }
        else if ( a == "-a" || a == "--antidis" ) {
            opts.anti_disasm = true;
        }
        else if ( a == "-k" || a == "--key" ) {
            opts.seed = static_cast< std::uint32_t >(
                std::strtoul( next( "--key" ), nullptr, 16 ) );
        }
        else if ( opts.input.empty( ) ) {
            opts.input = a;
        }
        else if ( opts.output.empty( ) ) {
            opts.output = a;
        }
        else {
            std::fprintf( stderr, "unexpected argument: %s\n", argv[ i ] ); return 2;
        }
    }

    if ( opts.input.empty( ) || opts.output.empty( ) ) {
        cli::usage( argv[ 0 ] ); return 2;
    }

    try {
        std::printf( "packing %s -> %s\n", opts.input.c_str( ), opts.output.c_str( ) );
        packer::pack( opts );
        std::printf( "done.\n" );
        return 0;
    } catch ( const std::exception & e ) {
        std::fprintf( stderr, "error: %s\n", e.what( ) );
        return 1;
    }
}
