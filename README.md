# packer

a tiny pe packer for windows binaries (x86 and x64). encrypts sections with
an lcg-xor stream, appends a small nasm stub that decrypts them at load time
and jumps to the original entry point

## usage

```
packer <in.exe> <out.exe> [options]

  -s, --strings     also encrypt .rdata (string literals)
      --data        also encrypt .data
  -a, --antidis     prepend an anti-disassembly preamble to the stub
  -k, --key <hex>   fix the 32-bit seed (default: random)
```

## build

needs cmake, a c++17 compiler and nasm on `PATH`.

```
cmake -S . -B build
cmake --build build --config Release
```
