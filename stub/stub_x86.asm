BITS 32

section .text
global _start

_start:
    call    get_eip
get_eip:
    pop     ebp
    sub     ebp, get_eip - _start

    mov     ebx, ebp
    sub     ebx, [ebp + (stub_rva - _start)]

    lea     esi, [ebp + (regions - _start)]
.next_region:
    mov     eax, [esi]
    mov     ecx, [esi + 4]
    test    ecx, ecx
    jz      .done
    add     esi, 8

    lea     edi, [ebx + eax]
    mov     edx, [ebp + (seed - _start)]
.next_byte:
    imul    edx, edx, 0x08088405
    add     edx, 1
    mov     eax, edx
    shr     eax, 24
    xor     [edi], al
    inc     edi
    dec     ecx
    jnz     .next_byte
    jmp     .next_region

.done:
    mov     eax, [ebp + (oep_rva - _start)]
    add     eax, ebx
    jmp     eax

align 16
stub_rva:   dq 0xA1A2A3A4A5A6A7A8
oep_rva:    dq 0xB1B2B3B4B5B6B7B8
seed:       dd 0xC1C2C3C4
regions:    times 128 dd 0
