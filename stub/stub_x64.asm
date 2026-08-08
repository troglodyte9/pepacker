BITS 64
DEFAULT REL

section .text
global _start

_start:
    lea     rbx, [rel _start]
    sub     rbx, [rel stub_rva]

    lea     rsi, [rel regions]
.next_region:
    mov     eax, [rsi]
    mov     ecx, [rsi + 4]
    test    ecx, ecx
    jz      .done
    add     rsi, 8

    lea     rdi, [rbx + rax]
    mov     edx, [rel seed]
.next_byte:
    imul    edx, edx, 0x08088405
    add     edx, 1
    mov     eax, edx
    shr     eax, 24
    xor     [rdi], al
    inc     rdi
    dec     ecx
    jnz     .next_byte
    jmp     .next_region

.done:
    mov     rax, [rel oep_rva]
    add     rax, rbx
    jmp     rax

align 16
stub_rva:   dq 0xA1A2A3A4A5A6A7A8
oep_rva:    dq 0xB1B2B3B4B5B6B7B8
seed:       dd 0xC1C2C3C4
regions:    times 128 dd 0
