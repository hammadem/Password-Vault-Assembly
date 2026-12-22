/* GNU assembler, Intel syntax. Actual 8086-compatible instructions.
   Python maps 64 KiB and starts code at 1000h. The code never calls DOS.
   Fixed memory ABI:
     2000h: attempts, authenticated, locked, count, 5 x 22-byte records
     2100h: operation, name length, password length, index, name[10], password[10]
     2200h: status (0=OK), remaining attempts, 5 x 32-byte view records
   Record: name_len, pass_len, name[10], cipher[10].
   View record: same record, then plaintext[10].
*/
.intel_syntax noprefix
.code16
.arch i8086
.global _start
.equ ATTEMPTS, 0x2000
.equ AUTH, 0x2001
.equ LOCKED, 0x2002
.equ COUNT, 0x2003
.equ RECORDS, 0x2004
.equ OP, 0x2100
.equ NLEN, 0x2101
.equ PLEN, 0x2102
.equ INDEX, 0x2103
.equ NAME, 0x2104
.equ PASS, 0x210e
.equ RESULT, 0x2200
.equ REMAINING, 0x2201
.equ OUTPUT, 0x2202
.equ REC, 22
.equ MAX, 5

_start:
    cld
    mov al, byte ptr [OP]
    cmp al, 1
    je login
    cmp al, 5
    je status
    cmp byte ptr [AUTH], 1
    jne auth_error
    cmp al, 2
    je add_entry
    cmp al, 3
    je view_entries
    cmp al, 4
    je delete_entry
    cmp al, 6
    je logout
    mov al, 7
    jmp finish

status:
    cmp byte ptr [AUTH], 1
    jne auth_error
    jmp ok
logout:
    mov byte ptr [AUTH], 0
    jmp ok
auth_error:
    mov al, 1
    jmp finish

login:
    mov byte ptr [AUTH], 0
    cmp byte ptr [LOCKED], 1
    je locked
    cmp byte ptr [PLEN], 8
    jne wrong
    mov si, PASS
    lea di, master
    mov cx, 8
    repe cmpsb
    jne wrong
    mov byte ptr [AUTH], 1
    mov byte ptr [ATTEMPTS], 0
    jmp ok
wrong:
    inc byte ptr [ATTEMPTS]
    cmp byte ptr [ATTEMPTS], 3
    jb wrong_remaining
    mov byte ptr [LOCKED], 1
locked:
    mov al, 3
    jmp finish
wrong_remaining:
    mov al, 2
    jmp finish

/* CX bytes starting at SI must be printable ASCII (32..126).
   Carry set for an invalid length or character. */
validate:
    cmp cx, 1
    jb invalid
    cmp cx, 10
    ja invalid
check_char:
    lodsb
    cmp al, 32
    jb invalid
    cmp al, 126
    ja invalid
    loop check_char
    clc
    ret
invalid:
    stc
    ret

add_entry:
    xor cx, cx
    mov cl, byte ptr [NLEN]
    mov si, NAME
    call validate
    jc fields_error
    xor cx, cx
    mov cl, byte ptr [PLEN]
    mov si, PASS
    call validate
    jc fields_error
    mov al, byte ptr [COUNT]
    cmp al, MAX
    jae full_error
    mov bl, REC
    mul bl
    mov di, RECORDS
    add di, ax
    mov al, byte ptr [NLEN]
    stosb
    mov al, byte ptr [PLEN]
    stosb
    mov si, NAME
    mov cx, 10
    rep movsb
    mov si, PASS
    xor cx, cx
    mov cl, byte ptr [PLEN]
encrypt_loop:
    lodsb
    xor al, 0x5a
    rol al, 1
    rol al, 1
    rol al, 1
    stosb
    loop encrypt_loop
    mov al, 10
    sub al, byte ptr [PLEN]
    xor cx, cx
    mov cl, al
    xor al, al
    rep stosb
    inc byte ptr [COUNT]
    jmp ok
fields_error:
    mov al, 4
    jmp finish
full_error:
    mov al, 5
    jmp finish

view_entries:
    xor bx, bx
    mov bl, byte ptr [COUNT]
    mov si, RECORDS
    mov di, OUTPUT
    cmp bl, 0
    je ok
view_loop:
    push si
    mov cx, REC
    rep movsb
    pop si
    xor cx, cx
    mov cl, byte ptr [si+1]
    add si, 12
    push cx
decrypt_loop:
    lodsb
    ror al, 1
    ror al, 1
    ror al, 1
    xor al, 0x5a
    stosb
    loop decrypt_loop
    pop cx
    mov ax, 10
    sub ax, cx
    add si, ax
    mov cx, ax
    xor al, al
    rep stosb
    dec bl
    jnz view_loop
    jmp ok

delete_entry:
    mov al, byte ptr [INDEX]
    cmp al, byte ptr [COUNT]
    jae index_error
    mov bl, REC
    mul bl
    mov di, RECORDS
    add di, ax
    mov si, di
    add si, REC
    mov al, byte ptr [COUNT]
    dec al
    sub al, byte ptr [INDEX]
    mul bl
    mov cx, ax
    rep movsb
    xor al, al
    mov cx, REC
    rep stosb
    dec byte ptr [COUNT]
    jmp ok
index_error:
    mov al, 6
    jmp finish
ok:
    xor al, al
finish:
    mov byte ptr [RESULT], al
    mov al, 3
    sub al, byte ptr [ATTEMPTS]
    mov byte ptr [REMAINING], al
    hlt

master:
    .ascii "vault123"
