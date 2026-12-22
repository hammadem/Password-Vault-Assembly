.model small
.stack 100h

MAXE EQU 5
NLEN EQU 10
PLEN EQU 10
REC EQU 20
KEY EQU 5Ah

.data

master db 'vault123',0

msg1 db 13,10,'===== 8086 PASSWORD VAULT =====',13,10,'$'
msg2 db 13,10,'Enter Master Password: $'
msg3 db 13,10,'Access Granted!$'
msg4 db 13,10,'Wrong Password!$'
msg5 db 13,10,'Vault Locked!$'

menu db 13,10,13,10,'1. Add Account'
     db 13,10,'2. View Accounts'
     db 13,10,'3. Delete Account'
     db 13,10,'4. Exit'
     db 13,10,'Choice: $'

askName db 13,10,'Account Name: $'
askPass db 13,10,'Account Password: $'
saved db 13,10,'Account Saved!$'
full db 13,10,'Vault Full!$'
empty db 13,10,'No Accounts!$'
askDelete db 13,10,'Delete account number (1-5): $'
deleted db 13,10,'Account Deleted!$'
invalid db 13,10,'Invalid Choice!$'
viewMsg db 13,10,'ACCOUNT DETAILS',13,10,'$'
nameMsg db 13,10,'Name: $'
passMsg db 13,10,'Password: $'
cipherMsg db 13,10,'Cipher: $'
bye db 13,10,'Goodbye!$'

input db 11,0,11 dup(0)
nameBuf db 11 dup(0)
passBuf db 11 dup(0)
plainBuf db 11 dup(0)

records db MAXE*REC dup(0)

count db 0
attempts db 3
index db 0

.code

main proc

    mov ax,@data
    mov ds,ax
    mov es,ax

    call login

    cmp al,1
    je main_menu

    jmp locked_exit

main_menu:

    lea dx,menu
    call print

    call read_choice

    cmp al,'1'
    je menu_add

    cmp al,'2'
    je menu_view

    cmp al,'3'
    je menu_delete

    cmp al,'4'
    je exit_program

    lea dx,invalid
    call print

    jmp main_menu

menu_add:
    call add_entry
    jmp main_menu

menu_view:
    call view_entries
    jmp main_menu

menu_delete:
    call del_entry
    jmp main_menu

locked_exit:

    lea dx,msg5
    call print
    jmp exit_program

exit_program:

    lea dx,bye
    call print

    mov ah,4ch
    int 21h

main endp

; LOGIN

login proc

    lea dx,msg1
    call print

login_again:

    lea dx,msg2
    call print

    lea dx,input
    call read_string

    lea si,input+2
    lea di,master

    mov cx,9
    repe cmpsb

    je login_success

    lea dx,msg4
    call print

    dec attempts

    cmp attempts,0
    jne login_again

    mov al,0
    ret

login_success:

    lea dx,msg3
    call print

    mov al,1
    ret

login endp

; ADD ACCOUNT

add_entry proc

    cmp count,MAXE
    jb add_start

    lea dx,full
    call print
    ret

add_start:

    lea di,nameBuf
    mov cx,11
    xor al,al
    rep stosb

    lea di,passBuf
    mov cx,11
    xor al,al
    rep stosb

    lea dx,askName
    call print

    lea dx,input
    call read_string

    lea si,input+2
    lea di,nameBuf
    mov cx,NLEN
    call copy_string

    lea dx,askPass
    call print

    lea dx,input
    call read_string

    lea si,input+2
    lea di,passBuf
    mov cx,PLEN
    call copy_string

    mov al,count
    mov bl,REC
    mul bl

    lea di,records
    add di,ax

    lea si,nameBuf
    mov cx,NLEN
    rep movsb

    lea si,passBuf
    mov cx,PLEN
    call encrypt

    lea si,passBuf
    mov cx,PLEN
    rep movsb

    inc count

    lea dx,saved
    call print

    ret

add_entry endp

; VIEW ACCOUNTS

view_entries proc

    cmp count,0
    jne view_start

    lea dx,empty
    call print
    ret

view_start:

    lea dx,viewMsg
    call print

    mov index,0

view_loop:

    mov al,index
    cmp al,count
    jb view_continue

    ret

view_continue:

    mov al,index
    mov bl,REC
    mul bl

    lea si,records
    add si,ax

    lea dx,nameMsg
    call print

    mov cx,NLEN
    call print_fixed

    mov al,index
    mov bl,REC
    mul bl

    lea si,records
    add si,ax
    add si,NLEN

    lea di,plainBuf
    mov cx,PLEN
    call decrypt

    lea dx,passMsg
    call print

    lea si,plainBuf
    mov cx,PLEN
    call print_fixed

    lea dx,cipherMsg
    call print

    mov al,index
    mov bl,REC
    mul bl

    lea si,records
    add si,ax
    add si,NLEN

    mov cx,PLEN

cipher_loop:

    mov al,[si]
    call print_hex

    mov dl,' '
    mov ah,02h
    int 21h

    inc si
    loop cipher_loop

    inc index

    jmp view_loop

view_entries endp

; DELETE ACCOUNT

del_entry proc

    cmp count,0
    jne delete_start

    lea dx,empty
    call print
    ret

delete_start:

    lea dx,askDelete
    call print

    call read_choice

    sub al,'1'

    cmp al,count
    jb delete_valid

    lea dx,invalid
    call print
    ret

delete_valid:

    mov index,al

    mov al,count
    dec al
    sub al,index

    mov bl,REC
    mul bl
    mov cx,ax

    mov al,index
    mov bl,REC
    mul bl

    lea di,records
    add di,ax

    mov si,di
    add si,REC

    rep movsb

    dec count

    lea dx,deleted
    call print

    ret

del_entry endp

; ENCRYPT PASSWORD

encrypt proc

    push ax
    push cx
    push si

    mov ah,cl

encrypt_loop:

    mov al,[si]
    xor al,KEY

    mov cl,3
    rol al,cl

    mov [si],al

    inc si

    dec ah
    jnz encrypt_loop

    pop si
    pop cx
    pop ax

    ret

encrypt endp

; DECRYPT PASSWORD

decrypt proc

    push ax
    push cx
    push si
    push di

    mov ah,cl

decrypt_loop:

    mov al,[si]

    mov cl,3
    ror al,cl

    xor al,KEY

    mov [di],al

    inc si
    inc di

    dec ah
    jnz decrypt_loop

    pop di
    pop si
    pop cx
    pop ax

    ret

decrypt endp

; COPY STRING

copy_string proc

copy_loop:

    mov al,[si]
    mov [di],al

    inc si
    inc di

    cmp al,0
    je copy_done

    loop copy_loop

copy_done:

    ret

copy_string endp

; READ STRING

read_string proc

    push bx

    mov bx,dx
    mov byte ptr [bx],11

    mov ah,0ah
    int 21h

    xor ax,ax
    mov al,[bx+1]

    mov si,bx
    add si,ax
    add si,2

    mov byte ptr [si],0

    pop bx
    ret

read_string endp

; READ MENU CHOICE

read_choice proc

    mov ah,01h
    int 21h

    mov bl,al

    mov ah,01h
    int 21h

    mov al,bl

    ret

read_choice endp

; PRINT MESSAGE

print proc

    mov ah,09h
    int 21h

    ret

print endp

; PRINT FIXED STRING

print_fixed proc

print_loop:

    mov dl,[si]

    cmp dl,0
    je print_done

    mov ah,02h
    int 21h

    inc si
    loop print_loop

print_done:

    ret

print_fixed endp

; PRINT HEX BYTE

print_hex proc

    push ax
    push bx

    mov bl,al

    shr al,1
    shr al,1
    shr al,1
    shr al,1

    and al,0Fh
    call hex_digit

    mov al,bl
    and al,0Fh
    call hex_digit

    pop bx
    pop ax

    ret

print_hex endp

; HEX DIGIT

hex_digit proc

    cmp al,9
    jbe hex_number

    add al,7

hex_number:

    add al,'0'

    mov dl,al
    mov ah,02h
    int 21h

    ret

hex_digit endp

end main