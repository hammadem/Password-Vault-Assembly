# Password Vault — 8086 Assembly + Web

A COAL academic project adapted from [Password-Vault](https://github.com/MustafaZafar-024/Password-Vault). The original web interface is retained; the duplicate Python vault logic has been replaced with actual 8086 machine code.

**Educational demo only.** The original fixed master password and XOR + bit rotation are deliberately retained to demonstrate 8086 instructions. They provide no meaningful modern password protection. Do not store real credentials, expose the server to the network, or deploy this as a production password manager.

## Run locally (Ubuntu/Linux or Windows with WSL)

1. Install the build tools and Python:

   ```sh
   sudo apt update
   sudo apt install binutils make python3 python3-venv
   ```

2. In the project folder:

   ```sh
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   make run
   ```

3. Open http://127.0.0.1:8000 in your browser.

   Demo master password: `vault123`.

To test all operations, run `make test` in the activated environment. To stop the server, press Ctrl+C.

## How it works

```text
Browser (HTML/CSS/JavaScript)
        |
        | HTTP requests / JSON
        v
Python HTTP server (backend/server.py)
        |
        | Request + state bytes
        v
Unicorn 16-bit x86 CPU emulator (backend/vault.py)
        |
        | executes compiled 8086 instructions
        v
Assembly engine (assembly/vault.asm)
        |
        | response + updated state bytes
        v
Python sends JSON to the existing frontend;
after successful edits it saves the binary record bytes.
```

No DOSBox, EMU8086 GUI, subprocess per request, or intermediate request/response files. Python runs the assembled binary in process through Unicorn. `as` builds `vault.asm` with `.arch i8086`, and `ld` produces `vault.bin`. The original interactive MASM/DOS code is preserved in `assembly/original-dos-vault.asm` for reference, not used by the web backend.

| Feature | Implemented in |
| --- | --- |
| Password comparison / login | Assembly |
| Failed-attempt counter and 3-attempt lockout | Assembly |
| Input length/ASCII validation and maximum 5 records | Assembly |
| Add / view / delete accounts and record compaction | Assembly |
| XOR 5Ah + ROL 3 cipher and ROR 3 + XOR 5Ah decoding | Assembly |
| Logout and authenticated-state check | Assembly |
| HTTP routes, JSON, session token and binary file I/O | Python |
| Dashboard and forms | HTML, CSS, JavaScript |

The five-entry vault supports printable ASCII account names and passwords, each 1–10 characters. The lockout is per server process; restarting the server resets it and logs out the user. Records persist in `data/vault.bin`. Existing JSON vault files are **not** imported automatically and no previous credential data is included in this project.

## Assembly integration

`backend/vault.py` maps a 64 KiB address space and executes the binary at 1000h in the emulator, passing the following byte-packed ABI:

| Address | Contents |
| --- | --- |
| 2000h | Failed attempts, authenticated flag, locked flag, record count, five 22-byte records |
| 2100h | Opcode, name length, password length, zero-based index, 10-byte name, 10-byte password |
| 2200h | Result code, attempts remaining, five 32-byte output records |

Opcode 1 = login, 2 = add, 3 = view, 4 = delete, 5 = status, 6 = logout. Each record stores its two field lengths, ten name bytes, and ten cipher bytes. View records add ten plaintext bytes. Assembly writes a result code and stops with HLT; Python reads the response and serializes it for the browser.

All generated binaries, cache files and private vault data are ignored by Git. The server binds only to localhost.
