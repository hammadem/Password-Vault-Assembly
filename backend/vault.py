"""HTTP/JSON adapter for the 8086 binary, not a second vault implementation."""
from pathlib import Path
from tempfile import NamedTemporaryFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16
from unicorn.x86_const import UC_X86_REG_SP

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "assembly" / "vault.bin"
DATA_FILE = ROOT / "data" / "vault.bin"
CODE, STATE, REQUEST, RESPONSE = 0x1000, 0x2000, 0x2100, 0x2200
STATE_SIZE, RECORD_SIZE, VIEW_SIZE, MAX = 114, 22, 32, 5
LOGIN, ADD, VIEW, DELETE, STATUS, LOGOUT = range(1, 7)

ERRORS = {
    1: "Authentication required.",
    2: "Incorrect master password.",
    3: "Vault locked after 3 attempts. Restart the server to reset.",
    4: "Each field must contain 1–10 printable ASCII characters.",
    5: "Vault is full.",
    6: "Invalid entry number.",
    7: "Unknown operation.",
}
SUCCESS = {
    LOGIN: "Authentication successful.",
    ADD: "Account encrypted and saved successfully.",
    DELETE: "Entry deleted successfully.",
    LOGOUT: "Logged out.",
}


def field(value):
    """Marshal a string into a length byte and ten-byte ABI field.
    255 signals an unrepresentable input; Assembly rejects it.
    """
    try:
        raw = value.encode("ascii") if isinstance(value, str) else b""
    except UnicodeEncodeError:
        return 255, bytes(10)
    if len(raw) > 10:
        return 255, bytes(10)
    return len(raw), raw.ljust(10, b"\0")


class Vault:
    def __init__(self, path=DATA_FILE):
        self.path = Path(path)
        self.code = BINARY.read_bytes()
        if not self.code or len(self.code) >= STATE - CODE:
            raise ValueError("Invalid 8086 binary. Run make.")
        self.state = bytes(STATE_SIZE)
        if self.path.exists():
            raw = self.path.read_bytes()
            # Validate binary framing before sending it to the emulator.
            if len(raw) != STATE_SIZE - 3 or raw[0] > MAX:
                raise ValueError("Corrupt vault file; refusing to overwrite it.")
            for i in range(raw[0]):
                start = 1 + i * RECORD_SIZE
                if not (1 <= raw[start] <= 10 and 1 <= raw[start+1] <= 10):
                    raise ValueError("Corrupt record length.")
            self.state = bytes(3) + raw

    def execute(self, op, name="", password="", index=None):
        nlen, n = field(name)
        plen, p = field(password)
        idx = index if type(index) is int and 0 <= index <= 254 else 255
        request = bytes([op, nlen, plen, idx]) + n + p

        # Fresh memory per call. State belongs to Assembly; Python only moves bytes.
        vm = Uc(UC_ARCH_X86, UC_MODE_16)
        vm.mem_map(0, 0x10000)
        vm.mem_write(CODE, self.code)
        vm.mem_write(STATE, self.state)
        vm.mem_write(REQUEST, request)
        vm.mem_write(RESPONSE, b"\xff")
        vm.reg_write(UC_X86_REG_SP, 0xfffe)
        vm.emu_start(CODE, CODE + len(self.code), count=10000)
        response = bytes(vm.mem_read(RESPONSE, 2 + MAX * VIEW_SIZE))
        status, remaining = response[:2]
        new_state = bytes(vm.mem_read(STATE, STATE_SIZE))
        if status not in (0, *ERRORS):
            raise RuntimeError("8086 module did not return a valid status.")

        if status == 0 and op in (ADD, DELETE):
            self.save(new_state[3:])
        self.state = new_state

        if status:
            result = {"success": False, "message": ERRORS[status]}
            if op == LOGIN:
                result.update(remaining=remaining, locked=status == 3)
            return result

        result = {"success": True, "message": SUCCESS.get(op, "OK")}
        if op == VIEW:
            count = new_state[3]
            entries = []
            for i in range(count):
                offset = 2 + i * VIEW_SIZE
                nl, pl = response[offset:offset+2]
                entries.append({
                    "id": i,
                    "name": response[offset+2:offset+2+nl].decode("ascii"),
                    "cipher": list(response[offset+12:offset+12+pl]),
                    "password": response[offset+22:offset+22+pl].decode("ascii"),
                })
            result.update(entries=entries, total=count, maximum=MAX)
        return result

    def save(self, records):
        # Atomic local write; no plaintext or session state is persisted.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = None
        try:
            with NamedTemporaryFile(dir=self.path.parent, suffix=".tmp", delete=False) as f:
                temp = Path(f.name)
                f.write(records)
                f.flush()
            temp.replace(self.path)
        finally:
            if temp is not None and temp.exists():
                temp.unlink()

    def login(self, password):
        return self.execute(LOGIN, password=password)

    def add_entry(self, name, password):
        return self.execute(ADD, name=name, password=password)

    def view_entries(self):
        return self.execute(VIEW)

    def delete_entry(self, index):
        return self.execute(DELETE, index=index)

    def logout(self):
        return self.execute(LOGOUT)

    def is_authenticated(self):
        return self.execute(STATUS)["success"]
