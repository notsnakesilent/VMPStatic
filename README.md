# VMPStatic
A VMProtect unpacker and IAT fixer for PE32/PE32+ files, supporting VMProtect 2.x–3.12+ and capable of reconstructing unpacked PE images.

Unlike dynamic unpackers, this tool never runs the target binary natively on your machine. It uses static LZMA extraction for older packed binaries and sandboxed Unicorn Engine CPU emulation when dynamic decryption or IAT thunk resolution is needed. The goal is to recover a clean PE image that can be opened in IDA, Ghidra, x64dbg, or similar tools.

<img width="1113" height="626" alt="image" src="https://github.com/user-attachments/assets/8fea91d2-7340-4973-8a11-d635fc37ef59" />

## Features

- Static VMProtect detection across `.vmp*`, custom, and randomized section names
- Static unpacking of legacy VMProtect 2.x–3.10
- Unicorn-emulated unpacking and OEP recovery for VMProtect 3.12+ (with static CRT OEP fallback)
- Emulated IAT thunk resolution (`CALL`, `JMP`, and `MOV reg, [IAT]`) and static `.iatfix` PE reconstruction
- Static relocation of TLS directories trapped inside VMP sections and `.vmp*` section stripping when CFG checks show no remaining references
## Limitations

- Does not include de-virtualization or de-mutation
- Emulated unpacking and thunk resolution only cover common Windows user-mode APIs and syscalls
- VMP sections that still contain virtualized functions or essential PE directories are kept instead of stripped
- Heavily customized or driver-dependent samples may still fail before reaching OEP

## Usage

```bash
vmpstatic.exe packed.exe unpacked.exe
```

Optional flags:

- `-o, --output <path>` - output path (default: `<name>_unpacked<ext>`)
- `--emulate` - force Unicorn emulation even when static `PACKER_INFO` unpacking is available (useful for resolving `ImportProtection` thunks on VMP 2.x–3.10)
- `--no-iat` - skip IAT reconstruction and OEP patching
- `--keep-vmp` - keep VMProtect sections
- `--strip-vmp` - strip VMP sections if CFG and directories are clean (ignores unresolved thunk count)
- `--workers <n>` - worker count for IAT thunk emulation
- `-v, --verbose` - print section and unpacking details
- `-h, --help` - show help
