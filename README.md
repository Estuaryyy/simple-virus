# simple-virus

> A 32-bit **PE file infector** written in MASM32, together with a matching **disinfector (cleaner)**.
> This is a **learning / research** project: understanding the Windows PE format, infecting an executable by adding a new section, and reversing that process step by step.

---

## ⚠️ Warning & intended use

This is proof-of-concept code for **educational malware-analysis / reverse-engineering** purposes. `virus.Asm` really does **modify and overwrite** every `*.exe` file in the current directory.

- **Run only inside an isolated VM / sandbox** (no network, take a snapshot first).
- **Do NOT** run it on a real machine, a work machine, or any environment holding data you care about.
- **Do NOT** distribute, repackage, or use it against any system you do not own.
- The current payload is just an empty `MessageBoxA` call (harmless) — but the infection mechanism is fully real.

The goal is to understand **PE format**, **section injection**, **position-independent code**, **PEB walking**, and **dynamic API resolution** — the building blocks you meet constantly when analyzing real samples.

---

## Components

| File        | Role                                                                     |
|-------------|--------------------------------------------------------------------------|
| `virus.Asm` | Infector source. Adds a section named `Virus` to every `*.exe` and redirects the entry point to it. |
| `cure.Asm`  | Disinfector source. Reverses exactly what the virus does and restores the file to its original state. |
| `virus.exe` | Pre-compiled infector.                                                   |
| `cure.exe`  | Pre-compiled cleaner.                                                     |

Both are **PE32 (x86)**, `.model flat, stdcall`, built with **MASM32**.

---

## How it works

The virus is a classic **section-adder infector**:

1. When an infected file runs, the **virus body runs first** → it infects the other `.exe` files in the directory → runs the payload → **returns control to the host's original entry point (OEP)**, so the victim program still behaves normally.
2. For each victim it does **not** overwrite the existing code; instead it **appends a brand-new section** holding the virus body, then patches the PE header so the entry point lands inside that section.

```
Original .exe                      Infected .exe
┌────────────────┐                 ┌─────────────────────────────┐
│ DOS header     │                 │ DOS header (+'H' at 0x20)   │  ← infection mark
│ PE header      │                 │ PE header (NumSec+1, ...)   │
│ Section table  │                 │ Section table (+1 entry)    │
│ .text / .data  │                 │ .text / .data (unchanged)   │
│ ...            │                 │ ...                         │
└────────────────┘                 │ [SECTION "Virus"] ← body, new EP │
                                    └─────────────────────────────┘
EP ──► .text                       EP ──► "Virus" section ──(when done)──► old OEP
```

---

## Techniques used in `virus.Asm`

### 1. Position-independent code — the "delta offset" trick
Because the virus body is copied to a different address inside every victim, it cannot hard-code absolute addresses of its data. The classic solution:

```asm
call Delta
Delta:
    pop ebp                 ; ebp = runtime address of the Delta label
    sub ebp, offset Delta   ; ebp = delta between runtime and compile-time
```

From then on every data reference is written as `offset X + ebp`, so the code runs correctly at any address.

### 2. PEB walking — locating the `kernel32.dll` base address
It does not use the Import Address Table. Instead it walks the **PEB (Process Environment Block)** to get the kernel32 base:

```asm
mov ebx, fs:[030h]      ; PEB
mov ebx, [ebx + 0ch]    ; PEB_LDR_DATA
mov ebx, [ebx + 0ch]    ; InLoadOrderModuleList
...                     ; traverse the loaded-module list
mov eax, [ebx + 18h]    ; kernel32.dll base address
```

### 3. Resolving APIs by hand via the Export Directory (manual `GetProcAddress`)
The `getGetProcAddress` routine parses kernel32's **Export Directory** (via `e_lfanew` → `+0x78` → `AddressOfNames`, `AddressOfNameOrdinals`, `AddressOfFunctions`) and string-matches function names with `repz cmpsb` to find the address of `GetProcAddress`. This is the standard shellcode technique for leaving **no trace in the import table**.

### 4. Dynamic API loading
Once it has `GetProcAddress` + `LoadLibraryA`, the virus dynamically resolves every function it needs, storing each address in an `A*` variable:

`FindFirstFileA`, `FindNextFileA`, `CreateFileA`, `GetFileSize`, `VirtualAlloc`, `ReadFile`, `WriteFile`, `CloseHandle`, `VirtualFree`, `MessageBoxA`.

### 5. Finding victims
It uses `FindFirstFileA` / `FindNextFileA` with the mask `*.exe` to walk every executable **in the current directory** and calls `infect` on each.

### 6. Re-infection guard (infection marker)
Before infecting, the virus checks the byte at **offset `0x20` of the DOS header** (the unused `e_res` area). If it finds the character `'H'`, it skips the file; otherwise it writes `'H'` there — this doubles as an "already infected" marker so the file is never infected twice.

### 7. Infecting by adding a new section (`infect`)
The whole file is read into a `VirtualAlloc` buffer (size `filesize + 0x1200` for slack). The virus then edits the PE header: it bumps `NumberOfSections`, grows `SizeOfImage` by the virus size and `SizeOfHeaders` by `0x100`, saves the original entry point, and reads `SectionAlignment` / `FileAlignment` for alignment.

It appends a new **IMAGE_SECTION_HEADER** right after the existing ones:

- **Name**: `"Virus"`
- **VirtualSize / VirtualAddress**: aligned to `SectionAlignment`, following the last section
- **SizeOfRawData / PointerToRawData**: aligned to `FileAlignment`
- **Characteristics**: `0xE0000060` = `CODE | INITIALIZED_DATA | EXECUTE | READ | WRITE`

Finally it points `AddressOfEntryPoint` at the new section.

### 8. Copying the body & patching the entry point
The virus copies its code from label `start` to `endvirus` into the new section, then **patches the stored EP value** inside that copy (at `virusAddress + 0x0E`, the `EP dd 0` slot) with `NewEP - OriginalEP`. This delta lets the virus jump back to the OEP later.

### 9. Payload
`MessageBoxA` (called here with NULL arguments, so it is just a stub). This is where a real sample would place malicious behavior; the project deliberately leaves it empty.

### 10. Return-to-OEP (handing control back)
After the payload, the virus recomputes the original entry point from the stored delta and `jmp`s to it:

```asm
mov eax, offset teststartvr
add eax, ebp
sub eax, [EP + ebp]     ; = OEP
jmp eax
```

As a result the host program keeps running normally once the virus is done — the hallmark of an infector trying to stay stealthy.

---

## Techniques in `cure.Asm` (disinfection)

`cure.exe` is the counterpart — a cleaner that uses **static imports** (`invoke FindFirstFile, ...`) for simplicity, walks every `*.exe`, and undoes each step of the virus:

1. Check the `'H'` mark at DOS header `+0x20`; skip the file if it is absent.
2. Clear the infection mark.
3. `NumberOfSections -= 1`.
4. Locate the `Virus` section (the last one) and read back its VirtualSize / VirtualAddress / PointerToRawData.
5. **Zero out** that 40-byte section header.
6. `SizeOfImage -= virussize`, `SizeOfHeaders -= 0x100`.
7. Restore the OEP: read the delta stored in the virus body (`virusRawAdd + 0x0E`), compute `OriginalEP = virusEP - delta`, and write it back to `AddressOfEntryPoint`.
8. Zero out all of the virus code bytes in the raw data.
9. Write the file back with size `filesize - 0x1200`, leaving it clean.

Together the infector/cleaner pair shows the full cycle — **infect ↔ restore** — which makes it great for practicing analysis.

---

## Build

Requires the **MASM32 SDK** (installed at `C:\masm32`; the `.inc`/`.lib` files referenced in the source live there).

```powershell
ml /c /coff /Cp virus.Asm
link /SUBSYSTEM:WINDOWS virus.obj
```

```powershell
ml /c /coff /Cp cure.Asm
link /SUBSYSTEM:WINDOWS cure.obj
```

> Only build and run this inside a network-isolated VM with a snapshot you can roll back to.

---

## Limitations / notes

- Infects `*.exe` **only in the current directory**, non-recursive, no network.
- Assumes a few fixed offsets (e.g. the section table at `e_lfanew + 0xF8`), which hold for standard PE32 but not for unusual layouts.
- No PE64 support, no relocation/TLS handling, no encryption/polymorphism (kept simple for readability).
- The payload is intentionally empty — the focus is the **infection mechanism**, not causing harm.
