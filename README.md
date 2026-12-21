# ring-scatter

IoRing V4 scatter-gather file write BOF. Writes arbitrary data to a file on the target host using the `IORING_OP_WRITE_GATHER` kernel dispatch path instead of the standard `NtWriteFile` path.

## How It Works

ring-scatter chains three undocumented behaviors in the Windows I/O Ring subsystem to produce a file write that travels through a kernel code path distinct from ordinary file I/O:

1. **Scatter-gather MDL construction via `IopWriteFileGather`.**
   When the IoRing dispatches opcode 8 (`IORING_OP_WRITE_GATHER`), the kernel routes the operation through `IopIoRingDispatchWriteGather` -> `IopWriteFileGather`, which builds a scatter MDL via `MmProbeAndLockSelectedPages` using per-page `FILE_SEGMENT_ELEMENT` entries. This dispatch path is structurally separate from the normal `NtWriteFile` -> `IopWriteFile` path and exercises different pre-IRP logic.

2. **Undocumented IRP provenance flag `0x200000`.**
   When the IoRing object reference is non-NULL, `IopWriteFileGather` sets `IRP->Flags |= 0x200000` and references the IoRing object with pool tag `IRoI` (0x49526f49) at `IRP+0x60` (`Overlay.AsynchronousParameters`). No known minifilter or ETW consumer inspects this provenance field.

3. **Opaque file handle registration.**
   Pre-registered file handles via `IORING_OP_REGISTER_FILES` become integer indices in the `IORING_OBJECT.RegFiles` kernel-side array. After registration, the actual `HANDLE` value never appears in any subsequent SQE or syscall argument. Handle-argument-based monitoring cannot correlate the write operation back to the target file.

The write itself is page-aligned (required by `FILE_NO_INTERMEDIATE_BUFFERING`). If the payload is not an exact multiple of the page size, ring-scatter reopens the file without that flag and truncates to the exact byte count via `NtSetInformationFile(FileEndOfFileInformation)`.

## Usage

### Cobalt Strike

```
beacon> inline-execute /path/to/ring_scatter.x64.o C:\Temp\out.bin \x00\x01\x02...
```

Arguments are packed in Cobalt Strike's standard format:
- Argument 1 (z-string): target file path (narrow DOS path, e.g. `C:\Temp\out.bin`)
- Argument 2 (b-binary): payload data to write (up to 16 MB)

### COFFLoader64

```
COFFLoader64.exe go ring_scatter.x64.o <target_path> <payload_hex>
```

### cli4bofs

```
cli4bofs exec ring_scatter.x64.o <target_path> <payload_hex>
```

### No-argument guard

Running with no arguments on either loader exits cleanly with error code 0 and prints `no args`. No crash, no access violation.

## Arguments

| # | Type | Description |
|---|------|-------------|
| 1 | z-string | Target file path. Narrow DOS path (e.g. `C:\Windows\Temp\drop.bin`). Converted internally to NT path (`\??\C:\...`). |
| 2 | b-binary | Payload data. Raw bytes to write to the file. Maximum 16 MB. |

## OPSEC Profile

### Syscall discipline

- All NT API calls (`NtCreateFile`, `NtClose`, `NtSetInformationFile`) dispatched via **indirect syscalls** (Hell's Hall SSN resolution + `syscall;ret` gadget within ntdll).
- **Return address spoofing** via naked x64 trampoline (`spoof.h`). The spoofed return address points to a legitimate `ret` gadget within ntdll.
- IoRing user-mode APIs (`CreateIoRing`, `SubmitIoRing`, etc.) are resolved from kernelbase.dll by DJB2 hash. These are ordinary Win32 calls, not syscalls; they are not hooked by most EDR products.

### Module/export resolution

- PEB walk + DJB2 hash for all module and export lookups. **Zero plaintext API name or DLL name strings** in the COFF object.
- No DFR symbols (`NTDLL$...`, `KERNEL32$...`) in the COFF symbol/relocation tables.
- COFF stripped with `objcopy --strip-unneeded`.

### ETW-TI kernel events generated

| Event | Triggering operation | Notes |
|-------|---------------------|-------|
| None from `ALLOCVM_REMOTE` | N/A | No remote memory allocation. |
| None from `WRITEVM_REMOTE` | N/A | No remote memory write. |
| None from `PROTECTEXECVM` | N/A | No executable memory created. Data buffer is RW only. |
| None from `SetContextThread` | N/A | No thread context manipulation. |
| None from `QueueApcThread` | N/A | No APC queuing. |

This BOF performs **local file I/O only** and does not allocate executable memory, modify thread contexts, or perform cross-process operations. The ETW-TI events listed in OPSEC.md section 6.1 are not triggered.

**IoRing-specific ETW**: `NtCreateIoRing` itself emits an ETW event (documented by Yarden Shafir). This is a kernel-level event and cannot be suppressed from user mode.

### Minifilter IRPs generated

| IRP | Operation | Path |
|-----|-----------|------|
| `IRP_MJ_CREATE` | `NtCreateFile` (open/create target file) | Standard create dispatch. Visible to all registered minifilters. |
| `IRP_MJ_WRITE` | `IopWriteFileGather` (scatter-gather write via IoRing) | Dispatched through the `IORING_OP_WRITE_GATHER` path, not the `NtWriteFile` path. The IRP carries flag `0x200000` and an IoRing object reference at `IRP+0x60`. Content-scanning callbacks that assume the standard `IopWriteFile` IRP layout may not process this correctly. |
| `IRP_MJ_SET_INFORMATION` | `NtSetInformationFile(FileEndOfFileInformation)` | Truncation to exact payload size. Only generated when payload is not page-aligned. |
| `IRP_MJ_CLEANUP` / `IRP_MJ_CLOSE` | File handle close | Standard cleanup. |

The write IRP itself **is visible** to filesystem minifilters. The difference is the dispatch path and IRP metadata, not invisibility.

### Kernel callbacks triggered

| Callback | Triggered | Notes |
|----------|-----------|-------|
| `ObRegisterCallbacks` | Yes | At `NtCreateFile` handle creation. Access mask: `FILE_WRITE_DATA \| SYNCHRONIZE` (0x00100002). Minimal mask -- no `FILE_ALL_ACCESS`. |
| `PsSetCreateProcessNotifyRoutine` | No | No process creation. |
| `PsSetCreateThreadNotifyRoutine` | No | No thread creation. |
| `PsSetLoadImageNotifyRoutine` | No | No image loading. |
| `CmRegisterCallbackEx` | No | No registry operations. |

### Handle access masks

| Handle | Access mask | Hold duration |
|--------|-------------|---------------|
| Target file (1st open) | `FILE_WRITE_DATA \| SYNCHRONIZE` (0x00100002) | Opened for IoRing registration and scatter write, closed immediately after IoRing teardown. |
| Target file (2nd open, conditional) | `FILE_WRITE_DATA \| SYNCHRONIZE` (0x00100002) | Opened only for EOF truncation when payload is not page-aligned. Closed immediately after `NtSetInformationFile`. |
| IoRing object | Kernel-managed via `CreateIoRing`/`CloseIoRing` | Created, used for one register + one write operation, then closed. |

No process handles, no thread handles, no section handles.

### Hook evasion status

| Layer | Status |
|-------|--------|
| User-mode ntdll hooks | **Evaded** via indirect syscalls (Hell's Hall + gadget within ntdll). |
| User-mode NtWriteFile hooks | **Bypassed** -- the write does not go through `NtWriteFile` at all. The IoRing submission syscall (`NtSubmitIoRing`) is the kernel entry point. |
| Return address validation | **Spoofed** via `spoof.h` trampoline. Return address on the stack points within ntdll. |
| Kernel ETW-TI | **Not evaded** -- kernel events from `NtCreateIoRing` and `NtCreateFile` fire normally. By design, this BOF minimizes the number and type of events rather than attempting suppression. |
| Kernel ETW call stack collection | **Not evaded** -- kernel-side stack capture (Elastic Security Labs) sees the true caller. User-mode spoofing does not affect this. |
| Filesystem minifilters | **Not evaded** -- `IRP_MJ_WRITE` is generated. The IRP travels a less-common dispatch path with unusual metadata. |

### Sigma rule mappings

| Rule / Detection logic | Applicability | Notes |
|------------------------|---------------|-------|
| Suspicious `NtCreateFile` to sensitive paths | **Applicable** | File creation is visible. Path-based rules will match if writing to monitored directories. |
| `NtWriteFile` monitoring | **Not applicable** | The write does not use `NtWriteFile`. Rules keyed specifically on this API will miss the operation. |
| IoRing creation (`NtCreateIoRing`) | **Applicable** | IoRing creation is uncommon in enterprise environments. Any rule monitoring IoRing syscalls will flag this. |
| Unbacked executable memory | **Not applicable to data** | The payload buffer is `PAGE_READWRITE` only. The BOF code itself runs on the beacon's heap (`MEM_PRIVATE + PAGE_EXECUTE_READ`), which is a structural property of all BOFs. |
| Handle access mask anomalies | **Low signal** | Access mask is minimal (`FILE_WRITE_DATA \| SYNCHRONIZE`). No elevated or suspicious mask values. |
| Scatter-gather IRP metadata | **No known rule** | No public Sigma rule inspects `IRP->Flags & 0x200000` or the `IRoI` tag at `IRP+0x60`. This may change as IoRing usage in offensive tooling becomes documented. |

### Memory residue

- API function pointer table (`g_api`) is zeroed after use.
- No plaintext strings in the COFF `.rdata` section (all resolution by hash).
- DFR symbols stripped from the COFF object.
- `cli4bofs` EAX zeroing via `volatile int g_init` pattern.

## Compatibility

- **OS**: Windows 11 24H2 (build 26100+) only. IoRing V4 and `IORING_OP_WRITE_GATHER` are not available on earlier builds.
- **Architecture**: x64 only. The BOF prints `x64 only` and exits cleanly on x86.
- **Loaders**: Tested on TrustedSec COFFLoader64 and cli4bofs. Both produce exit code 0 with no arguments (null-args guard).

## Build

Requires MinGW-w64 (x86_64-w64-mingw32-gcc).

```
make            # Build ring_scatter.x64.o
make verify     # Check for CRT helpers, DFR symbols, sensitive strings
make clean      # Remove build artifacts
```

The Makefile applies `objcopy --strip-unneeded` automatically.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
