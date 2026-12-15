# Judecca FIR on Windows

The Windows host uses Windows x86-64 and MinGW-w64 GCC and GNU binutils. The
compiler runs directly in PowerShell. Install Git for Git package dependencies
and put the MinGW-w64 `bin` directory on `PATH` for building programs. The
compiler can also read the GCC and linker paths from `JUDECCA_CC` and
`JUDECCA_LD`. Keep the packaged `runtime` directory next to the executable
for `--with-stdlib` builds.

Windows package builds and runs use the native C build path. FIR2 execution
and FIRL leases on generated Windows executables are currently unavailable.

## Run from the CI artifact

Compare the archive hash with the published checksum, then extract the archive
and open its directory in PowerShell.

```powershell
Get-FileHash .\judeccaFIR-windows-x86_64.zip -Algorithm SHA256
```

```powershell
.\judeccaFIR.exe --version
.\judeccaFIR.exe --help
.\judeccaFIR.exe pkg init hello
Set-Location hello
..\judeccaFIR.exe pkg build
..\judeccaFIR.exe pkg run
```

In IntelliJ IDEA, configure the existing LSP client to launch the full path to
`judeccaFIR.exe` with the single argument `lsp`. The process uses framed
JSON-RPC on its standard input and output.

## Bootstrap

On Linux x86-64, place the upstream Linux compiler in the checkout as
`judeccaFIR` and install a MinGW-w64 cross toolchain.

```bash
make windows-bootstrap
```

Set `JUDECCA`, `HOST_CC`, `WINDOWS_CC` or `WINDOWS_LD` to override the tool
paths. The cross build creates `dist/windows-x86_64/judeccaFIR.exe` as the
Windows bootstrap seed.

On Windows x86-64, run this from the checkout with MinGW-w64 on `PATH`.

```powershell
.\scripts\build-windows.ps1
```

Use `-Seed` to select another Windows bootstrap seed and `-ToolchainBin` to
point to another MinGW-w64 installation. The script runs B1 and B2 on Windows
and compares both the compiler objects and PE executables byte for byte before
linking the distribution binary.

```powershell
.\tests\windows-components.ps1
.\tests\windows-host.ps1 -Compiler dist/windows-x86_64/judeccaFIR.exe
.\scripts\package-windows.ps1
```

The packaging script inspects imported DLLs and writes the ZIP and its SHA-256
file under `dist`.
