$ErrorActionPreference = 'Stop'

function Invoke-Checked([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed ($LASTEXITCODE)" }
}

$work = 'out/windows-components'
New-Item -ItemType Directory -Force $work | Out-Null
Invoke-Checked gcc @('-std=c11', '-O2', 'tests/windows_coff_fixture.c', '-o', "$work/fixture.exe")
Invoke-Checked "$work/fixture.exe" @("$work/entry.obj", "$work/helper.obj")
Invoke-Checked ld @('-r', '--no-insert-timestamp', '-o', "$work/group.obj", "$work/entry.obj", "$work/helper.obj")
Invoke-Checked gcc @('-static', 'tests/windows_coff_runner.c', "$work/group.obj", '-o', "$work/coff.exe")
Invoke-Checked "$work/coff.exe"
Invoke-Checked gcc @('-static', '-O2', '-mno-red-zone', 'tests/windows_abi_runner.c',
    'tests/windows_abi_entry.S', 'runtime/selfhost_win_abi.S', '-o', "$work/abi.exe")
Invoke-Checked "$work/abi.exe"
Invoke-Checked gcc @('-std=c11', '-municode', 'tests/windows_process_runner.c', '-o', "$work/process.exe")
Invoke-Checked "$work/process.exe"
Invoke-Checked gcc @('-std=c11', 'tests/lsp_runner.c', '-o', "$work/lsp.exe")
Invoke-Checked node @('tests/lsp_protocol.cjs', "$work/lsp.exe")
Invoke-Checked gcc @('-std=c11', '-O2', '-static', 'tests/windows_stdlib_runner.c',
    '-lws2_32', '-lgdi32', '-lwinpthread', '-o', "$work/stdlib.exe")
Invoke-Checked "$work/stdlib.exe"
