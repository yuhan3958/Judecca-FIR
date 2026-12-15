[CmdletBinding()]
param(
    [string] $Seed = 'dist/windows-x86_64/judeccaFIR.exe',
    [string] $ToolchainBin,
    [string] $Output = 'dist/windows-x86_64/judeccaFIR.exe'
)

$ErrorActionPreference = 'Stop'
$seedExe = (Resolve-Path -LiteralPath $Seed).Path
$root = Split-Path -Parent $PSScriptRoot
$toolDir = if ($ToolchainBin) { (Resolve-Path -LiteralPath $ToolchainBin).Path }
$saved = @{}
foreach ($name in 'JUDECCA_CC', 'JUDECCA_LD', 'JUDECCA_WIN_ABI_OBJ', 'PATH') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

Push-Location $root
try {
    if ($toolDir) {
        $env:PATH = "$toolDir;$env:PATH"
        $env:JUDECCA_CC = Join-Path $toolDir 'gcc.exe'
        $env:JUDECCA_LD = Join-Path $toolDir 'ld.exe'
    }
    $cc = if ($env:JUDECCA_CC) { $env:JUDECCA_CC } else { 'gcc.exe' }
    $work = Join-Path (Join-Path $root 'out/windows-selfhost') ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $bootstrap = Join-Path $work 'seed.exe'
    Copy-Item -LiteralPath $seedExe -Destination $bootstrap
    $abi = Join-Path $work 'abi.obj'
    & $cc -c runtime/selfhost_win_abi.S -o $abi
    if ($LASTEXITCODE -ne 0) { throw "ABI assembly failed ($LASTEXITCODE)" }
    $env:JUDECCA_WIN_ABI_OBJ = $abi
    & $bootstrap selfc build-standalone $Output --self-dir compiler-self --driver-c runtime/selfhost_driver.c --work-dir $work
    if ($LASTEXITCODE -ne 0) { throw "Windows fixed-point bootstrap failed ($LASTEXITCODE)" }
    & (Resolve-Path -LiteralPath $Output).Path --version
    if ($LASTEXITCODE -ne 0) { throw "Built compiler failed to start ($LASTEXITCODE)" }
} finally {
    Pop-Location
    foreach ($name in $saved.Keys) {
        [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process')
    }
}
