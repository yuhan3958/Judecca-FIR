$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $directory = 'dist/windows-x86_64'
    $exe = Join-Path $directory 'judeccaFIR.exe'
    $imports = & objdump -p $exe
    if ($LASTEXITCODE -ne 0) { throw 'PE import inspection failed' }
    $dlls = @($imports | Select-String 'DLL Name:\s*(\S+)' |
        ForEach-Object { $_.Matches[0].Groups[1].Value })
    if (!$dlls.Count) { throw 'PE import table is empty' }
    foreach ($dll in $dlls) {
        if ($dll -match '^(msys|cygwin|libgcc|libwinpthread|libstdc\+\+)' -or
            ($dll -notmatch '^api-ms-win-' -and !(Test-Path (Join-Path "$env:SystemRoot/System32" $dll)))) {
            throw "Unexpected runtime DLL $dll"
        }
    }
    Write-Output ($dlls -join ', ')
    $runtime = Join-Path $directory 'runtime'
    New-Item -ItemType Directory -Force $runtime | Out-Null
    Copy-Item runtime/fir_stdlib_rt.c, runtime/fir_net_json_rt.c, runtime/fir_sync_rt.c,
        runtime/fir_ffi_gl3d_rt.c, runtime/fir_vulkan_rt.c $runtime
    Copy-Item docs/Windows.md, LICENSE $directory
    $zip = 'dist/judeccaFIR-windows-x86_64.zip'
    Compress-Archive -Path "$directory/*" -DestinationPath $zip -Force
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $(Split-Path -Leaf $zip)" | Set-Content -Encoding ascii "$zip.sha256"
} finally {
    Pop-Location
}
