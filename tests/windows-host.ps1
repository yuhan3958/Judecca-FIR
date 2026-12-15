param([Parameter(Mandatory)] [string] $Compiler)

$ErrorActionPreference = 'Stop'
$compilerExe = (Resolve-Path -LiteralPath $Compiler).Path
$root = Split-Path -Parent $PSScriptRoot
$workName = 'Windows host ' + [char]0xD55C + [char]0xAE00 + ' ' + [Guid]::NewGuid().ToString('N')
$work = Join-Path (Join-Path $root 'out') $workName
New-Item -ItemType Directory -Force $work | Out-Null

function Invoke-Checked([string] $Program, [string[]] $Arguments, [int] $Expected = 0) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne $Expected) {
        throw "$Program returned $LASTEXITCODE (expected $Expected)"
    }
}

function Write-Source([string] $Path, [string] $Contents) {
    [IO.File]::WriteAllText((Join-Path (Get-Location).Path $Path), $Contents)
}

Push-Location $work
try {
    Invoke-Checked $compilerExe @('--version')
    Invoke-Checked $compilerExe @('--help')
    Invoke-Checked node @("$root/tests/lsp_protocol.cjs", $compilerExe, 'lsp')
    Write-Source 'thread.jds' @'
word u64;
fn worker(handle: word) -> word {
    atomic_add(handle, 42);
    return 0;
}
fn main() -> word {
    let handle: word = atomic_new(0);
    let thread: word = thread_spawn(worker, handle);
    thread_join(thread);
    return atomic_load(handle);
}
'@
    $savedRuntime = $env:JUDECCA_STDLIB_RT_C
    try {
        $env:JUDECCA_STDLIB_RT_C = Join-Path $root 'runtime/fir_stdlib_rt.c'
        Invoke-Checked $compilerExe @('build', 'thread.jds', '--with-stdlib', '-o', 'thread.exe')
        Invoke-Checked './thread.exe' @() 42
    } finally {
        $env:JUDECCA_STDLIB_RT_C = $savedRuntime
    }
    Invoke-Checked $compilerExe @('pkg', 'init', 'hello')
    Invoke-Checked $compilerExe @('pkg', 'init', 'localmath')
    Invoke-Checked $compilerExe @('pkg', 'init', 'gitmath')
    Write-Source 'localmath/src/main.jds' "word u8;`nfn triple(x: word) -> word { return x * 3; }`n"
    Write-Source 'gitmath/src/main.jds' "word u8;`nfn double(x: word) -> word { return x * 2; }`n"
    Invoke-Checked git @('-C', 'gitmath', 'init')
    Invoke-Checked git @('-C', 'gitmath', 'add', 'src', 'judecca.toml')
    Invoke-Checked git @('-C', 'gitmath', '-c', 'user.name=Judecca CI', '-c',
        'user.email=ci@example.invalid', 'commit', '--allow-empty', '-m', 'Test Git package')
    $gitUri = ([uri](Join-Path $work 'gitmath')).AbsoluteUri
    if (!$gitUri) { throw 'Could not construct Git dependency URI' }
    Push-Location hello
    try {
        Invoke-Checked $compilerExe @('pkg', 'build')
        Invoke-Checked './hello.exe'
        Invoke-Checked $compilerExe @('pkg', 'run')
        Invoke-Checked $compilerExe @('pkg', 'add', 'localmath', '../localmath')
        Invoke-Checked $compilerExe @('pkg', 'add', 'gitmath', $gitUri)
        Invoke-Checked $compilerExe @('pkg', 'install')
        Invoke-Checked $compilerExe @('pkg', 'list')
        if (!(Test-Path judecca.lock)) { throw 'Package lockfile missing' }
        Write-Source 'src/main.jds' "word u8;`nfn main() -> word { return triple(10) + double(6); }`n"
        Invoke-Checked $compilerExe @('pkg', 'build')
        Invoke-Checked './hello.exe' @() 42
        Invoke-Checked $compilerExe @('pkg', 'run') 42
        [IO.File]::AppendAllText((Join-Path $work 'localmath/src/main.jds'), "`n// changed`n")
        $savedPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $diagnostic = & $compilerExe pkg install 2>&1
            $installStatus = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $savedPreference
        }
        if ($installStatus -eq 0 -or ($diagnostic -join "`n") -notmatch 'lockfile digest mismatch') {
            throw "Expected lockfile integrity error, received $diagnostic"
        }
    } finally {
        Pop-Location
    }
} finally {
    Pop-Location
}

Write-Output 'Windows host, stdlib, package manager and LSP tests passed.'
exit 0
