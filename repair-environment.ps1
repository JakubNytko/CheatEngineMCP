param([string]$PythonPath)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

function Resolve-PythonExecutable {
    param([string]$ExplicitPath)
    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath)) {
            throw "Specified -PythonPath does not exist: $ExplicitPath"
        }
        return $ExplicitPath
    }

    # 1. Try existing .venv/pyvenv.cfg home directory
    $cfg = Join-Path $PSScriptRoot '.venv\pyvenv.cfg'
    if (Test-Path -LiteralPath $cfg) {
        $line = Get-Content -LiteralPath $cfg | Where-Object { $_ -match '^home = ' } | Select-Object -First 1
        if ($line) {
            $candidate = Join-Path ($line -replace '^home = ', '').Trim() 'python.exe'
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }

    # 2. Fall back to Windows Python Launcher (py -3)
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        try {
            $resolved = (& $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1).Trim()
            if ($resolved -and (Test-Path -LiteralPath $resolved)) { return $resolved }
        } catch {}
    }

    # 3. Fall back to python on PATH (excluding Windows Store stub / broken .venv)
    foreach ($cmd in (Get-Command python -All -ErrorAction SilentlyContinue)) {
        $src = $cmd.Source
        if (-not $src -or $src -like '*\WindowsApps\*' -or $src -like (Join-Path $PSScriptRoot '.venv\*')) {
            continue
        }
        if (Test-Path -LiteralPath $src) { return $src }
    }

    throw 'No Python 3.11+ interpreter found. Install Python 3.11+ or pass -PythonPath <full-path-to-python.exe>.'
}

$PythonPath = Resolve-PythonExecutable -ExplicitPath $PythonPath

# Verify Python 3.11+
$verCheck = & $PythonPath -c "import sys; print(int(sys.version_info >= (3, 11)), sys.version.split()[0])"
if ($LASTEXITCODE -ne 0 -or -not ($verCheck -match '^1 ')) {
    throw "Python 3.11+ is required; found '$verCheck' at $PythonPath."
}
Write-Output "Using Python: $PythonPath"

$scratch = Join-Path $PSScriptRoot ('.repair-tmp\install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch -Force | Out-Null
$prevTemp = $env:TEMP
$prevTmp = $env:TMP
$env:TEMP = $scratch
$env:TMP = $scratch
try {
    & $PythonPath -m venv --clear .venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not repair the virtual environment.' }
    & .\.venv\Scripts\python.exe -m pip install -r MCP_Server\requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed. Check network access and retry.' }
    & .\.venv\Scripts\python.exe check-connection.py --offline
    if ($LASTEXITCODE -ne 0) { throw 'MCP startup check failed.' }
    Write-Output 'Environment ready. Open bridge-panel.cmd to check Cheat Engine.'
} finally {
    $env:TEMP = $prevTemp
    $env:TMP = $prevTmp
    $scratchPath = [IO.Path]::GetFullPath($scratch)
    $parent = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '.repair-tmp'))
    if ([IO.Path]::GetDirectoryName($scratchPath) -eq $parent -and
        [IO.Path]::GetFileName($scratchPath) -match '^install-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $scratchPath -Recurse -Force -ErrorAction SilentlyContinue
    }
}
