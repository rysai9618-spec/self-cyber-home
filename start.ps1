$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PidFile = Join-Path $RepoRoot ".self_cyber_home_pids.json"
$BackendPython = Join-Path $RepoRoot "backend\.venv\Scripts\python.exe"
$BackendDir = Join-Path $RepoRoot "backend"
$FrontendDir = Join-Path $RepoRoot "frontend"

function Test-PidRunning([int]$ProcessId) {
    if ($ProcessId -le 0) { return $false }
    try {
        $proc = Get-Process -Id $ProcessId -ErrorAction Stop
        return (-not $proc.HasExited)
    } catch {
        return $false
    }
}

$state = @{
    backend_pid = $null
    frontend_pid = $null
}

if (Test-Path $PidFile) {
    try {
        $loaded = Get-Content $PidFile -Raw | ConvertFrom-Json
        if ($loaded.backend_pid -and (Test-PidRunning $loaded.backend_pid)) {
            $state.backend_pid = [int]$loaded.backend_pid
        }
        if ($loaded.frontend_pid -and (Test-PidRunning $loaded.frontend_pid)) {
            $state.frontend_pid = [int]$loaded.frontend_pid
        }
    } catch {
        # Ignore stale or unreadable PID file
    }
}

if (-not (Test-Path $BackendPython)) {
    Write-Error "Backend virtual environment not found at $BackendPython"
    exit 1
}

if ($state.backend_pid) {
    Write-Host "Backend already running (PID $($state.backend_pid)) on http://127.0.0.1:8000"
} else {
    $backendProc = Start-Process -FilePath $BackendPython `
        -ArgumentList "-m", "uvicorn", "app.main:app", "--app-dir", "backend", "--host", "127.0.0.1", "--port", "8000" `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Hidden `
        -PassThru
    $state.backend_pid = $backendProc.Id
    Write-Host "Started backend (PID $($state.backend_pid)) on http://127.0.0.1:8000"
}

if ($state.frontend_pid) {
    Write-Host "Frontend already running (PID $($state.frontend_pid)) on http://127.0.0.1:5173"
} else {
    $npmCmd = (Get-Command npm.cmd -ErrorAction SilentlyContinue).Source
    if (-not $npmCmd) {
        $npmCmd = "npm.cmd"
    }
    $frontendProc = Start-Process -FilePath $npmCmd `
        -ArgumentList "run", "dev" `
        -WorkingDirectory $FrontendDir `
        -WindowStyle Hidden `
        -PassThru
    $state.frontend_pid = $frontendProc.Id
    Write-Host "Started frontend (PID $($state.frontend_pid)) on http://127.0.0.1:5173"
}

$state | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8
Write-Host "PIDs saved to $PidFile. Run .\stop.ps1 to stop both services."
