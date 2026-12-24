$ErrorActionPreference = "Continue"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PidFile = Join-Path $RepoRoot ".self_cyber_home_pids.json"

if (-not (Test-Path $PidFile)) {
    Write-Host "No tracked PID file found ($PidFile). Nothing to stop."
    exit 0
}

try {
    $state = Get-Content $PidFile -Raw | ConvertFrom-Json
} catch {
    Write-Warning "Could not parse $PidFile. Removing stale file."
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    exit 1
}

function Stop-TrackedProcess([string]$Name, $ProcessId) {
    if (-not $ProcessId) {
        Write-Host "$Name is not tracked."
        return
    }
    $id = [int]$ProcessId
    $proc = Get-Process -Id $id -ErrorAction SilentlyContinue
    if (-not $proc) {
        Write-Host "$Name (PID $id) is not running."
        return
    }
    try {
        # Use taskkill /T /F so child node/vite processes started by npm.cmd also close cleanly
        & taskkill /PID $id /T /F | Out-Null
        Write-Host "Stopped $Name (PID $id)."
    } catch {
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
        Write-Host "Force-stopped $Name (PID $id)."
    }
}

Stop-TrackedProcess -Name "Backend" -ProcessId $state.backend_pid
Stop-TrackedProcess -Name "Frontend" -ProcessId $state.frontend_pid

Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
Write-Host "Cleared PID file."
