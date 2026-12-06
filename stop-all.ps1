<#
=============================================================================
 stop-all.ps1 - stop the services started by start-all.ps1 (or start-all.sh in Git Bash)

 Purpose : read logs\.pids\<service>.pid and end each service with its whole process tree
           (cmd.exe -> python / npm -> node -> next workers) using taskkill /T /F, in reverse start order
           (frontend, backend, agent). Appends a "stopped" line to each service's log.
 Usage   : .\stop-all.ps1                 stop everything
           .\stop-all.ps1 frontend        stop only some services
 Used by : you, and start-all.ps1 -Follow (on Ctrl+C).
=============================================================================
#>
param([Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Services)
$LogDir = Join-Path $PSScriptRoot "logs"
$PidDir = Join-Path $LogDir ".pids"
$Utf8 = New-Object System.Text.UTF8Encoding $false
New-Item -ItemType Directory -Force -Path $PidDir | Out-Null      # logs\ may have been deleted: recreate it
if (-not $Services -or $Services.Count -eq 0) { $Services = @("frontend", "backend", "agent") }

foreach ($s in $Services) {
  if ($s -notin @("agent", "backend", "frontend")) { Write-Host "unknown service '$s' (agent | backend | frontend)"; continue }
  $pidFile = Join-Path $PidDir "$s.pid"
  $winFile = Join-Path $PidDir "$s.winpid"                     # written by start-all.sh under Git Bash
  $procId = if (Test-Path $winFile) { [int](Get-Content $winFile) } elseif (Test-Path $pidFile) { [int](Get-Content $pidFile) } else { $null }
  if (-not $procId -or -not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
    Write-Host ("  --  {0,-9} not running" -f $s)
  } else {
    taskkill /PID $procId /T /F | Out-Null                    # the service and every child process
    [System.IO.File]::AppendAllText((Join-Path $LogDir "$s.log"), ("===== {0} {1} stopped (stop-all.ps1) =====`r`n" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $s), $Utf8)
    Write-Host ("  ok  {0,-9} stopped (pid {1})" -f $s, $procId) -ForegroundColor Green
  }
  Remove-Item -Force -ErrorAction SilentlyContinue $pidFile, $winFile
}
