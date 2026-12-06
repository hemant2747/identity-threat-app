<#
=============================================================================
 stop-all.ps1 - stop the services started by start-all.ps1 (or start-all.sh in Git Bash)

 Purpose : read .run\<service>.pid and end each service with its whole process tree
           (cmd.exe -> log runner -> python / npm -> node -> next workers) using taskkill /T /F, in reverse start
           order (frontend, backend, agent). Appends a "stopped" line to each service's log (recreating logs\ if
           it was deleted). Pid files of a run started by an older start-all (logs\.pids\) are read too.
 Usage   : .\stop-all.ps1                 stop everything
           .\stop-all.ps1 frontend        stop only some services
 Used by : you, and start-all.ps1 -Follow (on Ctrl+C).
=============================================================================
#>
param([Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Services)
$LogDir = Join-Path $PSScriptRoot "logs"                          # one log per service
$RunDir = Join-Path $PSScriptRoot ".run"                          # pid files written by start-all
$OldPidDir = Join-Path $LogDir ".pids"                            # where older versions kept them
$Utf8 = New-Object System.Text.UTF8Encoding $false
if (-not $Services -or $Services.Count -eq 0) { $Services = @("frontend", "backend", "agent") }

foreach ($s in $Services) {
  if ($s -notin @("agent", "backend", "frontend")) { Write-Host "unknown service '$s' (agent | backend | frontend)"; continue }
  $dir = if (Test-Path (Join-Path $RunDir "$s.pid")) { $RunDir } else { $OldPidDir }   # older start-all: logs\.pids
  $pidFile = Join-Path $dir "$s.pid"
  $winFile = Join-Path $dir "$s.winpid"                        # written by start-all.sh under Git Bash
  $procId = if (Test-Path $winFile) { [int](Get-Content $winFile) } elseif (Test-Path $pidFile) { [int](Get-Content $pidFile) } else { $null }
  if (-not $procId -or -not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
    Write-Host ("  --  {0,-9} not running" -f $s)
  } else {
    taskkill /PID $procId /T /F | Out-Null                    # the service and every child process
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null  # logs\ may have been deleted: recreate it
    [System.IO.File]::AppendAllText((Join-Path $LogDir "$s.log"), ("===== {0} {1} stopped (stop-all.ps1) =====`r`n" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $s), $Utf8)
    Write-Host ("  ok  {0,-9} stopped (pid {1})" -f $s, $procId) -ForegroundColor Green
  }
  Remove-Item -Force -ErrorAction SilentlyContinue $pidFile, $winFile, (Join-Path $RunDir "$s.out")
}
