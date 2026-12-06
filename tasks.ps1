<#
  Task runner for Windows PowerShell (the Makefile has the same targets for bash).

    .\tasks.ps1 setup                      # venv + install (offline profile)
    .\tasks.ps1 env ollama-json            # switch profile: offline | ollama-json | ollama-mongo | openai | azure-openai | anthropic-ollama | lmstudio
    .\tasks.ps1 ingest                     # (re)build the knowledge vectors for the current embeddings
    .\tasks.ps1 doctor                     # check LLM, embeddings and vector store
    .\tasks.ps1 demo                       # end-to-end run in the terminal
    .\tasks.ps1 run                        # API on http://localhost:8000/docs
    .\tasks.ps1 test | eval | scale | mongo-up | mongo-down

  If scripts are blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
#>
param([Parameter(Position = 0)][string]$Task = "help", [Parameter(Position = 1)][string]$Arg = "")
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }

switch ($Task) {
  "setup" {
    if (-not (Test-Path ".venv")) { python -m venv .venv }
    $py = ".venv\Scripts\python.exe"
    & $py -m pip install --upgrade pip
    & $py -m pip install -e ".[all]"
    if (-not (Test-Path ".env")) { Copy-Item .env.example .env }
    Write-Host "Done. Activate with: .\.venv\Scripts\Activate.ps1"
  }
  "env" {
    if (-not $Arg) { throw "usage: .\tasks.ps1 env <profile>   (files in env\)" }
    $profileFile = "env\$Arg.env"
    if (-not (Test-Path $profileFile)) { throw "no such profile: $profileFile" }
    # .env.example first, the profile after it: later values win
    Get-Content .env.example, $profileFile | Set-Content -Encoding utf8 .env
    Write-Host "Wrote .env from .env.example + $profileFile"
    Write-Host "If the embedding settings changed, run: .\tasks.ps1 ingest"
  }
  "ingest" { & $py -m scripts.ingest_knowledge --force }
  "doctor" { & $py -m scripts.doctor }
  "demo" { & $py -m scripts.demo $Arg }
  "run" { & $py -m uvicorn app.main:app --reload --port 8000 }
  "test" { & $py -m pytest -q }
  "eval" { & $py -m itdr.evaluate }
  "scale" { & $py -m scripts.a6_scale }
  "mongo-up" { docker compose up -d mongo }
  "mongo-down" { docker compose down }
  default { Get-Content $PSCommandPath -TotalCount 15 | Select-Object -Skip 1 }
}
