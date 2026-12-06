<#
  tasks.ps1 - task runner for Windows PowerShell (the Makefile has the same targets for bash).

  Purpose : one command per common job, so you do not have to remember module paths.
  Outcome :
    .\tasks.ps1 setup                      # create .venv, install everything, create .env
    .\tasks.ps1 env ollama-json            # switch profile: offline | ollama-json | ollama-mongo | openai | azure-openai | anthropic-ollama | lmstudio
    .\tasks.ps1 ingest                     # (re)build the knowledge vectors for the current embeddings
    .\tasks.ps1 doctor                     # check LLM, embeddings and vector store
    .\tasks.ps1 demo                       # end-to-end run in the terminal
    .\tasks.ps1 run                        # API on http://localhost:8000/docs
    .\tasks.ps1 test | eval | scale | mongo-up | mongo-down

  If scripts are blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
#>
# first argument = task name, second = optional argument (profile name, demo option)
param([Parameter(Position = 0)][string]$Task = "help", [Parameter(Position = 1)][string]$Arg = "")
# stop on the first error
$ErrorActionPreference = "Stop"
# always run from the repository folder, wherever the script was called from
Set-Location $PSScriptRoot
# use the virtual environment's Python if it exists, otherwise the one on PATH
$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }

switch ($Task) {
  "setup" {
    if (-not (Test-Path ".venv")) { python -m venv .venv }        # create the virtual environment once
    $py = ".venv\Scripts\python.exe"
    & $py -m pip install --upgrade pip
    & $py -m pip install -e ".[all]"                              # editable install with all provider extras
    if (-not (Test-Path ".env")) { Copy-Item .env.example .env }  # offline defaults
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
  "ingest" { & $py -m scripts.ingest_knowledge --force }             # rebuild data/vectors/knowledge.json or the Mongo collection
  "doctor" { & $py -m scripts.doctor }                               # OK/FAIL per component
  "demo" { & $py -m scripts.demo $Arg }                              # e.g. .\tasks.ps1 demo --decision=reject
  "run" { & $py -m uvicorn app.main:app --reload --port 8000 }       # http://localhost:8000/docs
  "test" { & $py -m pytest -q }                                      # offline test suite
  "eval" { & $py -m itdr.evaluate }                                  # writes data\eval\a6_report.json
  "scale" { & $py -m scripts.a6_scale }                              # 200 / 500 / 2,000 users
  "mongo-up" { docker compose up -d mongo }                          # MongoDB with vector search
  "mongo-down" { docker compose down }
  default { Get-Content $PSCommandPath -TotalCount 18 | Select-Object -Skip 1 }   # print the help block above
}
