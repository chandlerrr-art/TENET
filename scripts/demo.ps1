[CmdletBinding()]
param(
  [string]$Target,
  [string]$Test,
  [string]$GoodRev,
  [switch]$DryRun,
  [switch]$Live,
  [string]$OutDir = (Join-Path $env:LOCALAPPDATA "tenet\demo")
)
$ErrorActionPreference = "Stop"
$TenetRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Repos = @($TenetRoot); if ($Target) { $Repos += (Resolve-Path $Target).Path }
$script:Failed = $false

function Get-Dirty([string]$Repo) {
  $out = git -C $Repo status --porcelain --untracked-files=all
  return @($out | Where-Object { $_ })
}
function Test-Clean([string]$Label) {
  foreach ($r in $Repos) {
    $d = Get-Dirty $r
    if ($d.Count) { Write-Host "[$Label] DIRTY: $r" -ForegroundColor Red; $d | ForEach-Object { "    $_" }; $script:Failed = $true }
    else { Write-Host "[$Label] clean: $r" -ForegroundColor Green }
  }
}

Test-Clean "pre"
if ($script:Failed) { throw "Start from a clean working tree (commit/stash first)." }
foreach ($r in $Repos) { Write-Host ("branch
  {0}: {1}" -f $r, (git -C $r status --short --branch | Select-Object -First 1)) }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$py = (Get-Command python).Source
$demoArgs = @("scripts/demo_run.py", "--output-dir", $OutDir); if (-not $Live) { $demoArgs += "--offline" }

Push-Location $TenetRoot
try {
  Write-Host "`n== Fixture demo + audit verification ==" -ForegroundColor Cyan
  & $py @demoArgs
  if ($LASTEXITCODE) { throw "fixture demo failed (exit $LASTEXITCODE)" }
  & $py -c "from pathlib import Path; from src.core.audit import verify_audit; import sys; p=list(Path(sys.argv[1]).rglob('run_*.jsonl')); assert p and all(verify_audit(x) for x in p); print(f'verified {len(p)} traces')" (Join-Path $OutDir "traces")
  if ($LASTEXITCODE) { throw "audit verification failed" }

  if ($Target) {
    Write-Host "`n== TENET against $Target (target .venv is auto-detected) ==" -ForegroundColor Cyan
    $cli = @("-m", "src.main", "--repo", $Target, "--no-tui",
             "--traces-dir", (Join-Path $OutDir "traces-target"), "--artifacts-dir", (Join-Path $OutDir "artifacts-target"))
    if ($Test)    { $cli += @("--test", $Test) }
    if ($GoodRev) { $cli += @("--good-rev", $GoodRev) }
    if ($DryRun)  { $cli += "--dry-run" }
    if (-not $Live) { $env:MOCK_LLM = "true" }
    & $py @cli
    $code = $LASTEXITCODE
    Write-Host "tenet exit code: $code"
    if ($code -notin 0, 2) { $script:Failed = $true }
  }
}
finally { Pop-Location; Remove-Item Env:MOCK_LLM -ErrorAction SilentlyContinue }

Write-Host "`n== Post-run clean-state check ==" -ForegroundColor Cyan
Test-Clean "post"
Write-Host "Outputs: $OutDir"
if ($script:Failed) { exit 1 }
