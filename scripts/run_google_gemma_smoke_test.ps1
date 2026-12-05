$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Python = Join-Path $ProjectRoot '.venv-phase1\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    throw 'The project .venv-phase1 Python interpreter was not found.'
}

Push-Location $ProjectRoot
try {
    & $Python -m phase2.llm.google_gemma_smoke_test
    $SmokeExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}
exit $SmokeExitCode
