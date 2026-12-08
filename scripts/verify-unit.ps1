$ErrorActionPreference = "Stop"

# Offline core-logic subset: no Docker, PostgreSQL or Redis is used.
# The fixed KEK below is a public test vector, never a production secret.
$env:APP_KMS_BACKEND = "local-stub"
$env:APP_KMS_MASTER_KEY_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

Write-Host "Running offline unit subset (no external services)..."
$python = (Get-Command python.exe -ErrorAction Stop).Source
& $python -m pytest tests/unit -q
exit $LASTEXITCODE
