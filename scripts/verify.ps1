$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$pgPort = if ($env:POSTGRES_PORT) { $env:POSTGRES_PORT } else { "5433" }
$redisPort = if ($env:REDIS_PORT) { $env:REDIS_PORT } else { "6379" }
$env:POSTGRES_PORT = $pgPort
$env:REDIS_PORT = $redisPort
$env:POSTGRES_USER = "iam"
$env:POSTGRES_DB = "iam_totp_test"
$env:POSTGRES_PASSWORD = "iam"
$composeArgs = @("-f", "compose.yaml", "-f", "compose.test.yaml")
$exitCode = 1

function Wait-Healthy([string]$Name) {
    $deadline = (Get-Date).AddMinutes(3)
    while ((Get-Date) -lt $deadline) {
        $status = & docker inspect --format '{{.State.Health.Status}}' $Name 2>$null
        if ($LASTEXITCODE -eq 0 -and $status -eq "healthy") { return }
        Start-Sleep -Seconds 2
    }
    throw "container $Name did not become healthy within 3 minutes"
}

try {
    & docker compose @composeArgs up -d postgres redis 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker compose up failed" }
    Wait-Healthy "iam-totp-pg"
    Wait-Healthy "iam-totp-redis"

    $dbUser = "iam"
    $dbPassword = "iam"
    $env:TEST_DATABASE_URL = "postgresql+psycopg://${dbUser}:${dbPassword}@127.0.0.1:$pgPort/iam_totp_test"
    $env:TEST_REDIS_URL = "redis://127.0.0.1:$redisPort/5"
    & python -m pytest -q
    $exitCode = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = "Continue"
    & docker compose @composeArgs down -v 2>&1 | Out-Null
}
exit $exitCode