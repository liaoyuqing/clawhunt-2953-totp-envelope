$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = (Get-Command python.exe -ErrorAction Stop).Source
$script = Join-Path $root "scripts/verify.py"
$process = Start-Process -FilePath $python -ArgumentList $script -Wait -PassThru -NoNewWindow
exit $process.ExitCode
