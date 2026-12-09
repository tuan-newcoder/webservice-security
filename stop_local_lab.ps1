$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PidFile = Join-Path $Root ".lab_pids.json"

if (Test-Path $PidFile) {
    $data = Get-Content $PidFile -Raw | ConvertFrom-Json
    foreach ($procId in $data.pids) {
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    Write-Host "Stopped PayHub Local Lab processes." -ForegroundColor Yellow
} else {
    Write-Host "No running lab PID file found."
}
