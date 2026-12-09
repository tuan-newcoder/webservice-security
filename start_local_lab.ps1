param(
    [ValidateSet("vulnerable", "patched")]
    [string]$Mode = "vulnerable"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PidFile = Join-Path $Root ".lab_pids.json"

if (Test-Path $PidFile) {
    & (Join-Path $Root "stop_local_lab.ps1")
}

$env:SECURITY_MODE = $Mode
if ($Mode -eq "patched") {
    $env:WAF_MODE = "On"
    $env:RATE_LIMIT_ENABLED = "true"
} else {
    $env:WAF_MODE = "DetectionOnly"
    $env:RATE_LIMIT_ENABLED = "false"
}
$env:BIND_HOST = "127.0.0.1"
$env:LOG_DIR = Join-Path $Root "logs"
$env:APP_LOG_PATH = Join-Path $env:LOG_DIR "app_security.jsonl"
New-Item -ItemType Directory -Force -Path $env:LOG_DIR | Out-Null

$pRest = Start-Process -FilePath "node"   -ArgumentList "services\rest-service\src\app.js"   -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $env:LOG_DIR "rest.out.log") -RedirectStandardError (Join-Path $env:LOG_DIR "rest.err.log") -PassThru -WindowStyle Hidden
$pSoap = Start-Process -FilePath "python" -ArgumentList "services\soap-service\app.py"       -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $env:LOG_DIR "soap.out.log") -RedirectStandardError (Join-Path $env:LOG_DIR "soap.err.log") -PassThru -WindowStyle Hidden
$pSiem = Start-Process -FilePath "python" -ArgumentList "siem-monitoring\siem_server.py"      -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $env:LOG_DIR "siem.out.log") -RedirectStandardError (Join-Path $env:LOG_DIR "siem.err.log") -PassThru -WindowStyle Hidden
$pGw   = Start-Process -FilePath "node"   -ArgumentList "edge-gateway\gateway-server.js"     -WorkingDirectory $Root -RedirectStandardOutput (Join-Path $env:LOG_DIR "gw.out.log")   -RedirectStandardError (Join-Path $env:LOG_DIR "gw.err.log")   -PassThru -WindowStyle Hidden

@{
    mode = $Mode
    pids = @($pRest.Id, $pSoap.Id, $pSiem.Id, $pGw.Id)
} | ConvertTo-Json | Set-Content -Encoding UTF8 $PidFile

$requiredPorts = @(3000, 3001, 8000, 8443)
$deadline = (Get-Date).AddSeconds(15)
$allReady = $false
while ((Get-Date) -lt $deadline) {
    $listening = @()
    foreach ($port in $requiredPorts) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $client.BeginConnect("127.0.0.1", $port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(150, $false) -and $client.Connected) {
                $listening += $port
            }
        } catch {} finally {
            $client.Close()
        }
    }
    if ($listening.Count -eq $requiredPorts.Count) {
        $allReady = $true
        break
    }
    Start-Sleep -Milliseconds 250
}

if (-not $allReady) {
    Write-Warning "Some lab ports did not become ready within 15s. Check logs/*.err.log."
}

Write-Host "PayHub Local Lab started in [$Mode] mode!" -ForegroundColor Green
Write-Host "  - Edge Gateway HTTPS : https://127.0.0.1:8443"
Write-Host "  - Swagger UI         : https://127.0.0.1:8443/api-docs"
Write-Host "  - SIEM SOC Dashboard : http://127.0.0.1:8000 (or https://127.0.0.1:8443/soc/)"
