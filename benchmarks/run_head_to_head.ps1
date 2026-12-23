param(
    [int]$Requests = 20000,
    [int]$Concurrency = 32,
    [int]$Warmup = 1000,
    [string]$BinDir = "",
    [string]$PingoraBin = ""
)

$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($BinDir)) {
    $BinDir = Join-Path $RootDir "target\release"
}
if ([string]::IsNullOrWhiteSpace($PingoraBin)) {
    $PingoraBin = Join-Path $RootDir "benchmarks\pingora-proxy\target\release\pingora-proxy.exe"
}

$AegisBench = Join-Path $BinDir "aegis-bench.exe"
$AegisProxy = Join-Path $BinDir "aegis-proxy.exe"
$AegisConfig = Join-Path $RootDir "benchmarks\aegis-bench.toml"
$EnvoyConfig = Join-Path $RootDir "benchmarks\envoy-bench.yaml"

if (-not (Test-Path $AegisBench)) {
    throw "Missing $AegisBench. Build with: cargo build --release -p aegis-cli --bin aegis-proxy --bin aegis-bench"
}
if (-not (Test-Path $AegisProxy)) {
    throw "Missing $AegisProxy. Build with: cargo build --release -p aegis-cli --bin aegis-proxy --bin aegis-bench"
}

function Wait-ForPort {
    param(
        [string]$HostName,
        [int]$Port,
        [int]$Attempts = 50
    )
    for ($i = 0; $i -lt $Attempts; $i++) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $client.Connect($HostName, $Port)
            $client.Dispose()
            return $true
        } catch {
            $client.Dispose()
            Start-Sleep -Milliseconds 100
        }
    }
    throw "Timed out waiting for ${HostName}:${Port}"
}

function Stop-ChildProcess {
    param($Process)
    if ($null -ne $Process -and -not $Process.HasExited) {
        try {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
            $Process.WaitForExit(3000) | Out-Null
        } catch {
        }
    }
}

$Started = New-Object System.Collections.Generic.List[System.Diagnostics.Process]

try {
    Write-Output "| Target | Requests | Concurrency | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors |"
    Write-Output "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"

    $Upstream = Start-Process -FilePath $AegisBench -ArgumentList @("--serve-upstream", "127.0.0.1:18081") -PassThru -NoNewWindow
    $Started.Add($Upstream)
    Wait-ForPort -HostName "127.0.0.1" -Port 18081 | Out-Null

    & $AegisBench `
        --label "direct-upstream" `
        --target "http://127.0.0.1:18081/" `
        --concurrency $Concurrency `
        --requests $Requests `
        --warmup $Warmup `
        --format markdown

    $Proxy = Start-Process -FilePath $AegisProxy -ArgumentList @("run", "--config", $AegisConfig) -PassThru -NoNewWindow
    $Started.Add($Proxy)
    Wait-ForPort -HostName "127.0.0.1" -Port 18080 | Out-Null

    & $AegisBench `
        --label "aegis-proxy" `
        --target "http://127.0.0.1:18080/" `
        --concurrency $Concurrency `
        --requests $Requests `
        --warmup $Warmup `
        --format markdown

    Stop-ChildProcess -Process $Proxy

    $EnvoyCmd = Get-Command envoy -ErrorAction SilentlyContinue
    if ($null -ne $EnvoyCmd) {
        $Envoy = Start-Process -FilePath $EnvoyCmd.Source -ArgumentList @("-c", $EnvoyConfig, "--log-level", "error") -PassThru -NoNewWindow
        $Started.Add($Envoy)
        Wait-ForPort -HostName "127.0.0.1" -Port 18082 | Out-Null
        & $AegisBench `
            --label "envoy" `
            --target "http://127.0.0.1:18082/" `
            --concurrency $Concurrency `
            --requests $Requests `
            --warmup $Warmup `
            --format markdown
        Stop-ChildProcess -Process $Envoy
    } else {
        Write-Output "| envoy | - | - | skipped (not installed) | - | - | - | - |"
    }

    if (Test-Path $PingoraBin) {
        $Pingora = Start-Process -FilePath $PingoraBin -PassThru -NoNewWindow
        $Started.Add($Pingora)
        Wait-ForPort -HostName "127.0.0.1" -Port 18083 | Out-Null
        & $AegisBench `
            --label "pingora-proxy" `
            --target "http://127.0.0.1:18083/" `
            --concurrency $Concurrency `
            --requests $Requests `
            --warmup $Warmup `
            --format markdown
        Stop-ChildProcess -Process $Pingora
    } else {
        Write-Output "| pingora-proxy | - | - | skipped (not built) | - | - | - | - |"
    }
} finally {
    foreach ($proc in $Started) {
        Stop-ChildProcess -Process $proc
    }
}
