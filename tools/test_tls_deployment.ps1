param(
    [ValidateRange(1, 65535)][int]$HttpPort = 18081,
    [ValidateRange(1, 65535)][int]$HttpsPort = 18443
)

$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$runtimeRoot = Join-Path $tempBase ("pdfapp-tls-e2e-" + [guid]::NewGuid().ToString("N"))
$projectName = "pdfapptls"
New-Item -ItemType Directory -Path $runtimeRoot | Out-Null

$env:HOST_DATA_DIR = Join-Path $runtimeRoot "data"
$env:HOST_SECRET_DIR = Join-Path $runtimeRoot "secrets"
$env:HOST_TLS_DIR = Join-Path $runtimeRoot "tls"
$env:HOST_IMAGE_TAG = "pdfapp-complete:3.2.0"
$env:HOST_BIND_ADDRESS = "127.0.0.1"
$env:HOST_HTTP_PORT = [string]$HttpPort
$env:HOST_HTTPS_PORT = [string]$HttpsPort
$env:NGINX_CONFIG_FILE = Join-Path $projectRoot "docker\nginx\nginx.dev.conf"
$env:PDFAPP_ENV = "production"
$env:PDFAPP_PUBLIC_BASE_URL = "https://localhost:$HttpsPort"
$env:PDFAPP_SESSION_COOKIE_NAME = "__Host-pdfapp_session"
$env:PDFAPP_REVIEWER_COOKIE_NAME = "__Host-pdfapp_reviewer"
$env:PDFAPP_SESSION_COOKIE_SECURE = "true"
$env:PDFAPP_TRUST_PROXY_HEADERS = "true"
$env:PDFAPP_FORWARDED_ALLOW_IPS = "*"
$env:PDFAPP_INLINE_JOBS = "false"

try {
    Set-Location $projectRoot
    docker run --rm --user 0:0 -v "${runtimeRoot}:/runtime" pdfapp-complete:3.2.0 python -m app.main prepare-runtime /runtime
    if ($LASTEXITCODE -ne 0) { throw "TLS runtime preparation failed" }

    $permissionScript = "chown -R 10001:10001 /runtime/data; find /runtime/data -type d -exec chmod 0750 '{}' +; find /runtime/data -type f -exec chmod 0640 '{}' +; chown -R 0:10001 /runtime/secrets /runtime/tls; find /runtime/secrets /runtime/tls -type d -exec chmod 0550 '{}' +; find /runtime/secrets /runtime/tls -type f -exec chmod 0440 '{}' +"
    docker run --rm --user 0:0 -v "${runtimeRoot}:/runtime" pdfapp-complete:3.2.0 sh -ec $permissionScript
    if ($LASTEXITCODE -ne 0) { throw "TLS runtime permission setup failed" }

    docker compose -p $projectName -f docker/compose.yaml -f docker/compose.bootstrap.yaml --profile bootstrap run --rm bootstrap
    if ($LASTEXITCODE -ne 0) { throw "TLS bootstrap failed" }
    docker compose -p $projectName -f docker/compose.yaml -f docker/compose.tls.yaml up -d --no-build
    if ($LASTEXITCODE -ne 0) { throw "TLS stack startup failed" }

    $ready = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $body = curl.exe -k -fsS "https://127.0.0.1:$HttpsPort/health/ready" 2>$null
        if ($LASTEXITCODE -eq 0 -and $body -match '"status":"ready"') { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) {
        docker compose -p $projectName -f docker/compose.yaml -f docker/compose.tls.yaml ps
        throw "TLS readiness timeout"
    }
    $proxyHealthy = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $proxyHealth = docker inspect "${projectName}-proxy-1" --format '{{.State.Health.Status}}' 2>$null
        if ($LASTEXITCODE -eq 0 -and $proxyHealth -eq "healthy") { $proxyHealthy = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $proxyHealthy) { throw "TLS proxy healthcheck did not become healthy" }

    $headers = curl.exe -k -fsS -D - -o NUL "https://127.0.0.1:$HttpsPort/"
    if ($LASTEXITCODE -ne 0) { throw "TLS root request failed" }
    if (($headers -join "`n") -notmatch 'Content-Security-Policy:.*frame-src.*blob:') {
        throw "TLS CSP header does not permit the PDF blob frame"
    }
    $redirect = curl.exe -sSI "http://127.0.0.1:$HttpPort/"
    if (($redirect -join "`n") -notmatch 'HTTP/1.1 308') { throw "HTTP to HTTPS redirect is missing" }

    docker compose -p $projectName -f docker/compose.yaml -f docker/compose.tls.yaml ps
    Write-Output "TLS_E2E_PASS https_ready=true csp=true redirect_308=true proxy_health=true"
} finally {
    Set-Location $projectRoot
    docker compose -p $projectName -f docker/compose.yaml -f docker/compose.tls.yaml down --remove-orphans 2>$null | Out-Null
    if (Test-Path -LiteralPath $runtimeRoot) {
        $resolved = (Resolve-Path -LiteralPath $runtimeRoot).Path
        $expectedPrefix = $tempBase.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
        $validLeaf = (Split-Path $resolved -Leaf) -like "pdfapp-tls-e2e-*"
        if (-not $resolved.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase) -or -not $validLeaf) {
            throw "Refusing to remove unexpected TLS test path: $resolved"
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
