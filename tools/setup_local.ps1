param(
    [string]$PublicBaseUrl = "",
    [string]$BindAddress = "0.0.0.0",
    [ValidateRange(1, 65535)][int]$Port = 8080,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$envFile = Join-Path $projectRoot "docker\.env"
$baseCompose = Join-Path $projectRoot "docker\compose.yaml"
$bootstrapCompose = Join-Path $projectRoot "docker\compose.bootstrap.yaml"
$oldLocation = Get-Location

try {
    Set-Location $projectRoot
    & (Join-Path $PSScriptRoot "create_runtime_env.ps1") -PublicBaseUrl $PublicBaseUrl -BindAddress $BindAddress -Port $Port
    if (-not $SkipBuild) {
        docker compose --env-file $envFile -f $baseCompose build --pull=false
        if ($LASTEXITCODE -ne 0) { throw "image build failed" }
    }
    & (Join-Path $PSScriptRoot "prepare_runtime_container.ps1")
    & (Join-Path $PSScriptRoot "fix_runtime_permissions.ps1")
    docker compose --env-file $envFile -f $baseCompose -f $bootstrapCompose --profile bootstrap run --rm bootstrap
    if ($LASTEXITCODE -ne 0) { throw "administrator bootstrap failed" }
    docker compose --env-file $envFile -f $baseCompose up -d --remove-orphans
    if ($LASTEXITCODE -ne 0) { throw "compose startup failed" }

    $readyUrl = "http://127.0.0.1:$Port/health/ready"
    $deadline = (Get-Date).AddMinutes(2)
    do {
        try {
            $ready = Invoke-RestMethod -Uri $readyUrl -TimeoutSec 5
            if ($ready.status -eq "ready") { break }
        } catch {
            Start-Sleep -Seconds 2
        }
    } while ((Get-Date) -lt $deadline)
    if (-not $ready -or $ready.status -ne "ready") { throw "application did not become ready: $readyUrl" }

    $publicSetting = Get-Content -LiteralPath $envFile | Where-Object { $_ -like "PDFAPP_PUBLIC_BASE_URL=*" } | Select-Object -First 1
    $effectivePublicUrl = ($publicSetting -replace '^PDFAPP_PUBLIC_BASE_URL=', '').TrimEnd('/')
    Write-Output "PDFAPP is ready. Open this canonical URL: $effectivePublicUrl/"
    Write-Output "Local readiness probe: $readyUrl"
    Write-Output "Initial administrator password is stored in docker\runtime\secrets\bootstrap_admin_password"
} finally {
    Set-Location $oldLocation
}
