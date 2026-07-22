param(
    [string]$PublicBaseUrl = "",
    [string]$BindAddress = "0.0.0.0",
    [ValidateRange(1, 65535)][int]$Port = 8080
)

$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$template = Join-Path $projectRoot "docker\.env.example"
$target = Join-Path $projectRoot "docker\.env"

if (-not $PublicBaseUrl) {
    $lanIp = Get-NetIPConfiguration -ErrorAction SilentlyContinue |
        Where-Object { $_.IPv4DefaultGateway -and $_.IPv4Address } |
        ForEach-Object { $_.IPv4Address.IPAddress } |
        Where-Object { $_ -and $_ -notlike "169.254.*" } |
        Select-Object -First 1
    if (-not $lanIp) { $lanIp = "localhost" }
    $PublicBaseUrl = "http://${lanIp}:$Port"
}

$uri = $null
if (-not [Uri]::TryCreate($PublicBaseUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin @("http", "https")) {
    throw "PublicBaseUrl must be an absolute http(s) URL"
}

$envText = Get-Content -Raw -LiteralPath $template
$envText = $envText -replace '(?m)^HOST_BIND_ADDRESS=.*$', "HOST_BIND_ADDRESS=$BindAddress"
$envText = $envText -replace '(?m)^HOST_HTTP_PORT=.*$', "HOST_HTTP_PORT=$Port"
$envText = $envText -replace '(?m)^PDFAPP_PUBLIC_BASE_URL=.*$', "PDFAPP_PUBLIC_BASE_URL=$($PublicBaseUrl.TrimEnd('/'))"
Set-Content -LiteralPath $target -Encoding UTF8 -Value $envText
Write-Output "created: $target"
Write-Output "public URL: $($PublicBaseUrl.TrimEnd('/'))"
