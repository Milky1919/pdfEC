param([string]$BaseUrl = "http://127.0.0.1:8080")

$ErrorActionPreference = "Stop"
$base = $BaseUrl.TrimEnd('/')
$checks = @(
    @{ Path = "/health/live"; Expected = 200 },
    @{ Path = "/health/ready"; Expected = 200 },
    @{ Path = "/"; Expected = 200 },
    @{ Path = "/reviewer"; Expected = 200 }
)
foreach ($check in $checks) {
    $response = Invoke-WebRequest -Uri ($base + $check.Path) -TimeoutSec 10
    if ($response.StatusCode -ne $check.Expected) {
        throw "unexpected status $($response.StatusCode): $($check.Path)"
    }
    Write-Output "PASS $($check.Path) $($response.StatusCode)"
    if ($check.Path -eq "/health/ready") {
        $ready = $response.Content | ConvertFrom-Json
        if ($ready.status -ne "ready" -or -not $ready.product_complete) {
            throw "readiness body is not ready/product-complete"
        }
    }
}
