$ErrorActionPreference = "Stop"
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$allowedNames = @("pdfapp-backend-test-20260722")

foreach ($name in $allowedNames) {
    $candidate = Join-Path $tempRoot $name
    if (-not (Test-Path -LiteralPath $candidate)) { continue }
    $resolved = (Resolve-Path -LiteralPath $candidate).Path
    $expected = [IO.Path]::GetFullPath($candidate)
    if (-not $resolved.Equals($expected, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing unexpected test-artifact path: $resolved"
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
    Write-Output "removed test artifact: $resolved"
}

$workspaceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$workspaceTempTargets = @((Join-Path $workspaceRoot "tmp\pdfs"))
foreach ($candidate in $workspaceTempTargets) {
    if (-not (Test-Path -LiteralPath $candidate)) { continue }
    $resolved = (Resolve-Path -LiteralPath $candidate).Path
    $expected = [IO.Path]::GetFullPath($candidate)
    if (-not $resolved.Equals($expected, [StringComparison]::OrdinalIgnoreCase) -or
        -not $resolved.StartsWith($workspaceRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing unexpected workspace test-artifact path: $resolved"
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
    Write-Output "removed test artifact: $resolved"
}
