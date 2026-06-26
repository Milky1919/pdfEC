$ErrorActionPreference = "Stop"
docker compose -f docker\compose.yaml down
$root = (Resolve-Path -LiteralPath ".").Path
$runtime = Join-Path $root "docker\runtime"
$envFile = Join-Path $root "docker\.env"
if (Test-Path -LiteralPath $envFile) {
  Remove-Item -LiteralPath $envFile -Force
}
if (Test-Path -LiteralPath $runtime) {
  $resolved = [System.IO.Path]::GetFullPath($runtime)
  $allowed = [System.IO.Path]::GetFullPath((Join-Path $root "docker"))
  if (-not $resolved.StartsWith($allowed, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "runtime path escaped docker directory"
  }
  Remove-Item -LiteralPath $runtime -Recurse -Force
}
Write-Output "runtime secrets and transient compose env removed"
