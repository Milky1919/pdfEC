$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$runtime = Join-Path $projectRoot "docker\runtime"
New-Item -ItemType Directory -Force -Path $runtime | Out-Null
$image = if ($env:HOST_IMAGE_TAG) { $env:HOST_IMAGE_TAG } else { "pdfapp-complete:3.2.0" }
docker image inspect $image *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker image '$image' is not available. Build it before preparing the runtime."
}
docker run --rm --user 0:0 -v "${runtime}:/runtime" $image python -m app.main prepare-runtime /runtime
if ($LASTEXITCODE -ne 0) { throw "runtime preparation failed" }
Write-Output "runtime prepared: $runtime"
