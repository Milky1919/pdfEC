$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$runtime = (Resolve-Path -LiteralPath (Join-Path $projectRoot "docker\runtime")).Path
$image = if ($env:HOST_IMAGE_TAG) { $env:HOST_IMAGE_TAG } else { "pdfapp-complete:3.2.0" }
docker run --rm --user 0:0 -v "${runtime}:/runtime" $image sh -ec "chown -R 10001:10001 /runtime/data; find /runtime/data -type d -exec chmod 0750 '{}' +; find /runtime/data -type f -exec chmod 0640 '{}' +; chown -R 0:10001 /runtime/secrets /runtime/tls; find /runtime/secrets /runtime/tls -type d -exec chmod 0550 '{}' +; find /runtime/secrets /runtime/tls -type f -exec chmod 0440 '{}' +"
if ($LASTEXITCODE -ne 0) { throw "runtime permission adjustment failed" }
Write-Output "runtime permissions adjusted"
