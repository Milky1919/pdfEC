$ErrorActionPreference = "Stop"
$runtime = (Resolve-Path -LiteralPath "docker").Path + "\runtime"
New-Item -ItemType Directory -Force -Path $runtime | Out-Null
docker run --rm --user 0:0 -v "${runtime}:/runtime" pdfapp-complete:3.2.0 python -m app.main prepare-runtime /runtime
