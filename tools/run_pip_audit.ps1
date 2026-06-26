$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath ".").Path
New-Item -ItemType Directory -Force -Path "reports" | Out-Null
docker run --rm --user 0:0 -w /work -v "${root}:/work" pdfapp-complete:3.2.0 sh -lc "python -m pip install --no-cache-dir pip-audit >/tmp/pip-audit-install.log 2>&1 && pip-audit -f json -o /work/reports/vulnerability-scan.json"
exit $LASTEXITCODE
