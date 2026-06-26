$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath ".").Path
docker run --rm --user 0:0 -w /work -v "${root}:/work" pdfapp-complete:3.2.0 python qa/run_release_gates.py
exit $LASTEXITCODE
