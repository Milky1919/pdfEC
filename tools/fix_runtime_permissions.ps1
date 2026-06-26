$ErrorActionPreference = "Stop"
$runtime = (Resolve-Path -LiteralPath "docker\runtime").Path
docker run --rm --user 0:0 -v "${runtime}:/runtime" pdfapp-complete:3.2.0 sh -c "chown -R 10001:10001 /runtime/data && chmod -R u+rwX,g+rwX /runtime/data && chmod -R a+rX /runtime/secrets /runtime/tls"
Write-Output "runtime permissions adjusted"
