$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath ".").Path
$runtimeData = (Resolve-Path -LiteralPath "docker\runtime\data").Path
$reports = (Resolve-Path -LiteralPath "reports").Path
$backup = Join-Path $reports "restore_backup"
$resolvedReports = [System.IO.Path]::GetFullPath($reports)
$resolvedBackup = [System.IO.Path]::GetFullPath($backup)
if (-not $resolvedBackup.StartsWith($resolvedReports, [System.StringComparison]::OrdinalIgnoreCase)) {
  throw "backup path escaped reports directory"
}
if (Test-Path -LiteralPath $backup) {
  Remove-Item -LiteralPath $backup -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $backup | Out-Null
docker run --rm --user 0:0 -v "${runtimeData}:/src:ro" -v "${backup}:/backup" pdfapp-complete:3.2.0 sh -c "cp -a /src/. /backup/ && cd /backup && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS"
$output = docker run --rm --user 0:0 -v "${backup}:/backup:ro" -v "${root}:/work:ro" pdfapp-complete:3.2.0 bash /work/scripts/restore-verify.sh /backup 2>&1
$exit = $LASTEXITCODE
$output | Tee-Object -FilePath reports\restore_evidence.log
$result = [ordered]@{
  exit_code = $exit
  restore_isolated = (($output -join "`n") -match "restore-isolated:yes")
  integrity_ok = (($output -join "`n") -match "restore-integrity:ok")
  sha256_verified = (($output -join "`n") -match "pdfapp.sqlite3: OK")
  backup_path = $backup
}
$result | ConvertTo-Json -Depth 5 | Tee-Object -FilePath reports\restore_evidence.json
if ($exit -ne 0 -or -not $result.restore_isolated -or -not $result.integrity_ok -or -not $result.sha256_verified) { exit 1 }
