$ErrorActionPreference = "Stop"
$before = docker compose -f docker\compose.yaml exec -T web python -c "import sqlite3,json; c=sqlite3.connect('/data/db/pdfapp.sqlite3'); print(json.dumps({'documents':c.execute('select count(*) from documents').fetchone()[0], 'signatures':c.execute('select count(*) from signatures').fetchone()[0], 'audit_events':c.execute('select count(*) from audit_events').fetchone()[0]}))"
docker compose -f docker\compose.yaml restart web signer worker | Out-Null
Start-Sleep -Seconds 5
$ready = Invoke-RestMethod -Uri http://127.0.0.1:18000/health/ready
$after = docker compose -f docker\compose.yaml exec -T web python -c "import sqlite3,json; c=sqlite3.connect('/data/db/pdfapp.sqlite3'); print(json.dumps({'documents':c.execute('select count(*) from documents').fetchone()[0], 'signatures':c.execute('select count(*) from signatures').fetchone()[0], 'audit_events':c.execute('select count(*) from audit_events').fetchone()[0]}))"
$result = [ordered]@{
  before = ($before | ConvertFrom-Json)
  after = ($after | ConvertFrom-Json)
  ready = $ready
  passed = (($before | ConvertFrom-Json).documents -eq ($after | ConvertFrom-Json).documents) -and (($before | ConvertFrom-Json).signatures -eq ($after | ConvertFrom-Json).signatures) -and ($ready.status -eq "ready")
}
$result | ConvertTo-Json -Depth 10 | Tee-Object -FilePath reports\persistence.json
if (-not $result.passed) { exit 1 }
