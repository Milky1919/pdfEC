$ErrorActionPreference = "Stop"
$code = @'
import sqlite3
import subprocess
import sys

conn = sqlite3.connect("/data/db/pdfapp.sqlite3")
row = conn.execute("select signed_path from content_versions where signed_path is not null order by signed_at desc limit 1").fetchone()
if not row:
    raise SystemExit("no signed PDF found")
signed = row[0]
print("signed_path=" + signed)
rc1 = subprocess.call([sys.executable, "-m", "app.main", "verify-signature", signed])
rc2 = subprocess.call([sys.executable, "-m", "app.main", "verify-audit"])
raise SystemExit(rc1 or rc2)
'@
$encoded = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($code))
$runner = "import base64; exec(base64.b64decode('$encoded').decode())"
docker compose -f docker\compose.yaml exec -T web python -c $runner | Tee-Object -FilePath reports\signature_and_audit_verification.log
exit $LASTEXITCODE
