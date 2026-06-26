$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath ".").Path
New-Item -ItemType Directory -Force -Path "reports" | Out-Null
$digest = docker image inspect pdfapp-complete:3.2.0 --format "{{index .RepoDigests 0}}"
$code = @'
from __future__ import annotations

import datetime as dt
import importlib.metadata as metadata
import json
import os
from pathlib import Path

digest = os.environ["IMAGE_DIGEST"]
components = []
for dist in sorted(metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
    name = dist.metadata.get("Name") or dist.metadata.get("Summary") or "unknown"
    version = dist.version
    components.append(
        {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:pypi/{name.lower().replace('_', '-')}@{version}",
        }
    )

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:00000000-0000-7000-8000-000000032000",
    "version": 1,
    "metadata": {
        "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "tools": [{"vendor": "OpenAI Codex", "name": "workspace-sbom", "version": "1"}],
        "component": {
            "type": "container",
            "name": "pdfapp-complete",
            "version": "3.2.0",
            "bom-ref": digest,
        },
    },
    "components": components,
}
Path("/work/reports/sbom.cdx.json").write_text(json.dumps(bom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"components": len(components), "image": digest}, ensure_ascii=False))
'@
$code | docker run --rm -i --user 0:0 -w /work -v "${root}:/work" -e "IMAGE_DIGEST=$digest" pdfapp-complete:3.2.0 python -
exit $LASTEXITCODE
