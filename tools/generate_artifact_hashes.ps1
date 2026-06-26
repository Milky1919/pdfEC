$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath ".").Path
New-Item -ItemType Directory -Force -Path "reports" | Out-Null
$code = @'
from __future__ import annotations

import hashlib
import json
from pathlib import Path

root = Path("/work")
patterns = [
    "release/source.tar.gz",
    "release/image.tar",
    "reports/*.json",
    "reports/*.xml",
    "reports/*.log",
    "qa/acceptance_results.json",
    "qa/release_gate_results.json",
    "qa/render_validation.json",
    "qa/manifest_validation_report.json",
    "IMPLEMENTATION_COMPLETION_REPORT.md",
    "IMPLEMENTATION_DECISIONS.md",
]
exclude = {
    "reports/commands.log",
    "reports/artifact_sha256.txt",
    "reports/artifact_sha256.json",
}

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

paths: set[Path] = set()
for pattern in patterns:
    paths.update(p for p in root.glob(pattern) if p.is_file())

entries = []
for path in sorted(paths, key=lambda p: p.relative_to(root).as_posix()):
    rel = path.relative_to(root).as_posix()
    if rel in exclude:
        continue
    entries.append({"path": rel, "sha256": sha256(path), "bytes": path.stat().st_size})

(root / "reports/artifact_sha256.json").write_text(json.dumps(entries, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
(root / "reports/artifact_sha256.txt").write_text(
    "".join(f"{entry['sha256']}  {entry['path']}\n" for entry in entries),
    encoding="utf-8",
)
print(json.dumps({"artifacts": len(entries), "output": "reports/artifact_sha256.txt"}, ensure_ascii=False))
'@
$code | docker run --rm -i --user 0:0 -w /work -v "${root}:/work" pdfapp-complete:3.2.0 python -
exit $LASTEXITCODE
