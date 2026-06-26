from __future__ import annotations

import sqlite3
from pathlib import Path

from app.computation_reference import canonical_json_text, lower_sha256


def test_canonical_json_and_schema_compile() -> None:
    text = canonical_json_text({"b": "e\u0301", "a": [3, True, None]})
    assert text == '{"a":[3,true,null],"b":"é"}'
    assert len(lower_sha256(text.encode())) == 64
    schema = Path("migrations/0001_canonical_schema.sql").read_text(encoding="utf-8")
    conn = sqlite3.connect(":memory:")
    conn.executescript(schema)
    assert conn.execute("SELECT COUNT(*) FROM document_states").fetchone()[0] == 7
