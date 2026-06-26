# CHANGELOG

## 3.2.0 — 2026-06-25

- 17契約ファイルとschema.sqlを修正前監査し、「入れ物のみで計算ロジック未定義」を40件検出。
- `contracts/computation_rules.yaml` を追加し、SHA-256、正規JSON、snapshot/query hash、監査HMAC、鍵ローテーション、完全性照合、token/session/password、証明書、決定的ZIP、cursor、leaseを一意化。
- 監査event sequence、payload SHA-256、segment cross-link、key fingerprint、integrity NULL/outcome制約をDBで強制。
- AT-COMP-001〜040を追加し、受入試験を159件へ拡張。
- 未使用のmetadata HMAC secretを廃止。

# Change log

## 3.1.0 — 2026-06-25

- v3.0.0独立レビュー68件を対象に正本を再構築。
- DB→状態機械→認可→OpenAPI→受入試験の単一派生順序を確立。
- 19不変条件、119受入試験、決定的配布ZIPを導入。
- v3.0.0の重複統合仕様書・重複規程をパッケージから除外。
