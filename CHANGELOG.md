# CHANGELOG

## 3.2.0 implementation — 2026-07-22

- FastAPIバックエンドを完成させ、文書登録、確認者認証、非同期PDF署名、検索、訂正・削除、Legal Hold、規程管理、監査、各種エクスポートを実装。
- 管理者・監査者・運用者・確認者向けのレスポンシブWeb UIを追加。
- OpenAPI準拠の要求検証、CSRF/Origin検査、step-up再認証、ログイン制限、セッション失効、監査イベントを強化。
- Webから署名秘密鍵を分離し、signer/workerのlease更新、readinessの503応答、自己署名証明書の信頼表示を明確化。
- Windows Docker Desktop、Linux/Dockge、直接TLS、Cloudflare Tunnel向けのCompose・セットアップ・検証手順を追加。
- amd64/arm64対応、固定ベースイメージ、runtime/test依存分離、最小権限の秘密ファイル配置へ更新。
- Python 3.13.14へ更新し、本番イメージからQA専用OSツールを除外して154MBまで縮小。日本語PDF一覧へNoto CJK埋込みを追加。
- UI、API回帰、Compose、TLS、実署名・監査・エクスポートを含む自動検証を追加。
- 署名済みPDFの期限付き社外共有URL、匿名プレビュー／ダウンロード、失効、アクセス監査を追加。
- 別タブ・画面復帰・再ログイン後のCSRF token不一致を、セッション固有tokenの再提供と一回限りの自動復旧で解消。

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
