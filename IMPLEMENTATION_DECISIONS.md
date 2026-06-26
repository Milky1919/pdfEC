# IMPLEMENTATION_DECISIONS — v3.2.0

この文書は、仕様漏れ監査で判断が必要になった事項を固定する。実装AIは別方式へ置換してはならず、変更する場合は正本版を上げ、対応する計算契約・DB・OpenAPI・試験を同時改訂する。

| ID | 決定 | 根拠・影響 | 契約／試験 |
|---|---|---|---|
| DEC-001 | 独自正規JSON `PDFAPP-CJ-1`を正本とし、浮動小数点を禁止する | 金額はminor unit整数であり、ライブラリ差による表現揺れを排除する | CR-005, AT-COMP-005 |
| DEC-002 | SHA-256は最終ファイルの生バイトを対象にし、書込み中とrename後の二重計算を必須とする | PDF再保存・正規化をハッシュ処理に混入させずTOCTOUを検出する | CR-001〜004 |
| DEC-003 | snapshot/query hashはサーバーが固定オブジェクトから算出し、クライアント値を受理しない | 任意値注入と実装差を排除する | CR-007〜012 |
| DEC-004 | 監査HMACは長さ枠付きバイナリメッセージ、HMAC-SHA-256、セグメント内sequence、セグメント間head連結とする | 区切り曖昧性、並行順序不明、削除検知不能を解消する | CR-013〜017 |
| DEC-005 | HMAC鍵はkey_id別32 raw bytesの鍵リングとし、退役鍵を参照セグメントの保存期間＋Legal Hold期間保持する | ローテーション後も旧区間を検証可能にする | CR-018〜019 |
| DEC-006 | 完全性検査のmissing/errorではactual_sha256をNULLとする | 存在しない値を偽の64桁値で表現しない | CR-020〜022 |
| DEC-007 | reviewer token/session/CSRFはドメイン分離HMAC、アクセスコード・パスワードは規定Argon2idを用いる | 目的間のdigest再利用と可逆保存を禁止する | CR-023〜027 |
| DEC-008 | セッション鍵ローテーションは`revoke_all`のみをサポートする | 現行schemaにkey_versionを持たせず曖昧な旧鍵検証をしない | CR-026 |
| DEC-009 | 時刻はUTC6桁固定、永続IDはUUIDv7とする | SQLite文字列比較とイベント順序を再現可能にする | CR-035 |
| DEC-010 | 証跡ZIPはZIP_STORED、固定時刻・固定mode・UTF-8 byte順とする | 同一入力から同一ZIP SHA-256を得る | CR-034 |
| DEC-011 | `PDFAPP_METADATA_HMAC_KEY_FILE`を廃止する | 消費ロジックのない鍵を残さず、メタデータSHAと監査HMACの責務を分離する | CR-040 |
| DEC-012 | 計算ルール候補カラムは実SQLite schemaからfnmatchで全件列挙し、`database_field_bindings`への明示bindと各`rule.bindings`の完全な逆写像を必須とする | 「入れ物だけある」再発を文字列の存在確認ではなく、実schemaの候補集合−binding集合=空で機械検知する | computation_rules completeness, consistency check |

## 変更管理

判断の推測補完は禁止する。未定義入力に遭遇した実装AIはビルドを失敗させ、正本への決定追加を要求する。製品側の `IMPLEMENTATION_DECISIONS.md` は本書を継承し、逸脱とその試験証拠だけを追記する。

## 製品実装追記

| ID | 決定 | 根拠・影響 | 契約／試験 |
|---|---|---|---|
| PROD-DEC-001 | Docker Compose の `web` サービスにも署名 PKCS#12 を読み取り専用で追加マウントし、全員OK時の同期署名を `web` 内で完了する | 正本 compose の `signer` は network none で、OpenAPI の同期レビュー完了から署名済みPDF取得までを外部キューなしに検証するため。署名秘密は引き続き `/run/secrets` からのみ読む | FR-SIG-001, OPS-001 |
| PROD-DEC-002 | ローカル自己試験用の初期ユーザーは bootstrap password file がある場合だけそれを `admin` に適用し、補助ロールユーザーは固定の試験用パスワードで初期化する | 正本に初期ユーザー投入 API/形式が定義されていないため、受入フローを無人実行する最小 seed とする。機密運用値ではなく、実行証跡用のローカル試験値 | SEC-001, PKG-001 |
| PROD-DEC-003 | 仕様パックの seed smoke test 互換のため、`/health/ready` は `/data` と必須秘密が無い単体実行時だけ `product_complete:false` を返す | 仕様パック Release Gate は seed 単体 smoke を保持しており、完成製品 Compose 実行時は `/api/internal/health/ready` と `/health/ready` の双方で ready を返す | GATE-01-INVENTORY, CR-038 |
| PROD-DEC-004 | 統合仕様書PDFは、正本DOCXを変更せずLibreOffice 25.2.3.2で再生成した表示用派生物へ更新する | README と DOCUMENT_CONTROL は DOCX を human canonical、同名PDFを generated/rendered derivative と定義している。元PDFもLibreOffice 25.2.3.2生成であり、同エンジン再生成により正本DOCX・契約・試験・Gateを緩和せずレンダー検証の決定性を回復する | DOCUMENT_CONTROL generated_derivatives, GATE-08-RENDER |
