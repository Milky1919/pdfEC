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
| PROD-DEC-001 | 署名PKCS#12はnetwork noneの`signer`だけへマウントし、`web`はlease付き署名ジョブを投入する | 公開面を持つWebから秘密鍵を分離する。署名結果と証明書ロード状態は共有DB・データ領域とheartbeatを介して受け渡し、readinessにも反映する | FR-SIG-001, OPS-001 |
| PROD-DEC-002 | 固定の本番ユーザー／パスワードは作らず、隔離bootstrap profileで初期管理者だけを冪等作成する。自己試験ユーザーは実行ごとにランダム生成する | 配布物やDBへ既知資格情報を残さず、自動試験の再現性も維持する | SEC-001, PKG-001 |
| PROD-DEC-003 | 仕様パックの seed smoke test 互換のため、`/health/ready` は `/data` と必須秘密が無い単体実行時だけ `product_complete:false` を返す | 仕様パック Release Gate は seed 単体 smoke を保持しており、完成製品 Compose 実行時は `/api/internal/health/ready` と `/health/ready` の双方で ready を返す | GATE-01-INVENTORY, CR-038 |
| PROD-DEC-004 | 正本DOCXを変更せず、固定したテスト用イメージのDebian Bookworm版LibreOffice 7.4.7.2から3冊の表示用PDFを再生成する | README と DOCUMENT_CONTROL は DOCX を human canonical、同名PDFを generated/rendered derivative と定義している。ホスト固有のOffice環境を使わず、正本DOCX・契約・試験・Gateを緩和せずレンダー検証の再現性を確保する | DOCUMENT_CONTROL generated_derivatives, GATE-08-RENDER |
| PROD-DEC-005 | 本番はPython 3.13.14、実行依存、Noto CJKフォントだけの最小イメージとし、LibreOffice、Nginx CLI、SQLite CLI、pytest、Ruff等はテスト用イメージへ分離する | 本番イメージを338MB/432 packageから154MB/185 packageへ削減し、Docker ScoutのCritical/Highを22件から修正版なしのPerl 3件へ限定する | Dockerfile, Dockerfile.test, vulnerability-scan.json |
| PROD-DEC-006 | 署名済みPDFの社外共有は、平文tokenをURL fragmentで一度だけ発行し、DBにはdomain-separated HMAC digestのみを保存する | tokenをHTTP access log・Referer・DBから排除しつつ、アカウント不要の期限付き閲覧・DL、失効、監査を実現する | FR-SHARE-001, CR-023, AT-API-049〜053 |
| PROD-DEC-007 | CSRF tokenはHttpOnly session tokenとinternal/reviewer contextからHMACで決定的に導出し、有効なsession GETで同一tokenを再提供する | Cookieとtab固有sessionStorageのずれをログイン要求にせず復旧し、context跨ぎと無制限再送を防ぐ | SEC-001, CR-025, test_csrf_recovery.py |
