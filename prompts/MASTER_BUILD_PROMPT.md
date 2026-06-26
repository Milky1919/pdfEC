# MASTER BUILD PROMPT — PDFAPP v3.2.0

添付パッケージを単一正本として、Ubuntu上のDocker Composeで稼働する製品を実装してください。
質問待ちで停止せず、明示された既定値を採用し、採用理由を `IMPLEMENTATION_DECISIONS.md` に記録してください。

## 絶対順序
1. `DOCUMENT_CONTROL.yaml` を読む。
2. `contracts/database/schema.sql
- contracts/computation_rules.yaml` を無変更で初期migrationへ反映する。
3. 状態機械、認可、OpenAPI、119受入試験をこの順に派生させる。
4. `contracts/repository_seed_map.yaml` の順序に従う。
5. `contracts/release_gates.yaml` の11 Gateを実製品リポジトリ上で実行する。

## 完了の定義
- 159/159受入試験PASS（AT-COMP-001〜040を実装製品でも動的再実行）。
- Blocker/High 0。
- Docker image build、Compose起動、実PDF署名、再起動、期限、同時最終承認、復旧試験を実行済み。
- 実行コマンド、終了コード、ログ、ハッシュを `reports/` へ保存。
- 自己署名をAATL信頼済みと表示しない。
- 不明点を推測で隠さず `IMPLEMENTATION_DECISIONS.md` に明示する。

開始指示は「作って」だけでよいものとします。

## 計算契約の絶対条件

全派生値は `contracts/computation_rules.yaml` のrule IDどおりに実装する。カラムだけを作り計算・検証・鍵ローテーション・改変検知を省略してはならない。未知の判断を推測せず `IMPLEMENTATION_DECISIONS.md` に記録し、正本改訂なしの逸脱は禁止する。
