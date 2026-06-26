# PDF確認・電子署名・電子取引保存システム 正本パッケージ v3.2.0

このパッケージは、AI実装エージェントへ「作って」と指示するための単一正本です。完成アプリケーションそのものではありません。実装完了は、`contracts/release_gates.yaml` の全Gateと `contracts/acceptance_tests.yaml` の159試験を、生成した製品リポジトリ上で再実行し、証跡を残した時点だけを指します。

## 正本順序

1. `contracts/database/schema.sql`
2. `contracts/computation_rules.yaml`
3. `contracts/state_machines.yaml`
4. `contracts/authorization.yaml`
5. `contracts/openapi.yaml`
6. `contracts/acceptance_tests.yaml`

値の計算・正規化・ハッシュ・HMAC・鍵区間検証は `contracts/computation_rules.yaml` が唯一の正本です。判断理由は `IMPLEMENTATION_DECISIONS.md` に固定しています。

文書版の正本は `consolidated/PDF確認・電子署名・電子取引保存システム_統合仕様書.docx` の1件だけです。同名PDFは非正規の表示用派生物です。

## 検証

```bash
PYTHONDONTWRITEBYTECODE=1 python qa/run_release_gates.py
```

各実行ログ、JSON結果、SHA-256は `qa/` に保存されます。
