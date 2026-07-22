# 実装完了報告 — v3.2.0

## 確定成果物

- 本番イメージ: `pdfapp-complete:3.2.0`
- イメージdigest / ID: `sha256:972acafa644e7d36469b030114b4aa4a950803107ba2d914570e2538088b10dd`
- OS / CPU: `linux/amd64`（同一Dockerfileの`linux/arm64`ビルドも合格）
- Python: 3.13.14
- イメージサイズ: 153,560,451 bytes（Docker表示154 MB）
- ローカル確認URL: `http://192.168.2.193:18080/`

## 動作確認結果

- 製品回帰テスト: 34 passed / 0 failed
- 仕様受入試験: 164 passed / 0 failed
- Release Gates: 11 passed / 0 failed
- 横断整合性: 46 passed / 0 failed
- DOCX/PDFレンダー: 30 pages passed / 0 issues
- JavaScript構文: 4 files passed
- PowerShell構文: 16 files passed
- Compose解決: local、TLS、bootstrap、Dockge、Dockge+TLSの5構成 passed
- amd64実イメージbuild/load: passed
- arm64実イメージbuild: passed
- 独立TLS E2E: HTTPS readiness、CSP、HTTP 308、proxy healthすべてpassed
- 障害系: signer停止時readiness HTTP 503、再起動後ready復帰を確認

実ワークフローでは、PDF登録、確認者2名の認証・氏名binding・全員OK、非同期署名、pyHanko暗号検証、監査HMACチェーン、改変・削除・誤鍵検知、原本／署名済みPDFの1-byte改変検知、自己承認拒否、二者承認、検索、CSV/JSON/日本語PDF/証跡ZIP出力まで実行した。加えて既存DBへ追加migrationを適用し、署名済みPDFの期限付き社外共有URLについて、匿名メタ情報取得、プレビュー、Range取得、ダウンロード、失効後HTTP 410、全アクセスの監査記録を実通信で確認した。新規・復元タブ相当のセッションGETからCSRF tokenを再取得し、文書検索がHTTP 200となることも確認した。

署名結果は`pyhanko_intact=true`、`pyhanko_valid=true`、`pyhanko_trusted=false`。自己署名証明書による暗号的な完全性は確認できるが、Adobe AATL信頼を表すものではない。

## セキュリティ検証

- Docker Scout SBOM: 185 packages
- 検出: Critical 1、High 2、Medium 3、Low 32、Unspecified 7
- 修正版が提供されている検出: 0

Critical/Highの3件はDebian Bookwormのessentialな`perl-base`に対するCVEで、スキャン時点ではすべて`not fixed`。本番イメージからLibreOffice、Nginx CLI、SQLite CLI、pytest、Ruff等を除外した結果、旧イメージのCritical/High 22件から3件へ削減した。実行時は非root、read-only filesystem、capability全削除、`no-new-privileges`を適用する。

証跡は `reports/vulnerability-scan.json`、`reports/sbom.cdx.json`、`reports/product_selftest.json`、`qa/release_gate_results.json`、`qa/acceptance_results.json`、`qa/render_validation.json` に保存する。

配布物は `release/image.tar`、`release/source.tar.gz`、検証値は `release/SHA256SUMS`。ソースアーカイブには`.git`、ローカルruntime、秘密ファイル、`docker/.env`、release自身を含めていない。

## 検証上の注記

この実行セッションには操作可能なブラウザbackendが接続されていなかったため、実ブラウザでのクリック操作だけは未実施。実装は34件のHTTP/DOM/API回帰試験、4本のJavaScript構文検査、CSPを含むlocal/TLS HTTP E2Eで検証した。

正本DOCXは変更していない。3冊の表示用PDFは、固定したLinuxテスト環境のLibreOffice 7.4.7.2から再生成し、30ページをレンダー・目視確認した。
