# PDF確認・電子署名・電子取引保存システム v3.2.0

複数確認者のOKを記録し、全員確認後に組織証明書でPDFへ電子署名して、原本・署名済みPDF・取引情報・訂正削除履歴・監査証跡を改ざん検知可能な形で保存する完成実装です。FastAPIのAPI、管理者／確認者Web UI、Nginx、signer、worker、SQLite永続化、Docker Compose一式を含みます。

同じ `pdfapp-complete:3.2.0` イメージを次の環境で使用できます。

- Windows Docker Desktop：localhostまたはプライベートLAN IPからHTTP接続
- Linux Docker Engine / Compose v2：外部HTTPSリバースプロキシの背後
- 組込みNginxによる直接TLS
- Dockge、任意のCloudflare Tunnel
- `linux/amd64` と `linux/arm64`

## Windowsで起動

PowerShellでリポジトリルートから実行します。

```powershell
.\tools\setup_local.ps1
```

スクリプトがLAN IPを検出し、ランダム秘密情報と初期管理者を作成して、ビルド・起動・readiness確認まで行います。最後に表示される正規URLをブラウザで開いてください。初期管理者パスワードは、Git管理外の `docker/runtime/secrets/bootstrap_admin_password` に保存されます。初回ログイン後、画面の「アカウント」から変更できます。

明示的に指定する例：

```powershell
.\tools\setup_local.ps1 -PublicBaseUrl http://192.168.1.50:8080 -BindAddress 0.0.0.0 -Port 8080
.\tools\verify_deployment.ps1 http://192.168.1.50:8080
```

## Linuxサーバーで起動

```bash
bash scripts/setup-server.sh https://pdf.example.com
bash scripts/verify-deployment.sh http://127.0.0.1:8080
```

サーバー版は既定で `127.0.0.1` のみにbindし、Caddy・Nginx・Traefik・ロードバランサー等でTLSを終端します。直接TLS、Dockge、Cloudflare、バックアップ、鍵権限の詳細は `docs/OPERATOR_RUNBOOK.md` と `docs/DEPLOYMENT.md` を参照してください。

## 署名済みPDFの社外共有

管理画面の「文書」から対象の「詳細・証跡」を開き、「署名済みPDFの社外共有」で期限付きURLを発行します。受領者はアカウントやログインなしで、署名済みPDFのプレビューとダウンロードを利用できます。

共有URLは発行直後に一度だけ表示され、期限切れまたは管理画面からの失効後は利用できません。発行・閲覧・ダウンロード・失効は監査証跡に記録されます。社外から開く場合は、`PDFAPP_PUBLIC_BASE_URL` に外部から到達可能なHTTPS URLを設定してください。

## 検証

```bash
python qa/validate_pack.py --check consistency
docker build -f docker/Dockerfile -t pdfapp-complete:3.2.0 .
docker build -f docker/Dockerfile.test -t pdfapp-complete-test:3.2.0 .
docker run --rm -e PYTHONPATH=/work/seed_app -v "$PWD:/work:ro" -w /work pdfapp-complete-test:3.2.0 pytest -q tests
python qa/run_release_gates.py
```

Windowsで `qa/run_release_gates.py` を実行すると、Linux固有のGateは自動的にテスト用イメージ内で実行されます。本番イメージにはLibreOffice、Nginx CLI、pytest、Ruff等を含めず、これらはテスト用イメージだけに分離しています。

Windowsでは直接TLSの独立E2Eも実行できます。

```powershell
.\tools\test_tls_deployment.ps1
```

## 信頼境界

既定の署名証明書は導入ごとに生成する自己署名RSA証明書です。PDFの署名値と改ざん有無は暗号学的に検証できますが、Adobe AATL信頼済み表示を自動的に得るものではありません。AATL運用には、外部PKCS#12と組織側の証明書チェーン・失効・TSA方針を別途用意してください。

仕様の正本順序は `contracts/database/schema.sql`、`computation_rules.yaml`、`state_machines.yaml`、`authorization.yaml`、`openapi.yaml`、`acceptance_tests.yaml` です。
