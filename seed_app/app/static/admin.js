(() => {
  "use strict";

  const {
    ApiError, api, clear, clearFieldValidity, copyText, downloadText, el, errorMessage, forgetCsrf,
    formatDate, formatMoney, kindLabel, requestReason, setBusy, setFieldValidity,
    shorten, statusLabel, toast, toIso,
  } = window.PDFAPP;

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const ROLE_LABELS = {
    SYSTEM_ADMIN: "システム管理",
    RECORDS_MANAGER: "文書管理",
    CHANGE_APPROVER: "変更承認",
    AUDITOR: "監査",
    OPERATOR: "運用",
  };
  const state = {
    user: null,
    activeView: "documents",
    documents: [],
    currentSearch: { limit: 100, sort: "created_at_desc" },
    searchKeyword: "",
    credentialsByDocument: new Map(),
    shareUrlsById: new Map(),
    newlyIssuedShareIds: new Set(),
    currentDocumentId: null,
    pendingAction: null,
  };

  document.addEventListener("DOMContentLoaded", init);

  function init() {
    bindStaticEvents();
    setUploadDefaults();
    restoreSession();
  }

  function bindStaticEvents() {
    $("#login-form").addEventListener("submit", login);
    $("#logout-button").addEventListener("click", logout);
    $$("#main-nav [data-view]").forEach((button) => button.addEventListener("click", () => navigate(button.dataset.view)));
    $$('[data-go]').forEach((button) => button.addEventListener("click", () => navigate(button.dataset.go)));
    $("#menu-button").addEventListener("click", toggleMenu);
    $("#search-form").addEventListener("submit", searchDocuments);
    $("#search-form").addEventListener("reset", () => window.setTimeout(() => loadDocuments(), 0));
    $("#search-date-from").addEventListener("input", () => clearFieldValidity($("#search-date-to")));
    $("#search-date-to").addEventListener("input", () => clearFieldValidity($("#search-date-to")));
    $("#refresh-documents").addEventListener("click", () => loadDocuments());
    $("#record-kind").addEventListener("change", updateTransactionRequirement);
    $("#upload-form").addEventListener("submit", uploadDocument);
    $("#copy-credentials").addEventListener("click", copyAllCredentials);
    $("#download-credentials").addEventListener("click", downloadCredentials);
    $("#refresh-changes").addEventListener("click", loadChanges);
    $("#export-form").addEventListener("submit", createExport);
    $("#refresh-exports").addEventListener("click", loadExports);
    $("#policy-form").addEventListener("submit", createPolicy);
    $("#user-form").addEventListener("submit", createUser);
    $("#refresh-audit").addEventListener("click", loadAudit);
    $("#refresh-health").addEventListener("click", loadOperationsHealth);
    $("#signing-retry-form").addEventListener("submit", retrySigningOperation);
    $("#integrity-operation-form").addEventListener("submit", runIntegrityOperation);
    $("#execute-change-form").addEventListener("submit", executeChangeOperation);
    $("#password-form").addEventListener("submit", changeOwnPassword);
    $("#new-password-self").addEventListener("input", () => clearFieldValidity($("#confirm-password-self")));
    $("#confirm-password-self").addEventListener("input", () => clearFieldValidity($("#confirm-password-self")));
    $("#action-form").addEventListener("submit", submitAction);
    $$('[data-close-dialog]').forEach((button) => button.addEventListener("click", () => button.closest("dialog").close()));
    $$('dialog').forEach((dialog) => dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    }));
  }

  async function restoreSession() {
    try {
      const session = await api("/api/internal/auth/session");
      showApplication(session);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) showLogin();
      else {
        showLogin();
        showError(error);
      }
    }
  }

  async function login(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button[type="submit"]');
    const errorBox = $("#login-error");
    errorBox.hidden = true;
    setBusy(submit, true, "ログイン中…");
    try {
      const data = await api("/api/internal/auth/login", {
        method: "POST",
        body: { username: form.username.value.trim(), password: form.password.value },
      });
      form.password.value = "";
      showApplication(data);
    } catch (error) {
      errorBox.textContent = errorMessage(error);
      errorBox.hidden = false;
    } finally {
      setBusy(submit, false);
    }
  }

  async function logout() {
    const button = $("#logout-button");
    setBusy(button, true, "処理中…");
    try { await api("/api/internal/auth/logout", { method: "POST", responseType: "none" }); }
    catch (error) { if (!(error instanceof ApiError && error.status === 401)) showError(error); }
    finally {
      forgetCsrf("internal");
      state.user = null;
      setBusy(button, false);
      showLogin();
    }
  }

  function showLogin() {
    state.credentialsByDocument.clear();
    state.shareUrlsById.clear();
    state.newlyIssuedShareIds.clear();
    $("#app-view").hidden = true;
    $("#login-view").hidden = false;
    $("#login-username").focus();
  }

  function showApplication(session) {
    state.user = session;
    $("#login-view").hidden = true;
    $("#app-view").hidden = false;
    $("#current-username").textContent = session.username;
    $("#user-initial").textContent = [...session.username][0]?.toUpperCase() || "U";
    $("#current-roles").textContent = (session.roles || []).map((role) => ROLE_LABELS[role] || role).join(" / ") || "権限なし";
    applyRoleVisibility();
    const landingView = hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR")
      ? "documents"
      : (hasRole("OPERATOR") ? "operations" : "account");
    navigate(landingView);
  }

  function hasRole(...roles) {
    return Boolean(state.user && roles.some((role) => state.user.roles.includes(role)));
  }

  function applyRoleVisibility() {
    $$('[data-roles]').forEach((node) => {
      const allowed = node.dataset.roles.split(",").map((role) => role.trim());
      node.hidden = !hasRole(...allowed);
    });
  }

  function toggleMenu() {
    const sidebar = $(".sidebar");
    const open = !sidebar.classList.contains("open");
    sidebar.classList.toggle("open", open);
    $("#menu-button").setAttribute("aria-expanded", String(open));
  }

  function closeMenu() {
    $(".sidebar").classList.remove("open");
    $("#menu-button").setAttribute("aria-expanded", "false");
  }

  function navigate(view) {
    const target = $(`#view-${view}`);
    const navButton = $(`#main-nav [data-view="${view}"]`);
    if (!target || (navButton && navButton.hidden)) return;
    state.activeView = view;
    $$(".view-panel").forEach((panel) => { panel.hidden = panel !== target; });
    $$("#main-nav [data-view]").forEach((button) => {
      if (button.dataset.view === view) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    });
    closeMenu();
    $("#main-content").focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: "smooth" });
    ({ documents: loadDocuments, changes: loadChanges, operations: loadOperationsHealth, exports: loadExports, policies: loadPolicies, users: loadUsers, audit: loadAudit })[view]?.();
  }

  function showError(error) {
    if (error instanceof ApiError && error.status === 401) {
      state.user = null;
      showLogin();
    }
    toast(errorMessage(error), "error", 10000);
  }

  async function loadOperationsHealth() {
    const target = $("#operations-health");
    target.className = "operations-result";
    target.textContent = "稼働状態を確認しています…";
    try {
      const data = await api("/api/internal/health/ready");
      const checks = [
        ["全体", data.status],
        ["データベース", data.database],
        ["署名証明書", data.signing_certificate_loaded],
        ["署名処理", data.signer_heartbeat],
        ["ワーカー", data.worker_heartbeat],
      ];
      target.textContent = checks.map(([label, value]) => `${label}: ${value === true ? "正常" : value === false ? "異常" : value}`).join(" / ");
      target.classList.add(data.status === "ready" ? "success" : "error");
    } catch (error) {
      target.textContent = errorMessage(error);
      target.classList.add("error");
    }
  }

  async function retrySigningOperation(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const target = $("#signing-retry-result");
    setBusy(button, true, "再試行中…");
    try {
      const data = await api(`/api/internal/documents/${encodeURIComponent(form.document_id.value.trim())}/signing/retry`, {
        method: "POST",
        body: { expected_document_row_version: Number(form.document_row_version.value), reason: form.reason.value.trim() },
      });
      renderOperationResult(target, `署名ジョブを受け付けました。状態: ${statusLabel(data.state)} / 試行回数: ${data.attempts ?? "—"}`);
      toast("署名の再試行を受け付けました。");
    } catch (error) {
      renderOperationResult(target, errorMessage(error), true);
      showError(error);
    } finally { setBusy(button, false); }
  }

  async function runIntegrityOperation(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const target = $("#integrity-operation-result");
    const artifactTypes = $$('input[name="artifact_types"]:checked', form).map((input) => input.value);
    if (!artifactTypes.length) {
      renderOperationResult(target, "検査対象を1つ以上選択してください。", true);
      return;
    }
    setBusy(button, true, "検査中…");
    try {
      const data = await api(`/api/internal/documents/${encodeURIComponent(form.document_id.value.trim())}/integrity-checks`, {
        method: "POST",
        body: { artifact_types: artifactTypes, reason: form.reason.value.trim() },
      });
      renderOperationResult(target, `${kindLabel(data.artifact_type)}: ${statusLabel(data.outcome)} / 検査日時: ${formatDate(data.checked_at)}`, !["pass", "match"].includes(data.outcome));
      toast("完全性検査を実行しました。");
    } catch (error) {
      renderOperationResult(target, errorMessage(error), true);
      showError(error);
    } finally { setBusy(button, false); }
  }

  async function executeChangeOperation(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const target = $("#execute-change-result");
    setBusy(button, true, "実行中…");
    try {
      const data = await api(`/api/internal/change-requests/${encodeURIComponent(form.request_id.value.trim())}/execute`, {
        method: "POST",
        body: { expected_row_version: Number(form.row_version.value), reason: form.reason.value.trim() },
      });
      renderOperationResult(target, `変更申請を実行しました。状態: ${statusLabel(data.state)} / 行バージョン: ${data.row_version}`);
      form.reset();
      toast("承認済み変更を実行しました。");
    } catch (error) {
      renderOperationResult(target, errorMessage(error), true);
      showError(error);
    } finally { setBusy(button, false); }
  }

  function renderOperationResult(target, message, failed = false) {
    target.hidden = false;
    target.className = `operations-result ${failed ? "error" : "success"}`;
    target.textContent = message;
  }

  async function changeOwnPassword(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const errorBox = $("#password-change-error");
    errorBox.hidden = true;
    let currentPassword = form.current_password.value;
    let newPassword = form.new_password.value;
    let confirmation = form.confirm_password.value;
    clearFieldValidity(form.new_password);
    clearFieldValidity(form.confirm_password);
    if (newPassword.length < 16) {
      const message = `新しいパスワードは16文字以上にしてください。現在${newPassword.length}文字です。`;
      setFieldValidity(form.new_password, message);
      errorBox.textContent = message;
      errorBox.hidden = false;
      form.new_password.reportValidity();
      return;
    }
    if (newPassword !== confirmation) {
      const message = "新しいパスワードと確認入力が一致しません。入力し直してください。";
      setFieldValidity(form.confirm_password, message);
      errorBox.textContent = message;
      errorBox.hidden = false;
      form.confirm_password.reportValidity();
      return;
    }
    setBusy(button, true, "変更中…");
    try {
      await api("/api/internal/auth/password", { method: "POST", body: { current_password: currentPassword, new_password: newPassword }, responseType: "none" });
      form.reset();
      toast("パスワードを変更しました。");
    } catch (error) {
      errorBox.textContent = errorMessage(error);
      errorBox.hidden = false;
      form.current_password.value = "";
      showError(error);
    } finally {
      currentPassword = "";
      newPassword = "";
      confirmation = "";
      setBusy(button, false);
    }
  }

  function buildSearch() {
    const form = $("#search-form");
    const status = form.lifecycle_status.value;
    state.searchKeyword = form.keyword.value.trim().toLocaleLowerCase("ja");
    return {
      record_kind: form.record_kind.value || null,
      transaction_date_from: form.transaction_date_from.value || null,
      transaction_date_to: form.transaction_date_to.value || null,
      counterparty: form.counterparty.value.trim() || null,
      states: status ? [status] : [],
      include_superseded: false,
      include_logically_deleted: false,
      limit: 100,
      sort: "created_at_desc",
    };
  }

  function searchDocuments(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const dateTo = form.transaction_date_to;
    clearFieldValidity(dateTo);
    if (form.transaction_date_from.value && dateTo.value && form.transaction_date_from.value > dateTo.value) {
      setFieldValidity(dateTo, "取引日の終了日は開始日以降にしてください。");
      dateTo.reportValidity();
      return;
    }
    loadDocuments(buildSearch());
  }

  async function loadDocuments(search = null) {
    const loading = $("#documents-loading");
    loading.hidden = false;
    $("#documents-empty").hidden = true;
    clear($("#document-list"));
    if (search) state.currentSearch = search;
    else if (state.activeView === "documents") state.currentSearch = buildSearch();
    try {
      const data = await api("/api/internal/documents/search", { method: "POST", body: state.currentSearch });
      let items = data.items || [];
      if (state.searchKeyword) {
        items = items.filter((item) => `${item.title || ""} ${item.transaction?.counterparty || ""} ${item.transaction?.slip_number || ""}`.toLocaleLowerCase("ja").includes(state.searchKeyword));
      }
      state.documents = items;
      renderDocuments(items, data.total_estimate);
    } catch (error) { showError(error); }
    finally { loading.hidden = true; }
  }

  function renderDocuments(items, totalEstimate) {
    const list = $("#document-list");
    clear(list);
    $("#document-count").textContent = `${items.length}件${Number.isFinite(totalEstimate) && totalEstimate !== items.length ? `（全${totalEstimate}件）` : ""}`;
    $("#documents-empty").hidden = items.length !== 0;
    for (const item of items) {
      const tx = item.transaction;
      const titleBlock = el("div", {},
        el("h2", { text: item.title || "名称未設定" }),
        el("span", { className: "card-id mono", text: shorten(item.document_id, 13, 6), title: item.document_id }),
      );
      const header = el("header", {}, titleBlock, statusBadge(item.lifecycle_status));
      const facts = el("dl", {},
        el("dt", { text: "種別" }), el("dd", { text: kindLabel(item.record_kind) }),
        el("dt", { text: "取引日" }), el("dd", { text: tx?.transaction_date || "—" }),
        el("dt", { text: "取引先" }), el("dd", { text: tx?.counterparty || "—" }),
        el("dt", { text: "金額" }), el("dd", { text: tx ? formatMoney(tx.amount_minor, tx.currency) : "—" }),
        el("dt", { text: "確認期限" }), el("dd", { text: formatDate(item.deadline_at) }),
      );
      const flags = el("div", { className: "card-flags" });
      if (item.has_changes) flags.append(el("span", { className: "badge warning", text: "変更履歴あり" }));
      if (item.legal_hold_active) flags.append(el("span", { className: "badge danger", text: "Legal Hold" }));
      const details = el("button", { className: "button secondary small", type: "button", text: "詳細・証跡" });
      details.addEventListener("click", () => openDocument(item.document_id));
      list.append(el("article", { className: "record-card" }, header, facts, flags, el("div", { className: "card-actions" }, details)));
    }
  }

  function statusBadge(status) {
    const semantic = ({ match: "success", pass: "success", mismatch: "danger", error: "danger", missing: "warning" })[status] || status;
    const style = ["signed", "reviewing", "signing", "success", "warning", "danger"].includes(semantic) ? ` ${semantic}` : "";
    return el("span", { className: `badge${style}`, text: statusLabel(status) });
  }

  function setUploadDefaults() {
    const now = new Date();
    const deadline = new Date(now.getTime() + 7 * 86400000);
    const retention = new Date(now);
    retention.setFullYear(retention.getFullYear() + 7);
    const local = (date) => {
      const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
      return shifted.toISOString().slice(0, 16);
    };
    $("#deadline-at").value ||= local(deadline);
    $("#retention-until").value ||= local(retention).slice(0, 10);
    $("#transaction-date").value ||= local(now).slice(0, 10);
    updateTransactionRequirement();
  }

  function updateTransactionRequirement() {
    const required = $("#record-kind").value === "electronic_transaction";
    $("#transaction-fields").hidden = !required;
    $$("#transaction-fields input, #transaction-fields select").forEach((input) => {
      if (input.id !== "slip-number") input.required = required;
    });
  }

  async function uploadDocument(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button[type="submit"]');
    const file = form.file.files[0];
    if (!file || (!file.name.toLocaleLowerCase().endsWith(".pdf") && file.type !== "application/pdf")) {
      toast("PDFファイルを選択してください。", "error");
      return;
    }
    const meta = {
      record_kind: form.record_kind.value,
      title: form.title.value.trim(),
      deadline_at: toIso(form.deadline_at.value),
      retention_until: form.retention_until.value,
      reviewer_count: Number(form.reviewer_count.value),
      transaction: null,
    };
    if (meta.record_kind === "electronic_transaction") {
      meta.transaction = {
        transaction_date: form.transaction_date.value,
        amount_minor: Number(form.amount_minor.value),
        currency: form.currency.value.trim().toUpperCase(),
        counterparty: form.counterparty.value.trim(),
        document_type: form.document_type.value,
        direction: form.direction.value,
        slip_number: form.slip_number.value.trim() || null,
      };
    }
    const payload = new FormData();
    payload.append("metadata", JSON.stringify(meta));
    payload.append("file", file, file.name);
    setBusy(submit, true, "登録中…");
    try {
      const data = await api("/api/internal/documents", { method: "POST", body: payload });
      state.credentialsByDocument.set(data.document_id, data.reviewer_credentials || []);
      renderCredentials(data.document_id, data.reviewer_credentials || []);
      form.reset();
      setUploadDefaults();
      toast("PDFを登録し、確認者の資格情報を発行しました。");
      $("#credentials-panel").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (error) { showError(error); }
    finally { setBusy(submit, false); }
  }

  function renderCredentials(documentId, credentials) {
    const panel = $("#credentials-panel");
    const list = $("#credential-list");
    panel.dataset.documentId = documentId;
    clear(list);
    credentials.forEach((credential, index) => {
      const copy = el("button", { className: "button secondary small", type: "button", text: "コピー" });
      copy.addEventListener("click", async () => {
        try {
          await copyText(`確認用URL: ${credential.fragment_url}\nアクセスコード: ${credential.access_code}`);
          toast(`確認者${index + 1}の資格情報をコピーしました。`);
        } catch (error) { showError(error); }
      });
      list.append(el("div", { className: "credential-row" },
        el("span", { className: "badge", text: `${index + 1}` }),
        el("code", { text: credential.fragment_url, title: credential.fragment_url }),
        el("strong", { text: credential.access_code }),
        copy,
      ));
    });
    panel.hidden = false;
  }

  function credentialText() {
    const documentId = $("#credentials-panel").dataset.documentId;
    const credentials = state.credentialsByDocument.get(documentId) || [];
    return credentials.map((item, index) => `確認者${index + 1}\n確認用URL: ${item.fragment_url}\nアクセスコード: ${item.access_code}`).join("\n\n");
  }

  async function copyAllCredentials() {
    try { await copyText(credentialText()); toast("すべての資格情報をコピーしました。"); }
    catch (error) { showError(error); }
  }

  function downloadCredentials() {
    const documentId = $("#credentials-panel").dataset.documentId;
    const credentials = state.credentialsByDocument.get(documentId) || [];
    const rows = ["reviewer_no\tslot_id\tfragment_url\taccess_code", ...credentials.map((item, index) => `${index + 1}\t${item.slot_id}\t${item.fragment_url}\t${item.access_code}`)];
    downloadText(`reviewer-credentials-${documentId}.tsv`, `\ufeff${rows.join("\r\n")}\r\n`, "text/tab-separated-values;charset=utf-8");
  }

  async function openDocument(documentId) {
    state.currentDocumentId = documentId;
    const dialog = $("#document-dialog");
    const body = $("#document-detail-body");
    clear(body);
    body.append(el("div", { className: "loading-card" }, el("span", { className: "spinner" }), "文書情報を読み込んでいます"));
    if (!dialog.open) dialog.showModal();
    try {
      const [data, events, integrity, holds, shares] = await Promise.all([
        api(`/api/internal/documents/${encodeURIComponent(documentId)}`),
        api(`/api/internal/documents/${encodeURIComponent(documentId)}/events`),
        hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR") ? api(`/api/internal/documents/${encodeURIComponent(documentId)}/integrity-checks`) : Promise.resolve({ items: [] }),
        api(`/api/internal/documents/${encodeURIComponent(documentId)}/legal-holds`),
        hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER") ? loadDocumentShares(documentId) : Promise.resolve(null),
      ]);
      renderDocumentDetail(data, events.items || [], integrity.items || [], holds.items || [], shares);
    } catch (error) {
      clear(body);
      body.append(el("div", { className: "empty-state" }, el("strong", { text: "文書情報を取得できませんでした" }), el("span", { text: errorMessage(error) })));
      showError(error);
    }
  }

  function renderDocumentDetail(data, events, integrityChecks, holds, shares) {
    const body = $("#document-detail-body");
    const doc = data.document;
    const versions = data.content_versions || [];
    const metadataVersions = data.metadata_versions || [];
    const current = versions.find((version) => version.id === doc.current_content_version_id) || versions.at(-1);
    const currentMeta = metadataVersions.find((version) => version.id === doc.current_metadata_version_id) || metadataVersions.at(-1);
    $("#document-dialog-title").textContent = doc.title || "文書詳細";
    clear(body);
    body.append(el("div", { className: "detail-summary" },
      summaryItem("状態", statusLabel(doc.lifecycle_status)),
      summaryItem("記録種別", kindLabel(doc.record_kind)),
      summaryItem("確認期限", formatDate(doc.deadline_at)),
      summaryItem("版", current ? `第${current.version_no}版` : "—"),
    ));

    if (doc.transaction) {
      body.append(detailSection("取引情報", el("div", { className: "detail-summary" },
        summaryItem("取引日", doc.transaction.transaction_date || "—"),
        summaryItem("取引先", doc.transaction.counterparty || "—"),
        summaryItem("金額", formatMoney(doc.transaction.amount_minor, doc.transaction.currency)),
        summaryItem("伝票番号", doc.transaction.slip_number || "—"),
      )));
    }

    const versionRows = el("div", { className: "table-wrap" });
    const versionTable = el("table", { className: "data-table" }, el("thead", {}, el("tr", {}, ...["版", "状態", "原本 SHA-256", "署名済み SHA-256", "ファイル"].map((label) => el("th", { text: label })) )));
    const versionBody = el("tbody");
    versions.forEach((version) => {
      const links = el("div", { className: "actions" },
        downloadLink("原本", `/api/internal/documents/${encodeURIComponent(doc.document_id)}/versions/${encodeURIComponent(version.id)}/original`),
      );
      if (version.signed_sha256) links.append(downloadLink("署名済み", `/api/internal/documents/${encodeURIComponent(doc.document_id)}/versions/${encodeURIComponent(version.id)}/signed`));
      versionBody.append(el("tr", {},
        el("td", { text: String(version.version_no) }), el("td", {}, statusBadge(version.status)),
        el("td", {}, hashNode(version.original_sha256)), el("td", {}, hashNode(version.signed_sha256)), el("td", {}, links),
      ));
    });
    versionTable.append(versionBody);
    versionRows.append(versionTable);
    body.append(detailSection("PDFと版履歴", versionRows));

    if (hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR")) {
      body.append(renderIntegritySection(doc, current, integrityChecks));
    }
    if (hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER")) {
      body.append(renderShareSection(doc, current, shares));
    }
    body.append(renderCredentialSection(doc));
    body.append(renderLegalHoldSection(doc, holds));
    if (hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER")) {
      body.append(renderChangeRequestSection(doc, currentMeta));
    }
    body.append(renderEventSection(events));
  }

  function summaryItem(label, value) {
    return el("div", {}, el("span", { text: label }), el("strong", { text: value }));
  }

  function detailSection(title, ...children) {
    return el("section", { className: "detail-section" }, el("h3", { text: title }), ...children);
  }

  function downloadLink(label, href, filename = "") {
    const button = el("button", { className: "button secondary small", type: "button", text: label });
    button.addEventListener("click", async () => {
      const previewWindow = filename ? null : window.open("about:blank", "_blank");
      if (previewWindow) {
        previewWindow.opener = null;
        previewWindow.document.title = "PDFを読み込んでいます";
        previewWindow.document.body.textContent = "PDFを安全に読み込んでいます…";
      }
      setBusy(button, true, "取得中…");
      try {
        const blob = await api(href, { responseType: "blob" });
        const objectUrl = URL.createObjectURL(blob);
        if (filename) {
          const anchor = el("a", { href: objectUrl, download: filename });
          document.body.append(anchor);
          anchor.click();
          anchor.remove();
        } else if (previewWindow) {
          previewWindow.location.replace(objectUrl);
        } else {
          const anchor = el("a", { href: objectUrl, target: "_blank", rel: "noopener" });
          document.body.append(anchor);
          anchor.click();
          anchor.remove();
        }
        window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
      } catch (error) {
        if (previewWindow && !previewWindow.closed) previewWindow.close();
        showError(error);
      } finally {
        setBusy(button, false);
      }
    });
    return button;
  }

  function hashNode(hash) {
    return el("code", { className: "hash", text: hash || "—", title: hash || "" });
  }

  async function loadDocumentShares(documentId) {
    try { return await api(`/api/internal/documents/${encodeURIComponent(documentId)}/shares`); }
    catch (error) { return { items: [], load_error: error }; }
  }

  function renderShareSection(doc, current, shareData) {
    const section = detailSection("署名済みPDFの社外共有");
    section.append(el("p", { className: "muted", text: "期限付きURLを発行します。URLを知っている人は、アカウントなしで署名済みPDFを閲覧できます。" }));
    section.append(el("div", { className: "notice" },
      el("strong", { text: "URLは発行直後だけ表示・コピーできます。" }),
      "紛失した場合は対象リンクを失効し、新しいリンクを発行してください。",
    ));
    if (shareData?.load_error) {
      section.append(el("div", { className: "operations-result error", text: errorMessage(shareData.load_error) }));
      return section;
    }

    const signed = doc.lifecycle_status === "signed" && Boolean(current?.signed_sha256);
    if (signed) {
      const form = el("form", { className: "share-create-form" });
      const expiry = el("select", { required: true, attrs: { "aria-label": "共有リンクの有効期間" } },
        el("option", { value: "1", text: "1日" }),
        el("option", { value: "7", text: "7日", selected: true }),
        el("option", { value: "30", text: "30日" }),
        el("option", { value: "90", text: "90日" }),
      );
      const issue = el("button", { className: "button primary small", type: "submit", text: "共有リンクを発行" });
      form.append(fieldNode("有効期間", expiry), issue);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const expiresAt = new Date(Date.now() + Number(expiry.value) * 86400000).toISOString();
        setBusy(issue, true, "発行中…");
        try {
          const created = await api(`/api/internal/documents/${encodeURIComponent(doc.document_id)}/shares`, { method: "POST", body: { expires_at: expiresAt } });
          const shareUrl = validShareUrl(created.share_url || created.fragment_url || created.url);
          if (shareUrl) {
            state.shareUrlsById.set(created.id, shareUrl);
            state.newlyIssuedShareIds.add(created.id);
          }
          toast("共有リンクを発行しました。必要な相手だけに共有してください。");
          await openDocument(doc.document_id);
        } catch (error) { showError(error); }
        finally { setBusy(issue, false); }
      });
      section.append(form);
    } else {
      section.append(el("div", { className: "notice", text: "共有リンクは署名済みPDFにのみ発行できます。" }));
    }

    const shares = shareData?.items || [];
    const newlyIssued = shares.find((share) => {
      const shareId = share.id || share.share_id;
      return state.newlyIssuedShareIds.has(shareId) && state.shareUrlsById.has(shareId) && isShareActive(share);
    });
    if (newlyIssued) {
      const shareId = newlyIssued.id || newlyIssued.share_id;
      const copyIssued = el("button", { className: "button primary", type: "button", text: "発行したURLをコピー" });
      copyIssued.addEventListener("click", async () => {
        try { await copyText(state.shareUrlsById.get(shareId)); toast("発行した共有URLをコピーしました。"); }
        catch (error) { showError(error); }
      });
      section.append(el("div", { className: "share-once-panel" },
        el("div", {}, el("strong", { text: "共有URLを発行しました" }), el("p", { text: "このブラウザを閉じる前にURLをコピーし、安全な経路で相手へ送ってください。" })),
        copyIssued,
      ));
    }
    if (!shares.length) {
      section.append(el("p", { className: "muted", text: "発行済みの共有リンクはありません。" }));
      return section;
    }
    const table = el("div", { className: "table-wrap" });
    const tableNode = el("table", { className: "data-table" });
    tableNode.append(el("thead", {}, el("tr", {}, ...["状態", "発行日時", "有効期限", "共有ID", "操作"].map((header) => el("th", { text: header })) )));
    const tableBody = el("tbody");
    shares.forEach((share) => {
      const shareId = share.id || share.share_id;
      const active = isShareActive(share);
      const actions = el("div", { className: "actions" });
      const returnedUrl = validShareUrl(share.share_url || share.fragment_url || share.url);
      if (returnedUrl) state.shareUrlsById.set(shareId, returnedUrl);
      const knownUrl = state.shareUrlsById.get(shareId);
      if (knownUrl && active) {
        const copy = el("button", { className: "button secondary small", type: "button", text: "URLをコピー" });
        copy.addEventListener("click", async () => {
          try { await copyText(knownUrl); toast("共有URLをコピーしました。"); }
          catch (error) { showError(error); }
        });
        actions.append(copy);
      }
      if (active && !knownUrl) actions.append(el("span", { className: "muted share-unavailable", text: "URL再表示不可" }));
      if (active) {
        const revoke = el("button", { className: "button danger small", type: "button", text: "失効" });
        revoke.addEventListener("click", () => revokeShare(doc.document_id, shareId, revoke));
        actions.append(revoke);
      }
      if (!actions.childElementCount) actions.append(el("span", { className: "muted", text: "—" }));
      tableBody.append(el("tr", {},
        el("td", {}, el("span", { className: `badge ${active ? "success" : "danger"}`, text: active ? "有効" : share.revoked_at ? "失効済み" : "期限切れ" })),
        el("td", { text: formatDate(share.created_at) }),
        el("td", { text: formatDate(share.expires_at) }),
        el("td", {}, el("code", { className: "mono", text: shorten(shareId, 9, 5), title: shareId })),
        el("td", {}, actions),
      ));
    });
    tableNode.append(tableBody);
    table.append(tableNode);
    section.append(table);
    return section;
  }

  function validShareUrl(value) {
    if (!value) return "";
    try {
      const url = new URL(value, window.location.origin);
      const sharePath = url.pathname.endsWith("/") ? url.pathname.slice(0, -1) : url.pathname;
      if (!["http:", "https:"].includes(url.protocol) || !sharePath.endsWith("/share") || !url.hash.startsWith("#token=")) return "";
      return url.href;
    } catch (_) { return ""; }
  }

  function isShareActive(share) {
    if (share.revoked_at || share.status === "revoked") return false;
    const expires = new Date(share.expires_at).getTime();
    return !Number.isNaN(expires) && expires > Date.now();
  }

  async function revokeShare(documentId, shareId, button) {
    if (!shareId || !window.confirm("この共有URLを失効しますか？失効後は元に戻せません。")) return;
    setBusy(button, true, "失効中…");
    try {
      await api(`/api/internal/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(shareId)}`, { method: "DELETE", responseType: "none" });
      state.shareUrlsById.delete(shareId);
      state.newlyIssuedShareIds.delete(shareId);
      toast("共有URLを失効しました。");
      await openDocument(documentId);
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  function renderIntegritySection(doc, current, checks) {
    const container = el("div");
    const actions = el("div", { className: "detail-actions" });
    if (hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR", "OPERATOR")) {
      const run = el("button", { className: "button primary small", type: "button", text: "完全性検査を実行" });
      run.addEventListener("click", async () => {
        const reason = await requestReason({
          title: "完全性検査を実行",
          description: "この検査を実行する理由を記録します。",
          minLength: 3,
          confirmLabel: "検査する",
        });
        if (reason === null) return;
        setBusy(run, true, "検査中…");
        try {
          const artifactTypes = ["original_pdf"];
          if (current?.signed_sha256) artifactTypes.push("signed_pdf");
          await api(`/api/internal/documents/${encodeURIComponent(doc.document_id)}/integrity-checks`, {
            method: "POST",
            body: { artifact_types: artifactTypes, reason },
          });
          toast("完全性検査を実行しました。");
          await openDocument(doc.document_id);
        } catch (error) { showError(error); }
        finally { setBusy(run, false); }
      });
      actions.append(run);
    }
    container.append(actions);
    if (!checks.length) container.append(el("p", { className: "muted", text: "検査履歴はありません。" }));
    else {
      const table = simpleTable(["対象", "結果", "検査日時", "実測 SHA-256"], checks, (item) => [
        kindLabel(item.artifact_type), statusBadge(item.outcome), formatDate(item.checked_at), hashNode(item.actual_sha256),
      ]);
      container.append(table);
    }
    return detailSection("完全性検査", container);
  }

  function renderCredentialSection(doc) {
    const credentials = state.credentialsByDocument.get(doc.document_id) || [];
    const section = detailSection("確認者の資格情報");
    if (!credentials.length) {
      section.append(el("p", { className: "muted", text: "資格情報は登録・再発行直後だけ表示されます。必要な場合は、登録時に保存したスロットIDを指定して再発行してください。" }));
      if (hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER")) {
        const form = el("form", { className: "form-card compact" });
        const input = el("textarea", {
          required: true,
          rows: 2,
          placeholder: "スロットID（複数はカンマまたは改行で区切る）",
          attrs: { "aria-label": "再発行するスロットID" },
        });
        const reason = el("textarea", {
          required: true,
          minLength: 10,
          maxLength: 1000,
          rows: 3,
          placeholder: "10文字以上で再発行理由を入力",
          attrs: { "aria-label": "資格情報を再発行する理由" },
        });
        const clearDecision = el("input", { type: "checkbox" });
        const clearDecisionLabel = el("label", { className: "checkbox-line" },
          clearDecision,
          el("span", {}, el("strong", { text: "既存のOK判定も取り消す" }), "（署名処理の開始前のみ選択できます）"),
        );
        const button = el("button", { className: "button secondary", type: "submit", text: "資格情報を再発行" });
        input.addEventListener("input", () => clearFieldValidity(input));
        form.append(
          fieldNode("再発行するスロットID", input),
          fieldNode("再発行理由", reason),
          clearDecisionLabel,
          el("p", { className: "field-help", text: "再発行すると、指定した確認者の以前のURLとアクセスコードは直ちに無効になります。" }),
          el("div", { className: "align-right" }, button),
        );
        form.addEventListener("submit", async (event) => {
          event.preventDefault();
          clearFieldValidity(input);
          const enteredIds = input.value.split(/[,、\n]/u).map((value) => value.trim()).filter(Boolean);
          const invalidId = enteredIds.find((value) => !UUID_PATTERN.test(value));
          if (!enteredIds.length || invalidId) {
            setFieldValidity(input, "スロットIDの形式が正しくありません。表示された36文字のIDを省略せず、カンマまたは改行で区切って入力してください。");
            input.reportValidity();
            return;
          }
          const slotIds = [...new Set(enteredIds.map((value) => value.toLowerCase()))];
          const confirmation = clearDecision.checked
            ? "以前のURLとコードを無効にし、既存のOK判定も取り消します。署名処理の開始後は実行できません。続行しますか？"
            : "以前のURLとコードを無効にして再発行します。既存のOK判定は維持されます。続行しますか？";
          if (!window.confirm(confirmation)) return;
          await reissueCredentials(doc.document_id, slotIds, reason.value.trim(), clearDecision.checked, button);
        });
        section.append(form);
      }
      return section;
    }
    const list = el("div", { className: "credential-list" });
    credentials.forEach((credential, index) => {
      const copy = el("button", { className: "button secondary small", type: "button", text: "コピー" });
      copy.addEventListener("click", async () => {
        try { await copyText(`${credential.fragment_url}\n${credential.access_code}`); toast("資格情報をコピーしました。"); }
        catch (error) { showError(error); }
      });
      list.append(el("div", { className: "credential-row" }, el("span", { className: "badge", text: `${index + 1}` }), el("code", { text: credential.fragment_url }), el("strong", { text: credential.access_code }), copy));
    });
    section.append(list);
    return section;
  }

  async function reissueCredentials(documentId, slotIds, reason, clearDecision, button) {
    setBusy(button, true, "再発行中…");
    try {
      const data = await api(`/api/internal/documents/${encodeURIComponent(documentId)}/reviewer-credentials`, {
        method: "POST",
        body: { slot_ids: slotIds, reason, clear_decision: clearDecision },
      });
      state.credentialsByDocument.set(documentId, data.credentials || []);
      toast("資格情報を再発行しました。以前の資格情報は無効です。");
      await openDocument(documentId);
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  function renderLegalHoldSection(doc, events) {
    const section = detailSection("Legal Hold（削除保留）");
    const releases = new Set(events.filter((item) => item.event_type === "release").map((item) => item.hold_id));
    const active = events.filter((item) => item.event_type === "place" && !releases.has(item.hold_id));
    if (events.length) section.append(simpleTable(["Hold ID", "操作", "理由", "日時"], events, (item) => [
      el("code", { className: "mono", text: shorten(item.hold_id, 10, 5), title: item.hold_id }), item.event_type === "place" ? "設定" : "解除", item.reason, formatDate(item.event_at),
    ]));
    else section.append(el("p", { className: "muted", text: "Legal Holdの履歴はありません。" }));
    if (hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER")) {
      const actions = el("div", { className: "detail-actions" });
      const place = el("button", { className: "button secondary small", type: "button", text: "Legal Holdを設定" });
      place.addEventListener("click", () => openLegalHoldAction(doc.document_id, "place", clientUuid()));
      actions.append(place);
      active.forEach((item) => {
        const release = el("button", { className: "button secondary small", type: "button", text: `解除: ${shorten(item.hold_id, 7, 4)}` });
        release.addEventListener("click", () => openLegalHoldAction(doc.document_id, "release", item.hold_id));
        actions.append(release);
      });
      section.append(actions);
    }
    return section;
  }

  function openLegalHoldAction(documentId, mode, holdId) {
    state.pendingAction = { kind: `hold_${mode}`, id: documentId, holdId };
    $("#action-dialog-title").textContent = mode === "place" ? "Legal Holdを設定" : "Legal Holdを解除";
    $("#action-submit").textContent = mode === "place" ? "設定する" : "解除する";
    const reason = $("#action-reason");
    clearFieldValidity(reason);
    reason.value = "";
    reason.minLength = 10;
    $("#action-reason-help").textContent = "前後の空白を除いて10文字以上で具体的な理由を入力してください。";
    $("#action-dialog").showModal();
    reason.focus();
  }

  function renderChangeRequestSection(doc, currentMeta) {
    const form = el("form", { className: "change-form" });
    const type = el("select", { required: true },
      el("option", { value: "metadata_correction", text: "取引項目を訂正" }),
      el("option", { value: "content_correction", text: "PDFを差し替え" }),
      el("option", { value: "logical_delete", text: "論理削除" }),
      el("option", { value: "restore", text: "復元" }),
      el("option", { value: "physical_purge", text: "物理削除（2名承認）" }),
    );
    const reason = el("textarea", { required: true, minLength: 10, rows: 3, placeholder: "10文字以上で具体的な理由を入力" });
    const file = el("input", { type: "file", accept: ".pdf,application/pdf" });
    const fileField = fieldNode("差替えPDF", file);
    const tx = currentMeta?.transaction || {};
    const metaFields = el("fieldset", { className: "role-picker span-2" }, el("legend", { text: "訂正後の取引項目" }));
    const metaInputs = {
      transaction_date: el("input", { type: "date", value: tx.transaction_date || "" }),
      amount_minor: el("input", { type: "number", value: tx.amount_minor ?? "", min: 0, step: 1 }),
      currency: el("input", {
        value: tx.currency || "JPY",
        maxLength: 3,
        pattern: "[A-Za-z]{3}",
        dataset: { validationMessage: "通貨は JPY のような半角英字3文字で入力してください。" },
      }),
      counterparty: el("input", { value: tx.counterparty || "", maxLength: 300 }),
      document_type: el("input", { value: tx.document_type || "", maxLength: 100 }),
      direction: el("select", {}, el("option", { value: "received", text: "受領" }), el("option", { value: "issued", text: "発行" })),
      slip_number: el("input", { value: tx.slip_number || "", maxLength: 100 }),
    };
    metaInputs.direction.value = tx.direction || "received";
    [["取引日", "transaction_date"], ["金額", "amount_minor"], ["通貨", "currency"], ["取引先", "counterparty"], ["書類種別", "document_type"], ["区分", "direction"], ["伝票番号", "slip_number"]].forEach(([label, key]) => metaFields.append(fieldNode(label, metaInputs[key])));
    const submit = el("button", { className: "button primary", type: "submit", text: "申請して承認へ回す" });
    form.append(fieldNode("申請種別", type), fieldNode("申請理由", reason), fileField, metaFields, el("div", { className: "span-2 align-right" }, submit));
    const updateFields = () => {
      fileField.hidden = type.value !== "content_correction";
      file.required = type.value === "content_correction";
      metaFields.hidden = type.value !== "metadata_correction";
    };
    type.addEventListener("change", updateFields);
    updateFields();
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setBusy(submit, true, "申請中…");
      try {
        const body = { request_type: type.value, reason: reason.value.trim(), expected_document_row_version: doc.row_version };
        if (type.value === "metadata_correction") {
          body.proposed_metadata = {
            transaction_date: metaInputs.transaction_date.value || null,
            amount_minor: metaInputs.amount_minor.value === "" ? null : Number(metaInputs.amount_minor.value),
            currency: metaInputs.currency.value.trim().toUpperCase() || null,
            counterparty: metaInputs.counterparty.value.trim() || null,
            document_type: metaInputs.document_type.value.trim() || null,
            direction: metaInputs.direction.value || null,
            slip_number: metaInputs.slip_number.value.trim() || null,
          };
        }
        let request = await api(`/api/internal/documents/${encodeURIComponent(doc.document_id)}/change-requests`, { method: "POST", body });
        if (type.value === "content_correction") {
          const pdf = file.files[0];
          const bytes = await pdf.arrayBuffer();
          const digest = await sha256Hex(bytes);
          await api(`/api/internal/change-requests/${encodeURIComponent(request.id)}/replacement-pdf`, {
            method: "PUT", body: new Blob([bytes], { type: "application/pdf" }),
            headers: { "Content-Type": "application/pdf", "X-Content-SHA256": digest, "If-Match": `"rv-${request.row_version}"` },
          });
          request = await api(`/api/internal/change-requests/${encodeURIComponent(request.id)}`);
        }
        await api(`/api/internal/change-requests/${encodeURIComponent(request.id)}/submit`, { method: "POST", body: { expected_row_version: request.row_version, reason: reason.value.trim() } });
        toast("訂正・削除申請を提出しました。");
        form.reset();
        updateFields();
        await openDocument(doc.document_id);
      } catch (error) { showError(error); }
      finally { setBusy(submit, false); }
    });
    return detailSection("訂正・削除を申請", form);
  }

  function fieldNode(label, control) {
    return el("label", { className: "field" }, el("span", { text: label }), control);
  }

  function renderEventSection(events) {
    if (!events.length) return detailSection("文書の監査履歴", el("p", { className: "muted", text: "監査履歴はありません。" }));
    return detailSection("文書の監査履歴", simpleTable(["日時", "イベント", "主体", "イベント HMAC"], events, (item) => [
      formatDate(item.occurred_at), item.event_type, `${item.actor_type || "—"} / ${shorten(item.actor_id, 8, 4) || "—"}`, hashNode(item.event_hmac),
    ]));
  }

  function simpleTable(headers, items, cells) {
    const wrap = el("div", { className: "table-wrap" });
    const table = el("table", { className: "data-table" });
    table.append(el("thead", {}, el("tr", {}, ...headers.map((header) => el("th", { text: header })) )));
    const body = el("tbody");
    items.forEach((item) => body.append(el("tr", {}, ...cells(item).map((value) => el("td", {}, value instanceof Node ? value : document.createTextNode(String(value ?? "—")))))));
    table.append(body);
    wrap.append(table);
    return wrap;
  }

  async function loadChanges() {
    const target = $("#changes-list");
    clear(target);
    target.append(el("div", { className: "loading-card" }, el("span", { className: "spinner" }), "申請を読み込んでいます"));
    try {
      const data = await api("/api/internal/change-requests");
      renderChanges(data.items || []);
    } catch (error) { clear(target); showError(error); }
  }

  function renderChanges(items) {
    const target = $("#changes-list");
    clear(target);
    if (!items.length) {
      target.append(el("div", { className: "empty-state" }, el("strong", { text: "申請はありません" }), el("span", { text: "文書詳細から訂正・削除を申請できます。" })));
      return;
    }
    const table = el("table", { className: "data-table" });
    table.append(el("thead", {}, el("tr", {}, ...["状態", "申請種別", "文書ID", "理由", "承認数", "操作"].map((header) => el("th", { text: header })) )));
    const body = el("tbody");
    items.forEach((item) => {
      const actions = el("div", { className: "actions" });
      const detail = el("button", { className: "button secondary small", type: "button", text: "文書" });
      detail.addEventListener("click", () => openDocument(item.document_id));
      actions.append(detail);
      if (item.state === "under_review" && hasRole("CHANGE_APPROVER")) {
        actions.append(actionButton("承認", "approve", item, "primary"), actionButton("却下", "reject", item, "danger"));
      }
      if (item.state === "approved" && hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER", "OPERATOR")) actions.append(actionButton("実行", "execute", item, "primary"));
      if (["draft", "under_review"].includes(item.state) && hasRole("SYSTEM_ADMIN", "RECORDS_MANAGER")) actions.append(actionButton("取消", "cancel", item, "secondary"));
      body.append(el("tr", {},
        el("td", {}, statusBadge(item.state)), el("td", { text: kindLabel(item.request_type) }),
        el("td", {}, el("code", { className: "mono", text: shorten(item.document_id, 8, 5), title: item.document_id })),
        el("td", { text: item.reason }), el("td", { text: `必要 ${item.approval_quorum}名` }), el("td", {}, actions),
      ));
    });
    table.append(body);
    target.append(table);
  }

  function actionButton(label, kind, item, style) {
    const button = el("button", { className: `button ${style} small`, type: "button", text: label });
    button.addEventListener("click", () => openAction(kind, item));
    return button;
  }

  function openAction(kind, item) {
    const labels = { approve: "申請を承認", reject: "申請を却下", execute: "承認済み申請を実行", cancel: "申請を取り消す" };
    state.pendingAction = { kind, id: item.id, rowVersion: item.row_version };
    $("#action-dialog-title").textContent = labels[kind];
    $("#action-submit").textContent = kind === "reject" || kind === "cancel" ? "確定する" : "実行する";
    const reason = $("#action-reason");
    clearFieldValidity(reason);
    reason.value = "";
    reason.minLength = 3;
    $("#action-reason-help").textContent = "前後の空白を除いて3文字以上で具体的な理由を入力してください。";
    $("#action-dialog").showModal();
    reason.focus();
  }

  async function submitAction(event) {
    event.preventDefault();
    const action = state.pendingAction;
    if (!action) return;
    const submit = $("#action-submit");
    const reason = $("#action-reason").value.trim();
    setBusy(submit, true, "処理中…");
    try {
      if (action.kind === "hold_place") {
        await api(`/api/internal/documents/${encodeURIComponent(action.id)}/legal-holds`, { method: "POST", body: { hold_id: action.holdId, reason } });
        toast("Legal Holdを設定しました。");
        $("#action-dialog").close();
        await openDocument(action.id);
      } else if (action.kind === "hold_release") {
        await api(`/api/internal/documents/${encodeURIComponent(action.id)}/legal-holds/${encodeURIComponent(action.holdId)}/release`, { method: "POST", body: { reason } });
        toast("Legal Holdを解除しました。");
        $("#action-dialog").close();
        await openDocument(action.id);
      } else {
        await api(`/api/internal/change-requests/${encodeURIComponent(action.id)}/${action.kind}`, { method: "POST", body: { expected_row_version: action.rowVersion, reason } });
        toast("申請を更新しました。");
        $("#action-dialog").close();
        await loadChanges();
      }
    } catch (error) { showError(error); }
    finally { setBusy(submit, false); }
  }

  async function createExport(event) {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type="submit"]');
    setBusy(button, true, "生成中…");
    try {
      await api("/api/internal/exports", { method: "POST", body: { export_kind: event.currentTarget.export_kind.value, search: state.currentSearch } });
      toast("出力ファイルを生成しました。");
      await loadExports();
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  async function loadExports() {
    const target = $("#exports-list");
    clear(target);
    target.append(el("div", { className: "loading-card" }, el("span", { className: "spinner" }), "出力履歴を読み込んでいます"));
    try {
      const data = await api("/api/internal/exports");
      clear(target);
      if (!(data.items || []).length) {
        target.append(el("div", { className: "empty-state" }, el("strong", { text: "出力履歴はありません" })));
        return;
      }
      target.append(simpleTable(["形式", "状態", "有効期限", "照合値", "ファイル"], data.items, (item) => [
        kindLabel(item.export_kind), statusBadge(item.state), formatDate(item.expires_at), hashNode(item.query_sha256),
        item.state === "succeeded"
          ? downloadLink("ダウンロード", `/api/internal/exports/${encodeURIComponent(item.id)}/download`, `pdfapp-export.${({ search_csv: "csv", search_json: "json", search_pdf: "pdf", evidence_zip: "zip" })[item.export_kind] || "bin"}`)
          : "—",
      ]).firstChild);
    } catch (error) { clear(target); showError(error); }
  }

  async function loadPolicies() {
    const target = $("#policies-list");
    clear(target);
    try {
      const data = await api("/api/internal/policies");
      if (!(data.items || []).length) {
        target.append(el("div", { className: "empty-state" }, el("strong", { text: "規程が登録されていません" })));
        return;
      }
      data.items.forEach((item) => {
        const flags = el("div", { className: "card-flags" });
        if (item.active) flags.append(el("span", { className: "badge success", text: "有効版" }));
        const actions = el("div", { className: "detail-actions" },
          downloadLink("PDF", `/api/internal/policies/${encodeURIComponent(item.id)}/download?format=pdf`, "policy.pdf"),
          downloadLink("DOCX", `/api/internal/policies/${encodeURIComponent(item.id)}/download?format=docx`, "policy.docx"),
        );
        if (!item.active && hasRole("SYSTEM_ADMIN")) {
          const activate = el("button", { className: "button primary small", type: "button", text: "有効化" });
          activate.addEventListener("click", () => activatePolicy(item.id, activate));
          actions.append(activate);
        }
        target.append(el("article", { className: "record-card" }, el("header", {}, el("h2", { text: item.policy_code }), el("span", { className: "badge", text: `v${item.version}` })), flags,
          el("dl", {}, el("dt", { text: "施行日時" }), el("dd", { text: formatDate(item.effective_at) }), el("dt", { text: "PDF SHA-256" }), el("dd", {}, hashNode(item.pdf_sha256))), actions));
      });
    } catch (error) { showError(error); }
  }

  async function createPolicy(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const metadata = { policy_code: form.policy_code.value.trim().toUpperCase(), version: form.version.value.trim(), approved_at: toIso(form.approved_at.value), effective_at: toIso(form.effective_at.value) };
    const payload = new FormData();
    payload.append("metadata", JSON.stringify(metadata));
    payload.append("docx_file", form.docx_file.files[0]);
    payload.append("pdf_file", form.pdf_file.files[0]);
    setBusy(button, true, "登録中…");
    try {
      await api("/api/internal/policies", { method: "POST", body: payload });
      form.reset();
      toast("規程を登録しました。");
      await loadPolicies();
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  async function activatePolicy(id, button) {
    const reason = await requestReason({
      title: "規程を有効化",
      description: "この版を有効な規程へ切り替える理由を記録します。",
      minLength: 10,
      confirmLabel: "有効化する",
    });
    if (reason === null) return;
    setBusy(button, true, "有効化中…");
    try {
      await api(`/api/internal/policies/${encodeURIComponent(id)}/activate`, { method: "POST", body: { reason } });
      toast("有効な規程を切り替えました。");
      await loadPolicies();
    }
    catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  async function loadUsers() {
    const target = $("#users-list");
    clear(target);
    try {
      const data = await api("/api/internal/users");
      renderUsers(data.items || []);
    } catch (error) { showError(error); }
  }

  function renderUsers(items) {
    const target = $("#users-list");
    clear(target);
    if (!items.length) { target.append(el("div", { className: "empty-state" }, el("strong", { text: "ユーザーがいません" }))); return; }
    const table = el("table", { className: "data-table" });
    table.append(el("thead", {}, el("tr", {}, ...["ユーザー名", "状態", "役割", "操作"].map((header) => el("th", { text: header })) )));
    const body = el("tbody");
    items.forEach((item) => {
      const roles = el("div", { className: "card-flags" }, ...item.roles.map((role) => el("span", { className: "badge", text: ROLE_LABELS[role] || role })));
      const actions = el("div", { className: "actions" });
      if (hasRole("SYSTEM_ADMIN")) {
        const edit = el("button", { className: "button secondary small", type: "button", text: "役割編集" });
        edit.addEventListener("click", () => openUserEditor(item));
        const toggle = el("button", { className: `button ${item.active ? "danger" : "primary"} small`, type: "button", text: item.active ? "無効化" : "有効化" });
        toggle.addEventListener("click", () => patchUser(item, { active: !item.active }, toggle));
        actions.append(edit, toggle);
      }
      body.append(el("tr", {}, el("td", { text: item.username }), el("td", {}, el("span", { className: `badge ${item.active ? "success" : "danger"}`, text: item.active ? "有効" : "無効" })), el("td", {}, roles), el("td", {}, actions)));
    });
    table.append(body);
    target.append(table);
  }

  async function createUser(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const roles = $$('input[name="roles"]:checked', form).map((input) => input.value);
    if (!roles.length) { toast("役割を1つ以上選択してください。", "error"); return; }
    setBusy(button, true, "追加中…");
    try {
      await api("/api/internal/users", { method: "POST", body: { username: form.username.value.trim(), password: form.password.value, roles } });
      form.reset();
      toast("ユーザーを追加しました。");
      await loadUsers();
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  async function patchUser(user, patch, button) {
    if ("active" in patch && !window.confirm(`${user.username} を${patch.active ? "有効化" : "無効化"}しますか？`)) return;
    setBusy(button, true, "更新中…");
    try {
      await api(`/api/internal/users/${encodeURIComponent(user.id)}`, { method: "PATCH", body: { row_version: user.row_version, ...patch } });
      toast("ユーザーを更新しました。");
      await loadUsers();
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  function openUserEditor(user) {
    const dialog = el("dialog", { className: "action-dialog" });
    const close = el("button", { className: "icon-button", type: "button", text: "×", attrs: { "aria-label": "閉じる" } });
    close.addEventListener("click", () => dialog.close());
    const form = el("form", { className: "dialog-body stack-form" });
    const picker = el("fieldset", { className: "role-picker" }, el("legend", { text: `${user.username} の役割` }));
    Object.entries(ROLE_LABELS).forEach(([role, label]) => picker.append(el("label", {}, el("input", { type: "checkbox", value: role, checked: user.roles.includes(role) }), ` ${label}`)));
    const submit = el("button", { className: "button primary", type: "submit", text: "役割を保存" });
    form.append(picker, submit);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const roles = $$('input[type="checkbox"]:checked', picker).map((input) => input.value);
      if (!roles.length) { toast("役割を1つ以上選択してください。", "error"); return; }
      await patchUser(user, { roles }, submit);
      dialog.close();
    });
    dialog.append(el("div", { className: "dialog-header" }, el("h2", { text: "役割を編集" }), close), form);
    dialog.addEventListener("close", () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
  }

  async function loadAudit() {
    const target = $("#audit-list");
    clear(target);
    try {
      const data = await api("/api/internal/audit-events");
      const items = data.items || [];
      if (!items.length) { target.append(el("div", { className: "empty-state" }, el("strong", { text: "監査イベントはありません" }))); return; }
      target.append(simpleTable(["連番", "日時", "イベント", "主体", "文書", "HMAC"], items, (item) => [
        item.event_sequence, formatDate(item.occurred_at), item.event_type, `${item.actor_type || "—"} / ${shorten(item.actor_id, 7, 4) || "—"}`,
        item.document_id ? el("button", { className: "button quiet small", type: "button", text: shorten(item.document_id, 7, 4), onclick: () => openDocument(item.document_id) }) : "—", hashNode(item.event_hmac),
      ]).firstChild);
    } catch (error) { showError(error); }
  }

  function clientUuid() {
    if (window.crypto?.randomUUID) return window.crypto.randomUUID();
    const bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, "0"));
    return `${hex.slice(0, 4).join("")}-${hex.slice(4, 6).join("")}-${hex.slice(6, 8).join("")}-${hex.slice(8, 10).join("")}-${hex.slice(10).join("")}`;
  }

  async function sha256Hex(arrayBuffer) {
    if (window.crypto?.subtle) {
      const digest = await window.crypto.subtle.digest("SHA-256", arrayBuffer);
      return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    }
    const input = new Uint8Array(arrayBuffer);
    const paddedLength = Math.ceil((input.length + 9) / 64) * 64;
    const message = new Uint8Array(paddedLength);
    message.set(input);
    message[input.length] = 0x80;
    const view = new DataView(message.buffer);
    view.setUint32(paddedLength - 8, Math.floor(input.length / 0x20000000), false);
    view.setUint32(paddedLength - 4, (input.length << 3) >>> 0, false);
    const constants = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]);
    const hash = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const words = new Uint32Array(64);
    const rotateRight = (value, bits) => (value >>> bits) | (value << (32 - bits));
    for (let offset = 0; offset < message.length; offset += 64) {
      for (let index = 0; index < 16; index += 1) words[index] = view.getUint32(offset + index * 4, false);
      for (let index = 16; index < 64; index += 1) {
        const s0 = rotateRight(words[index - 15], 7) ^ rotateRight(words[index - 15], 18) ^ (words[index - 15] >>> 3);
        const s1 = rotateRight(words[index - 2], 17) ^ rotateRight(words[index - 2], 19) ^ (words[index - 2] >>> 10);
        words[index] = (words[index - 16] + s0 + words[index - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = hash;
      for (let index = 0; index < 64; index += 1) {
        const sigma1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
        const choice = (e & f) ^ (~e & g);
        const temp1 = (h + sigma1 + choice + constants[index] + words[index]) >>> 0;
        const sigma0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
        const majority = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (sigma0 + majority) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0; d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      hash[0] = (hash[0] + a) >>> 0; hash[1] = (hash[1] + b) >>> 0;
      hash[2] = (hash[2] + c) >>> 0; hash[3] = (hash[3] + d) >>> 0;
      hash[4] = (hash[4] + e) >>> 0; hash[5] = (hash[5] + f) >>> 0;
      hash[6] = (hash[6] + g) >>> 0; hash[7] = (hash[7] + h) >>> 0;
    }
    return [...hash].map((word) => word.toString(16).padStart(8, "0")).join("");
  }
})();
