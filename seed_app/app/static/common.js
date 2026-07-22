(() => {
  "use strict";

  class ApiError extends Error {
    constructor(message, status = 0, code = "REQUEST_FAILED", correlationId = "") {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.code = code;
      this.correlationId = correlationId;
    }
  }

  const ERROR_MESSAGES = {
    AUTH_FAILED: "ユーザー名、パスワード、または資格情報を確認してください。",
    UNAUTHORIZED: "セッションの有効期限が切れました。もう一度ログインしてください。",
    FORBIDDEN: "この操作を実行する権限がありません。",
    NOT_FOUND: "対象のデータが見つかりません。",
    REVIEWER_NAME_MISMATCH: "初回に登録したお名前と一致しません。",
    DECISION_REVOKE_CLOSED: "署名処理の開始後はOKを取り消せません。",
    ROW_VERSION_CONFLICT: "他の操作によりデータが更新されました。再読み込みしてやり直してください。",
    CONTENT_SHA256_MISMATCH: "PDFの完全性確認に失敗しました。もう一度選択してください。",
    INVALID_PDF: "有効なPDFファイルを選択してください。",
    INVALID_REVIEWER_COUNT: "確認者数は1〜100人で指定してください。",
    APPROVAL_REJECTED: "この申請は承認できません。申請者と承認者が異なることを確認してください。",
    WEAK_PASSWORD: "新しいパスワードは16文字以上にしてください。",
    PASSWORD_REUSED: "最近使用したパスワードは再利用できません。",
    STEP_UP_REQUIRED: "この操作にはパスワードによる再認証が必要です。",
    STEP_UP_FAILED: "再認証に失敗しました。パスワードを確認してください。",
  };

  const csrfKeys = { internal: "pdfapp.internal.csrf", reviewer: "pdfapp.reviewer.csrf" };
  const csrfSessionPaths = {
    internal: "/api/internal/auth/session",
    reviewer: "/api/reviewer/auth/session",
  };
  let stepUpPromptPromise = null;

  function csrf(kind) {
    try { return sessionStorage.getItem(csrfKeys[kind] || csrfKeys.internal) || ""; }
    catch (_) { return ""; }
  }

  function rememberCsrf(kind, response) {
    const token = response.headers.get("X-CSRF-Token");
    if (!token) return "";
    try { sessionStorage.setItem(csrfKeys[kind] || csrfKeys.internal, token); }
    catch (_) { /* A blocked sessionStorage must not make the application unusable. */ }
    return token;
  }

  function forgetCsrf(kind) {
    try { sessionStorage.removeItem(csrfKeys[kind] || csrfKeys.internal); }
    catch (_) { /* no-op */ }
  }

  async function readProblem(response) {
    try { return await response.json(); }
    catch (_) { return { message: "" }; }
  }

  async function refreshCsrf(kind, signal) {
    const sessionPath = csrfSessionPaths[kind];
    if (!sessionPath) return "";
    let response;
    try {
      response = await fetch(sessionPath, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "same-origin",
        cache: "no-store",
        signal,
      });
    } catch (error) {
      if (error && error.name === "AbortError") throw error;
      return "";
    }
    if (!response.ok) return "";
    return rememberCsrf(kind, response);
  }

  async function requestStepUpPassword(correlationId = "") {
    if (stepUpPromptPromise) return stepUpPromptPromise;
    stepUpPromptPromise = new Promise((resolve) => {
      const dialog = document.createElement("dialog");
      dialog.className = "action-dialog step-up-dialog";
      dialog.setAttribute("aria-labelledby", "step-up-title");
      dialog.setAttribute("aria-describedby", "step-up-description");

      const header = document.createElement("div");
      header.className = "dialog-header";
      const title = document.createElement("h2");
      title.id = "step-up-title";
      title.textContent = "パスワードで再認証";
      header.append(title);

      const form = document.createElement("form");
      form.className = "stack-form dialog-body";
      const description = document.createElement("p");
      description.id = "step-up-description";
      description.className = "muted";
      description.textContent = "重要な操作を続行するため、現在のパスワードを入力してください。入力内容は保存されません。";
      const label = document.createElement("label");
      label.htmlFor = "step-up-password";
      label.textContent = "現在のパスワード";
      const password = document.createElement("input");
      password.id = "step-up-password";
      password.name = "step_up_password";
      password.type = "password";
      password.autocomplete = "current-password";
      password.required = true;
      const error = document.createElement("p");
      error.className = "field-help";
      error.textContent = correlationId ? `問い合わせID: ${correlationId}` : "再認証は今回の操作にのみ使用します。";
      const actions = document.createElement("div");
      actions.className = "dialog-actions";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "button secondary";
      cancel.textContent = "キャンセル";
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "button primary";
      submit.textContent = "再認証して続行";
      actions.append(cancel, submit);
      form.append(description, label, password, error, actions);
      dialog.append(header, form);

      let finished = false;
      const finish = (value) => {
        if (finished) return;
        finished = true;
        password.value = "";
        if (dialog.open) dialog.close();
        dialog.remove();
        resolve(value);
      };
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        const value = password.value;
        if (!value) return;
        finish(value);
      });
      cancel.addEventListener("click", () => finish(null));
      dialog.addEventListener("cancel", (event) => {
        event.preventDefault();
        finish(null);
      });
      document.body.append(dialog);
      dialog.showModal();
      password.focus();
    });
    try { return await stepUpPromptPromise; }
    finally { stepUpPromptPromise = null; }
  }

  async function api(path, options = {}) {
    const {
      method = "GET",
      body,
      headers = {},
      kind = "internal",
      responseType = "json",
      signal,
    } = options;
    const requestHeaders = new Headers(headers);
    requestHeaders.set("Accept", responseType === "blob" ? "*/*" : "application/json");
    const upperMethod = method.toUpperCase();
    const isMutation = !["GET", "HEAD", "OPTIONS"].includes(upperMethod);
    if (isMutation) {
      const csrfToken = csrf(kind);
      if (csrfToken) requestHeaders.set("X-CSRF-Token", csrfToken);
    }

    let requestBody = body;
    if (body !== undefined && body !== null && !(body instanceof FormData) && !(body instanceof Blob) && !(body instanceof ArrayBuffer)) {
      requestHeaders.set("Content-Type", "application/json");
      requestBody = JSON.stringify(body);
    }

    let response;
    let retriedAfterCsrfRefresh = false;
    let retriedWithStepUp = false;
    let stepUpPassword = "";
    while (true) {
      const attemptHeaders = new Headers(requestHeaders);
      if (stepUpPassword) attemptHeaders.set("X-Step-Up-Password", stepUpPassword);
      try {
        response = await fetch(path, {
          method: upperMethod,
          body: requestBody,
          headers: attemptHeaders,
          credentials: "same-origin",
          cache: "no-store",
          signal,
        });
      } catch (error) {
        if (error && error.name === "AbortError") throw error;
        throw new ApiError("サーバーに接続できません。ネットワークと稼働状態を確認してください。", 0, "NETWORK_ERROR");
      } finally {
        stepUpPassword = "";
      }

      rememberCsrf(kind, response);
      if (response.ok) break;
      const problem = await readProblem(response);
      const code = problem.code || `HTTP_${response.status}`;
      if (response.status === 403 && code === "CSRF_FAILED" && isMutation && !retriedAfterCsrfRefresh) {
        const refreshedToken = await refreshCsrf(kind, signal);
        if (refreshedToken) {
          requestHeaders.set("X-CSRF-Token", refreshedToken);
          retriedAfterCsrfRefresh = true;
          continue;
        }
      }
      if (response.status === 428 && code === "STEP_UP_REQUIRED" && !retriedWithStepUp) {
        let suppliedPassword = await requestStepUpPassword(problem.correlation_id || "");
        if (suppliedPassword === null) {
          throw new ApiError("再認証をキャンセルしました。操作は実行されていません。", 428, "STEP_UP_CANCELLED", problem.correlation_id || "");
        }
        if (signal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
        stepUpPassword = suppliedPassword;
        suppliedPassword = "";
        retriedWithStepUp = true;
        continue;
      }
      const authenticationFailed = retriedWithStepUp && ["STEP_UP_REQUIRED", "STEP_UP_FAILED", "AUTH_FAILED"].includes(code);
      const baseMessage = authenticationFailed
        ? "再認証に失敗しました。パスワードを確認し、操作をやり直してください。"
        : (ERROR_MESSAGES[code] || problem.message || `処理に失敗しました（HTTP ${response.status}）。`);
      const suffix = problem.correlation_id ? ` 問い合わせID: ${problem.correlation_id}` : "";
      throw new ApiError(baseMessage + suffix, response.status, code, problem.correlation_id || "");
    }

    if (response.status === 204 || responseType === "none") return null;
    if (responseType === "blob") return response.blob();
    if (responseType === "text") return response.text();
    return response.json();
  }

  function el(tag, options = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(options || {})) {
      if (value === null || value === undefined) continue;
      if (key === "className") node.className = value;
      else if (key === "text") node.textContent = String(value);
      else if (key === "dataset") Object.assign(node.dataset, value);
      else if (key === "attrs") for (const [name, attrValue] of Object.entries(value)) node.setAttribute(name, String(attrValue));
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2).toLowerCase(), value);
      else node[key] = value;
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function toast(message, type = "success", timeout = 6500) {
    const stack = document.getElementById("global-message");
    if (!stack) return;
    const close = el("button", { type: "button", text: "×", attrs: { "aria-label": "通知を閉じる" } });
    const item = el("div", { className: `toast${type === "error" ? " error" : ""}`, attrs: { role: type === "error" ? "alert" : "status" } }, el("span", { text: message }), close);
    close.addEventListener("click", () => item.remove());
    stack.append(item);
    if (timeout) window.setTimeout(() => item.remove(), timeout);
  }

  function errorMessage(error) {
    if (error instanceof ApiError) return error.message;
    return error && error.message ? error.message : "予期しないエラーが発生しました。";
  }

  function setBusy(button, busy, busyText = "処理中…") {
    if (!button) return;
    if (busy) {
      button.dataset.originalText = button.textContent;
      button.textContent = busyText;
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    } else {
      button.textContent = button.dataset.originalText || button.textContent;
      button.disabled = false;
      button.removeAttribute("aria-busy");
      delete button.dataset.originalText;
    }
  }

  function formatDate(value, withTime = true) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    const options = withTime
      ? { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }
      : { year: "numeric", month: "2-digit", day: "2-digit" };
    return new Intl.DateTimeFormat("ja-JP", options).format(date);
  }

  function formatMoney(amountMinor, currency = "JPY") {
    if (amountMinor === null || amountMinor === undefined || amountMinor === "") return "—";
    try { return new Intl.NumberFormat("ja-JP", { style: "currency", currency: currency || "JPY", maximumFractionDigits: 0 }).format(Number(amountMinor)); }
    catch (_) { return `${Number(amountMinor).toLocaleString("ja-JP")} ${currency || ""}`.trim(); }
  }

  function toIso(localValue) {
    if (!localValue) return null;
    const date = new Date(localValue);
    return Number.isNaN(date.getTime()) ? localValue : date.toISOString();
  }

  function shorten(value, head = 8, tail = 5) {
    const text = String(value || "");
    return text.length > head + tail + 1 ? `${text.slice(0, head)}…${text.slice(-tail)}` : text;
  }

  function downloadText(filename, text, type = "text/plain;charset=utf-8") {
    const blob = new Blob([text], { type });
    const url = URL.createObjectURL(blob);
    const link = el("a", { href: url, download: filename });
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    const area = el("textarea", { className: "clipboard-helper", value: text, attrs: { "aria-hidden": "true" } });
    document.body.append(area);
    area.select();
    const success = document.execCommand("copy");
    area.remove();
    if (!success) throw new Error("コピーできませんでした。");
  }

  function statusLabel(status) {
    return ({
      draft: "下書き", reviewing: "確認中", approved: "確認済み", signing: "署名中", signed: "署名済み",
      submitted: "提出済み", under_review: "承認待ち", rejected: "却下", cancelled: "取消済み",
      executing: "実行中", completed: "完了", queued: "待機中", running: "処理中", succeeded: "完了", failed: "失敗",
      ok: "OK", pass: "正常", match: "正常", fail: "不一致", mismatch: "不一致", error: "エラー", missing: "不明",
    })[status] || status || "—";
  }

  function kindLabel(kind) {
    return ({
      electronic_transaction: "電子取引", internal_document: "社内文書", other: "その他",
      metadata_correction: "項目訂正", content_correction: "PDF差替え", logical_delete: "論理削除", restore: "復元", physical_purge: "物理削除",
      search_csv: "検索結果 CSV", search_json: "検索結果 JSON", search_pdf: "検索結果 PDF", evidence_zip: "証跡 ZIP",
      original_pdf: "原本PDF", signed_pdf: "署名済みPDF",
    })[kind] || kind || "—";
  }

  window.PDFAPP = Object.freeze({
    ApiError, api, clear, copyText, csrf, downloadText, el, errorMessage, forgetCsrf,
    formatDate, formatMoney, kindLabel, setBusy, shorten, statusLabel, toast, toIso,
  });
})();
