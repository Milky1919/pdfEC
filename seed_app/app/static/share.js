(() => {
  "use strict";

  const $ = (selector) => document.querySelector(selector);
  const SHARE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
  const ERROR_CODE_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
  const CORRELATION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const state = { token: "", tokenInvalid: false, metadata: null, previewUrl: "" };
  const reportedErrors = new WeakSet();

  class PublicShareError extends Error {
    constructor(message, status = 0, code = "SHARE_ERROR", correlationId = "", path = "") {
      super(message);
      this.name = "PublicShareError";
      this.status = status;
      this.code = code;
      this.correlationId = correlationId;
      this.path = path;
    }
  }

  function reportPublicError(error, operation) {
    if (error && typeof error === "object") {
      if (reportedErrors.has(error)) return;
      reportedErrors.add(error);
    }
    const code = String(error?.code || error?.name || "UNEXPECTED_UI_ERROR");
    const correlationId = String(error?.correlationId || "");
    console.error("[PDFAPP_UI_ERROR]", {
      event: "PDFAPP_UI_ERROR",
      code: ERROR_CODE_PATTERN.test(code) ? code : "UNEXPECTED_UI_ERROR",
      status: Number.isInteger(error?.status) ? error.status : 0,
      correlation_id: CORRELATION_ID_PATTERN.test(correlationId) ? correlationId : "",
      method: "GET",
      path: String(error?.path || window.location.pathname || "/share").split(/[?#]/, 1)[0],
      operation,
      timestamp: new Date().toISOString(),
    });
  }

  function publicErrorMessage(error, operation) {
    reportPublicError(error, operation);
    return error instanceof PublicShareError
      ? error.message
      : "予期しないエラーが発生しました。画面を再読み込みして、もう一度お試しください。";
  }

  function shareError(message, status, code, correlationId, path) {
    const suffix = correlationId ? ` 問い合わせID: ${correlationId}` : "";
    return new PublicShareError(message + suffix, status, code, correlationId, path);
  }

  document.addEventListener("DOMContentLoaded", init);

  function init() {
    state.token = takeFragmentToken();
    $("#share-open").addEventListener("click", openPreview);
    $("#share-download").addEventListener("click", downloadPdf);
    window.addEventListener("pagehide", () => {
      cleanupPreview();
      state.token = "";
    });
    if (!state.token) {
      if (state.tokenInvalid) {
        reportPublicError(new PublicShareError("共有URLの形式が正しくありません。", 0, "INVALID_SHARE_LINK", "", "/share"), "share_link");
      }
      showFatalError(state.tokenInvalid
        ? "共有URLの形式が正しくありません。URLが途中で切れているか、余分な文字が付いています。発行元から受け取った最新のURLをそのまま開いてください。"
        : "共有URLに必要な情報がありません。受け取ったURLを省略せずに開き直してください。");
      return;
    }
    loadShare();
  }

  function takeFragmentToken() {
    const fragment = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : window.location.hash;
    const token = (new URLSearchParams(fragment).get("token") || "").replace(/^[\s\u200b\ufeff]+|[\s\u200b\ufeff]+$/gu, "");
    if (window.location.hash) history.replaceState(null, document.title, `${window.location.pathname}${window.location.search}`);
    state.tokenInvalid = Boolean(token) && !SHARE_TOKEN_PATTERN.test(token);
    return SHARE_TOKEN_PATTERN.test(token) ? token : "";
  }

  async function publicFetch(path, responseType) {
    let response;
    try {
      response = await fetch(path, {
        method: "GET",
        headers: {
          Accept: responseType === "blob" ? "application/pdf" : "application/json",
          Authorization: `Bearer ${state.token}`,
        },
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
      });
    } catch (_) {
      throw new PublicShareError("サーバーに接続できません。通信状態を確認して、もう一度お試しください。", 0, "NETWORK_ERROR", "", path);
    }
    if (!response.ok) {
      let rawProblem = {};
      try {
        const parsed = await response.json();
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) rawProblem = parsed;
      } catch (_) { /* Response may be empty. */ }
      const rawCode = String(rawProblem.code || "");
      const code = ERROR_CODE_PATTERN.test(rawCode) ? rawCode : `HTTP_${response.status}`;
      const rawCorrelationId = String(rawProblem.correlation_id || "");
      const correlationId = CORRELATION_ID_PATTERN.test(rawCorrelationId) ? rawCorrelationId : "";
      if (code === "SHARE_EXPIRED") throw shareError("この共有URLは有効期限が切れています。発行元へ新しいURLを依頼してください。", response.status, code, correlationId, path);
      if (code === "SHARE_REVOKED") throw shareError("この共有URLは発行元により失効されています。発行元へ新しいURLを依頼してください。", response.status, code, correlationId, path);
      if (code === "SHARE_INTEGRITY_FAILED") throw shareError("共有PDFの完全性確認に失敗したため、表示を中止しました。発行元へ連絡してください。", response.status, code, correlationId, path);
      if (code === "SHARE_DOCUMENT_UNAVAILABLE") throw shareError("この文書は現在共有できる状態ではありません。発行元へ確認してください。", response.status, code, correlationId, path);
      if (response.status === 401 || response.status === 404) throw shareError("共有URLが無効です。URLを省略せずに開くか、発行元へ最新のURLを依頼してください。", response.status, code, correlationId, path);
      if (response.status === 410) throw shareError("この共有URLは利用できなくなっています。発行元へ最新のURLを依頼してください。", response.status, code, correlationId, path);
      if (response.status === 429) throw shareError("アクセスが集中しています。しばらく待ってからお試しください。", response.status, code, correlationId, path);
      if (response.status >= 500) throw shareError("サーバーで共有文書を取得できませんでした。時間を置いて再度お試しください。", response.status, code, correlationId, path);
      throw shareError("共有文書を取得できませんでした。URLを確認するか、発行元へお問い合わせください。", response.status, code, correlationId, path);
    }
    return responseType === "blob" ? response.blob() : response.json();
  }

  async function loadShare() {
    try {
      const metadata = await publicFetch("/api/public/share", "json");
      state.metadata = metadata;
      renderMetadata(metadata);
      await loadPreview();
    } catch (error) {
      showFatalError(publicErrorMessage(error, "share_load"));
    }
  }

  function renderMetadata(metadata) {
    $("#share-loading").hidden = true;
    $("#share-error").hidden = true;
    $("#share-content").hidden = false;
    const title = metadata.title || "署名済み文書";
    $("#share-title").textContent = title;
    $("#share-expires").textContent = formatDate(metadata.expires_at);
    $("#share-sha256").textContent = metadata.signed_sha256 || "—";
    document.title = `${title} | PDF電子証明`;
  }

  async function loadPreview() {
    $("#share-pdf-loading").hidden = false;
    $("#share-pdf-error").hidden = true;
    $("#share-pdf-frame").hidden = true;
    $("#share-pdf-status").textContent = "読み込み中";
    try {
      const pdf = await publicFetch("/api/public/share/pdf?disposition=inline", "blob");
      cleanupPreview();
      state.previewUrl = URL.createObjectURL(pdf);
      $("#share-pdf-frame").src = state.previewUrl;
      $("#share-pdf-frame").hidden = false;
      $("#share-open").disabled = false;
      $("#share-pdf-status").textContent = "表示準備完了";
    } catch (error) {
      $("#share-pdf-error").hidden = false;
      $("#share-pdf-status").textContent = publicErrorMessage(error, "share_preview");
    } finally {
      $("#share-pdf-loading").hidden = true;
    }
  }

  function openPreview() {
    if (!state.previewUrl) return;
    window.open(state.previewUrl, "_blank", "noopener,noreferrer");
  }

  async function downloadPdf() {
    const button = $("#share-download");
    setButtonBusy(button, true, "準備中…");
    try {
      const pdf = await publicFetch("/api/public/share/pdf?disposition=attachment", "blob");
      const url = URL.createObjectURL(pdf);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${safeFilename(state.metadata?.title || "signed-document")}.pdf`;
      link.rel = "noreferrer";
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      showFatalError(publicErrorMessage(error, "share_download"));
    } finally {
      setButtonBusy(button, false);
    }
  }

  function showFatalError(message) {
    cleanupPreview();
    state.token = "";
    $("#share-loading").hidden = true;
    $("#share-content").hidden = true;
    $("#share-error-message").textContent = message;
    $("#share-error").hidden = false;
    $("#share-error-heading").focus?.();
  }

  function cleanupPreview() {
    if (state.previewUrl) URL.revokeObjectURL(state.previewUrl);
    state.previewUrl = "";
    const frame = $("#share-pdf-frame");
    if (frame) frame.removeAttribute("src");
  }

  function setButtonBusy(button, busy, label = "処理中…") {
    if (busy) {
      button.dataset.originalLabel = button.textContent;
      button.textContent = label;
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    } else {
      button.textContent = button.dataset.originalLabel || button.textContent;
      button.disabled = false;
      button.removeAttribute("aria-busy");
      delete button.dataset.originalLabel;
    }
  }

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return new Intl.DateTimeFormat("ja-JP", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZoneName: "short" }).format(date);
  }

  function safeFilename(value) {
    return String(value).replace(/[\\/:*?"<>|\u0000-\u001f]/g, "_").trim().slice(0, 100) || "signed-document";
  }
})();
