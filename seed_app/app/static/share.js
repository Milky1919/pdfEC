(() => {
  "use strict";

  const $ = (selector) => document.querySelector(selector);
  const state = { token: "", metadata: null, previewUrl: "" };

  class PublicShareError extends Error {
    constructor(message, status = 0, code = "SHARE_ERROR") {
      super(message);
      this.name = "PublicShareError";
      this.status = status;
      this.code = code;
    }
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
      showFatalError("共有URLに必要な情報がありません。受け取ったURLを省略せずに開き直してください。");
      return;
    }
    loadShare();
  }

  function takeFragmentToken() {
    const fragment = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : window.location.hash;
    const token = new URLSearchParams(fragment).get("token") || "";
    if (window.location.hash) history.replaceState(null, document.title, `${window.location.pathname}${window.location.search}`);
    return /^[A-Za-z0-9_-]{32,128}$/.test(token) ? token : "";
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
      throw new PublicShareError("サーバーに接続できません。通信状態を確認して、もう一度お試しください。", 0, "NETWORK_ERROR");
    }
    if (!response.ok) {
      let problem = {};
      try { problem = await response.json(); } catch (_) { /* Response may be empty. */ }
      const code = problem.code || `HTTP_${response.status}`;
      if (response.status === 401 || response.status === 404) throw new PublicShareError("共有URLが無効です。", response.status, code);
      if (response.status === 410) throw new PublicShareError("この共有URLは期限切れ、または発行元により失効されています。", response.status, code);
      if (response.status === 429) throw new PublicShareError("アクセスが集中しています。しばらく待ってからお試しください。", response.status, code);
      throw new PublicShareError(problem.message || "共有文書を取得できませんでした。", response.status, code);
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
      showFatalError(error instanceof PublicShareError ? error.message : "共有文書を表示できませんでした。");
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
      $("#share-pdf-status").textContent = error instanceof PublicShareError ? error.message : "表示できません";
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
      showFatalError(error instanceof PublicShareError ? error.message : "PDFをダウンロードできませんでした。");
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
