(() => {
  "use strict";

  const { ApiError, api, errorMessage, forgetCsrf, formatDate, setBusy, toast } = window.PDFAPP;
  const $ = (selector) => document.querySelector(selector);
  const state = { fragmentToken: "", session: null, pdfUrl: "", refreshTimer: 0 };

  document.addEventListener("DOMContentLoaded", init);

  function init() {
    captureFragmentToken();
    bindEvents();
    restoreSession();
  }

  function captureFragmentToken() {
    const raw = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : window.location.hash;
    const params = new URLSearchParams(raw);
    state.fragmentToken = params.get("token") || "";
    if (window.location.hash) history.replaceState(null, document.title, `${window.location.pathname}${window.location.search}`);
    updateTokenStatus();
  }

  function updateTokenStatus() {
    const hasToken = Boolean(state.fragmentToken);
    $("#token-ready").hidden = !hasToken;
    $("#token-missing").hidden = hasToken;
    $("#reviewer-login-button").disabled = !hasToken;
  }

  function bindEvents() {
    $("#reviewer-login-form").addEventListener("submit", login);
    $("#reviewer-code").addEventListener("input", formatAccessCode);
    $("#confirm-reviewed").addEventListener("change", (event) => { $("#decision-ok").disabled = !event.currentTarget.checked; });
    $("#decision-ok").addEventListener("click", registerDecision);
    $("#decision-cancel").addEventListener("click", revokeDecision);
    $("#review-refresh").addEventListener("click", refreshSession);
    $("#review-logout").addEventListener("click", logout);
    window.addEventListener("pagehide", cleanupPdf);
  }

  function formatAccessCode(event) {
    const input = event.currentTarget;
    const cursorAtEnd = input.selectionStart === input.value.length;
    const raw = input.value.toUpperCase().replace(/[^A-Z2-7]/g, "").slice(0, 32);
    input.value = raw.match(/.{1,4}/g)?.join("-") || "";
    if (cursorAtEnd) input.setSelectionRange(input.value.length, input.value.length);
  }

  async function restoreSession() {
    try {
      const session = await api("/api/reviewer/auth/session", { kind: "reviewer" });
      showWorkspace(session);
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
    if (!state.fragmentToken) {
      $("#reviewer-login-error").textContent = "確認用URLを省略せずに開き直してください。";
      $("#reviewer-login-error").hidden = false;
      return;
    }
    const form = event.currentTarget;
    const button = $("#reviewer-login-button");
    const errorBox = $("#reviewer-login-error");
    errorBox.hidden = true;
    setBusy(button, true, "確認中…");
    try {
      const session = await api("/api/reviewer/auth/login", {
        method: "POST",
        kind: "reviewer",
        body: {
          fragment_token: state.fragmentToken,
          access_code: form.access_code.value,
          name: form.name.value.trim(),
        },
      });
      state.fragmentToken = "";
      form.access_code.value = "";
      showWorkspace(session);
    } catch (error) {
      errorBox.textContent = errorMessage(error);
      errorBox.hidden = false;
    } finally {
      setBusy(button, false);
      if (!state.session) updateTokenStatus();
    }
  }

  function showLogin() {
    stopRefreshTimer();
    cleanupPdf();
    state.session = null;
    $("#reviewer-workspace").hidden = true;
    $("#reviewer-login").hidden = false;
    updateTokenStatus();
    (state.fragmentToken ? $("#reviewer-code") : $("#reviewer-login-error")).focus?.();
  }

  function showWorkspace(session) {
    state.session = session;
    $("#reviewer-login").hidden = true;
    $("#reviewer-workspace").hidden = false;
    renderSession(session);
    loadPdf();
    startRefreshTimer();
  }

  function renderSession(session) {
    state.session = session;
    $("#review-deadline").textContent = formatDate(session.deadline_at);
    $("#review-document-id").textContent = session.document_id || "—";
    const complete = session.decision === "ok";
    $("#review-status").textContent = session.signed_available ? "署名済み" : (complete ? "OK登録済み" : "未確認");
    $("#decision-pending").hidden = complete;
    $("#decision-complete").hidden = !complete;
    $("#decision-cancel").hidden = Boolean(session.signed_available);
    $("#signed-download").hidden = !session.signed_available;
    if (!complete) {
      $("#confirm-reviewed").checked = false;
      $("#decision-ok").disabled = true;
    }
  }

  async function loadPdf() {
    cleanupPdf();
    $("#pdf-loading").hidden = false;
    $("#pdf-error").hidden = true;
    $("#pdf-frame").hidden = true;
    try {
      const blob = await api("/api/reviewer/pdf", { kind: "reviewer", responseType: "blob" });
      state.pdfUrl = URL.createObjectURL(blob);
      $("#pdf-frame").src = state.pdfUrl;
      $("#pdf-frame").hidden = false;
    } catch (error) {
      $("#pdf-error").hidden = false;
      showError(error);
    } finally {
      $("#pdf-loading").hidden = true;
    }
  }

  function cleanupPdf() {
    if (state.pdfUrl) URL.revokeObjectURL(state.pdfUrl);
    state.pdfUrl = "";
    const frame = $("#pdf-frame");
    if (frame) frame.removeAttribute("src");
  }

  async function registerDecision() {
    if (!$("#confirm-reviewed").checked) return;
    if (!window.confirm("このPDFを確認済みとしてOKを登録しますか？")) return;
    const button = $("#decision-ok");
    setBusy(button, true, "登録中…");
    try {
      const session = await api("/api/reviewer/decision", { method: "PUT", kind: "reviewer", body: { decision: "ok" } });
      renderSession({ ...state.session, ...session });
      toast(session.signed_available ? "OKを登録し、署名が完了しました。" : "OKを登録しました。");
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  async function revokeDecision() {
    if (!window.confirm("登録したOKを取り消しますか？")) return;
    const button = $("#decision-cancel");
    setBusy(button, true, "取消中…");
    try {
      const session = await api("/api/reviewer/decision", { method: "DELETE", kind: "reviewer" });
      renderSession({ ...state.session, ...session, signed_available: false });
      toast("OKを取り消しました。");
    } catch (error) { showError(error); }
    finally { setBusy(button, false); }
  }

  async function refreshSession(event) {
    const button = event?.currentTarget;
    if (button) setBusy(button, true, "更新中…");
    try {
      const session = await api("/api/reviewer/auth/session", { kind: "reviewer" });
      renderSession(session);
      if (button) toast("状態を更新しました。", "success", 3000);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) showLogin();
      showError(error);
    } finally { if (button) setBusy(button, false); }
  }

  async function logout() {
    const button = $("#review-logout");
    setBusy(button, true, "処理中…");
    try { await api("/api/reviewer/auth/logout", { method: "POST", kind: "reviewer", responseType: "none" }); }
    catch (error) { if (!(error instanceof ApiError && error.status === 401)) showError(error); }
    finally {
      forgetCsrf("reviewer");
      setBusy(button, false);
      showLogin();
    }
  }

  function startRefreshTimer() {
    stopRefreshTimer();
    state.refreshTimer = window.setInterval(() => {
      if (!document.hidden && state.session) refreshSession();
    }, 15000);
  }

  function stopRefreshTimer() {
    if (state.refreshTimer) window.clearInterval(state.refreshTimer);
    state.refreshTimer = 0;
  }

  function showError(error) {
    toast(errorMessage(error), "error", 10000);
  }
})();
