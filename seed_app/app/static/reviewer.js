(() => {
  "use strict";

  const {
    ApiError, api, clearFieldValidity, errorMessage, forgetCsrf, formatDate,
    normalizeTextField, reportError, setBusy, setFieldValidity, toast,
  } = window.PDFAPP;
  const $ = (selector) => document.querySelector(selector);
  const REVIEWER_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
  const ACCESS_CODE_PATTERN = /^[A-Z2-7]{32}$/;
  const state = { fragmentToken: "", fragmentTokenInvalid: false, session: null, pdfUrl: "", refreshTimer: 0 };

  document.addEventListener("DOMContentLoaded", init);

  function init() {
    captureFragmentToken();
    bindEvents();
    restoreSession();
  }

  function captureFragmentToken() {
    const raw = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : window.location.hash;
    const params = new URLSearchParams(raw);
    const token = (params.get("token") || "").replace(/^[\s\u200b\ufeff]+|[\s\u200b\ufeff]+$/gu, "");
    state.fragmentToken = REVIEWER_TOKEN_PATTERN.test(token) ? token : "";
    state.fragmentTokenInvalid = Boolean(token) && !state.fragmentToken;
    if (state.fragmentTokenInvalid) {
      reportError(
        new ApiError("確認用URLの形式が正しくありません。", 0, "INVALID_REVIEWER_LINK", "", { path: "/reviewer" }),
        { operation: "reviewer_link" },
      );
    }
    if (window.location.hash) history.replaceState(null, document.title, `${window.location.pathname}${window.location.search}`);
    updateTokenStatus();
  }

  function updateTokenStatus() {
    const hasToken = Boolean(state.fragmentToken);
    $("#token-ready").hidden = !hasToken;
    $("#token-missing").hidden = hasToken || state.fragmentTokenInvalid;
    $("#token-invalid").hidden = !state.fragmentTokenInvalid;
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
    $("#pdf-download").addEventListener("click", (event) => openReviewerPdf(event.currentTarget, "/api/reviewer/pdf"));
    $("#signed-download").addEventListener("click", (event) => openReviewerPdf(event.currentTarget, "/api/reviewer/signed-pdf", "signed-document.pdf"));
    window.addEventListener("pagehide", cleanupPdf);
  }

  function formatAccessCode(event) {
    const input = event.currentTarget;
    const cursorAtEnd = input.selectionStart === input.value.length;
    const normalized = input.value
      .normalize("NFKC")
      .replace(/^[\s\u200b\ufeff]+|[\s\u200b\ufeff]+$/gu, "")
      .toUpperCase();
    const compact = normalized.replace(/[\s\u200b\ufeff-]/gu, "");
    const invalidCharacter = /[^A-Z2-7]/.test(compact);
    const message = accessCodeValidationMessage(compact, invalidCharacter);
    clearFieldValidity(input);
    if (!invalidCharacter && compact.length <= 32) {
      input.value = compact.match(/.{1,4}/g)?.join("-") || "";
      if (cursorAtEnd) input.setSelectionRange(input.value.length, input.value.length);
    } else {
      input.value = normalized;
    }
    if (message) {
      const likelyPasteMistake = invalidCharacter || compact.length >= 31 || event.inputType === "insertFromPaste";
      setFieldValidity(input, message, { show: likelyPasteMistake });
    }
  }

  function accessCodeValidationMessage(compact, invalidCharacter = /[^A-Z2-7]/.test(compact)) {
    if (invalidCharacter) {
      return "アクセスコードに使用できない文字があります。英字A～Zと数字2～7だけを入力してください。";
    }
    if (compact.length < 32) {
      return `アクセスコードは英数字32文字（4文字×8組）です。現在${compact.length}文字です。あと${32 - compact.length}文字入力してください。`;
    }
    if (compact.length > 32) {
      return `アクセスコードに余分な文字があります。現在${compact.length}文字で、${compact.length - 32}文字多い状態です。`;
    }
    return "";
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
      $("#reviewer-login-error").textContent = state.fragmentTokenInvalid
        ? "確認用URLの形式が正しくありません。発行元から受け取った最新のURLを、省略や追記をせずに開いてください。"
        : "確認用URLを省略せずに開き直してください。";
      $("#reviewer-login-error").hidden = false;
      return;
    }
    const form = event.currentTarget;
    const button = $("#reviewer-login-button");
    const errorBox = $("#reviewer-login-error");
    const accessCode = form.access_code.value.normalize("NFKC").toUpperCase().replace(/[\s\u200b\ufeff-]/gu, "");
    const codeMessage = accessCodeValidationMessage(accessCode);
    if (codeMessage || !ACCESS_CODE_PATTERN.test(accessCode)) {
      setFieldValidity(form.access_code, codeMessage || "アクセスコードの形式が正しくありません。", { show: true });
      errorBox.hidden = false;
      errorBox.textContent = codeMessage || "アクセスコードの形式が正しくありません。";
      form.access_code.focus();
      return;
    }
    clearFieldValidity(form.access_code);
    const reviewerName = normalizeTextField(form.name);
    errorBox.hidden = true;
    setBusy(button, true, "確認中…");
    try {
      const session = await api("/api/reviewer/auth/login", {
        method: "POST",
        kind: "reviewer",
        body: {
          fragment_token: state.fragmentToken,
          access_code: accessCode,
          name: reviewerName,
        },
      });
      state.fragmentToken = "";
      state.fragmentTokenInvalid = false;
      form.access_code.value = "";
      showWorkspace(session);
    } catch (error) {
      errorBox.textContent = reviewerLoginError(error);
      errorBox.hidden = false;
    } finally {
      setBusy(button, false);
      if (!state.session) updateTokenStatus();
    }
  }

  function reviewerLoginError(error) {
    reportError(error, { operation: "reviewer_login" });
    if (!(error instanceof ApiError)) return errorMessage(error);
    const inquiry = error.correlationId ? ` 問い合わせID: ${error.correlationId}` : "";
    if (error.code === "AUTH_FAILED") {
      return `確認用URLまたはアクセスコードが一致しません。URLが古い、または資格情報が再発行されている場合は、発行元へ最新のURLとコードを依頼してください。${inquiry}`;
    }
    if (error.code === "VALIDATION_ERROR") {
      return `確認用URL、アクセスコード、またはお名前の形式が正しくありません。入力内容を確認してください。${inquiry}`;
    }
    return errorMessage(error);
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

  async function openReviewerPdf(button, path, filename = "") {
    const previewWindow = filename ? null : window.open("about:blank", "_blank");
    if (previewWindow) {
      previewWindow.opener = null;
      previewWindow.document.title = "PDFを読み込んでいます";
      previewWindow.document.body.textContent = "PDFを安全に読み込んでいます…";
    }
    setBusy(button, true, "取得中…");
    try {
      const blob = await api(path, { kind: "reviewer", responseType: "blob" });
      const objectUrl = URL.createObjectURL(blob);
      if (filename) {
        const link = document.createElement("a");
        link.href = objectUrl;
        link.download = filename;
        document.body.append(link);
        link.click();
        link.remove();
      } else if (previewWindow) {
        previewWindow.location.replace(objectUrl);
      } else {
        const link = document.createElement("a");
        link.href = objectUrl;
        link.target = "_blank";
        link.rel = "noopener";
        document.body.append(link);
        link.click();
        link.remove();
      }
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
    } catch (error) {
      if (previewWindow && !previewWindow.closed) previewWindow.close();
      showError(error);
    } finally {
      setBusy(button, false);
    }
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
