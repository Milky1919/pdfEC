(() => {
  "use strict";

  class ApiError extends Error {
    constructor(message, status = 0, code = "REQUEST_FAILED", correlationId = "", meta = {}) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.code = code;
      this.correlationId = correlationId;
      this.method = meta.method || "";
      this.path = meta.path || "";
    }
  }

  const ERROR_MESSAGES = {
    AUTH_FAILED: "ユーザー名、パスワード、または資格情報を確認してください。",
    UNAUTHORIZED: "セッションの有効期限が切れました。もう一度ログインしてください。",
    FORBIDDEN: "この操作を実行する権限がありません。",
    NOT_FOUND: "対象のデータが見つかりません。",
    VALIDATION_ERROR: "入力内容の形式が正しくありません。必須項目、文字数、日付などを確認してください。",
    INVALID_JSON: "送信内容を読み取れませんでした。画面を再読み込みして、もう一度お試しください。",
    INVALID_CONTENT_LENGTH: "送信データのサイズ情報が正しくありません。画面を再読み込みして、もう一度お試しください。",
    REQUEST_TOO_LARGE: "送信するデータがシステムの上限を超えています。ファイルサイズを小さくしてください。",
    PDF_TOO_LARGE: "PDFのファイルサイズが上限を超えています。ファイルサイズを小さくしてください。",
    RATE_LIMITED: "短時間に操作が繰り返されたため、一時的に受け付けを停止しています。しばらく待ってからお試しください。",
    CSRF_FAILED: "画面の操作情報が期限切れになりました。画面を再読み込みして、もう一度お試しください。",
    CSRF_ORIGIN_MISMATCH: "この画面を開いたURLがシステムの正規URLと異なります。案内されたURLから開き直してください。",
    CSRF_CROSS_SITE: "別のサイトからの操作と判定されたため、安全のため処理を中止しました。システムの正規URLから操作してください。",
    REVIEWER_NAME_MISMATCH: "初回に登録したお名前と一致しません。",
    DECISION_REVOKE_CLOSED: "署名処理の開始後はOKを取り消せません。",
    ROW_VERSION_CONFLICT: "他の操作によりデータが更新されました。再読み込みしてやり直してください。",
    DOCUMENT_CHANGED: "確認中に文書が更新されました。最新の内容を読み込み直してから操作してください。",
    DOCUMENT_UNAVAILABLE: "この文書は現在、確認または操作できる状態ではありません。",
    DOCUMENT_PURGED: "この文書は物理削除済みのため表示できません。",
    CONTENT_SHA256_MISMATCH: "PDFの完全性確認に失敗しました。もう一度選択してください。",
    ORIGINAL_INTEGRITY_FAILED: "原本PDFの完全性確認に失敗しました。利用を中止して管理者へ連絡してください。",
    REPLACEMENT_INTEGRITY_FAILED: "差し替えPDFの完全性確認に失敗しました。ファイルを選び直してください。",
    ARTIFACT_INTEGRITY_FAILED: "生成物の完全性確認に失敗したため、ダウンロードを中止しました。管理者へ連絡してください。",
    EXPORT_INTEGRITY_FAILED: "出力ファイルの完全性確認に失敗したため、ダウンロードを中止しました。管理者へ連絡してください。",
    SHARE_INTEGRITY_FAILED: "共有PDFの完全性確認に失敗したため、表示を中止しました。発行元へ連絡してください。",
    QUERY_HASH_MISMATCH: "保存された検索条件の完全性確認に失敗しました。出力を作り直してください。",
    INVALID_PDF: "有効なPDFファイルを選択してください。",
    INVALID_REVIEWER_COUNT: "確認者数は1〜100人で指定してください。",
    INVALID_ACCESS_CODE: "アクセスコードは英字A～Zと数字2～7の32文字です。受け取ったコードを省略せず入力してください。",
    INVALID_REASON: "理由を、画面に表示された必要文字数以上で具体的に入力してください。",
    INVALID_SEARCH: "検索条件の形式が正しくありません。入力内容を確認してください。",
    INVALID_CURSOR: "検索位置の情報が無効になりました。検索を最初からやり直してください。",
    CURSOR_EXPIRED: "検索結果の有効時間が終了しました。検索を最初からやり直してください。",
    INVALID_DECISION: "確認結果の指定が正しくありません。画面を再読み込みしてやり直してください。",
    INVALID_DISPOSITION: "PDFの表示方法を指定できませんでした。画面を再読み込みしてやり直してください。",
    INVALID_EXPORT_KIND: "選択した出力形式には対応していません。",
    INVALID_POLICY_CODE: "規程コードは半角英大文字・数字・ハイフン・アンダースコアで3〜32文字にしてください。",
    INVALID_REQUEST_TYPE: "選択した申請種別には対応していません。",
    INVALID_ROLE: "選択した権限には対応していません。",
    INVALID_SHARE_EXPIRY: "共有期間は画面に表示されている選択肢から指定してください。",
    APPROVAL_REJECTED: "この申請は承認できません。申請者と承認者が異なることを確認してください。",
    PROPOSAL_INCOMPLETE: "申請内容が不足しています。必要項目を入力してから提出してください。",
    PROPOSED_METADATA_REQUIRED: "訂正後の取引情報を入力してください。",
    PROPOSED_SNAPSHOT_MISMATCH: "申請内容が途中で変更されました。最新の内容を読み込み直してください。",
    REPLACEMENT_PDF_REQUIRED: "PDF差し替え申請には、差し替え後のPDFが必要です。",
    CONTENT_CORRECTION_NOT_ALLOWED: "現在の文書状態ではPDFの差し替えを申請できません。",
    LOGICAL_DELETE_NOT_ALLOWED: "現在の文書状態では論理削除を申請できません。",
    RESTORE_NOT_ALLOWED: "現在の文書状態では復元を申請できません。",
    PURGE_NOT_ALLOWED: "承認状況、保存期限、Legal Holdを確認してください。現在は物理削除できません。",
    WEAK_PASSWORD: "新しいパスワードは16文字以上にしてください。",
    PASSWORD_REUSED: "最近使用したパスワードは再利用できません。",
    STEP_UP_REQUIRED: "この操作にはパスワードによる再認証が必要です。",
    STEP_UP_FAILED: "再認証に失敗しました。パスワードを確認してください。",
    SIGNING_NOT_RETRYABLE: "この文書の署名処理は、現在の状態では再試行できません。",
    EXPORT_NOT_READY: "出力ファイルはまだ作成中です。少し待ってから状態を更新してください。",
    EXPORT_EXPIRED: "出力ファイルの保存期間が終了しました。もう一度作成してください。",
    ARTIFACT_MISSING: "出力ファイルが見つかりません。もう一度作成してください。",
    UNSAFE_ARTIFACT_PATH: "安全性を確認できない保存先が検出されたため、処理を中止しました。管理者へ連絡してください。",
    UNSUPPORTED_ARTIFACT: "この種類の出力ファイルには対応していません。",
    SHARE_REQUIRES_SIGNED_DOCUMENT: "社外共有は署名済みの文書でのみ利用できます。",
    SHARE_DOCUMENT_UNAVAILABLE: "この文書は現在、社外共有できる状態ではありません。",
    SHARE_TOKEN_INVALID: "共有URLが無効です。URLを省略せずに開くか、発行元へ最新のURLを依頼してください。",
    SHARE_EXPIRED: "共有URLの有効期限が切れています。発行元へ新しいURLを依頼してください。",
    SHARE_REVOKED: "共有URLは発行元により失効されています。発行元へ新しいURLを依頼してください。",
    ERROR: "サーバーで処理を完了できませんでした。時間を置いて再度お試しください。",
  };

  const STATUS_MESSAGES = {
    400: "送信内容を処理できませんでした。入力内容を確認して、もう一度お試しください。",
    401: "認証情報を確認するか、もう一度ログインしてください。",
    403: "権限または安全確認のため、この操作は実行されませんでした。",
    404: "対象のデータが見つかりません。",
    409: "他の操作と競合しました。最新の状態を読み込み直してください。",
    410: "対象のデータまたはURLは利用できなくなっています。",
    413: "送信するデータがシステムの上限を超えています。",
    422: "入力内容の形式が正しくありません。各項目を確認してください。",
    428: "この操作を続けるには再認証が必要です。",
    429: "短時間に操作が繰り返されました。しばらく待ってからお試しください。",
    500: "サーバーで処理を完了できませんでした。時間を置いて再度お試しください。",
    502: "サーバー間の通信に失敗しました。時間を置いて再度お試しください。",
    503: "システムは一時的に利用できません。少し待ってからお試しください。",
  };

  function statusMessage(status) {
    return STATUS_MESSAGES[status] || "処理を完了できませんでした。画面を再読み込みして、もう一度お試しください。";
  }

  const ERROR_CODE_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
  const CORRELATION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const UUID_IN_PATH_PATTERN = /\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?=\/|$)/gi;
  const HTTP_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
  const TRIMMABLE_INPUT_TYPES = new Set(["text", "search", "email", "url", "tel"]);
  const reportedErrors = new WeakSet();
  const fieldErrorNodes = new WeakMap();
  let fieldErrorSequence = 0;
  let invalidFocusTarget = null;
  let lastGlobalErrorNoticeAt = 0;

  function safeCode(value, fallback = "UNEXPECTED_UI_ERROR") {
    const code = String(value || "");
    return ERROR_CODE_PATTERN.test(code) ? code : fallback;
  }

  function safeCorrelationId(value) {
    const correlationId = String(value || "");
    return CORRELATION_ID_PATTERN.test(correlationId) ? correlationId : "";
  }

  function safePath(value) {
    const pathname = String(value || window.location.pathname || "/").split(/[?#]/, 1)[0] || "/";
    return pathname.replace(UUID_IN_PATH_PATTERN, "/:id");
  }

  function reportError(error, context = {}) {
    if (error && typeof error === "object") {
      if (reportedErrors.has(error)) return;
      reportedErrors.add(error);
    }
    const method = String(context.method || error?.method || "").toUpperCase();
    const details = {
      event: "PDFAPP_UI_ERROR",
      code: safeCode(context.code || error?.code || error?.name),
      status: Number.isInteger(error?.status) ? error.status : 0,
      correlation_id: safeCorrelationId(error?.correlationId),
      method: HTTP_METHODS.has(method) ? method : "",
      path: safePath(context.path || error?.path),
      operation: String(context.operation || "").replace(/[^a-z0-9_.-]/gi, "").slice(0, 64),
      timestamp: new Date().toISOString(),
    };
    console.error("[PDFAPP_UI_ERROR]", details);
  }

  function reportInputError(field, reason) {
    console.warn("[PDFAPP_INPUT_ERROR]", {
      event: "PDFAPP_INPUT_ERROR",
      code: "INPUT_VALIDATION_ERROR",
      field: String(field.name || field.id || field.tagName || "unknown").replace(/[^a-z0-9_.-]/gi, "").slice(0, 64),
      reason: safeCode(reason, "INVALID_INPUT"),
      path: safePath(window.location.pathname),
      timestamp: new Date().toISOString(),
    });
  }

  function isTrimmableTextField(field) {
    if (!field || field.disabled || field.readOnly || field.dataset.preserveWhitespace === "true") return false;
    if (field.tagName === "TEXTAREA") return true;
    if (field.tagName !== "INPUT") return false;
    return TRIMMABLE_INPUT_TYPES.has((field.type || "text").toLowerCase());
  }

  function normalizeTextField(field) {
    if (!isTrimmableTextField(field)) return field?.value ?? "";
    const normalized = String(field.value || "").replace(/^[\s\u200b\ufeff]+|[\s\u200b\ufeff]+$/gu, "");
    if (field.value !== normalized) field.value = normalized;
    return normalized;
  }

  function trimTextFields(root = document) {
    const fields = root.matches?.("input,textarea") ? [root] : [...root.querySelectorAll("input,textarea")];
    fields.forEach(normalizeTextField);
  }

  function fieldLabel(field) {
    if (field.id) {
      const label = [...document.querySelectorAll("label[for]")].find((item) => item.htmlFor === field.id);
      if (label) return label.textContent.replace(/\*/g, "").trim();
    }
    return field.getAttribute("aria-label") || field.name || "入力項目";
  }

  function validationReason(field) {
    const validity = field.validity;
    if (validity.valueMissing) return "VALUE_MISSING";
    if (validity.badInput) return "BAD_INPUT";
    if (validity.typeMismatch) return "TYPE_MISMATCH";
    if (validity.tooShort) return "TOO_SHORT";
    if (validity.tooLong) return "TOO_LONG";
    if (validity.rangeUnderflow) return "RANGE_UNDERFLOW";
    if (validity.rangeOverflow) return "RANGE_OVERFLOW";
    if (validity.stepMismatch) return "STEP_MISMATCH";
    if (validity.patternMismatch) return "PATTERN_MISMATCH";
    if (validity.customError) return "CUSTOM_ERROR";
    return "INVALID_INPUT";
  }

  function fieldValidationMessage(field) {
    const label = fieldLabel(field);
    const validity = field.validity;
    if ((validity.customError || validity.patternMismatch) && field.dataset.validationMessage) {
      return field.dataset.validationMessage;
    }
    if (validity.valueMissing) return `${label}を入力または選択してください。`;
    if (validity.badInput) return `${label}は有効な数値で入力してください。`;
    if (validity.typeMismatch) return `${label}の形式が正しくありません。`;
    if (validity.tooShort) return `${label}は${field.minLength}文字以上で入力してください。`;
    if (validity.tooLong) return `${label}は${field.maxLength}文字以内で入力してください。`;
    if (validity.rangeUnderflow) return `${label}は${field.min}以上で入力してください。`;
    if (validity.rangeOverflow) return `${label}は${field.max}以下で入力してください。`;
    if (validity.stepMismatch) return `${label}は指定された単位で入力してください。`;
    if (validity.patternMismatch) return `${label}の形式が正しくありません。入力例を確認してください。`;
    return `${label}の入力内容を確認してください。`;
  }

  function showFieldError(field, message) {
    let node = fieldErrorNodes.get(field);
    if (!node) {
      node = document.createElement("p");
      node.id = `pdfapp-field-error-${++fieldErrorSequence}`;
      node.className = "input-error-message";
      node.setAttribute("role", "alert");
      field.insertAdjacentElement("afterend", node);
      fieldErrorNodes.set(field, node);
      const describedBy = new Set((field.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean));
      describedBy.add(node.id);
      field.setAttribute("aria-describedby", [...describedBy].join(" "));
    }
    node.textContent = message;
    field.setAttribute("aria-invalid", "true");
  }

  function clearFieldError(field) {
    const node = fieldErrorNodes.get(field);
    if (node) {
      const describedBy = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter((id) => id && id !== node.id);
      if (describedBy.length) field.setAttribute("aria-describedby", describedBy.join(" "));
      else field.removeAttribute("aria-describedby");
      node.remove();
      fieldErrorNodes.delete(field);
    }
    field.removeAttribute("aria-invalid");
  }

  function setFieldValidity(field, message, options = {}) {
    field.dataset.validationMessage = message;
    field.setCustomValidity(message);
    if (options.show !== false) showFieldError(field, message);
  }

  function clearFieldValidity(field) {
    field.setCustomValidity("");
    delete field.dataset.validationMessage;
    if (field.validity.valid) clearFieldError(field);
  }

  function installInputAssistance() {
    window.addEventListener("error", (event) => {
      reportError(event.error, { code: "WINDOW_ERROR", operation: "global_error" });
      event.preventDefault();
      notifyUnexpectedUiError();
    });
    window.addEventListener("unhandledrejection", (event) => {
      reportError(event.reason, { code: "UNHANDLED_REJECTION", operation: "global_rejection" });
      event.preventDefault();
      notifyUnexpectedUiError();
    });
    document.addEventListener("blur", (event) => {
      const field = event.target;
      if (!field?.matches?.("input,textarea")) return;
      normalizeTextField(field);
      if (!field.validity.valid) field.checkValidity();
      else clearFieldError(field);
    }, true);
    document.addEventListener("input", (event) => {
      const field = event.target;
      if (!field?.matches?.("input,textarea,select")) return;
      if (field.validity.valid) clearFieldError(field);
    });
    document.addEventListener("invalid", (event) => {
      const field = event.target;
      if (!field?.matches?.("input,textarea,select")) return;
      event.preventDefault();
      showFieldError(field, fieldValidationMessage(field));
      reportInputError(field, validationReason(field));
      if (!invalidFocusTarget) {
        invalidFocusTarget = field;
        queueMicrotask(() => {
          const target = invalidFocusTarget;
          invalidFocusTarget = null;
          target?.focus?.();
          target?.scrollIntoView?.({ behavior: "smooth", block: "center" });
        });
      }
    }, true);
    document.addEventListener("submit", (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      trimTextFields(form);
      invalidFocusTarget = null;
      if (!form.checkValidity()) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }, true);
    document.addEventListener("reset", (event) => {
      window.setTimeout(() => {
        event.target.querySelectorAll("input,textarea,select").forEach((field) => {
          clearFieldValidity(field);
          clearFieldError(field);
        });
      }, 0);
    });
  }

  function notifyUnexpectedUiError() {
    const now = Date.now();
    if (now - lastGlobalErrorNoticeAt < 5000) return;
    lastGlobalErrorNoticeAt = now;
    toast("予期しないエラーが発生しました。画面を再読み込みして、もう一度お試しください。", "error", 10000);
  }

  document.addEventListener("DOMContentLoaded", installInputAssistance, { once: true });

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
    try {
      const raw = await response.json();
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
      return {
        code: safeCode(raw.code, ""),
        correlation_id: safeCorrelationId(raw.correlation_id),
      };
    } catch (_) {
      return {};
    }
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

  async function requestReason({
    title = "理由を入力",
    description = "この操作を行う理由を入力してください。",
    minLength = 3,
    confirmLabel = "続行する",
  } = {}) {
    return new Promise((resolve) => {
      const dialog = document.createElement("dialog");
      dialog.className = "action-dialog";
      dialog.setAttribute("aria-labelledby", "reason-dialog-title");
      const header = document.createElement("div");
      header.className = "dialog-header";
      const heading = document.createElement("h2");
      heading.id = "reason-dialog-title";
      heading.textContent = title;
      header.append(heading);
      const form = document.createElement("form");
      form.className = "dialog-body stack-form";
      const help = document.createElement("p");
      help.className = "muted";
      help.textContent = `${description} 前後の空白を除いて${minLength}文字以上必要です。`;
      const label = document.createElement("label");
      label.htmlFor = "reason-dialog-input";
      label.textContent = "理由";
      const textarea = document.createElement("textarea");
      textarea.id = "reason-dialog-input";
      textarea.name = "reason";
      textarea.rows = 4;
      textarea.minLength = minLength;
      textarea.maxLength = 1000;
      textarea.required = true;
      const actions = document.createElement("div");
      actions.className = "dialog-actions";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "button secondary";
      cancel.textContent = "キャンセル";
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "button primary";
      submit.textContent = confirmLabel;
      actions.append(cancel, submit);
      form.append(help, label, textarea, actions);
      dialog.append(header, form);

      let finished = false;
      const finish = (value) => {
        if (finished) return;
        finished = true;
        textarea.value = "";
        if (dialog.open) dialog.close();
        dialog.remove();
        resolve(value);
      };
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        finish(normalizeTextField(textarea));
      });
      cancel.addEventListener("click", () => finish(null));
      dialog.addEventListener("cancel", (event) => {
        event.preventDefault();
        finish(null);
      });
      document.body.append(dialog);
      dialog.showModal();
      textarea.focus();
    });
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
        throw new ApiError(
          "サーバーに接続できません。ネットワークと稼働状態を確認してください。",
          0,
          "NETWORK_ERROR",
          "",
          { method: upperMethod, path },
        );
      } finally {
        stepUpPassword = "";
      }

      rememberCsrf(kind, response);
      if (response.ok) break;
      const problem = await readProblem(response);
      const code = safeCode(problem.code, `HTTP_${response.status}`);
      const correlationId = safeCorrelationId(problem.correlation_id);
      if (response.status === 403 && code === "CSRF_FAILED" && isMutation && !retriedAfterCsrfRefresh) {
        const refreshedToken = await refreshCsrf(kind, signal);
        if (refreshedToken) {
          requestHeaders.set("X-CSRF-Token", refreshedToken);
          retriedAfterCsrfRefresh = true;
          continue;
        }
      }
      if (response.status === 428 && code === "STEP_UP_REQUIRED" && !retriedWithStepUp) {
        let suppliedPassword = await requestStepUpPassword(correlationId);
        if (suppliedPassword === null) {
          throw new ApiError(
            "再認証をキャンセルしました。操作は実行されていません。",
            428,
            "STEP_UP_CANCELLED",
            correlationId,
            { method: upperMethod, path },
          );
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
        : (Object.hasOwn(ERROR_MESSAGES, code) ? ERROR_MESSAGES[code] : statusMessage(response.status));
      const suffix = correlationId ? ` 問い合わせID: ${correlationId}` : "";
      throw new ApiError(baseMessage + suffix, response.status, code, correlationId, { method: upperMethod, path });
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
    reportError(error);
    if (error instanceof ApiError) return error.message;
    return "予期しないエラーが発生しました。画面を再読み込みして、もう一度お試しください。";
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
    if (!success) throw new ApiError("コピーできませんでした。ブラウザの権限を確認して、もう一度お試しください。", 0, "CLIPBOARD_FAILED");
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
    ApiError, api, clear, clearFieldValidity, copyText, csrf, downloadText, el, errorMessage, forgetCsrf,
    formatDate, formatMoney, kindLabel, normalizeTextField, reportError, requestReason, setBusy, setFieldValidity,
    shorten, statusLabel, toast, toIso, trimTextFields,
  });
})();
