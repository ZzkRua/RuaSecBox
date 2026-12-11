(function () {
  "use strict";

  var meta = document.querySelector('meta[name="csrf-token"]');
  var csrfToken = meta ? meta.getAttribute("content") || "" : "";

  function $(id) {
    return document.getElementById(id);
  }

  var el = {
    url: $("url"),
    cookieTemplate: $("cookie-template"),
    insertPayloadBtn: $("insert-payload-btn"),
    successFlag: $("success-flag"),
    table: $("table"),
    column: $("column"),
    whereClause: $("where-clause"),
    quote: $("quote"),
    comment: $("comment"),
    maxLength: $("max-length"),
    charMin: $("char-min"),
    charMax: $("char-max"),
    delay: $("delay"),
    timeout: $("timeout"),
    retries: $("retries"),
    proxy: $("proxy"),
    startBtn: $("start-btn"),
    stopBtn: $("stop-btn"),
    copyBtn: $("copy-btn"),
    errorBox: $("error-box"),
    kpiLength: $("kpi-length"),
    kpiRequests: $("kpi-requests"),
    kpiErrors: $("kpi-errors"),
    kpiStatus: $("kpi-status"),
    progressBar: $("progress-bar"),
    progressLabel: $("progress-label"),
    progressPos: $("progress-pos"),
    passwordBox: $("password-box"),
  };

  var state = {
    jobId: null,
    timer: null,
    polling: false,
    running: false,
    extracted: "",
    copyResetTimer: null,
  };

  function parseNumericInput(inputEl, fallback) {
    if (!inputEl) return fallback;
    var raw = String(inputEl.value || "").trim();
    if (raw === "") return fallback;
    var num = Number(raw);
    return Number.isFinite(num) ? num : fallback;
  }

  function showError(message) {
    if (!el.errorBox) return;
    el.errorBox.textContent = message;
    el.errorBox.classList.remove("hidden");
  }

  function clearError() {
    if (!el.errorBox) return;
    el.errorBox.textContent = "";
    el.errorBox.classList.add("hidden");
  }

  function setExtracted(value) {
    state.extracted = value ? String(value) : "";
    if (el.passwordBox) {
      el.passwordBox.textContent = state.extracted || "—";
    }
    if (el.copyBtn) {
      el.copyBtn.disabled = !state.extracted;
      if (!state.extracted) {
        if (state.copyResetTimer) {
          clearTimeout(state.copyResetTimer);
          state.copyResetTimer = null;
        }
        el.copyBtn.textContent = "复制结果";
      }
    }
  }

  function collect() {
    return {
      url: el.url.value.trim(),
      cookie_template: el.cookieTemplate.value.trim(),
      success_flag: el.successFlag.value.trim() || "Welcome back",
      table: el.table.value.trim() || "users",
      column: el.column.value.trim() || "password",
      where_clause: el.whereClause.value.trim() || "username='administrator'",
      quote: el.quote.value,
      comment: el.comment.value,
      max_length: parseNumericInput(el.maxLength, 80),
      char_min: parseNumericInput(el.charMin, 32),
      char_max: parseNumericInput(el.charMax, 126),
      delay: parseNumericInput(el.delay, 0),
      timeout: parseNumericInput(el.timeout, 10),
      retries: parseNumericInput(el.retries, 2),
      proxy: el.proxy.value.trim(),
    };
  }

  function setRunning(running) {
    state.running = running;
    el.startBtn.disabled = running;
    el.stopBtn.disabled = !running;
    el.startBtn.textContent = running ? "提取中…" : "开始提取";
  }

  function readJsonSafe(resp) {
    return resp.text().then(function (text) {
      var data = {};
      if (text) {
        try {
          data = JSON.parse(text);
        } catch (_err) {
          data = {};
        }
      }
      return { ok: resp.ok, status: resp.status, data: data };
    });
  }

  function isCancelledJob(job) {
    return (
      job.status === "stopped" ||
      job.status === "cancelled" ||
      (job.status === "error" && job.error === "任务已被取消")
    );
  }

  function render(job) {
    var cancelled = isCancelledJob(job);

    el.kpiLength.textContent = job.length ? String(job.length) : "—";
    el.kpiRequests.textContent = String(job.requests || 0);
    el.kpiErrors.textContent = String(job.errors || 0);

    var statusText = "待启动";
    if (cancelled) statusText = "已停止";
    else if (job.status === "running") statusText = "提取中";
    else if (job.status === "stopping") statusText = "正在停止";
    else if (job.status === "done") statusText = "完成";
    else if (job.status === "error") statusText = "出错";
    el.kpiStatus.textContent = statusText;

    setExtracted(job.password || "");

    var length = job.length || 0;
    var pos = job.pos || 0;
    if (length > 0) {
      el.progressBar.max = length;
      el.progressBar.value = Math.min(pos, length);
      el.progressLabel.textContent = job.stage === "length" ? "正在猜解长度…" : "正在逐字符提取";
      el.progressPos.textContent = pos + " / " + length;
    } else {
      el.progressBar.max = 100;
      el.progressBar.value = job.status === "running" || job.status === "stopping" ? 5 : 0;
      el.progressLabel.textContent =
        job.status === "running" || job.status === "stopping" ? "正在猜解长度…" : "尚未开始";
      el.progressPos.textContent = "0 / 0";
    }

    if (cancelled) {
      clearError();
      el.progressLabel.textContent = "已手动停止";
      setRunning(false);
      stopPolling();
      return false;
    }

    if (job.status === "error" && job.error) {
      showError(job.error);
    }
    if (job.status === "done" || job.status === "error") {
      setRunning(false);
      if (job.status === "done") {
        el.progressLabel.textContent = "提取完成";
      }
      stopPolling();
      return false;
    }

    return true;
  }

  function stopPolling() {
    state.polling = false;
    if (state.timer) {
      clearTimeout(state.timer);
      state.timer = null;
    }
  }

  function schedulePoll(delayMs) {
    if (!state.polling || !state.jobId) return;
    if (state.timer) {
      clearTimeout(state.timer);
    }
    state.timer = setTimeout(pollOnce, delayMs);
  }

  function pollOnce() {
    if (!state.polling || !state.jobId) return;
    fetch("/tools/sqli/api/progress/" + encodeURIComponent(state.jobId))
      .then(readJsonSafe)
      .then(function (result) {
        if (!state.polling) return;
        if (!result.ok) {
          showError(result.data.error || "查询进度失败（HTTP " + result.status + "）");
          setRunning(false);
          stopPolling();
          return;
        }
        var shouldContinue = render(result.data);
        if (shouldContinue && state.polling) {
          schedulePoll(800);
        }
      })
      .catch(function () {
        if (!state.polling) return;
        showError("网络异常，进度轮询中断");
        setRunning(false);
        stopPolling();
      });
  }

  function resetIdleProgress() {
    el.kpiStatus.textContent = "待启动";
    el.progressBar.max = 100;
    el.progressBar.value = 0;
    el.progressLabel.textContent = "尚未开始";
    el.progressPos.textContent = "0 / 0";
  }

  function start() {
    clearError();
    var payload = collect();

    if (!payload.url) {
      showError("请填写目标 URL");
      el.url.focus();
      return;
    }
    if (!payload.cookie_template) {
      showError("请填写 Cookie 模板");
      el.cookieTemplate.focus();
      return;
    }
    if (payload.cookie_template.indexOf("{payload}") === -1) {
      showError("Cookie 模板里没有找到 {payload} 占位符");
      el.cookieTemplate.focus();
      return;
    }

    stopPolling();
    setRunning(true);
    setExtracted("");
    el.progressBar.max = 100;
    el.progressBar.value = 5;
    el.progressLabel.textContent = "正在启动…";
    el.progressPos.textContent = "0 / 0";
    el.kpiStatus.textContent = "启动中";

    fetch("/tools/sqli/api/run", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify(payload),
    })
      .then(readJsonSafe)
      .then(function (result) {
        if (!result.ok) {
          showError(result.data.error || "启动失败（HTTP " + result.status + "）");
          setRunning(false);
          resetIdleProgress();
          return;
        }
        state.jobId = result.data.job_id;
        state.polling = true;
        schedulePoll(150);
      })
      .catch(function () {
        showError("无法连接本地服务");
        setRunning(false);
        resetIdleProgress();
      });
  }

  function stop() {
    if (!state.jobId) return;
    fetch("/tools/sqli/api/stop/" + encodeURIComponent(state.jobId), {
      method: "POST",
      headers: { "X-CSRF-Token": csrfToken },
    })
      .then(readJsonSafe)
      .then(function (result) {
        if (!result.ok || result.data.error) {
          showError(result.data.error || "停止请求失败（HTTP " + result.status + "）");
        } else {
          el.kpiStatus.textContent = "正在停止";
          el.stopBtn.disabled = true;
        }
      })
      .catch(function () {
        showError("停止请求发送失败");
      });
  }

  function markCopied() {
    if (!el.copyBtn) return;
    el.copyBtn.textContent = "已复制";
    if (state.copyResetTimer) {
      clearTimeout(state.copyResetTimer);
    }
    state.copyResetTimer = setTimeout(function () {
      if (el.copyBtn) {
        el.copyBtn.textContent = "复制结果";
      }
      state.copyResetTimer = null;
    }, 1500);
  }

  function copyFallback(text) {
    var temp = document.createElement("textarea");
    temp.value = text;
    temp.setAttribute("readonly", "");
    document.body.appendChild(temp);
    temp.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_err) {
      ok = false;
    }
    document.body.removeChild(temp);
    return ok;
  }

  function copyResult() {
    if (!state.extracted) return;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard
        .writeText(state.extracted)
        .then(markCopied)
        .catch(function () {
          if (copyFallback(state.extracted)) {
            markCopied();
          } else {
            showError("复制失败，请手动选中结果文本复制");
          }
        });
      return;
    }
    if (copyFallback(state.extracted)) {
      markCopied();
    } else {
      showError("复制失败，请手动选中结果文本复制");
    }
  }

  function insertPayloadPlaceholder() {
    var box = el.cookieTemplate;
    if (!box) return;
    var token = "{payload}";
    var val = box.value || "";
    var existing = val.indexOf(token);
    if (existing !== -1) {
      box.focus();
      if (typeof box.setSelectionRange === "function") {
        box.setSelectionRange(existing, existing + token.length);
      }
      return;
    }
    var startPos = typeof box.selectionStart === "number" ? box.selectionStart : val.length;
    var endPos = typeof box.selectionEnd === "number" ? box.selectionEnd : startPos;
    box.value = val.slice(0, startPos) + token + val.slice(endPos);
    box.focus();
    if (typeof box.setSelectionRange === "function") {
      var caret = startPos + token.length;
      box.setSelectionRange(caret, caret);
    }
    clearError();
  }

  if (el.insertPayloadBtn) {
    el.insertPayloadBtn.addEventListener("mousedown", function (e) {
      e.preventDefault();
    });
    el.insertPayloadBtn.addEventListener("click", insertPayloadPlaceholder);
  }
  if (el.startBtn) el.startBtn.addEventListener("click", start);
  if (el.stopBtn) el.stopBtn.addEventListener("click", stop);
  if (el.copyBtn) el.copyBtn.addEventListener("click", copyResult);
})();
