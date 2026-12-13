(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";

  const errorBanner = document.getElementById("error-banner");
  const resultsSection = document.getElementById("results-section");
  const reportCards = document.getElementById("report-cards");
  const maskedReportCards = document.getElementById("masked-report-cards");
  const manualReviewSection = document.getElementById("manual-review-section");
  const manualReviewList = document.getElementById("manual-review-list");
  const manualReviewCountBadge = document.getElementById("manual-review-count-badge");
  const errorReportsSection = document.getElementById("error-reports-section");
  const errorReportsList = document.getElementById("error-reports-list");
  const tabUnmaskedCount = document.getElementById("tab-unmasked-count");
  const tabMaskedCount = document.getElementById("tab-masked-count");
  const tabErrorsCount = document.getElementById("tab-errors-count");
  const resultPaneUnmasked = document.getElementById("result-pane-unmasked");
  const resultPaneMasked = document.getElementById("result-pane-masked");
  const resultSubtabButtons = document.querySelectorAll(".result-subtab-btn");
  const reviewFilterButtons = document.querySelectorAll(".review-filter-btn");
  const errorFilterButtons = document.querySelectorAll(".error-filter-btn");
  const unmaskedFilterButtons = document.querySelectorAll(".unmasked-filter-btn");
  const toggleExpandUnmasked = document.getElementById("toggle-expand-unmasked");
  const toggleShowMasked = document.getElementById("toggle-show-masked");
  const exportMdLink = document.getElementById("export-md-link");
  const exportJsonLink = document.getElementById("export-json-link");
  const historyBar = document.getElementById("history-bar");
  const historyJobSelect = document.getElementById("history-job-select");
  const historyClearBtn = document.getElementById("history-clear-btn");
  const scanScopeText = document.getElementById("scan-scope-text");

  let lastSnapshot = null;
  let pollTimeoutId = null;
  let activeJobId = null;
  let viewingJobId = null;
  let activeJobStatus = "idle";
  let activeResultTab = "unmasked";
  let activeUnmaskedFilter = "all";
  let activeReviewFilter = "all";
  let activeErrorFilter = "all";
  const userDetailsOverrides = new Map();
  const lastRenderedSigs = {
    unmasked: "",
    masked: "",
    review: "",
    errors: "",
  };

  const MANUAL_REVIEW_ORDER = {
    captcha: 0,
    empty_pdf: 1,
    oversized_doc: 2,
    legacy_office: 3,
    archive: 4,
  };

  const SHORT_REVIEW_LABELS = {
    captcha: "需验证码",
    empty_pdf: "扫描件PDF",
    oversized_doc: "超大文档",
    legacy_office: "旧版Office",
    archive: "压缩包",
  };

  function parseNumericInput(id, fallback) {
    const el = document.getElementById(id);
    if (!el) {
      return fallback;
    }
    const raw = String(el.value || "").trim();
    if (raw === "") {
      return fallback;
    }
    const num = Number(raw);
    return Number.isFinite(num) ? num : fallback;
  }

  function getSelectedTypes() {
    const boxes = document.querySelectorAll(".detect-type-checkbox:checked");
    return Array.from(boxes).map((box) => box.value);
  }

  function showError(msg) {
    if (!errorBanner) {
      return;
    }
    if (!msg) {
      errorBanner.textContent = "";
      errorBanner.classList.add("hidden");
      return;
    }
    errorBanner.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined && text !== null) {
      el.textContent = String(text);
    }
    return el;
  }

  function extractHttpUrl(rawSource) {
    const cleaned = String(rawSource || "").trim();
    const match = cleaned.match(/^(https?:\/\/\S+)/i);
    return match ? match[1] : "";
  }

  function makeLinkOrText(rawText, className, displayText, tooltipText) {
    const href = extractHttpUrl(rawText);
    const visible = displayText || rawText;
    if (!href) {
      const span = makeEl("span", className || "", visible);
      if (tooltipText) {
        span.title = tooltipText;
      }
      return span;
    }
    const anchor = makeEl("a", className || "manual-review-link", visible);
    anchor.href = href;
    anchor.target = "_blank";
    anchor.rel = "noopener noreferrer";
    anchor.title = tooltipText || href;
    return anchor;
  }

  function makeCompactTargetLabel(item) {
    const noteText = String(item.note || "").trim();
    if (noteText && noteText.length <= 44 && !noteText.startsWith("http")) {
      return noteText;
    }
    const raw = String(item.source || "").trim();
    const bracketMatch = raw.match(/\[([^\]]+)\]$/);
    if (bracketMatch) {
      return bracketMatch[1];
    }
    const href = extractHttpUrl(raw);
    if (href) {
      try {
        const parsed = new URL(href);
        const tail = parsed.pathname.split("/").filter(Boolean).pop() || parsed.hostname;
        const compact = decodeURIComponent(tail) + (parsed.search || "");
        return compact.length > 56 ? compact.slice(0, 53) + "..." : compact;
      } catch (e) {
        // Fallback to raw truncation below
      }
    }
    return raw.length > 56 ? raw.slice(0, 53) + "..." : raw;
  }

  const RESULT_PANES = {
    unmasked: resultPaneUnmasked,
    masked: resultPaneMasked,
    review: manualReviewSection,
    errors: errorReportsSection,
  };

  function switchResultTab(tabName) {
    activeResultTab = Object.prototype.hasOwnProperty.call(RESULT_PANES, tabName)
      ? tabName
      : "unmasked";
    resultSubtabButtons.forEach((btn) => {
      const btnTab = btn.getAttribute("data-result-tab");
      const isSelected = btnTab === activeResultTab;
      btn.classList.toggle("active", isSelected);
      btn.setAttribute("aria-selected", isSelected ? "true" : "false");
    });
    Object.keys(RESULT_PANES).forEach((key) => {
      const pane = RESULT_PANES[key];
      if (pane) {
        pane.classList.toggle("active", key === activeResultTab);
      }
    });
  }

  resultSubtabButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      switchResultTab(btn.getAttribute("data-result-tab") || "unmasked");
    });
  });

  reviewFilterButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeReviewFilter = btn.getAttribute("data-review-filter") || "all";
      reviewFilterButtons.forEach((b) =>
        b.classList.toggle("active", b === btn)
      );
      if (lastSnapshot && lastSnapshot.result) {
        renderManualReviewSection(
          lastSnapshot.result.reports || [],
          lastSnapshot.job_id
        );
      }
    });
  });

  errorFilterButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeErrorFilter = btn.getAttribute("data-error-filter") || "all";
      errorFilterButtons.forEach((b) =>
        b.classList.toggle("active", b === btn)
      );
      if (lastSnapshot && lastSnapshot.result) {
        renderErrorReportsSection(
          lastSnapshot.result.reports || [],
          lastSnapshot.job_id
        );
      }
    });
  });

  unmaskedFilterButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeUnmaskedFilter = btn.getAttribute("data-unmasked-filter") || "all";
      unmaskedFilterButtons.forEach((b) =>
        b.classList.toggle("active", b === btn)
      );
      if (lastSnapshot) {
        renderResults(lastSnapshot);
      }
    });
  });

  if (toggleExpandUnmasked) {
    toggleExpandUnmasked.addEventListener("change", () => {
      Array.from(userDetailsOverrides.keys()).forEach((k) => {
        if (k.indexOf("unmasked::") === 0) {
          userDetailsOverrides.delete(k);
        }
      });
      if (lastSnapshot) {
        renderResults(lastSnapshot);
      }
    });
  }

  // Tab switching
  const tabButtons = document.querySelectorAll(".tab-btn");
  const tabPanes = document.querySelectorAll(".tab-pane");
  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-tab");
      tabButtons.forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      tabPanes.forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      const targetPane = document.getElementById(targetId);
      if (targetPane) {
        targetPane.classList.add("active");
      }
      showError("");
    });
  });

  function badgeInfo(report, sectionMode) {
    if (sectionMode === "masked" && (report.unmasked_count || 0) > 0) {
      if (report.is_bulk_masked || (report.unique_masked_count || 0) >= 50) {
        return { cls: "badge badge-bulk-masked", text: "批量弱脱敏 · 建议复核" };
      }
      return { cls: "badge badge-safe", text: "已脱敏（同源另有未脱敏）" };
    }
    if (report.risk_level === "high") {
      return {
        cls: "badge badge-high",
        text: report.has_combo_leak ? "高危 · 组合/批量" : "高危",
      };
    }
    if (report.risk_level === "medium") {
      return { cls: "badge badge-medium", text: "中危" };
    }
    if (report.risk_level === "masked_bulk") {
      return { cls: "badge badge-bulk-masked", text: "批量弱脱敏 · 建议复核" };
    }
    if (report.risk_level === "safe_masked") {
      return { cls: "badge badge-safe", text: "已脱敏安全" };
    }
    if (report.risk_level === "error") {
      return { cls: "badge badge-error", text: "异常" };
    }
    return { cls: "badge badge-safe", text: "无命中" };
  }

  function buildFindingsTable(items) {
    const table = makeEl("table", "findings-table");
    const thead = makeEl("thead");
    const headRow = makeEl("tr");
    ["位置", "敏感类型", "原文状态", "脱敏结果", "置信度", "脱敏上下文"].forEach(
      (label) => headRow.appendChild(makeEl("th", "", label))
    );
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = makeEl("tbody");
    items.forEach((item) => {
      const tr = makeEl("tr");
      tr.appendChild(makeEl("td", "", item.location));
      tr.appendChild(makeEl("td", "", item.finding_label));
      const statusBadge = makeEl(
        "span",
        item.mask_status === "unmasked" ? "badge badge-high" : "badge badge-safe",
        item.mask_label
      );
      const tdStatus = makeEl("td");
      tdStatus.appendChild(statusBadge);
      tr.appendChild(tdStatus);

      const tdVal = makeEl("td");
      tdVal.appendChild(makeEl("code", "", item.redacted_value));
      tr.appendChild(tdVal);

      tr.appendChild(makeEl("td", "", item.confidence));
      tr.appendChild(makeEl("td", "", item.snippet || "-"));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    return table;
  }

  function renderManualReviewSection(reports, jobId) {
    if (!manualReviewSection || !manualReviewList || !manualReviewCountBadge) {
      return 0;
    }
    const reviewItems = reports
      .filter((r) => Boolean(r.manual_review_reason))
      .sort((a, b) => {
        const oa = MANUAL_REVIEW_ORDER[a.manual_review_reason] ?? 99;
        const ob = MANUAL_REVIEW_ORDER[b.manual_review_reason] ?? 99;
        if (oa !== ob) {
          return oa - ob;
        }
        return String(a.source || "").localeCompare(String(b.source || ""));
      });

    manualReviewCountBadge.textContent = String(reviewItems.length);
    const sig =
      String(jobId || "") +
      "|" +
      activeReviewFilter +
      "|" +
      reviewItems
        .map(
          (r) =>
            String(r.source || "") +
            ":" +
            String(r.manual_review_reason || "") +
            ":" +
            String(r.referrer || "") +
            ":" +
            String(r.note || "")
        )
        .join(";");
    if (sig === lastRenderedSigs.review) {
      return reviewItems.length;
    }

    const prevScroll = manualReviewList.scrollTop;
    clearChildren(manualReviewList);
    const filtered =
      activeReviewFilter === "all"
        ? reviewItems
        : reviewItems.filter((r) => r.manual_review_reason === activeReviewFilter);

    if (filtered.length === 0) {
      manualReviewList.appendChild(
        makeEl(
          "p",
          "muted-text manual-review-empty",
          reviewItems.length === 0
            ? "暂无待人工核验线索。"
            : "当前筛选分类下暂无线索。"
        )
      );
      lastRenderedSigs.review = sig;
      return reviewItems.length;
    }

    const table = makeEl("table", "manual-review-table");
    const thead = makeEl("thead");
    const headRow = makeEl("tr");
    ["类型", "目标链接", "来源文章"].forEach((col) =>
      headRow.appendChild(makeEl("th", "", col))
    );
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = makeEl("tbody");
    filtered.forEach((item) => {
      const tr = makeEl("tr");

      const tdType = makeEl("td");
      tdType.appendChild(
        makeEl(
          "span",
          "badge badge-review",
          SHORT_REVIEW_LABELS[item.manual_review_reason] ||
            item.manual_review_label ||
            item.manual_review_reason
        )
      );
      tr.appendChild(tdType);

      const tdTarget = makeEl("td", "compact-url-cell");
      const tooltip = item.note
        ? item.source + "\n说明: " + item.note
        : item.source;
      tdTarget.appendChild(
        makeLinkOrText(
          item.source,
          "manual-review-link",
          makeCompactTargetLabel(item),
          tooltip
        )
      );
      tr.appendChild(tdTarget);

      const tdRef = makeEl("td");
      if (item.referrer && item.referrer !== item.source) {
        tdRef.appendChild(
          makeLinkOrText(
            item.referrer,
            "manual-review-link",
            "打开来源页",
            item.referrer
          )
        );
      } else {
        tdRef.textContent = "-";
      }
      tr.appendChild(tdRef);

      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    manualReviewList.appendChild(table);
    manualReviewList.scrollTop = prevScroll;
    lastRenderedSigs.review = sig;
    return reviewItems.length;
  }

  function classifyErrorReport(report) {
    const err = String(report.error || "").trim();
    if (err.indexOf("404") !== -1) {
      return { key: "http_404", label: "HTTP 404" };
    }
    if (err.indexOf("重定向") !== -1 || err.indexOf("授权范围") !== -1) {
      return { key: "redirect", label: "重定向拦截" };
    }
    if (
      err.indexOf("Timed out") !== -1 ||
      err.indexOf("timeout") !== -1 ||
      err.indexOf("Connection") !== -1 ||
      err.indexOf("Max retries") !== -1 ||
      err.indexOf("熔断") !== -1
    ) {
      return { key: "connection", label: "连接/超时" };
    }
    return { key: "other", label: "其他异常" };
  }

  function renderErrorReportsSection(reports, jobId) {
    if (!errorReportsList || !tabErrorsCount) {
      return 0;
    }
    const errorItems = reports.filter(
      (r) =>
        Boolean(r.error) &&
        (r.unmasked_count || 0) === 0 &&
        (r.masked_count || 0) === 0 &&
        r.manual_review_reason !== "oversized_doc"
    );
    tabErrorsCount.textContent = String(errorItems.length);

    const sig =
      String(jobId || "") +
      "|" +
      activeErrorFilter +
      "|" +
      errorItems
        .map((r) => String(r.source || "") + ":" + String(r.error || ""))
        .join(";");
    if (sig === lastRenderedSigs.errors) {
      return errorItems.length;
    }

    const prevScroll = errorReportsList.scrollTop;
    clearChildren(errorReportsList);
    const filtered =
      activeErrorFilter === "all"
        ? errorItems
        : errorItems.filter((r) => classifyErrorReport(r).key === activeErrorFilter);

    if (filtered.length === 0) {
      errorReportsList.appendChild(
        makeEl(
          "p",
          "muted-text manual-review-empty",
          errorItems.length === 0 ? "暂无抓取异常记录。" : "当前筛选分类下暂无异常记录。"
        )
      );
      lastRenderedSigs.errors = sig;
      return errorItems.length;
    }

    const table = makeEl("table", "manual-review-table");
    const thead = makeEl("thead");
    const headRow = makeEl("tr");
    ["异常类型", "目标链接", "原因详情"].forEach((col) =>
      headRow.appendChild(makeEl("th", "", col))
    );
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = makeEl("tbody");
    filtered.forEach((item) => {
      const tr = makeEl("tr");
      const info = classifyErrorReport(item);

      const tdType = makeEl("td");
      tdType.appendChild(makeEl("span", "badge badge-error", info.label));
      tr.appendChild(tdType);

      const tdTarget = makeEl("td", "compact-url-cell");
      tdTarget.appendChild(
        makeLinkOrText(item.source, "manual-review-link", item.source, item.source)
      );
      tr.appendChild(tdTarget);

      const tdErr = makeEl("td", "error-detail-cell", item.error);
      tdErr.title = item.error;
      tr.appendChild(tdErr);

      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    errorReportsList.appendChild(table);
    errorReportsList.scrollTop = prevScroll;
    lastRenderedSigs.errors = sig;
    return errorItems.length;
  }

  function formatUniqueByType(byType) {
    const labels = [
      ["id_card", "身份证"],
      ["bank_card", "银行卡"],
      ["phone", "手机号"],
    ];
    const parts = [];
    labels.forEach(([key, label]) => {
      const count = (byType && byType[key]) || 0;
      if (count > 0) {
        parts.push(label + " " + count + " 个");
      }
    });
    return parts.length > 0 ? parts.join(" | ") : "0";
  }

  function summarizeUnmaskedTypes(unmaskedItems) {
    const typeCounts = { id_card: 0, bank_card: 0, phone: 0 };
    unmaskedItems.forEach((item) => {
      if (Object.prototype.hasOwnProperty.call(typeCounts, item.finding_type)) {
        typeCounts[item.finding_type] += 1;
      }
    });
    const labels = [
      ["id_card", "身份证号"],
      ["bank_card", "银行卡号"],
      ["phone", "手机号"],
    ];
    const parts = [];
    labels.forEach(([key, label]) => {
      if (typeCounts[key] > 0) {
        parts.push(label + " " + typeCounts[key] + " 条");
      }
    });
    return parts.join(" · ");
  }

  function bindDetailsToggle(details, detailsKey, defaultOpen) {
    const initialOpen = userDetailsOverrides.has(detailsKey)
      ? Boolean(userDetailsOverrides.get(detailsKey))
      : Boolean(defaultOpen);
    details.open = initialOpen;
    let expectedOpen = initialOpen;
    details.addEventListener("toggle", () => {
      if (details.open === expectedOpen) {
        return;
      }
      expectedOpen = details.open;
      userDetailsOverrides.set(detailsKey, details.open);
    });
  }

  function renderSourceCard(report, showMasked, options) {
    const opts = options || {};
    const typeFilter = opts.unmaskedTypeFilter || "all";
    const expandUnmasked = Boolean(opts.expandUnmasked);
    const sectionMode = opts.sectionMode || "both";
    const jobKeyPrefix = opts.jobId ? String(opts.jobId) + "::" : "";

    const card = makeEl("article", "source-card");
    const head = makeEl("div", "source-card-head");
    const title = makeEl(
      "div",
      "source-title",
      report.source + " (" + report.source_type + ")"
    );

    const headRight = makeEl("div", "source-card-head-right");
    const sourceHref = report.url || extractHttpUrl(report.source);
    const refHref = extractHttpUrl(report.referrer);
    if (sourceHref || (refHref && refHref !== sourceHref)) {
      const actions = makeEl("div", "source-actions");
      if (sourceHref) {
        const openSrc = makeEl("a", "btn btn-secondary btn-mini", "打开原页面");
        openSrc.href = sourceHref;
        openSrc.target = "_blank";
        openSrc.rel = "noopener noreferrer";
        actions.appendChild(openSrc);
      }
      if (refHref && refHref !== sourceHref) {
        const openRef = makeEl("a", "btn btn-secondary btn-mini", "打开来源页");
        openRef.href = refHref;
        openRef.target = "_blank";
        openRef.rel = "noopener noreferrer";
        actions.appendChild(openRef);
      }
      headRight.appendChild(actions);
    }

    const info = badgeInfo(report, sectionMode);
    const badge = makeEl("span", info.cls, info.text);
    headRight.appendChild(badge);
    head.appendChild(title);
    head.appendChild(headRight);
    card.appendChild(head);

    const navBits = [];
    if (report.note) {
      navBits.push("链接文字: " + report.note);
    }
    if (report.status_code) {
      navBits.push("HTTP " + report.status_code + "（未携带凭据）");
    }
    if (report.referrer && report.referrer !== report.source) {
      navBits.push("来源页: " + report.referrer);
    }
    const chain = Array.isArray(report.path_chain) ? report.path_chain : [];
    if (navBits.length > 0 || chain.length > 1) {
      const repro = makeEl("div", "repro-meta");
      if (navBits.length > 0) {
        repro.appendChild(makeEl("div", "repro-line", navBits.join(" | ")));
      }
      if (chain.length > 1) {
        repro.appendChild(
          makeEl("div", "repro-chain", "复现路径: " + chain.join(" → "))
        );
      }
      card.appendChild(repro);
    }

    if (report.error) {
      card.appendChild(makeEl("div", "alert-error", "异常: " + report.error));
    }

    const findings = report.findings || [];
    const allUnmasked = findings.filter((f) => f.mask_status === "unmasked");
    const unmasked =
      typeFilter === "all"
        ? allUnmasked
        : allUnmasked.filter((f) => f.finding_type === typeFilter);
    const masked = findings.filter((f) => f.mask_status === "masked");

    if (sectionMode !== "masked" && unmasked.length > 0) {
      const uniqueUnmasked = new Set(
        unmasked.map((f) => f.finding_type + "|" + f.redacted_value)
      ).size;
      const summaryTypesText =
        typeFilter === "all"
          ? summarizeUnmaskedTypes(unmasked)
          : unmasked[0].finding_label;
      const detailsKey =
        "unmasked::" + jobKeyPrefix + typeFilter + "::" + report.source;
      const unmaskedDetails = makeEl("details", "unmasked-details");
      bindDetailsToggle(unmaskedDetails, detailsKey, expandUnmasked);
      const summaryLabel =
        typeFilter === "all"
          ? "未脱敏明细：" +
            summaryTypesText +
            "（共 " +
            unmasked.length +
            " 条，去重 " +
            uniqueUnmasked +
            " 个，点击展开/收起）"
          : summaryTypesText +
            "未脱敏明细（共 " +
            unmasked.length +
            " 条，去重 " +
            uniqueUnmasked +
            " 个，点击展开/收起）";
      unmaskedDetails.appendChild(makeEl("summary", "", summaryLabel));
      unmaskedDetails.appendChild(buildFindingsTable(unmasked));
      card.appendChild(unmaskedDetails);
    }

    if (sectionMode !== "unmasked" && masked.length > 0) {
      const uniqueMasked = report.unique_masked_count || masked.length;
      const isBulk = Boolean(report.is_bulk_masked);
      const details = makeEl(
        "details",
        isBulk ? "masked-details masked-details-bulk" : "masked-details"
      );
      const maskedKey = "masked::" + jobKeyPrefix + report.source;
      bindDetailsToggle(details, maskedKey, showMasked);
      details.appendChild(
        makeEl(
          "summary",
          "",
          (isBulk ? "批量弱脱敏" : "原文已脱敏") +
            " (共 " +
            masked.length +
            " 条，去重 " +
            uniqueMasked +
            (isBulk ? " 个，建议人工复核，点击展开/收起)" : " 个，学校已打码，点击展开/收起)")
        )
      );
      details.appendChild(buildFindingsTable(masked));
      card.appendChild(details);
    }
    return card;
  }

  function hasUnmaskedType(report, typeKey) {
    const findings = report.findings || [];
    return findings.some(
      (f) => f.mask_status === "unmasked" && f.finding_type === typeKey
    );
  }

  function renderResults(snapshot) {
    lastSnapshot = snapshot;
    if (!snapshot || !snapshot.result) {
      return;
    }

    const result = snapshot.result;
    const summary = result.summary || {};
    document.getElementById("kpi-sources").textContent = String(summary.total_sources || 0);
    document.getElementById("kpi-high").textContent = String(summary.high_risk_sources || 0);
    document.getElementById("kpi-unmasked").textContent = String(summary.total_unmasked || 0);
    document.getElementById("kpi-masked").textContent = String(summary.total_masked || 0);

    if (scanScopeText) {
      const scanTime = summary.scanned_at || snapshot.scanned_at || "";
      const scopeDisp =
        summary.enabled_types_display || snapshot.enabled_types_display || "";
      const parts = [];
      if (scanTime) {
        parts.push("扫描时间: " + scanTime);
      }
      if (scopeDisp) {
        parts.push("检测范围: " + scopeDisp);
      }
      scanScopeText.textContent = parts.join(" | ");
    }

    const diagEl = document.getElementById("attachment-diag-text");
    if (diagEl) {
      diagEl.textContent =
        "已解析附件: " +
        (summary.attachment_sources || 0) +
        " 个（无文字/疑似扫描件 PDF: " +
        (summary.empty_pdf_sources || 0) +
        " 个 | 待人工核验: " +
        (summary.manual_review_count || 0) +
        " 条）";
    }

    const quantEl = document.getElementById("unique-quant-text");
    if (quantEl) {
      const unmaskedText = formatUniqueByType(summary.unique_unmasked_by_type);
      const maskedText = formatUniqueByType(summary.unique_masked_by_type);
      const bulkCount = summary.masked_bulk_sources || 0;
      quantEl.textContent =
        "去重危害量化 — 未脱敏: " +
        unmaskedText +
        "（共 " +
        (summary.unique_unmasked_total || 0) +
        " 个，涉未脱敏附件 " +
        (summary.unmasked_attachment_sources || 0) +
        " 个） | 弱脱敏/已脱敏: " +
        maskedText +
        "（批量弱脱敏来源 " +
        bulkCount +
        " 个）";
    }

    const showMasked = toggleShowMasked.checked;
    const expandUnmasked = toggleExpandUnmasked ? toggleExpandUnmasked.checked : false;
    const showMaskedParam = showMasked ? "1" : "0";
    exportMdLink.href =
      "/tools/leak/api/jobs/" +
      encodeURIComponent(snapshot.job_id) +
      "/export?format=markdown&show_masked=" +
      showMaskedParam;
    exportJsonLink.href =
      "/tools/leak/api/jobs/" +
      encodeURIComponent(snapshot.job_id) +
      "/export?format=json&show_masked=" +
      showMaskedParam;

    const reports = result.reports || [];
    const unmaskedReports = reports.filter((r) => (r.unmasked_count || 0) > 0);
    const idReports = unmaskedReports.filter((r) => hasUnmaskedType(r, "id_card"));
    const bankReports = unmaskedReports.filter((r) => hasUnmaskedType(r, "bank_card"));
    const phoneReports = unmaskedReports.filter((r) => hasUnmaskedType(r, "phone"));

    const countMap = {
      "unmasked-filter-all-count": unmaskedReports.length,
      "unmasked-filter-id-count": idReports.length,
      "unmasked-filter-bank-count": bankReports.length,
      "unmasked-filter-phone-count": phoneReports.length,
    };
    Object.keys(countMap).forEach((elId) => {
      const el = document.getElementById(elId);
      if (el) {
        el.textContent = String(countMap[elId]);
      }
    });

    const filteredUnmaskedMap = {
      all: unmaskedReports,
      id_card: idReports,
      bank_card: bankReports,
      phone: phoneReports,
    };
    const filteredUnmasked =
      filteredUnmaskedMap[activeUnmaskedFilter] || unmaskedReports;

    const maskedReports = reports.filter((r) => (r.masked_count || 0) > 0);
    const bulkMaskedCount = maskedReports.filter(
      (r) => r.is_bulk_masked || (r.unique_masked_count || 0) >= 50
    ).length;
    const reviewCount = renderManualReviewSection(reports, snapshot.job_id);
    const errorCount = renderErrorReportsSection(reports, snapshot.job_id);

    if (tabUnmaskedCount) {
      tabUnmaskedCount.textContent = String(unmaskedReports.length);
    }
    if (tabMaskedCount) {
      tabMaskedCount.textContent = String(maskedReports.length);
    }

    const unmaskedSig =
      String(snapshot.job_id || "") +
      "|" +
      String(snapshot.status || "") +
      "|" +
      activeUnmaskedFilter +
      "|" +
      (expandUnmasked ? "1" : "0") +
      "|" +
      (showMasked ? "1" : "0") +
      "|" +
      maskedReports.length +
      "," +
      bulkMaskedCount +
      "," +
      reviewCount +
      "," +
      errorCount +
      "|" +
      filteredUnmasked
        .map(
          (r) =>
            String(r.source || "") +
            ":" +
            (r.unmasked_count || 0) +
            ":" +
            (r.masked_count || 0) +
            ":" +
            String(r.risk_level || "") +
            ":" +
            String(r.error || "")
        )
        .join(";");

    if (unmaskedSig !== lastRenderedSigs.unmasked) {
      clearChildren(reportCards);
      if (filteredUnmasked.length > 0) {
        filteredUnmasked.forEach((report) => {
          reportCards.appendChild(
            renderSourceCard(report, showMasked, {
              unmaskedTypeFilter: activeUnmaskedFilter,
              expandUnmasked: expandUnmasked,
              sectionMode: "unmasked",
              jobId: snapshot.job_id,
            })
          );
        });
      } else if (unmaskedReports.length > 0) {
        const emptyFilterCard = makeEl("div", "source-card");
        emptyFilterCard.appendChild(
          makeEl(
            "p",
            "muted-text",
            "当前敏感类型分类下暂无未脱敏命中，可点击上方「全部」或其他分类切换查看。"
          )
        );
        reportCards.appendChild(emptyFilterCard);
      } else if (snapshot.status !== "running" && snapshot.status !== "paused") {
        const emptyCard = makeEl("div", "source-card");
        const extraParts = [];
        if (bulkMaskedCount > 0) {
          extraParts.push("批量弱脱敏（建议复核） " + bulkMaskedCount + " 处");
        }
        if (maskedReports.length > bulkMaskedCount) {
          extraParts.push(
            "常规已脱敏 " + (maskedReports.length - bulkMaskedCount) + " 处"
          );
        }
        if (reviewCount > 0) {
          extraParts.push("待人工核验 " + reviewCount + " 条");
        }
        if (errorCount > 0) {
          extraParts.push("抓取异常 " + errorCount + " 条");
        }
        const msg =
          extraParts.length > 0
            ? "未发现「原文未脱敏」敏感信息泄露；另有 " +
              extraParts.join("、") +
              "，可点击上方对应页签查看。"
            : "扫描完成：未在目标内容中发现敏感信息命中。";
        emptyCard.appendChild(makeEl("p", "muted-text", msg));
        reportCards.appendChild(emptyCard);
      } else {
        const liveCard = makeEl("div", "source-card");
        liveCard.appendChild(
          makeEl(
            "p",
            "muted-text",
            "正在高速扫描中，一旦命中「原文未脱敏」泄露会第一时间置顶显示在这里。"
          )
        );
        reportCards.appendChild(liveCard);
      }
      lastRenderedSigs.unmasked = unmaskedSig;
    }

    if (maskedReportCards) {
      const maskedSig =
        String(snapshot.job_id || "") +
        "|" +
        (showMasked ? "1" : "0") +
        "|" +
        maskedReports
          .map(
            (r) =>
              String(r.source || "") +
              ":" +
              (r.masked_count || 0) +
              ":" +
              String(r.risk_level || "") +
              ":" +
              (r.is_bulk_masked ? "1" : "0")
          )
          .join(";");
      if (maskedSig !== lastRenderedSigs.masked) {
        clearChildren(maskedReportCards);
        if (maskedReports.length > 0) {
          maskedReports.forEach((report) => {
            maskedReportCards.appendChild(
              renderSourceCard(report, showMasked, {
                sectionMode: "masked",
                jobId: snapshot.job_id,
              })
            );
          });
        } else {
          const emptyMasked = makeEl("div", "source-card");
          emptyMasked.appendChild(
            makeEl("p", "muted-text", "暂无已脱敏或弱脱敏命中记录。")
          );
          maskedReportCards.appendChild(emptyMasked);
        }
        lastRenderedSigs.masked = maskedSig;
      }
    }

    resultsSection.classList.remove("hidden");
  }

  toggleShowMasked.addEventListener("change", () => {
    Array.from(userDetailsOverrides.keys()).forEach((k) => {
      if (k.indexOf("masked::") === 0) {
        userDetailsOverrides.delete(k);
      }
    });
    if (lastSnapshot) {
      renderResults(lastSnapshot);
    }
  });

  const JOB_STATUS_LABELS = {
    running: "扫描中",
    paused: "已暂停",
    done: "已完成",
    cancelled: "已终止",
    error: "异常",
  };

  function formatHistoryTime(job) {
    const raw = String(job.scanned_at || "").trim();
    if (raw.length >= 16) {
      return raw.slice(11, 16);
    }
    if (job.created_at) {
      const dt = new Date(Number(job.created_at) * 1000);
      const hh = String(dt.getHours()).padStart(2, "0");
      const mm = String(dt.getMinutes()).padStart(2, "0");
      return hh + ":" + mm;
    }
    return "--:--";
  }

  async function refreshHistoryJobs(selectedId) {
    if (!historyBar || !historyJobSelect) {
      return;
    }
    try {
      const resp = await fetch("/tools/leak/api/jobs");
      if (!resp.ok) {
        return;
      }
      const data = await resp.json();
      const jobs = Array.isArray(data.jobs) ? data.jobs : [];
      clearChildren(historyJobSelect);
      if (jobs.length === 0) {
        historyBar.classList.add("hidden");
        return;
      }
      const placeholder = makeEl("option", "", "选择一次历史扫描结果以查看或导出...");
      placeholder.value = "";
      historyJobSelect.appendChild(placeholder);

      jobs.forEach((job) => {
        const stLabel = JOB_STATUS_LABELS[job.status] || job.status;
        const text =
          "[" +
          formatHistoryTime(job) +
          "] " +
          (job.target_label || job.mode) +
          " · " +
          stLabel +
          "（未脱敏 " +
          (job.total_unmasked || 0) +
          " | 待核验 " +
          (job.manual_review_count || 0) +
          "）";
        const opt = makeEl("option", "", text);
        opt.value = job.job_id;
        historyJobSelect.appendChild(opt);
      });

      const targetVal = selectedId || viewingJobId || "";
      if (targetVal) {
        historyJobSelect.value = targetVal;
      }
      historyBar.classList.remove("hidden");
    } catch (err) {
      // Non-fatal UI helper
    }
  }

  if (historyJobSelect) {
    historyJobSelect.addEventListener("change", async () => {
      const chosenId = historyJobSelect.value;
      if (!chosenId) {
        return;
      }
      viewingJobId = chosenId;
      try {
        const resp = await fetch(
          "/tools/leak/api/jobs/" + encodeURIComponent(chosenId)
        );
        const snap = await resp.json();
        if (viewingJobId !== chosenId) return;
        if (!resp.ok) {
          showError(snap.error || "加载历史扫描结果失败");
          return;
        }
        if (snap.result) {
          renderResults(snap);
        }
      } catch (err) {
        showError("加载历史扫描结果失败");
      }
    });
  }

  if (historyClearBtn) {
    historyClearBtn.addEventListener("click", async () => {
      if (!window.confirm("永久清除本机已结束的审计记录？运行中和暂停的任务会保留，已导出的文件不受影响。")) return;
      historyClearBtn.disabled = true;
      try {
        showError("");
        const resp = await fetch("/tools/leak/api/jobs/clear", {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
        });
        if (!resp.ok) throw new Error();
        viewingJobId = activeJobId;
        if (!activeJobId || lastSnapshot?.job_id !== activeJobId) {
          resultsSection.classList.add("hidden");
          [reportCards, maskedReportCards, manualReviewList, errorReportsList].forEach(clearChildren);
          [exportMdLink, exportJsonLink].forEach((link) => link.removeAttribute("href"));
          lastSnapshot = null;
          userDetailsOverrides.clear();
          Object.keys(lastRenderedSigs).forEach((key) => { lastRenderedSigs[key] = ""; });
        }
        if (!activeJobId) {
          progressBox.classList.add("hidden");
          progressUrlText.textContent = "";
        }
        clearChildren(historyJobSelect);
        historyBar.classList.add("hidden");
        await refreshHistoryJobs(activeJobId);
      } catch {
        showError("清空历史记录失败");
      } finally {
        historyClearBtn.disabled = false;
      }
    });
  }

  refreshHistoryJobs("");

  // 1. Local file upload & path scan
  const fileInput = document.getElementById("local-file-input");
  const dropzone = document.getElementById("dropzone");
  const selectedFilesList = document.getElementById("selected-files-list");
  const localUploadForm = document.getElementById("local-upload-form");
  const localPathForm = document.getElementById("local-path-form");

  function refreshFileListLabel() {
    const files = fileInput.files;
    if (!files || files.length === 0) {
      selectedFilesList.textContent = "尚未选择文件";
      return;
    }
    const names = Array.from(files).map((f) => f.name);
    selectedFilesList.textContent =
      "已选择 " + files.length + " 个文件：" + names.join("、");
  }

  if (fileInput && dropzone && localUploadForm) {
    fileInput.addEventListener("change", refreshFileListLabel);
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("dragover");
    });
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        fileInput.files = e.dataTransfer.files;
        refreshFileListLabel();
      }
    });

    localUploadForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      showError("");
      const selectedTypes = getSelectedTypes();
      if (selectedTypes.length === 0) {
        showError("请至少勾选一种敏感信息检测类型");
        return;
      }
      if (!fileInput.files || fileInput.files.length === 0) {
        showError("请先选择或拖入要扫描的本地文件");
        return;
      }
      const formData = new FormData();
      Array.from(fileInput.files).forEach((f) => formData.append("files", f));
      formData.append(
        "max_size_mb",
        document.getElementById("local-max-size").value || "10"
      );
      formData.append("enabled_types", selectedTypes.join(","));

      const resp = await fetch("/tools/leak/api/scan-local", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
        body: formData,
      });
      const data = await resp.json();
      if (!resp.ok) {
        showError(data.error || "文件扫描失败");
        return;
      }
      viewingJobId = data.job_id;
      renderResults(data);
      refreshHistoryJobs(data.job_id);
    });
  }

  if (localPathForm) {
    localPathForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      showError("");
      const selectedTypes = getSelectedTypes();
      if (selectedTypes.length === 0) {
        showError("请至少勾选一种敏感信息检测类型");
        return;
      }
      const targetPath = document.getElementById("local-path-input").value.trim();
      if (!targetPath) {
        showError("请输入本地文件或目录路径");
        return;
      }
      const maxSizeMb = document.getElementById("local-max-size").value || "10";
      const resp = await fetch("/tools/leak/api/scan-local", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          path: targetPath,
          max_size_mb: maxSizeMb,
          enabled_types: selectedTypes,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showError(data.error || "路径扫描失败");
        return;
      }
      viewingJobId = data.job_id;
      renderResults(data);
      refreshHistoryJobs(data.job_id);
    });
  }

  // 2. Authorized domain auto-discovery + pause/resume/cancel + live results
  const urlScanForm = document.getElementById("url-scan-form");
  const urlStartBtn = document.getElementById("url-start-btn");
  const urlPauseBtn = document.getElementById("url-pause-btn");
  const urlStopBtn = document.getElementById("url-stop-btn");
  const progressBox = document.getElementById("url-progress-box");
  const progressStageText = document.getElementById("progress-stage-text");
  const progressPercentText = document.getElementById("progress-percent-text");
  const progressBar = document.getElementById("progress-bar");
  const progressUrlText = document.getElementById("progress-url-text");
  const progressLiveHits = document.getElementById("progress-live-hits");

  const STAGE_LABELS = {
    starting: "正在初始化任务...",
    fetching_page: "正在自动发现并抓取页面...",
    scanning_attachment: "正在内存解析附件...",
    paused: "已暂停（队列已保留，可随时继续）",
    done: "扫描已完成",
    cancelled: "已终止扫描（已保留已扫结果）",
    error: "扫描出错",
  };

  function stopPollingTimer() {
    if (pollTimeoutId !== null) {
      clearTimeout(pollTimeoutId);
      pollTimeoutId = null;
    }
  }

  function setUrlScanningUi(state) {
    activeJobStatus = state;
    if (state === "running") {
      urlStartBtn.disabled = true;
      if (urlPauseBtn) {
        urlPauseBtn.disabled = false;
        urlPauseBtn.textContent = "暂停扫描";
        urlPauseBtn.classList.remove("hidden");
      }
      if (urlStopBtn) {
        urlStopBtn.classList.remove("hidden");
      }
      progressBox.classList.remove("hidden");
      return;
    }
    if (state === "paused") {
      urlStartBtn.disabled = true;
      if (urlPauseBtn) {
        urlPauseBtn.disabled = false;
        urlPauseBtn.textContent = "继续扫描";
        urlPauseBtn.classList.remove("hidden");
      }
      if (urlStopBtn) {
        urlStopBtn.classList.remove("hidden");
      }
      progressBox.classList.remove("hidden");
      return;
    }

    urlStartBtn.disabled = false;
    if (urlPauseBtn) {
      urlPauseBtn.classList.add("hidden");
    }
    if (urlStopBtn) {
      urlStopBtn.classList.add("hidden");
    }
  }

  function updateProgressView(snapshot) {
    const total = Math.max(1, snapshot.total || 0);
    const completed = Math.min(total, snapshot.completed || 0);
    const pct =
      snapshot.status === "done"
        ? 100
        : Math.round((completed / total) * 100);
    progressBar.value = pct;
    progressPercentText.textContent =
      pct + "% (" + (snapshot.completed || 0) + "/" + (snapshot.total || 0) + ")";
    const stageKey = snapshot.status === "paused" ? "paused" : snapshot.stage;
    progressStageText.textContent = STAGE_LABELS[stageKey] || "正在扫描...";
    progressUrlText.textContent = snapshot.current_url || "处理中";

    const liveUnmasked =
      snapshot.result && snapshot.result.summary
        ? snapshot.result.summary.total_unmasked || 0
        : 0;
    progressLiveHits.textContent = "实时未脱敏命中: " + liveUnmasked + " 条";
    progressLiveHits.className =
      liveUnmasked > 0 ? "badge badge-high" : "badge badge-safe";
  }

  function scheduleNextPoll(jobId, delayMs) {
    stopPollingTimer();
    pollTimeoutId = setTimeout(() => {
      if (activeJobId === jobId) {
        pollJob(jobId);
      }
    }, delayMs);
  }

  async function pollJob(jobId) {
    if (activeJobId !== jobId) {
      return;
    }
    let snapshot;
    try {
      const resp = await fetch("/tools/leak/api/jobs/" + encodeURIComponent(jobId));
      snapshot = await resp.json();
      if (!resp.ok) {
        stopPollingTimer();
        activeJobId = null;
        setUrlScanningUi("idle");
        showError(snapshot.error || "查询任务状态失败");
        return;
      }
    } catch (err) {
      scheduleNextPoll(jobId, 1500);
      return;
    }

    updateProgressView(snapshot);
    const shouldRender = !viewingJobId || viewingJobId === jobId;
    if (
      shouldRender &&
      snapshot.result &&
      snapshot.result.summary &&
      snapshot.result.summary.total_sources > 0
    ) {
      renderResults(snapshot);
    }

    if (snapshot.status === "running" || snapshot.status === "paused") {
      setUrlScanningUi(snapshot.status);
      scheduleNextPoll(jobId, snapshot.status === "paused" ? 1500 : 800);
      return;
    }

    stopPollingTimer();
    activeJobId = null;
    setUrlScanningUi("idle");
    if (snapshot.status === "error") {
      showError(snapshot.error || "扫描过程中发生异常");
    } else if (shouldRender) {
      renderResults(snapshot);
    }
    refreshHistoryJobs(viewingJobId || jobId);
  }

  if (urlScanForm) {
    urlScanForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      showError("");
      stopPollingTimer();

      const selectedTypes = getSelectedTypes();
      if (selectedTypes.length === 0) {
        showError("请至少勾选一种敏感信息检测类型");
        return;
      }

      const urlsText = document.getElementById("url-input").value.trim();
      if (!urlsText) {
        showError("请输入至少一个授权主域名（如 example.edu.cn）或起始网址");
        return;
      }

      const payload = {
        urls: urlsText,
        depth: parseNumericInput("url-depth", 4),
        max_pages: parseNumericInput("url-max-pages", 80),
        max_pagination_pages: parseNumericInput("url-max-pagination", 15),
        qps: parseNumericInput("url-qps", 4),
        max_size_mb: parseNumericInput("url-max-size", 10),
        allow_subdomains: document.getElementById("url-allow-subdomains").checked,
        use_sitemap: document.getElementById("url-use-sitemap").checked,
        enabled_types: selectedTypes,
      };

      const resp = await fetch("/tools/leak/api/scan-url", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showError(data.error || "无法启动扫描任务");
        return;
      }

      activeJobId = data.job_id;
      viewingJobId = data.job_id;
      refreshHistoryJobs(activeJobId);
      progressBar.value = 0;
      progressPercentText.textContent = "0%";
      progressStageText.textContent = "正在启动自动发现...";
      progressUrlText.textContent = "准备探测授权目标入口";
      progressLiveHits.textContent = "实时未脱敏命中: 0 条";
      progressLiveHits.className = "badge badge-safe";
      setUrlScanningUi("running");
      pollJob(activeJobId);
    });
  }

  if (urlPauseBtn) {
    urlPauseBtn.addEventListener("click", async () => {
      if (!activeJobId) {
        return;
      }
      const action = activeJobStatus === "paused" ? "resume" : "pause";
      urlPauseBtn.disabled = true;
      const fetchOptions = {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
      };
      if (action === "resume") {
        fetchOptions.headers["Content-Type"] = "application/json";
        fetchOptions.body = JSON.stringify({
          qps: parseNumericInput("url-qps", 4),
        });
      }
      const resp = await fetch(
        "/tools/leak/api/jobs/" + encodeURIComponent(activeJobId) + "/" + action,
        fetchOptions
      );
      const data = await resp.json();
      urlPauseBtn.disabled = false;
      if (!resp.ok) {
        showError(data.error || "切换暂停/继续失败");
        return;
      }
      setUrlScanningUi(data.status || (action === "pause" ? "paused" : "running"));
      pollJob(activeJobId);
    });
  }

  if (urlStopBtn) {
    urlStopBtn.addEventListener("click", async () => {
      if (!activeJobId) {
        return;
      }
      await fetch(
        "/tools/leak/api/jobs/" + encodeURIComponent(activeJobId) + "/cancel",
        {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
        }
      );
      pollJob(activeJobId);
    });
  }
})();
