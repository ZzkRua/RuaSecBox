(function () {
  "use strict";
  const view = document.getElementById("private-view");
  const shield = document.getElementById("privacy-shield");
  const clear = document.getElementById("clear-private");
  const error = document.getElementById("privacy-error");

  function conceal() {
    shield.checked = true;
    view.classList.add("shielded");
  }

  shield.addEventListener("change", () => {
    view.classList.toggle("shielded", shield.checked);
  });
  window.addEventListener("pagehide", conceal);
  window.addEventListener("pageshow", conceal);

  clear.addEventListener("click", async () => {
    if (!window.confirm("清除本会话的模块二任务记录及本页输入？将请求停止相关任务。其他页面和剪贴板中的副本需要单独清理。")) return;

    conceal();
    clear.disabled = true;
    error.textContent = "";
    try {
      const response = await fetch("/tools/sqli/api/clear", {
        method: "POST",
        headers: { "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content },
      });
      if (!response.ok) throw new Error();
      view.querySelectorAll("input, textarea").forEach((field) => { field.value = ""; });
      view.replaceChildren();
      window.location.replace(window.location.pathname);
    } catch {
      error.textContent = "清除失败，请刷新页面后重试。";
      clear.disabled = false;
    }
  });
})();
