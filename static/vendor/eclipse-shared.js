/**
 * EclipseDrive Shared Frontend Utilities
 * Provides iconSvg, safeCreateIcons, showToast, dismissToast, and alert override.
 */
(function () {
  function _escapeHtmlLocal(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function iconSvg(name, cls) {
    const finalCls = cls || "w-[15px] h-[15px] shrink-0 inline-flex items-center";
    if (typeof window.lucideSvg === "function") {
      return window.lucideSvg(name, finalCls);
    }
    return `<i data-lucide="${_escapeHtmlLocal(name)}" class="${_escapeHtmlLocal(finalCls)}"></i>`;
  }

  function safeCreateIcons(root) {
    try {
      if (!window.lucide || typeof window.lucide.createIcons !== "function") return;
      if (root && typeof root.querySelector === "function") {
        if (!root.querySelector("i[data-lucide]")) return;
        window.lucide.createIcons(root);
        return;
      }
      if (!document.querySelector("i[data-lucide]")) return;
      window.lucide.createIcons();
    } catch (e) {}
  }

  function dismissToast(el) {
    if (!el || el._dismissed) return;
    el._dismissed = true;
    if (el._toastTimer) clearTimeout(el._toastTimer);
    el.classList.remove("studio-toast-in");
    el.classList.add("studio-toast-out");
    setTimeout(() => {
      if (el && el.parentNode) el.remove();
    }, 190);
  }

  function showToast(message, type = "info", duration = 3500) {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const el = document.createElement("div");

    let iconColor = "bg-[#c25e1a]/20 text-[#d4a359] border border-[#d4a359]/35";
    let toastSvg = '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>';
    let borderTone = "border-[#d4a359]/35";

    if (type === "success") {
      iconColor = "bg-emerald-500/20 text-emerald-400 border border-emerald-500/40";
      borderTone = "border-emerald-500/40";
      toastSvg = '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"></path></svg>';
    } else if (type === "error") {
      iconColor = "bg-rose-500/20 text-rose-400 border border-rose-500/40";
      borderTone = "border-rose-500/40";
      toastSvg = '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>';
    } else if (type === "warning" || type === "warn") {
      iconColor = "bg-amber-500/20 text-amber-400 border border-amber-500/40";
      borderTone = "border-[#d4a359]/50";
      toastSvg = '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>';
    }

    el.className = `pointer-events-auto bg-[#111114]/95 border ${borderTone} rounded-2xl p-3 shadow-2xl flex items-center gap-3 text-xs text-[#f5ede0] select-none studio-toast-in`;
    const escFn = typeof window.escapeHtml === "function" ? window.escapeHtml : _escapeHtmlLocal;
    el.innerHTML = `
      <div class="shrink-0 w-7 h-7 rounded-xl flex items-center justify-center ${iconColor}">
        ${toastSvg}
      </div>
      <div class="flex-1 min-w-0 font-medium leading-relaxed">${escFn(String(message || ""))}</div>
      <button type="button" class="shrink-0 p-1 text-[#9e988f] hover:text-white rounded-lg transition inline-flex items-center justify-center" onclick="dismissToast(this.parentElement)">${iconSvg("x", "w-3 h-3")}</button>
    `;
    container.appendChild(el);

    const ms = (typeof duration === "number" && duration > 0) ? duration : 3500;
    el._toastTimer = setTimeout(() => dismissToast(el), ms);
  }

  window.iconSvg = iconSvg;
  window.safeCreateIcons = safeCreateIcons;
  window.showToast = showToast;
  window.dismissToast = dismissToast;

  window.alert = function (msg) {
    const text = String(msg || "");
    if (text.includes("Chúc mừng") || text.includes("thành công") || text.includes("Success")) {
      showToast(text, "success");
    } else if (text.includes("lỗi") || text.includes("Lỗi") || text.includes("Error") || text.includes("Không thể")) {
      showToast(text, "error");
    } else if (text.includes("Chế độ") || text.includes("Safe Mode") || text.includes("Cảnh báo") || text.includes("Warning")) {
      showToast(text, "warning");
    } else {
      showToast(text, "info");
    }
  };
})();
