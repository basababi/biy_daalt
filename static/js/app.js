/* SecFileGuard shared UI client: Quixotic Light default, CSRF API, SSE live notifications, Command Palette */
window.SecApp = (function () {
  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function api(url, options = {}) {
    const opts = { ...options };
    opts.headers = { ...(opts.headers || {}) };
    const method = (opts.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      opts.headers["X-CSRF-Token"] = getCsrfToken();
      if (!(opts.body instanceof FormData) && !opts.headers["Content-Type"]) {
        opts.headers["Content-Type"] = "application/json";
      }
    }
    const resp = await fetch(url, opts);
    const contentType = resp.headers.get("content-type") || "";
    const payload = contentType.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const msg = (payload && payload.error) || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return payload;
  }

  function toast(message, type = "info") {
    let stack = document.getElementById("toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "toast-stack";
      stack.className = "toast-stack";
      document.body.appendChild(stack);
    }
    const iconSvg =
      type === "danger"
        ? '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="#e11d48" stroke-width="2"><path d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/></svg>'
        : type === "success"
        ? '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="#0b6e4f" stroke-width="2"><path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>'
        : '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="#0b6e4f" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>';

    const el = document.createElement("div");
    el.className = `toast ${type === "danger" ? "toast-danger" : type === "success" ? "toast-success" : ""}`;
    el.innerHTML = `<div style="margin-top:1px;">${iconSvg}</div><div style="flex:1;">${escapeHtml(message)}</div>`;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(8px)";
      el.style.transition = "all 0.2s";
      setTimeout(() => el.remove(), 220);
    }, 4200);
  }

  function badge(val) {
    const text = String(val || "-");
    const cls = "badge badge-" + text.toLowerCase();
    return `<span class="${cls}">${escapeHtml(text)}</span>`;
  }

  function formatTime(iso) {
    if (!iso) return "-";
    return iso.replace("T", " ").slice(0, 19);
  }

  async function copyText(text, label = "Хуулагдлаа") {
    try {
      await navigator.clipboard.writeText(text);
      toast(`${label}: ${text.slice(0, 18)}…`, "success");
    } catch {
      toast("Clipboard хуулалт дэмжигдсэнгүй.", "danger");
    }
  }

  function initThemeToggle() {
    const saved = localStorage.getItem("secmon_quixotic_theme") || "light";
    if (saved === "dark") document.documentElement.setAttribute("data-theme", "dark");
    const btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
        const next = current === "dark" ? "light" : "dark";
        if (next === "dark") document.documentElement.setAttribute("data-theme", "dark");
        else document.documentElement.removeAttribute("data-theme");
        localStorage.setItem("secmon_quixotic_theme", next);
        window.dispatchEvent(new CustomEvent("secmon:theme"));
      });
    }
  }

  function initCommandPalette() {
    const modal = document.getElementById("cmd-palette");
    const trigger = document.getElementById("cmd-trigger");
    const input = document.getElementById("cmd-input");
    const list = document.getElementById("cmd-list");
    if (!modal || !input || !list) return;

    const actions = [
      { label: "Хяналтын самбар (Dashboard)", hint: "/", run: () => (location.href = "/") },
      { label: "Файл менежмент ба Бүрэн бүтэн байдал", hint: "/files", run: () => (location.href = "/files") },
      { label: "Аюулгүй байдлын сэрэмжлүүлэг", hint: "/alerts", run: () => (location.href = "/alerts") },
      { label: "Файлын лог ба Хэш аудит", hint: "/logs", run: () => (location.href = "/logs") },
      { label: "Тайлан боловсруулах (Reports)", hint: "/reports", run: () => (location.href = "/reports") },
      { label: "Цайвар / Бараан төлөв солих", hint: "Theme", run: () => document.getElementById("theme-toggle")?.click() },
    ];
    if (document.querySelector('a[href="/rules"]')) {
      actions.push({ label: "Эрсдэлийн дүрэм ба бодлого", hint: "/rules", run: () => (location.href = "/rules") });
    }
    if (document.querySelector('a[href="/users"]')) {
      actions.push({ label: "Хэрэглэгч ба RBAC удирдлага", hint: "/users", run: () => (location.href = "/users") });
    }

    function renderList(q) {
      const filtered = actions.filter((a) => a.label.toLowerCase().includes(q.toLowerCase()));
      list.innerHTML =
        filtered
          .map(
            (a, i) => `<div class="cmd-item" data-idx="${i}">
              <span>${escapeHtml(a.label)}</span>
              <span class="kbd">${escapeHtml(a.hint)}</span>
            </div>`
          )
          .join("") || `<div style="padding:12px; color:var(--text-muted);">Илэрц олдсонгүй.</div>`;
      list.querySelectorAll(".cmd-item").forEach((el) => {
        el.addEventListener("click", () => {
          modal.classList.remove("open");
          filtered[Number(el.getAttribute("data-idx"))].run();
        });
      });
    }

    const open = () => {
      modal.classList.add("open");
      input.value = "";
      renderList("");
      setTimeout(() => input.focus(), 40);
    };

    if (trigger) trigger.addEventListener("click", open);
    modal.addEventListener("click", (e) => {
      if (e.target === modal) modal.classList.remove("open");
    });
    input.addEventListener("input", () => renderList(input.value));
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        open();
      } else if (e.key === "Escape") {
        modal.classList.remove("open");
      }
    });
  }

  function initSse() {
    const dot = document.getElementById("sse-dot");
    const bell = document.getElementById("sse-bell");
    if (!dot) return;

    const rtMeta = document.querySelector('meta[name="secmon-realtime"]');
    const mode = rtMeta ? rtMeta.getAttribute("content") : "sse";
    if (mode === "polling" || typeof EventSource === "undefined") {
      dot.classList.add("connected");
      if (bell) bell.title = "Live Polling идэвхтэй (Serverless)";
      setInterval(() => {
        if (!document.hidden) {
          window.dispatchEvent(new CustomEvent("secmon:security_alert", { detail: {} }));
        }
      }, 20000);
      return;
    }

    const es = new EventSource("/api/stream");
    const closeSse = () => {
      try { es.close(); } catch (_) {}
    };
    window.addEventListener("pagehide", closeSse);
    window.addEventListener("beforeunload", closeSse);

    es.addEventListener("connected", () => {
      dot.classList.add("connected");
      if (bell) bell.title = "Live SSE хяналт идэвхтэй (HTTPS)";
    });
    es.addEventListener("file_event", (ev) => {
      const data = JSON.parse(ev.data);
      window.dispatchEvent(new CustomEvent("secmon:file_event", { detail: data }));
    });
    es.addEventListener("security_alert", (ev) => {
      const data = JSON.parse(ev.data);
      toast(`[${data.severity}] ${data.title}`, data.severity === "CRITICAL" || data.severity === "HIGH" ? "danger" : "info");
      window.dispatchEvent(new CustomEvent("secmon:security_alert", { detail: data }));
    });
    es.addEventListener("agent_heartbeat", (ev) => {
      const data = JSON.parse(ev.data);
      window.dispatchEvent(new CustomEvent("secmon:agent_heartbeat", { detail: data }));
    });
    es.onerror = () => {
      dot.classList.remove("connected");
      if (bell) bell.title = "Дахин холбогдож байна...";
    };
  }

  document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    initCommandPalette();
    setTimeout(initSse, 80);
  });

  return { api, toast, badge, escapeHtml, formatTime, copyText };
})();
