/* ==========================================================================
   FIELD DRUG READER — Client Utilities, Charts & Calm Motion
   ========================================================================== */

window.FDR = (function () {
  "use strict";

  const REDUCED_MOTION =
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const CARD_PATCHES = [
    { key: "white", label: "White", hex: "#f5f5f5" },
    { key: "grey",  label: "Grey",  hex: "#8c8c8c" },
    { key: "black", label: "Black", hex: "#1f1f1f" },
    { key: "red",   label: "Red",   hex: "#c83232" },
    { key: "green", label: "Green", hex: "#289650" },
    { key: "blue",  label: "Blue",  hex: "#2850be" },
  ];

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  let toastTimer = null;
  function toast(message) {
    let el = document.getElementById("fdrToast");
    if (!el) {
      el = document.createElement("div");
      el.id = "fdrToast";
      el.className = "toast";
      el.setAttribute("role", "status");
      el.setAttribute("aria-live", "polite");
      document.body.appendChild(el);
    }
    el.textContent = message;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2400);
  }

  function copyText(text, label) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => toast((label || "Value") + " copied"),
        () => fallbackCopy(text, label)
      );
    } else {
      fallbackCopy(text, label);
    }
  }

  function fallbackCopy(text, label) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      toast((label || "Value") + " copied");
    } catch (_) {
      toast("Unable to copy");
    }
    document.body.removeChild(ta);
  }

  function icons() {
    if (window.lucide && typeof window.lucide.createIcons === "function") {
      window.lucide.createIcons();
    }
  }

  function countUp(el, target, duration) {
    if (!el) return;
    const end = Number(target) || 0;
    if (REDUCED_MOTION) {
      el.textContent = String(end);
      return;
    }
    const startTime = performance.now();
    const dur = duration || 520;
    function tick(now) {
      const p = Math.min(1, (now - startTime) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = String(Math.round(end * eased));
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  function formatDate(ts) {
    if (!ts) return "—";
    const d = new Date(String(ts).replace(" ", "T"));
    if (isNaN(d.getTime())) return String(ts);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function resultBadge(result) {
    const r = String(result || "inconclusive").toLowerCase();
    const cls =
      r === "negative" ? "badge-negative" :
      r === "positive" ? "badge-positive" :
      "badge-inconclusive";
    const label = r.charAt(0).toUpperCase() + r.slice(1);
    return `<span class="badge ${cls}">${esc(label)}</span>`;
  }

  function renderQualityChecks(checks) {
    if (!Array.isArray(checks) || !checks.length) {
      return '<p class="panel-sub">No quality diagnostics recorded.</p>';
    }
    return `<div class="qc-grid">${checks.map((c) => {
      const ok = Boolean(c.passed);
      return `
        <div class="qc-card ${ok ? "pass" : "fail"}">
          <div class="qc-top">
            <span>${esc(c.label)}</span>
            <span class="qc-badge">${ok ? "Pass" : "Fail"}</span>
          </div>
          <div class="qc-val">${esc(c.value != null ? c.value : "—")}</div>
          <div class="qc-thresh">Target: ${esc(c.threshold || "—")}</div>
        </div>
      `;
    }).join("")}</div>`;
  }

  function renderConfidenceGauge(container, confidence, result) {
    if (!container) return;
    const pct = Math.max(0, Math.min(100, Math.round((Number(confidence) || 0) * 100)));
    const r = 33;
    const circ = 2 * Math.PI * r;
    const targetOffset = circ * (1 - pct / 100);
    const key = String(result || "inconclusive").toLowerCase();
    const color =
      key === "negative" ? "#15803d" :
      key === "positive" ? "#b91c1c" :
      "#b45309";

    container.innerHTML = `
      <div class="gauge-wrap" role="img" aria-label="Confidence ${pct} percent">
        <svg class="gauge-svg" viewBox="0 0 78 78">
          <circle class="gauge-track" cx="39" cy="39" r="${r}"></circle>
          <circle class="gauge-fill" cx="39" cy="39" r="${r}"
            stroke="${color}"
            stroke-dasharray="${circ.toFixed(2)}"
            stroke-dashoffset="${REDUCED_MOTION ? targetOffset.toFixed(2) : circ.toFixed(2)}"></circle>
        </svg>
        <div class="gauge-center">
          <span class="gauge-pct">${pct}%</span>
          <span class="gauge-sub">Conf.</span>
        </div>
      </div>
    `;

    if (!REDUCED_MOTION) {
      requestAnimationFrame(() => {
        const fill = container.querySelector(".gauge-fill");
        if (fill) fill.style.strokeDashoffset = targetOffset.toFixed(2);
      });
    }
  }

  function renderOutcomeDonut(svgEl, legendEl, totalEl, summary) {
    if (!svgEl || !legendEl) return;
    const pos = Number(summary.positive) || 0;
    const neg = Number(summary.negative) || 0;
    const inc = Number(summary.inconclusive) || 0;
    const total = Math.max(0, pos + neg + inc);

    if (totalEl) countUp(totalEl, total, 550);

    const r = 56;
    const circ = 2 * Math.PI * r;

    const segments = [
      { key: "Negative", count: neg, color: "#15803d" },
      { key: "Positive", count: pos, color: "#b91c1c" },
      { key: "Inconclusive", count: inc, color: "#b45309" },
    ];

    if (total === 0) {
      svgEl.innerHTML = `<circle cx="74" cy="74" r="${r}" fill="none" stroke="#e5e5e7" stroke-width="16"></circle>`;
    } else {
      let cumulative = 0;
      svgEl.innerHTML = segments
        .filter((s) => s.count > 0)
        .map((s) => {
          const frac = s.count / total;
          const dash = Math.max(2, frac * circ);
          const offset = -cumulative * circ;
          cumulative += frac;
          return `<circle class="donut-seg" cx="74" cy="74" r="${r}"
            stroke="${s.color}"
            stroke-dasharray="${dash.toFixed(2)} ${circ.toFixed(2)}"
            stroke-dashoffset="${REDUCED_MOTION ? offset.toFixed(2) : circ.toFixed(2)}"
            data-target-offset="${offset.toFixed(2)}"></circle>`;
        })
        .join("");

      if (!REDUCED_MOTION) {
        requestAnimationFrame(() => {
          svgEl.querySelectorAll(".donut-seg").forEach((seg) => {
            seg.style.strokeDashoffset = seg.getAttribute("data-target-offset");
          });
        });
      }
    }

    legendEl.innerHTML = segments
      .map((s) => {
        const pct = total ? Math.round((s.count / total) * 100) : 0;
        return `
          <div class="legend-row">
            <span class="legend-left">
              <span class="legend-dot" style="background:${s.color}"></span>
              ${esc(s.key)}
            </span>
            <span class="legend-val">${s.count} · ${pct}%</span>
          </div>
        `;
      })
      .join("");
  }

  function renderVolumeChart(container, daily) {
    if (!container) return;
    const rows = Array.isArray(daily) ? daily.slice(-14) : [];
    if (!rows.length) {
      container.innerHTML = `<div class="empty-box" style="padding:28px 10px;"><p>No dated screening volume yet.</p></div>`;
      return;
    }
    const maxCount = Math.max(1, ...rows.map((d) => Number(d.count) || 0));
    const barsHtml = rows
      .map((d, i) => {
        const count = Number(d.count) || 0;
        const hPct = Math.max(8, Math.round((count / maxCount) * 86));
        const delay = (i * 0.035).toFixed(3);
        return `
          <div class="vol-col" title="${esc(d.date)}: ${count} scan(s)">
            <span class="vol-count">${count}</span>
            <div class="vol-bar" style="height:${hPct}%;animation-delay:${delay}s;"></div>
          </div>
        `;
      })
      .join("");

    const labelsHtml = rows
      .map((d) => {
        const short = String(d.date || "").slice(5);
        return `<span class="vol-date">${esc(short || d.date)}</span>`;
      })
      .join("");

    container.innerHTML = `
      <div class="volume-chart">${barsHtml}</div>
      <div class="vol-labels">${labelsHtml}</div>
    `;
  }

  function initNav() {
    const btn = document.getElementById("mobileMenuBtn");
    const links = document.getElementById("navLinks");
    if (!btn || !links) return;
    btn.addEventListener("click", () => {
      const open = links.classList.toggle("open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    document.addEventListener("click", (e) => {
      if (links.classList.contains("open") && !links.contains(e.target) && !btn.contains(e.target)) {
        links.classList.remove("open");
        btn.setAttribute("aria-expanded", "false");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    icons();
    initNav();
  });

  return {
    CARD_PATCHES,
    REDUCED_MOTION,
    esc,
    toast,
    copyText,
    icons,
    countUp,
    formatDate,
    resultBadge,
    renderQualityChecks,
    renderConfidenceGauge,
    renderOutcomeDonut,
    renderVolumeChart,
  };
})();
