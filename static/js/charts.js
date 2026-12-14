/* SecFileGuard — Quixotic Canvas Charts: Hatched Capsule Bars + Floating Callout + Smooth Area Sparkline */
window.SecCharts = (function () {
  function setupCanvas(canvas, fallbackH = 235) {
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const width = Math.max(rect.width || 360, 180);
    const height = Math.max(rect.height || fallbackH, 80);
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    return { ctx, width, height };
  }

  function cssVar(name, fallback) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
  }

  function capsulePath(ctx, x, y, w, h) {
    const r = Math.min(w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.arc(x + w - r, y + r, r, -Math.PI / 2, 0);
    ctx.lineTo(x + w, y + h - r);
    ctx.arc(x + w - r, y + h - r, r, 0, Math.PI / 2);
    ctx.lineTo(x + r, y + h);
    ctx.arc(x + r, y + h - r, r, Math.PI / 2, Math.PI);
    ctx.lineTo(x, y + r);
    ctx.arc(x + r, y + r, r, Math.PI, Math.PI * 1.5);
    ctx.closePath();
  }

  function drawHatchedCapsule(ctx, x, y, w, h, baseColor, stripeColor) {
    if (h <= 0) return;
    const drawH = Math.max(h, w);
    const drawY = y + h - drawH;

    ctx.save();
    capsulePath(ctx, x, drawY, w, drawH);
    ctx.clip();

    ctx.fillStyle = baseColor;
    ctx.fillRect(x, drawY, w, drawH);

    // Subtle 45-degree diagonal hatch stripes matching Quixotic Engagement Rate bars
    ctx.strokeStyle = stripeColor;
    ctx.lineWidth = 2;
    const step = 8;
    for (let sx = x - drawH; sx < x + w + drawH; sx += step) {
      ctx.beginPath();
      ctx.moveTo(sx, drawY + drawH);
      ctx.lineTo(sx + drawH, drawY);
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawEngagementBars(canvasId, items, tooltipId) {
    const canvas = document.getElementById(canvasId);
    const setup = setupCanvas(canvas, 245);
    if (!setup) return;
    const { ctx, width, height } = setup;

    const textMuted = cssVar("--text-muted", "#9ca3af");
    const gridCol = cssVar("--border-color", "rgba(15,23,42,0.06)");
    const accent = cssVar("--accent", "#0b6e4f");
    const sageBase = "#8abaa3";
    const padL = 34, padR = 14, padT = 36, padB = 28;
    const chartW = width - padL - padR;
    const chartH = height - padT - padB;

    const data = items && items.length ? items : [{ label: "00:00", total: 0, high: 0 }];
    const maxVal = Math.max(5, ...data.map((d) => d.total || 0));

    // Find peak index to highlight like APR bar in reference
    let peakIdx = 0;
    data.forEach((d, idx) => {
      if ((d.total || 0) >= (data[peakIdx].total || 0)) peakIdx = idx;
    });

    function render(hoverIdx) {
      ctx.clearRect(0, 0, width, height);
      ctx.strokeStyle = gridCol;
      ctx.lineWidth = 1;
      ctx.fillStyle = textMuted;
      ctx.font = "11px Inter, sans-serif";
      ctx.textAlign = "left";

      for (let i = 0; i <= 4; i++) {
        const y = padT + (chartH * i) / 4;
        const val = Math.round(maxVal * (1 - i / 4));
        ctx.beginPath();
        ctx.setLineDash([4, 4]);
        ctx.moveTo(padL, y);
        ctx.lineTo(width - padR, y);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillText(String(val), 4, y + 4);
      }

      const slotW = chartW / data.length;
      const barW = Math.max(18, Math.min(36, slotW * 0.58));
      const activeIdx = hoverIdx >= 0 ? hoverIdx : peakIdx;

      data.forEach((d, idx) => {
        const cx = padL + idx * slotW + slotW / 2;
        const val = d.total || 0;
        const barH = val > 0 ? Math.max(barW, (val / maxVal) * chartH) : barW * 0.55;
        const barY = padT + chartH - barH;
        const isActive = idx === activeIdx;

        if (isActive) {
          drawHatchedCapsule(ctx, cx - barW / 2, barY, barW, barH, accent, "rgba(255,255,255,0.14)");

          // White ring dot at top of highlighted bar
          ctx.beginPath();
          ctx.arc(cx, barY, 5.5, 0, Math.PI * 2);
          ctx.fillStyle = accent;
          ctx.fill();
          ctx.lineWidth = 2.5;
          ctx.strokeStyle = "#ffffff";
          ctx.stroke();

          // Floating emerald callout pill above highlighted bar
          const pillText = d.high > 0 ? `${val} (${d.high}!)` : `${val} үйлдэл`;
          ctx.font = "700 11px Inter, sans-serif";
          const tw = ctx.measureText(pillText).width + 16;
          const ph = 22;
          const px = Math.min(width - tw - 4, Math.max(padL, cx - tw / 2));
          const py = Math.max(4, barY - ph - 10);

          ctx.fillStyle = accent;
          capsulePath(ctx, px, py, tw, ph);
          ctx.fill();

          ctx.fillStyle = "#ffffff";
          ctx.textAlign = "center";
          ctx.fillText(pillText, px + tw / 2, py + 15);
        } else {
          drawHatchedCapsule(ctx, cx - barW / 2, barY, barW, barH, sageBase, "rgba(255,255,255,0.2)");
        }

        ctx.fillStyle = isActive ? cssVar("--text-main", "#111827") : textMuted;
        ctx.font = isActive ? "700 11px Inter, sans-serif" : "600 11px Inter, sans-serif";
        ctx.textAlign = "center";
        ctx.fillText(d.label, cx, height - 8);
      });
    }

    render(-1);

    const tip = tooltipId ? document.getElementById(tooltipId) : null;
    canvas.onmousemove = (ev) => {
      const rect = canvas.getBoundingClientRect();
      const x = ev.clientX - rect.left;
      const idx = Math.floor(((x - padL) / chartW) * data.length);
      if (idx >= 0 && idx < data.length) {
        render(idx);
        if (tip) tip.style.display = "none";
      }
    };
    canvas.onmouseleave = () => render(-1);
  }

  function drawAreaSparkline(canvasId, series) {
    const canvas = document.getElementById(canvasId);
    const setup = setupCanvas(canvas, 96);
    if (!setup) return;
    const { ctx, width, height } = setup;
    ctx.clearRect(0, 0, width, height);

    const accent = cssVar("--accent", "#0b6e4f");
    const vals = series && series.length >= 2 ? series : [1, 2, 1, 3, 2, 4, 2, 3];
    const maxV = Math.max(1, ...vals);
    const padX = 4, padT = 10, padB = 8;
    const w = width - padX * 2;
    const h = height - padT - padB;

    const pts = vals.map((v, i) => ({
      x: padX + (i / (vals.length - 1)) * w,
      y: padT + h - (v / maxV) * h,
    }));

    // Smooth bezier area
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 0; i < pts.length - 1; i++) {
      const xc = (pts[i].x + pts[i + 1].x) / 2;
      const yc = (pts[i].y + pts[i + 1].y) / 2;
      ctx.quadraticCurveTo(pts[i].x, pts[i].y, xc, yc);
    }
    const last = pts[pts.length - 1];
    ctx.lineTo(last.x, last.y);

    // Stroke curve
    ctx.strokeStyle = accent;
    ctx.lineWidth = 2.2;
    ctx.stroke();

    // Fill soft gradient under curve
    ctx.lineTo(last.x, height);
    ctx.lineTo(pts[0].x, height);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, padT, 0, height);
    grad.addColorStop(0, "rgba(11, 110, 79, 0.24)");
    grad.addColorStop(1, "rgba(11, 110, 79, 0.0)");
    ctx.fillStyle = grad;
    ctx.fill();
  }

  return { drawEngagementBars, drawAreaSparkline };
})();
