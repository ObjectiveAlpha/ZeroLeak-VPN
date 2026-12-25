/* Live traffic: large figures and a flowing chart of download and upload.
   The chart glides between two measurements, one per second. */
"use strict";

(() => {
  const { h, raw, calm, state } = ZL;
  const KEEP = 900; // seconds
  const RANGES = [[60, "1 min"], [300, "5 min"], [900, "15 min"]];
  const SERIES = [["up", "--series-up", 0.16], ["down", "--series-down", 0.3]];
  const FLOOR = 32 * 1024; // smallest scale, so background noise does not look like a storm
  const view = { range: 60 };

  let lastArrival = 0;

  ZL.addTrafficSample = (sample) => {
    state.traffic.push({ ...sample, time: Date.now() });
    if (state.traffic.length > KEEP + 2) state.traffic.shift();
    lastArrival = performance.now();
  };

  /** 1, 2 or 5 times a power of ten, in the unit that fits. Returns [step, number of steps]. */
  function scaleOf(peak) {
    const unit = 1024 ** Math.max(0, Math.floor(Math.log(Math.max(peak, 1)) / Math.log(1024)));
    const wanted = peak / unit / 3;
    const power = 10 ** Math.floor(Math.log10(wanted));
    const step = [1, 2, 5, 10].find((factor) => factor * power >= wanted) * power * unit;
    return [step, Math.max(1, Math.ceil(peak / step))];
  }

  /** Average of several seconds per point for the longer ranges. Bins are fixed in time, so old points stay still. */
  function pointsFor(range) {
    const bin = range > 300 ? 3 : 1, samples = state.traffic;
    if (bin === 1) return samples.slice(-(range + 2));
    const groups = new Map();
    for (const sample of samples) {
      const key = Math.floor(sample.time / (bin * 1000));
      const group = groups.get(key) || { down: 0, up: 0, count: 0, time: sample.time };
      group.down += sample.down;
      group.up += sample.up;
      group.count += 1;
      groups.set(key, group);
    }
    return [...groups.values()].slice(-(range / bin + 2)).map((g) => ({ down: g.down / g.count, up: g.up / g.count, time: g.time }));
  }

  /** Tangents of a curve that never swings above or below the measured values. */
  function tangents(values) {
    return values.map((value, i) => {
      if (i === 0 || i === values.length - 1) return 0;
      const before = value - values[i - 1], after = values[i + 1] - value;
      return before * after <= 0 ? 0 : (2 * before * after) / (before + after);
    });
  }

  function trafficChart() {
    const canvas = h("canvas", { "aria-label": "Download and upload speed", role: "img" });
    const tip = h("div.tip", { hidden: true });
    const element = h("div.chart", { dir: "ltr" }, canvas, tip);
    let hover = null, scale = FLOOR, look = null;

    /** Colors and gradients stay the same until the size or the theme changes. */
    function prepare(ctx, left, top, bottom) {
      const css = getComputedStyle(document.documentElement), color = (name) => css.getPropertyValue(name).trim();
      const colors = Object.fromEntries(["--font-body", "--line", "--line-strong", "--muted", "--panel", ...SERIES.map(([, name]) => name)].map((name) => [name, color(name)]));
      const fills = SERIES.map(([, name, strength]) => {
        const fill = ctx.createLinearGradient(0, top, 0, bottom);
        fill.addColorStop(0, colors[name] + Math.round(strength * 255).toString(16).padStart(2, "0"));
        fill.addColorStop(1, `${colors[name]}00`);
        return fill;
      });
      const fade = ctx.createLinearGradient(left, 0, left + 70, 0);
      fade.addColorStop(0, "rgb(0 0 0 / 0.85)");
      fade.addColorStop(1, "rgb(0 0 0 / 0)");
      return { colors, fills, fade };
    }

    function draw() {
      const width = element.clientWidth, height = element.clientHeight, ratio = devicePixelRatio || 1;
      if (!width) return false;
      if (canvas.width !== Math.round(width * ratio) || canvas.height !== Math.round(height * ratio)) {
        canvas.width = Math.round(width * ratio);
        canvas.height = Math.round(height * ratio);
        look = null;
      }
      const ctx = canvas.getContext("2d");
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const points = pointsFor(view.range), slots = view.range > 300 ? view.range / 3 : view.range;
      const left = 6, right = width - 12, top = 14, bottom = height - 24;
      look ||= prepare(ctx, left, top, bottom);
      const color = (name) => look.colors[name];
      const step = (right - left) / slots;
      const smooth = view.range === 60 && !calm.matches;
      const progress = smooth && points.length > 1 ? Math.min(1, (performance.now() - lastArrival) / 1000) : 1;

      const [tick, count] = scaleOf(Math.max(FLOOR, ...points.map((p) => Math.max(p.down, p.up))));
      const target = tick * count * 1.06;
      scale = calm.matches || Math.abs(target - scale) < target * 0.004 ? target : scale + (target - scale) * 0.14;
      const x = (index) => right - (points.length - 2 - index + progress) * step;
      const y = (value) => bottom - (value / scale) * (bottom - top);

      // grid
      ctx.font = `11.5px ${color("--font-body")}`;
      ctx.lineWidth = 1;
      ctx.strokeStyle = color("--line");
      ctx.beginPath();
      for (let i = 0; i <= count; i += 1) {
        const line = Math.round(y(i * tick)) + 0.5;
        ctx.moveTo(left, line);
        ctx.lineTo(right, line);
      }
      ctx.stroke();

      // curves, faded out at the old end
      ctx.save();
      ctx.beginPath();
      ctx.rect(left, 0, right - left, height);
      ctx.clip();
      const ends = [];
      if (points.length > 1) {
        for (const [index, [key, name]] of SERIES.entries()) {
          const values = points.map((p) => p[key]), slopes = tangents(values), stroke = color(name);
          const trace = () => {
            ctx.moveTo(x(0), y(values[0]));
            for (let i = 1; i < values.length; i += 1) {
              const from = x(i - 1), to = x(i), third = (to - from) / 3;
              ctx.bezierCurveTo(from + third, y(values[i - 1] + slopes[i - 1] / 3), to - third, y(values[i] - slopes[i] / 3), to, y(values[i]));
            }
          };
          ctx.beginPath();
          trace();
          ctx.lineTo(x(values.length - 1), bottom);
          ctx.lineTo(x(0), bottom);
          ctx.closePath();
          ctx.fillStyle = look.fills[index];
          ctx.fill();

          ctx.beginPath();
          trace();
          ctx.strokeStyle = stroke;
          ctx.lineWidth = 2;
          ctx.lineJoin = ctx.lineCap = "round";
          ctx.stroke();

          // value exactly at the right edge, on the same curve (cubic Hermite)
          const last = values.length - 1, t = progress;
          const value = (2 * t ** 3 - 3 * t ** 2 + 1) * values[last - 1] + (t ** 3 - 2 * t ** 2 + t) * slopes[last - 1] + (3 * t ** 2 - 2 * t ** 3) * values[last] + (t ** 3 - t ** 2) * slopes[last];
          ends.push([stroke, y(value)]);
        }
      }
      ctx.globalCompositeOperation = "destination-out";
      ctx.fillStyle = look.fade;
      ctx.fillRect(left, 0, 70, bottom);
      ctx.restore();

      // labels on top of the curves
      ctx.direction = document.documentElement.dir;
      ctx.fillStyle = color("--muted");
      ctx.textAlign = "left";
      for (let i = 1; i <= count; i += 1) ctx.fillText(ZL.speed(i * tick), left + 2, y(i * tick) - 5);
      for (const part of [0, 0.5, 1]) {
        ctx.textAlign = part === 0 ? "left" : part === 1 ? "right" : "center";
        const ago = Math.round(view.range * (1 - part));
        ctx.fillText(ZL.translate(ago ? (ago >= 120 ? `${Math.round((ago / 60) * 10) / 10} min ago` : `${ago} s ago`) : "now"), left + (right - left) * part, height - 5);
      }

      for (const [stroke, end] of ends) {
        ctx.beginPath();
        ctx.arc(right, end, 8, 0, Math.PI * 2);
        ctx.globalAlpha = 0.2;
        ctx.fillStyle = stroke;
        ctx.fill();
        ctx.globalAlpha = 1;
        ctx.beginPath();
        ctx.arc(right, end, 4, 0, Math.PI * 2);
        ctx.fill();
        ctx.lineWidth = 2;
        ctx.strokeStyle = color("--panel");
        ctx.stroke();
      }

      tip.hidden = hover === null || points.length < 2;
      if (!tip.hidden) {
        const nearest = Math.round(points.length - 2 + progress - (right - hover) / step);
        const sample = points[Math.max(0, Math.min(points.length - 1, nearest))], at = Math.min(right, Math.max(left, x(points.indexOf(sample))));
        ctx.strokeStyle = color("--line-strong");
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(at, top);
        ctx.lineTo(at, bottom);
        ctx.stroke();
        for (const [key, name] of SERIES) {
          ctx.beginPath();
          ctx.arc(at, y(sample[key]), 4, 0, Math.PI * 2);
          ctx.fillStyle = color(name);
          ctx.fill();
        }
        const ago = Math.max(0, Math.round((Date.now() - sample.time) / 1000));
        tip.replaceChildren(
          h("div", h("i.key.down"), h("b", raw(ZL.speed(sample.down))), h("span.muted", "download")),
          h("div", h("i.key.up"), h("b", raw(ZL.speed(sample.up))), h("span.muted", "upload")),
          h("div.muted", ago > 1 ? `${ago} s ago` : "now"));
        tip.style.left = `${at > width / 2 ? at - tip.offsetWidth - 12 : at + 12}px`;
      }
      return (smooth && progress < 1 && points.length > 1) || scale !== target;
    }

    const movement = ZL.mover(element, draw), restyle = () => { look = null; movement.wake(); };
    element.addEventListener("pointermove", (event) => { hover = event.clientX - element.getBoundingClientRect().left; movement.wake(); });
    element.addEventListener("pointerleave", () => { hover = null; movement.wake(); });
    const observer = new ResizeObserver(movement.wake);
    observer.observe(element);
    document.fonts.ready.then(restyle);
    return { element, draw: movement.wake, restyle, stop: () => { observer.disconnect(); movement.stop(); } };
  }

  /** The whole panel. Returns {element, render, draw, restyle, stop}. */
  ZL.trafficPanel = () => {
    const down = h("b"), up = h("b"), session = h("b"), time = h("b"), peak = h("b");
    const chart = trafficChart(), tabs = h("div.tabs");
    const showRange = (range) => {
      view.range = range;
      for (const button of tabs.children) button.setAttribute("aria-pressed", String(Number(button.value) === range));
      chart.draw();
    };
    tabs.append(...RANGES.map(([range, label]) => h("button", { type: "button", value: String(range), onclick: () => showRange(range) }, label)));

    /** A number and a smaller unit. The columns have fixed widths, so nothing moves when they change. */
    const show = (element, [number, unit]) => element.replaceChildren(h("bdi.ltr", raw(number), unit && h("small", unit)));
    const figure = (value, label, className = "") => h("div.figure", { class: className }, value, h("span", label));
    const element = h("section.panel.traffic-panel",
      ZL.panelHead("traffic", "Live traffic", "", tabs),
      h("div.traffic-top.num",
        figure(down, [h("i.key.dot.down"), "Download"], "big"), figure(up, [h("i.key.dot.up"), "Upload"], "big"), h("i.divider"),
        figure(peak, "Fastest download"), figure(session, "This session"), figure(time, "Connected for")),
      chart.element);
    showRange(view.range);

    function render() {
      const latest = state.traffic.at(-1) || { down: 0, up: 0 }, telemetry = state.telemetry;
      show(down, ZL.perSecond(latest.down));
      show(up, ZL.perSecond(latest.up));
      show(peak, ZL.perSecond(Math.max(0, ...state.traffic.map((s) => s.down))));
      show(session, ZL.amount(telemetry?.session || 0));
      show(time, [ZL.duration(telemetry?.seconds ?? state.status.connected_seconds)]);
      chart.draw();
    }
    return { element, render, draw: chart.draw, restyle: chart.restyle, stop: chart.stop };
  };
})();
