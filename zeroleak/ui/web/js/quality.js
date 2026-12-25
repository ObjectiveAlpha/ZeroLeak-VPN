/* Quality: ping over time, connection losses and the reliability of each server. */
"use strict";

(() => {
  const { h, raw, run, state } = ZL;
  const RANGES = [[24, "24 hours"], [168, "7 days"], [720, "30 days"]];
  const view = { hours: 24 };
  const RESULT = { ok: ["safe", "Ended by you"], open: ["safe", "Active now"], drop: ["stop", "Connection lost"], failed: ["warn", "Did not connect"] };

  function lasted(seconds) {
    const minutes = Math.round(seconds / 60);
    if (seconds < 60) return `${seconds} sec`;
    if (minutes < 60) return `${minutes} min`;
    return minutes % 60 ? `${Math.floor(minutes / 60)} h ${minutes % 60} min` : `${minutes / 60} h`;
  }

  function pingChart() {
    const canvas = h("canvas", { role: "img", "aria-label": "Ping over time" }), tip = h("div.tip", { hidden: true }), element = h("div.chart.tall", { dir: "ltr" }, canvas, tip);
    let data = null, hover = null;

    function draw() {
      const width = element.clientWidth, height = element.clientHeight, ratio = devicePixelRatio || 1;
      if (!width || !data) return;
      canvas.width = width * ratio;
      canvas.height = height * ratio;
      const ctx = canvas.getContext("2d"), css = getComputedStyle(document.documentElement), color = (name) => css.getPropertyValue(name).trim();
      ctx.scale(ratio, ratio);
      ctx.font = `12px ${color("--font-body")}`;
      const top = 22, bottom = height - 24, points = data.points.filter((p) => p.ping);
      const peak = Math.max(100, ...points.map((p) => p.ping)) * 1.1;
      const x = (time) => ((time - data.since) / (data.until - data.since)) * width, y = (ping) => bottom - (ping / peak) * (bottom - top);

      ctx.strokeStyle = color("--line");
      ctx.fillStyle = color("--muted");
      for (const part of [0, 0.5, 1]) {
        const line = Math.round(bottom - part * (bottom - top)) + 0.5;
        ctx.beginPath();
        ctx.moveTo(0, line);
        ctx.lineTo(width, line);
        ctx.stroke();
        if (part) ctx.fillText(ZL.ms(Math.round(peak * part)), 0, line - 5);
      }
      ctx.direction = document.documentElement.dir;
      for (let i = 0; i <= 4; i += 1) {
        ctx.textAlign = i === 0 ? "left" : i === 4 ? "right" : "center";
        ctx.fillText(ZL.when(data.since + ((data.until - data.since) * i) / 4, view.hours > 24 ? "short" : "clock"), (width * i) / 4, height - 5);
      }
      ctx.textAlign = "left";

      ctx.strokeStyle = color("--series-down");
      ctx.lineWidth = 2;
      ctx.lineJoin = ctx.lineCap = "round";
      ctx.beginPath();
      points.forEach((p, i) => {
        const connected = i && p.time - points[i - 1].time <= data.bucket * 2.5; // a gap means: not connected
        if (connected) ctx.lineTo(x(p.time), y(p.ping));
        else { ctx.moveTo(x(p.time), y(p.ping)); ctx.lineTo(x(p.time) + 0.1, y(p.ping)); }
      });
      ctx.stroke();

      ctx.fillStyle = color("--stop");
      for (const drop of data.drops) {
        const left = x(drop.time);
        ctx.beginPath();
        ctx.moveTo(left, bottom - 9);
        ctx.lineTo(left + 6, bottom);
        ctx.lineTo(left - 6, bottom);
        ctx.fill();
      }

      tip.hidden = true;
      if (hover === null || !points.length) return;
      const time = data.since + (hover / width) * (data.until - data.since);
      const near = points.reduce((best, p) => (Math.abs(p.time - time) < Math.abs(best.time - time) ? p : best));
      const drop = data.drops.find((d) => Math.abs(x(d.time) - hover) < 10);
      const left = drop ? x(drop.time) : x(near.time);
      ctx.strokeStyle = color("--line-strong");
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(left, top);
      ctx.lineTo(left, bottom);
      ctx.stroke();
      tip.replaceChildren(...(drop
        ? [h("div", h("b", "Connection lost")), h("div.muted", raw(ZL.list([ZL.when(drop.time, "short"), drop.name]))), h("div", drop.reason)]
        : [h("div", h("i.key.down"), h("b", raw(ZL.ms(near.ping)))), h("div.muted", raw(ZL.when(near.time, "short")))]));
      tip.hidden = false;
      tip.style.left = `${left > width / 2 ? left - tip.offsetWidth - 10 : left + 10}px`;
    }

    element.addEventListener("pointermove", (event) => { hover = event.clientX - element.getBoundingClientRect().left; draw(); });
    element.addEventListener("pointerleave", () => { hover = null; draw(); });
    const observer = new ResizeObserver(draw);
    observer.observe(element);
    return { element, draw, show: (next) => { data = next; draw(); }, stop: () => observer.disconnect() };
  }

  const table = (columns, rows) =>
    h("div.table-wrap", h("table", h("thead", h("tr", columns.map(([label, width, className]) => h("th", { style: width ? `width:${width}` : "", class: className || "" }, h("span", label))))), h("tbody", rows)));

  ZL.pages.quality = {
    mount(root) {
      const tabs = h("div.tabs"), chart = pingChart(), figures = h("div.figures.num"), servers = h("div"), sessions = h("div"), body = h("div.stack"), empty = h("section.panel", h("div.empty", h("h3", "No history yet"), h("p", "Connect once. From then on, ping and connection losses are recorded on this computer only.")));
      tabs.append(...RANGES.map(([hours, label]) => h("button", { type: "button", value: String(hours), onclick: () => { view.hours = hours; load(); } }, label)));
      const clear = h("button.btn", { type: "button", onclick: async () => {
        if (await ZL.confirm("Delete the history?", "The best-server choice also learns from it and starts from zero.", "Delete history")) { await run(null, "quality.clear", {}, "History deleted"); load(); }
      } }, "Delete history");
      body.append(
        h("section.panel", ZL.panelHead("quality_chart", "Ping over time", "Lower is better. A red triangle marks a lost connection."), figures, chart.element),
        h("section.panel", ZL.panelHead("quality_servers", "Servers compared"), servers),
        h("section.panel", h("div.panel-head", h("h2", "Latest connections")), sessions));
      root.append(ZL.pageHead("quality", "Quality", "How stable your connection was, and which server you can rely on.", tabs, clear), empty, body);

      async function load() {
        for (const button of tabs.children) button.setAttribute("aria-pressed", String(button.value === String(view.hours)));
        const data = await run(null, "quality.report", { hours: view.hours });
        if (!data) return;
        const has = data.sessions.length > 0;
        empty.hidden = has;
        body.hidden = !has;
        if (!has) return;
        chart.show(data);
        const pings = data.points.filter((p) => p.ping), total = data.servers.reduce((sum, s) => sum + s.seconds, 0);
        const figure = (value, label) => h("div.figure", h("b", value), h("span", label));
        figures.replaceChildren(
          figure(pings.length ? ZL.ms(Math.round(pings.reduce((sum, p) => sum + p.ping, 0) / pings.length)) : "—", "Average ping"),
          figure(lasted(total), "Time connected"),
          figure(ZL.count(data.drops.length), "Lost connections"));
        servers.replaceChildren(table([["Server"], ["Time connected", "175px", "right"], ["Average ping", "120px", "right"], ["Lost", "80px", "right"], ["Failed attempts", "130px", "right"]],
          data.servers.map((s) => h("tr", h("td", { title: raw(s.name) }, h("bdi", raw(s.name))), h("td.right.num", lasted(s.seconds)), h("td.right.num", raw(s.ping ? ZL.ms(s.ping) : "—")), h("td.right.num", raw(ZL.count(s.drops))), h("td.right.num", raw(ZL.count(s.failed)))))));
        sessions.replaceChildren(table([["Start", "150px"], ["Server"], ["Duration", "175px", "right"], ["Result", "34%"]],
          data.sessions.map((s) => {
            const [tone, label] = RESULT[s.result];
            return h("tr", h("td.num", raw(ZL.when(s.started, "short"))), h("td", h("bdi", raw(s.name))), h("td.right.num", s.seconds ? lasted(s.seconds) : "—"),
              h("td", { title: s.reason || null }, h("span.tag", { class: tone }, label), " ", h("span.muted", s.reason)));
          })));
      }

      load();
      const timer = setInterval(() => { if (state.status.phase === "connected" && !document.hidden) load(); }, 30000);
      return { status: load, theme: chart.draw, unmount: () => { clearInterval(timer); chart.stop(); } };
    },
  };
})();
