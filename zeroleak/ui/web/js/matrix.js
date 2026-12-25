/* All servers against all websites: a table that fills itself while the test is running. */
"use strict";

(() => {
  const { h, icon, raw, run, state } = ZL;
  const MARKS = { open: ["check", "safe", "Opens"], refused: ["warning", "warn", "Refuses this country"], closed: ["cross", "stop", "Does not open"] };
  const STATES = { waiting: "Waiting", connecting: "Connecting", testing: "Testing", no_traffic: "No connection", stopped: "Stopped", done: "" };

  const row = (id) => state.matrix.rows.find((r) => r.id === id);
  ZL.matrixEvents = {
    row({ id, ...changes }) { Object.assign(row(id) || {}, changes); },
    cell({ server, ...result }) { const target = row(server); if (target) target.cells[result.id] = result; },
  };

  const opened = (r) => state.sites.filter((site) => r.cells[site.id]?.result === "open").length;

  /** Best first: most websites, then the lowest ping. */
  const ranking = (rows) => [...rows].sort((a, b) => opened(b) - opened(a) || (a.ping || 1e9) - (b.ping || 1e9));

  /** Returns {element, render, row, cell}. */
  ZL.matrixView = () => {
    const start = h("button.btn.primary", { type: "button" }), stop = h("button.btn.danger", { type: "button" }, "Stop now");
    const summary = h("p.muted.grow", { "aria-live": "polite" }), bar = h("i"), meter = h("div.meter.safe", bar), holder = h("div.table-wrap.matrix-wrap");
    const element = h("div.stack",
      h("section.panel",
        ZL.panelHead("matrix", "All servers, all websites", "Every server gets its own small test connection. Your present connection stays as it is."),
        h("div.row", { style: "margin-bottom:12px" }, start, stop, summary), meter,
        h("div.legend", Object.values(MARKS).map(([mark, tone, text]) => h("span", icon(mark, tone), text)), h("span", h("b.num", raw("120")), "Time until the website answered, in milliseconds"))),
      holder);
    let parts = new Map(), frame = 0;

    start.addEventListener("click", () => run(start, "sites.matrix_start"));
    stop.addEventListener("click", () => run(stop, "sites.matrix_stop"));

    function cellContent(result, r) {
      if (!result) return [["testing", "connecting"].includes(r.state) ? h("i.dot.pulse") : r.state === "no_traffic" ? h("span.muted", raw("–")) : h("i.dot")];
      const [mark, tone] = MARKS[result.result];
      return [icon(mark, tone), result.result === "open" ? h("small.num.ltr", raw(result.ms)) : null].filter(Boolean);
    }

    function paintCell(serverId, siteId) {
      const cell = parts.get(serverId)?.cells.get(siteId), r = row(serverId);
      if (!cell || !r) return;
      const result = r.cells[siteId], site = state.sites.find((s) => s.id === siteId);
      cell.replaceChildren(...cellContent(result, r));
      cell.className = `cell ${result ? result.result : ""}`;
      cell.title = result ? `${r.name} · ${site?.name}: ${ZL.translate(MARKS[result.result][2])}` : "";
    }

    function paintRow(serverId) {
      const part = parts.get(serverId), r = row(serverId);
      if (!part || !r) return;
      part.ping.replaceChildren(r.ping ? h("span.num.ltr", raw(ZL.ms(r.ping))) : h("span.muted", raw("–")));
      ZL.set(part.state, STATES[r.state] || "");
      part.state.className = r.state === "no_traffic" ? "stop" : "muted";
      part.count.replaceChildren(r.state === "no_traffic" ? h("span.stop", raw(ZL.count(0))) : h("b.num", raw(ZL.count(opened(r)))), h("span.muted.num", raw(` / ${ZL.count(state.sites.length)}`)));
      part.element.classList.toggle("dead", r.state === "no_traffic");
    }

    /** Totals change with every cell, so they are painted at most once per frame. */
    function paintTotals() {
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const { rows, running, finished } = state.matrix;
        const ended = (r) => ["done", "no_traffic", "stopped"].includes(r.state);
        const total = rows.length * state.sites.length;
        const done = rows.reduce((sum, r) => sum + (ended(r) ? state.sites.length : state.sites.filter((site) => r.cells[site.id]).length), 0);
        bar.style.width = `${total ? (100 * done) / total : 0}%`;
        meter.hidden = !rows.length;
        stop.hidden = !running;
        start.hidden = running;
        ZL.set(start, rows.length ? "Test everything again" : "Test all servers");
        const best = ranking(rows)[0];
        if (running) ZL.set(summary, `${Math.round((100 * done) / Math.max(1, total))}% done. ${rows.filter(ended).length} of ${rows.length} servers finished.`);
        else if (best && opened(best)) ZL.set(summary, raw(`${ZL.translate(finished ? "Best result" : "Best result so far")}: ${best.name} (${ZL.list([ZL.translate(`${opened(best)} of ${state.sites.length}`), best.ping && ZL.ms(best.ping)])})`));
        else ZL.set(summary, rows.length ? "No server opened a website." : `${state.servers.items.filter((s) => !s.problem && !s.needs).length} servers and ${state.sites.length} websites are tested at the same time.`);
      });
    }

    function render() {
      const { rows, running } = state.matrix;
      parts = new Map();
      holder.hidden = !rows.length;
      const ordered = running ? rows : ranking(rows);
      const body = ordered.map((r, index) => {
        const ping = h("td.right"), count = h("td"), stateText = h("small"), cells = new Map(state.sites.map((site) => [site.id, h("td.cell")]));
        const best = !running && index === 0 && opened(r) > 0;
        const line = h("tr", { class: best ? "best" : "" },
          h("th", { scope: "row" }, h("div.matrix-name", h("div.grow", h("strong.clip", { title: raw(r.name) }, raw(r.name)), stateText),
            h("button.btn.small", { type: "button", onclick: () => ZL.connect(r.id) }, "Connect"))),
          ping, count, [...cells.values()]);
        parts.set(r.id, { element: line, ping, count, state: stateText, cells });
        return line;
      });
      holder.replaceChildren(h("table.matrix",
        h("thead", h("tr", h("th", h("span", "Server")), h("th", h("span", "Ping")), h("th", h("span", "Open")), state.sites.map((site) => h("th", { title: raw(site.host || site.name) }, h("span.clip", raw(site.name)))))),
        h("tbody", body)));
      for (const r of rows) {
        paintRow(r.id);
        for (const site of state.sites) paintCell(r.id, site.id);
      }
      paintTotals();
    }

    render();
    return {
      element, render,
      row({ id }) { paintRow(id); for (const site of state.sites) paintCell(id, site.id); paintTotals(); },
      cell({ server, id }) { paintCell(server, id); paintRow(server); paintTotals(); },
    };
  };
})();
