/* Home: the route from this computer to the internet, live traffic and connection facts. */
"use strict";

(() => {
  const { h, icon, raw, run, state } = ZL;

  const HEADLINES = {
    disconnected: ["Not protected", "Websites and your provider can see your real address."],
    connecting: ["Connecting", "You can follow every step below."],
    connected: ["Protected", ""],
    disconnecting: ["Disconnecting", "Your Windows settings are being put back."],
    locked: ["Internet blocked", "The Kill Switch stops all traffic until you reconnect or restore your internet."],
  };

  function svg(tag, attributes) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
    return element;
  }

  function routeLines() {
    const root = svg("svg", { class: "lines", viewBox: "0 0 1000 110", preserveAspectRatio: "none", "aria-hidden": "true" });
    const bypass = "M167 75C300-15 700-15 833 75";
    root.append(
      svg("path", { class: "bypass", d: bypass }),
      svg("path", { class: "bypass flow", d: bypass }),
      svg("path", { class: "through first", d: "M167 75H500" }),
      svg("path", { class: "through", d: "M500 75H833" }),
      svg("path", { class: "through flow", d: "M167 75H833" }),
    );
    return root;
  }

  const station = (name, title, detail, extra = "") =>
    h("div.station", { class: extra }, h("div.station-mark", icon(name)), title, detail);

  const placeOf = (exit) => ZL.list([exit.city, ZL.translate(exit.country)]);

  // ------------------------------------------------------------------ page

  ZL.pages.home = {
    mount(root) {
      const headline = h("h1"), sub = h("p.sub.selectable"), again = h("p.muted.num"), actions = h("div.hero-actions");
      const pcDetail = h("small"), serverName = h("strong.clip"), serverDetail = h("small.clip"), netTitle = h("strong.clip.selectable"), netDetail = h("small.clip");
      const lines = routeLines(), flow = ZL.flow(lines, () => ["disconnected", "connecting", "connected"].includes(state.status.phase));
      const chart = ZL.trafficPanel(), steps = ZL.stepList(), modes = ZL.modeBar(), guardian = ZL.guardianPanel(), dashboard = h("div.stack");
      let stepsUntil = 0, stepsTimer = null;
      const facts = h("dl.facts"), quotaText = h("span.muted.num"), quotaBar = h("i"), quota = h("div.meter", quotaBar);

      const test = (label, start) => h("button.btn.small", { type: "button", onclick: () => start().then(renderFacts) }, label);

      root.append(
        h("section.hero", h("div", h("div.title-line", headline, ZL.helpButton("home")), sub, again), actions),
        h("section.route", { "aria-hidden": "true" }, lines, h("div.barrier"),
          h("div.stations",
            station("computer", h("strong", "This computer"), pcDetail),
            station("servers", serverName, serverDetail, "mid"),
            station("globe", netTitle, netDetail))),
        steps.element,
        modes.element,
        guardian.element,
        dashboard,
      );
      dashboard.append(
        chart.element,
        h("div.columns",
          h("section.panel", ZL.panelHead("exit", "Your address on the internet"), facts),
          h("section.panel", ZL.panelHead("checks", "Tests and data"),
            h("div.test-grid", test("Test ping", ZL.testPing), test("Test 100 KB", ZL.testSpeed), test("DNS leak test", ZL.testDns), test("Full leak test", ZL.testDeep)),
            h("div", { style: "margin-top:20px" }, h("div.row", { style: "margin-bottom:6px" }, h("span", "Data used"), h("span.spacer"), quotaText), quota))),
      );

      function renderHero() {
        const { phase, detail, firewall_locked: locked, exit } = state.status;
        const [title, fallback] = HEADLINES[phase];
        renderAgain();
        ZL.set(headline, title);
        headline.className = { connected: "safe", locked: "stop", disconnected: "warn" }[phase] || "";
        ZL.set(sub, detail || fallback);

        const button = (label, onclick, kind = "") => h("button.btn", { type: "button", class: kind, onclick }, label);
        const chosen = ZL.selectedServer();
        const connectChosen = chosen ? button(raw(`${ZL.translate("Connect to")} ${chosen.name}`), () => ZL.connect(chosen.id)) : button("Add server", () => ZL.serverForm());
        const restore = () => button("Restore my internet", () => ZL.disconnect({ alwaysAsk: true }));
        const buttons = {
          disconnected: [state.servers.items.length ? button("Connect to the best server", () => ZL.connect("", { smart: true }), "primary") : null, connectChosen, button("Choose another server", () => ZL.open("servers"), "quiet")],
          connecting: [button("Cancel", () => run(null, "connection.cancel"), "primary"), state.status.from_lock ? restore() : null],
          connected: [button("Disconnect", () => ZL.disconnect(), "primary"), button("Change server", () => ZL.open("servers"))],
          disconnecting: [h("button.btn.primary.busy", { type: "button", disabled: true }, "Restoring")],
          locked: [button("Reconnect", () => run(null, "connection.reconnect"), "primary"), button("Connect to the best server", () => ZL.connect("", { smart: true })), restore(), button("Find the problem", () => ZL.open("repair", { diagnose: true }))],
        }[phase];
        actions.replaceChildren(...buttons.filter(Boolean));

        ZL.set(pcDetail, locked ? "Kill Switch on" : "Kill Switch off");
        const server = state.servers.items.find((s) => s.id === state.status.active_id) || ZL.selectedServer();
        ZL.set(serverName, server ? raw(server.name) : "No server chosen");
        const ping = state.telemetry?.ping || state.status.ping || server?.ping;
        ZL.set(serverDetail, server ? raw(ZL.list([server.protocol, ping > 0 && ZL.ms(ping)])) : "Add one to connect");
        const place = placeOf(exit);
        ZL.set(netTitle, phase === "connected" ? (exit.ip && raw(exit.ip)) || (state.exitChecking ? "Checking address" : "Address unknown") : "Internet");
        ZL.set(netDetail, phase === "connected" ? place || " " : phase === "disconnected" ? "Sees your real address" : phase === "locked" ? "Not reachable" : " ");
        flow.wake();
      }

      /** ZeroLeak tries to come back by itself while the internet is blocked. */
      function renderAgain() {
        const { phase, retry_in: seconds } = state.status, left = Math.ceil((state.retryAt - performance.now()) / 1000);
        again.hidden = phase !== "locked" || !seconds;
        if (!again.hidden) ZL.set(again, seconds < 0 ? "Waiting for a network. ZeroLeak reconnects as soon as there is one." : left > 0 ? `Next automatic attempt in ${left} seconds` : "Trying again");
      }
      const clock = setInterval(renderAgain, 500);

      /** The steps are shown while working, for a moment after success, and until the next try after a failure. */
      function renderSteps() {
        const { running, steps: items } = state.steps;
        const failed = items.some((s) => s.status === "failed");
        if (running) stepsUntil = Infinity;
        else if (stepsUntil === Infinity) {
          stepsUntil = performance.now() + 3500;
          clearTimeout(stepsTimer);
          stepsTimer = setTimeout(renderSteps, 3600);
        }
        const visible = items.length > 0 && (running || (failed && state.status.phase !== "connected") || performance.now() < stepsUntil);
        steps.element.hidden = !visible;
        dashboard.hidden = visible && running;
        if (visible) steps.render();
        if (!dashboard.hidden) chart.draw();
      }

      function renderFacts() {
        const { exit, phase } = state.status;
        const fact = (name, ...value) => [h("dt", name), h("dd.selectable", value)];
        const place = placeOf(exit);
        facts.replaceChildren(...[
          fact("Exit address",
            h("span.mono", exit.ip || (state.exitChecking ? "Checking" : exit.error ? "Could not be found" : phase === "connected" ? "Unknown" : "Not connected")),
            exit.ip && h("button.btn.quiet.small", { type: "button", onclick: () => ZL.copy(exit.ip, "Address copied") }, "Copy"),
            h("button.btn.quiet.small", { type: "button", onclick: (e) => run(e.currentTarget, "connection.refresh_exit") }, exit.ip ? "Refresh" : "Check now")),
          fact("Location", place || "—"),
          fact("Provider", h("span.clip", raw(exit.isp || "—"))),
          state.status.tactic && fact("Anti-filter method", state.status.tactic),
          fact("Ping", state.last_ping || (exit.latency_ms ? ZL.ms(exit.latency_ms) : "—")),
          fact("Speed test", state.last_speed || "—"),
        ].filter(Boolean).flat());
      }

      function renderTraffic() {
        const usage = state.usage;
        ZL.set(quotaText, `${ZL.bytes(usage.used)} of ${ZL.gigabytes(usage.limit_gb)}`);
        quota.className = `meter ${usage.percent >= 100 ? "stop" : usage.percent >= usage.alert_percent ? "warn" : ""}`;
        quotaBar.style.width = `${Math.min(100, usage.percent)}%`;
        chart.render();
      }

      renderHero();
      renderSteps();
      renderFacts();
      renderTraffic();
      return {
        steps: renderSteps,
        settings: () => { modes.render(); guardian.render(); renderHero(); },
        modes: modes.render,
        guardian: guardian.render,
        status: () => { renderHero(); renderSteps(); renderFacts(); renderTraffic(); },
        servers: renderHero,
        exit_checking: () => { renderHero(); renderFacts(); },
        telemetry: renderTraffic,
        theme: chart.restyle,
        unmount: () => { clearInterval(clock); flow.stop(); chart.stop(); steps.stop(); clearTimeout(stepsTimer); },
      };
    },
  };
})();
