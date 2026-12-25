/* What opens: popular services and own websites, with one server or with all of them. */
"use strict";

(() => {
  const { h, icon, raw, run, state } = ZL;
  const RESULTS = {
    open: ["check", "safe", "Opens"],
    refused: ["warning", "warn", "Refuses this country"],
    closed: ["cross", "stop", "Does not open"],
  };
  // Results are kept per target, so two servers can be compared.
  const memory = { target: "current", results: {}, running: "", tab: "one" };

  ZL.siteEvents = {
    result(data) { (memory.results[data.target] ||= {})[data.id] = data; },
    done(data) { memory.running = ""; if (data.error) ZL.toast(data.error, "error"); },
  };

  ZL.pages.sites = {
    mount(root) {
      const holder = h("div", { style: "min-width:260px" }), start = h("button.btn.primary", { type: "button" }), summary = h("p.muted"), groups = h("div.stack");
      start.addEventListener("click", async () => {
        memory.results[memory.target] = {};
        memory.running = memory.target;
        render();
        if ((await run(null, "sites.test", { target: memory.target })) === undefined) { memory.running = ""; render(); }
      });
      const address = h("input", { type: "text", dir: "ltr", placeholder: "example.com", "aria-label": "Website" });
      const name = h("input", { type: "text", dir: "auto", maxLength: 40, placeholder: "Name (optional)", "aria-label": "Name (optional)" });
      const add = async (event) => {
        event.preventDefault();
        if (!address.value.trim()) return address.focus();
        if ((await run(null, "sites.add", { address: address.value, name: name.value }, "Website added to the test")) !== undefined) address.value = name.value = "";
      };
      const matrix = ZL.matrixView(), tabs = h("div.tabs");
      const one = h("div.stack", h("section.panel", h("div.help-corner", h("div.row", { style: "align-items:flex-end" }, holder, start), ZL.helpButton("sites")), summary), groups);
      const showTab = (tab) => {
        memory.tab = tab;
        for (const button of tabs.children) button.setAttribute("aria-pressed", String(button.value === tab));
        one.hidden = tab !== "one";
        matrix.element.hidden = tab !== "all";
      };
      tabs.append(...[["one", "One server"], ["all", "All servers together"]].map(([value, label]) => h("button", { type: "button", value, onclick: () => showTab(value) }, label)));
      root.append(
        ZL.pageHead("sites", "What opens?", "See which websites and apps work, before you need them.", tabs),
        h("section.panel", ZL.panelHead("own_sites", "Add your own website", "It is tested together with the others, with one server and with all of them."),
          h("form.row", { onsubmit: add }, h("div", { style: "flex:2;min-width:180px" }, address), h("div", { style: "flex:1;min-width:140px" }, name), h("button.btn.primary", { type: "submit" }, "Add"))),
        one, matrix.element,
      );
      showTab(memory.tab);

      function targetName() {
        return { connected: "Through the VPN (connected now)" }[state.status.phase] || "Without VPN";
      }

      function renderTargets() {
        const servers = state.servers.items.filter((s) => !s.problem);
        const box = h("select", { onchange: () => { memory.target = box.value; render(); } },
          h("option", { value: "current" }, targetName()),
          servers.map((s) => h("option", { value: s.id }, raw(s.name))));
        if (memory.target !== "current" && !servers.some((s) => s.id === memory.target)) memory.target = "current";
        box.value = memory.target;
        holder.replaceChildren(ZL.field("Test with", box));
      }

      function render() {
        const results = memory.results[memory.target] || {};
        const done = Object.keys(results).length, running = memory.running === memory.target;
        start.disabled = Boolean(memory.running);
        start.classList.toggle("busy", running);
        ZL.set(start, running ? `Testing ${done} of ${state.sites.length}` : done ? "Test again" : "Start test");
        const opened = Object.values(results).filter((r) => r.result === "open").length;
        ZL.set(summary, done && !running ? `${opened} of ${state.sites.length} open.` : "The result is a quick check of the start page. Some services check more after signing in.");
        groups.replaceChildren(...[...new Set(state.sites.map((s) => s.group))].map((group) =>
          h("section.panel", h("h2", group), h("div.site-grid", state.sites.filter((s) => s.group === group).map((site) => {
            const result = results[site.id];
            const [mark, tone, text] = result ? RESULTS[result.result] : ["info", "muted", running ? "Testing" : "Not tested"];
            return h("div.site", { class: tone }, result ? icon(mark, tone) : running ? h("i.spinner") : icon("info", "muted"),
              h("div", h("strong", raw(site.name)), h("small", text)), result?.result === "open" && h("span.muted.num.ltr", raw(`${result.ms} ms`)),
              site.custom && h("button.btn.quiet.small.icon-only", { type: "button", "aria-label": "Remove", title: "Remove", onclick: () => run(null, "sites.remove", { id: site.id }) }, icon("cross")));
          })))));
      }

      renderTargets();
      render();
      return {
        sites: () => { render(); matrix.render(); }, matrix: matrix.render, matrix_row: matrix.row, matrix_cell: matrix.cell,
        site_result: render, sites_done: render, servers: () => { renderTargets(); render(); }, status: () => { renderTargets(); render(); },
      };
    },
  };
})();
