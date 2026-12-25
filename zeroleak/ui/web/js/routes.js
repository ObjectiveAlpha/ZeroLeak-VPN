/* Direct routes: domains, addresses and apps that leave without the VPN. */
"use strict";

(() => {
  const { h, icon, raw, run, dialog, state } = ZL;
  const fileName = (path) => path.split(/[\\/]/).pop();

  async function pickRunningApp() {
    const apps = await run(null, "routes.running_apps");
    if (!apps) return;
    const search = h("input", { type: "search", placeholder: "Search programs" });
    const list = h("ul.list.scroll-list");
    const render = () => {
      const needle = search.value.trim().toLowerCase();
      const visible = apps.filter((a) => a.path.toLowerCase().includes(needle));
      list.replaceChildren(...visible.map((app) =>
        h("li", h("div.grow", h("span", app.name), h("small.clip.ltr", { title: app.path }, ZL.raw(app.path))),
          h("button.btn.small", { type: "button", onclick: (e) => run(e.currentTarget, "routes.add_app", { path: app.path }, (text) => text || "Already in the list") }, "Add"))));
      if (!visible.length) list.append(h("li.muted", "No program found"));
    };
    search.addEventListener("input", render);
    render();
    await dialog({ title: "Choose running programs", body: h("div.form", search, list), actions: [{ label: "Done", kind: "primary", value: true }] });
  }

  ZL.pages.routes = {
    mount(root) {
      const input = h("input", { type: "text", placeholder: "digikala.com or 185.143.232.0/22", "aria-label": "Domain, address or range" });
      const targets = h("ul.list.scroll-list"), apps = h("ul.list.scroll-list");
      const clearTargets = h("button.btn.small.danger", { type: "button", onclick: async () => {
        if (await ZL.confirm("Remove all custom addresses?", "They will go through the VPN again.", "Remove all")) run(null, "routes.clear_targets");
      } }, "Remove all");
      const resetCounts = h("button.btn.small", { type: "button", onclick: (e) => run(e.currentTarget, "routes.reset_counts", {}, "Counters reset") }, "Reset counters");
      const clearApps = h("button.btn.small.danger", { type: "button", onclick: async () => {
        if (await ZL.confirm("Remove all programs?", "They will go through the VPN again.", "Remove all")) run(null, "routes.clear_apps");
      } }, "Remove all");

      const add = async (event) => {
        event.preventDefault();
        if (!input.value.trim()) return;
        if (await ZL.addDirectSite(input.value.trim())) input.value = "";
      };

      const paused = h("div.callout.warn", h("h3", "Paused by Guardian"), h("p", "Guardian lets nothing leave without the VPN. Your lists are kept and used again in every other mode."));
      const live = h("p.muted");
      root.append(
        ZL.pageHead("routes", "Direct routes", "Everything goes through the VPN except what you list here."),
        paused,
        h("section.panel",
          ZL.toggle("smart_iran_bypass", "Open Iranian websites directly", "Domains ending in .ir and Iranian address ranges skip the VPN. Useful for banks and local services."),
          ZL.toggle("split_safety_lock", "Safety lock", "Stops you from sending browsers and services such as Google or Steam outside the VPN by accident.")),
        h("div.columns",
          h("section.panel",
            ZL.panelHead("route_sites", "Websites and addresses", "", resetCounts, clearTargets),
            h("form.row", { onsubmit: add }, h("div", { style: "flex:1;min-width:180px" }, input), h("button.btn.primary", { type: "submit" }, "Add")),
            h("p.muted", { style: "margin-top:8px" }, "Subdomains are always included: digikala.com also covers www.digikala.com and api.digikala.com."),
            h("div", { style: "margin-top:12px" }, targets), live),
          h("section.panel",
            ZL.panelHead("route_apps", "Programs", "", clearApps),
            h("div.row",
              h("button.btn", { type: "button", onclick: pickRunningApp }, "Choose a running program"),
              h("button.btn", { type: "button", onclick: (e) => run(e.currentTarget, "routes.browse_app") }, "Browse for .exe")),
            h("div", { style: "margin-top:12px" }, apps))),
      );

      const removeButton = (name, payload, label) =>
        h("button.btn.quiet.small.icon-only", { type: "button", "aria-label": `Remove ${label}`, onclick: () => run(null, name, payload) }, icon("cross"));

      function render() {
        const { custom_bypass_domains: domains, custom_bypass_ips: ips, custom_bypass_counts: counts, split_direct_apps: paths } = state.settings;
        const all = [...domains, ...ips];
        paused.hidden = !state.settings.guardian;
        ZL.set(live, state.status.phase === "connected" && !state.settings.guardian ? "The VPN is connected. Changes here are used at once, without a reconnect." : "");
        clearTargets.hidden = resetCounts.hidden = !all.length;
        clearApps.hidden = !paths.length;
        targets.replaceChildren(...(all.length
          ? all.map((t) => h("li", h("div.grow", h("span.clip.selectable.ltr", { title: raw(t) }, raw(t)), domains.includes(t) && h("small", "with all subdomains")), h("span.muted.num", `${counts[t] || 0} requests`), removeButton("routes.remove_target", { target: t }, t)))
          : [h("li.muted", "Nothing added yet.")]));
        apps.replaceChildren(...(paths.length
          ? paths.map((p) => h("li", h("div.grow", h("span", fileName(p)), h("small.clip.ltr", { title: p }, ZL.raw(p))), removeButton("routes.remove_app", { path: p }, fileName(p))))
          : [h("li.muted", "All programs use the VPN.")]));
      }

      render();
      return { settings: render, route_counts: render, status: render };
    },
  };
})();
