/* Ad blocking: switch, counter, most blocked sites and exceptions. */
"use strict";

(() => {
  const { h, icon, raw, run, state } = ZL;

  ZL.pages.block = {
    mount(root) {
      const count = h("div.score-value"), info = h("p.muted"), top = h("ul.bars"), recent = h("ul.list.scroll-list"), exceptions = h("ul.list.scroll-list");
      const input = h("input", { type: "text", dir: "ltr", placeholder: "example.com", "aria-label": "Website" });
      const update = h("button.btn", { type: "button", onclick: (e) => run(e.currentTarget, "block.update", {}, "Block lists are up to date") }, "Update lists");
      const add = async (event) => {
        event.preventDefault();
        if (input.value.trim() && (await run(null, "block.add_exception", { site: input.value })) !== undefined) input.value = "";
      };

      root.append(
        ZL.pageHead("adblock", "Ad blocking", "Removes ads, trackers and dangerous websites in all programs while the VPN is on.", update),
        h("section.panel", ZL.toggle("adblock", "Block ads, trackers and malware", "Works in browsers, apps and games, without an extension."),
          h("div.score", { style: "margin-top:16px" }, count, h("div", h("h2", "Blocked in this session"), info))),
        h("div.columns",
          h("section.panel", ZL.panelHead("block_top", "Blocked most often"), top, recent),
          h("section.panel", ZL.panelHead("block_exceptions", "Never block", "Add a website here when it does not work properly."),
            h("form.row", { onsubmit: add }, h("div", { style: "flex:1;min-width:160px" }, input), h("button.btn.primary", { type: "submit" }, "Add")),
            h("div", { style: "margin-top:12px" }, exceptions))),
      );

      function render() {
        const data = state.blocked, connected = state.status.phase === "connected";
        ZL.set(count, raw(ZL.count(data.count)));
        ZL.set(info, !state.settings.adblock ? "Ad blocking is off." : !data.lists ? "The block lists are downloaded the next time you connect." : !connected ? `Ready. Lists from ${ZL.when(data.updated)}.` : `Active. Lists from ${ZL.when(data.updated)}.`);
        const largest = Math.max(1, ...data.top.map((t) => t.count));
        top.replaceChildren(...(data.top.length
          ? data.top.map((t) => h("li", h("div.bar-label", h("span.clip.ltr", { style: "flex:1", title: raw(t.host) }, raw(t.host)), h("span.num", raw(ZL.count(t.count)))), h("div.meter", h("i", { style: `width:${(t.count / largest) * 100}%` }))))
          : [h("li.muted", "Nothing blocked yet.")]));
        recent.hidden = !data.recent.length;
        recent.replaceChildren(...data.recent.map((r) => h("li", h("span.muted.num", raw(r.time)), h("span.grow.clip.ltr", raw(r.host)),
          h("button.btn.small.quiet", { type: "button", onclick: () => run(null, "block.add_exception", { site: r.host }, "It is not blocked any more") }, "Allow"))));
        const sites = state.settings.adblock_exceptions;
        exceptions.replaceChildren(...(sites.length
          ? sites.map((s) => h("li", h("span.grow.clip.ltr", raw(s)), h("button.btn.quiet.small.icon-only", { type: "button", "aria-label": "Remove", onclick: () => run(null, "block.remove_exception", { site: s }) }, icon("cross"))))
          : [h("li.muted", "No exceptions.")]));
      }

      render();
      return { blocked: render, settings: render, status: render };
    },
  };
})();
