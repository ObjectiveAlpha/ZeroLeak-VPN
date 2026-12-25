/* Data usage: quota, totals and usage per server. */
"use strict";

(() => {
  const { h, run, state } = ZL;

  ZL.pages.usage = {
    mount(root) {
      const used = h("b"), today = h("b"), lifetime = h("b"), bar = h("i"), meter = h("div.meter", bar), meterText = h("p.muted.num", { style: "margin-top:7px" });
      const servers = h("ul.bars");
      const limit = h("input", { type: "number", min: "0.1", step: "any", value: String(state.usage.limit_gb) });
      const alert = h("input", { type: "number", min: "1", max: "100", value: String(state.usage.alert_percent) });
      const stop = h("input", { type: "checkbox", checked: state.usage.auto_disconnect });

      const save = async (event) => {
        event.preventDefault();
        const result = await run(event.submitter, "usage.configure", { limit_gb: limit.value, alert_percent: alert.value, auto_disconnect: stop.checked }, "Limit saved");
        if (result) { state.usage = result; render(); }
      };
      const reset = async () => {
        if (!(await ZL.confirm("Reset the counters?", "Used data, today's data and usage per server start again at zero. The lifetime total is kept.", "Reset counters"))) return;
        const result = await run(null, "usage.reset", {}, "Counters reset");
        if (result) { state.usage = result; render(); }
      };

      root.append(
        ZL.pageHead("usage", "Data usage", "Traffic through the VPN on this computer.", h("button.btn", { type: "button", onclick: reset }, "Reset counters")),
        h("section.panel",
          h("div.figures.num", { style: "margin-bottom:16px" },
            h("div.figure", used, h("span", "Used of your limit")),
            h("div.figure", today, h("span", "Today")),
            h("div.figure", lifetime, h("span", "Lifetime"))),
          meter, meterText),
        h("div.columns",
          h("section.panel", h("div.panel-head", h("h2", "Usage per server")), servers),
          h("form.panel.form", { onsubmit: save },
            ZL.panelHead("limit", "Limit"),
            h("div.form-row", ZL.field("Limit in GB", limit), ZL.field("Warn me at (%)", alert)),
            h("label.toggle", h("span.toggle-text", h("strong", "Stop at 100%"), h("small", "Disconnects the VPN when the limit is reached. With the Kill Switch on, the internet stays blocked.")), stop, h("span.toggle-track")),
            h("div", h("button.btn.primary", { type: "submit" }, "Save limit")))),
      );

      function render() {
        const u = state.usage;
        ZL.set(used, ZL.bytes(u.used));
        ZL.set(today, ZL.bytes(u.today));
        ZL.set(lifetime, ZL.bytes(u.lifetime));
        meter.className = `meter ${u.percent >= 100 ? "stop" : u.percent >= u.alert_percent ? "warn" : ""}`;
        bar.style.width = `${Math.min(100, u.percent)}%`;
        ZL.set(meterText, `${u.percent}% of ${ZL.gigabytes(u.limit_gb)}`);
        const largest = Math.max(1, ...u.servers.map((s) => s.bytes));
        servers.replaceChildren(...(u.servers.length
          ? u.servers.slice(0, 50).map((s) => h("li", { title: `${s.name}: ${ZL.bytes(s.bytes)}` },
              h("div.bar-label", h("span.clip", { style: "flex:1" }, ZL.raw(s.name)), h("span.num", ZL.bytes(s.bytes))),
              h("div.meter", h("i", { style: `width:${(s.bytes / largest) * 100}%` }))))
          : [h("li.muted", "No traffic yet.")]));
      }

      render();
      const refresh = async () => { const result = await run(null, "usage.get"); if (result) { state.usage = result; render(); } };
      const timer = setInterval(() => { if (state.status.phase === "connected") refresh(); }, 3000);
      refresh();
      return { unmount: () => clearInterval(timer) };
    },
  };
})();
