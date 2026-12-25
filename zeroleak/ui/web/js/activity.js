/* Activity: open connections per program, and packet capture. */
"use strict";

(() => {
  const { h, call, run, state } = ZL;
  const view = { tab: "connections", app: "", route: "", search: "", paused: false, frozen: [], packetSearch: "", showControl: false };

  const table = (columns, rows) =>
    h("table",
      h("thead", h("tr", columns.map(([label, width, className]) => h("th", { style: width ? `width:${width}` : "", class: className || "" }, h("span", label))))),
      h("tbody", rows));

  // ------------------------------------------------------------------ connections

  function connectionsTab(root) {
    const appBox = h("select", { "aria-label": "Program", onchange: () => { view.app = appBox.value; render(); } });
    const routeBox = ZL.selectBox([{ value: "", label: "All routes" }, { value: "vpn", label: "Through VPN" }, { value: "direct", label: "Direct" }], view.route, () => { view.route = routeBox.value; render(); });
    routeBox.setAttribute("aria-label", "Route");
    const search = h("input", { type: "search", placeholder: "Filter by website or address", value: view.search, oninput: () => { view.search = search.value; render(); } });
    const pause = h("button.btn", { type: "button", onclick: () => { view.paused = !view.paused; view.frozen = state.connections; render(); } });
    const reset = h("button.btn", { type: "button", onclick: (e) => run(e.currentTarget, "connection.reset_all", {}, "All connections were reset") }, "Reset connections");
    const body = h("div.table-wrap");
    const known = new Set();
    root.append(h("div.toolbar", appBox, routeBox, search, h("span.spacer"), pause, reset, ZL.helpButton("connections")), body);

    function render() {
      const items = view.paused ? view.frozen : state.connections;
      const before = known.size;
      for (const c of items) known.add(c.app);
      if (known.size !== before || !appBox.options.length) {
        appBox.replaceChildren(h("option", { value: "" }, "All programs"), ...[...known].sort((a, b) => a.localeCompare(b)).map((a) => h("option", { value: a }, a)));
        appBox.value = known.has(view.app) ? view.app : "";
      }
      ZL.set(pause, view.paused ? "Resume" : "Pause");
      reset.disabled = state.status.phase !== "connected";

      const needle = view.search.trim().toLowerCase();
      const visible = items.filter((c) =>
        (!view.app || c.app === view.app) && (!view.route || (view.route === "direct") === c.direct) && `${c.app} ${c.host}:${c.port}`.toLowerCase().includes(needle));
      if (!visible.length) {
        const connected = state.status.phase === "connected";
        body.replaceChildren(h("div.empty", h("h3", connected ? "No matching connections" : "Nothing to show yet"),
          h("p", connected ? "Connections appear here as programs use the internet." : "Connect the VPN to see which program talks to which website.")));
        return;
      }
      body.replaceChildren(table(
        [["Program", "24%"], ["Website or address"], ["Type", "76px"], ["Route", "104px"], ["Download", "110px", "right"], ["Upload", "110px", "right"]],
        visible.map((c) => h("tr",
          h("td.ltr", { title: c.app }, ZL.raw(c.app)),
          h("td.selectable.ltr", { title: c.host }, ZL.raw(`${c.host}${c.port ? `:${c.port}` : ""}`)),
          h("td", c.network),
          h("td", c.direct ? h("span.tag.warn", "Direct") : h("span.tag.safe", "VPN")),
          h("td.right.num", ZL.bytes(c.down)),
          h("td.right.num", ZL.bytes(c.up))))));
    }

    render();
    return { telemetry: () => { if (!view.paused) render(); }, status: render };
  }

  // ------------------------------------------------------------------ packets

  function packetsTab(root) {
    const start = h("button.btn.primary", { type: "button", onclick: toggle });
    const clear = h("button.btn", { type: "button", onclick: async () => { await run(null, "capture.clear"); showDetail(null); refresh(); } }, "Clear");
    const search = h("input", { type: "search", placeholder: "Website, address, program or content", value: view.packetSearch, oninput: () => { view.packetSearch = search.value; refresh(); } });
    const control = h("input", { type: "checkbox", checked: view.showControl, onchange: () => { view.showControl = control.checked; refresh(); } });
    const status = h("span.muted"), body = h("div.table-wrap", { style: "max-height:44vh" }), detail = h("section.panel", { hidden: true });
    let selected = 0, lastKey = "", busy = false;

    root.append(
      h("div.toolbar", start, clear, search, h("label.row", { style: "cursor:pointer" }, control, "Show empty control packets"), h("span.spacer"), status, ZL.helpButton("packets")),
      body, detail);

    async function toggle() {
      const answer = await run(start, state.capture.running ? "capture.stop" : "capture.start");
      if (answer) { state.capture = answer; refresh(); }
    }

    async function showDetail(id) {
      selected = id || 0;
      if (!id) { detail.hidden = true; return; }
      const p = await run(null, "capture.detail", { id });
      if (!p) return;
      const say = ZL.translate;
      const report = [
        [p.time, say(p.outbound ? "Sent" : "Received"), p.process, p.protocol].join("  "),
        say(`Address: ${p.address} (${p.remote_ip})  Payload: ${p.size} bytes`), "",
        ...(p.text ? [say("Content:"), p.text, ""] : []), say("Hex:"), p.hex,
      ].join("\n");
      detail.replaceChildren(
        h("div.panel-head", h("div", h("h2", p.address), h("p", p.outbound ? `Sent by ${p.process} at ${p.time}, ${p.protocol}, ${p.size} bytes` : `Received by ${p.process} at ${p.time}, ${p.protocol}, ${p.size} bytes`)), h("span.spacer"),
          h("button.btn.small", { type: "button", onclick: () => ZL.copy(report, "Packet copied") }, "Copy"),
          h("button.btn.small", { type: "button", onclick: () => showDetail(null) }, "Close")),
        p.text && h("pre.payload", ZL.raw(p.text)), h("pre.payload", ZL.raw(p.hex)));
      detail.hidden = false;
    }

    async function refresh() {
      if (busy) return;
      busy = true;
      try {
        const data = await call("capture.rows", { search: view.packetSearch, show_control: view.showControl });
        state.capture = { running: data.running, interface: data.interface, count: data.count };
        ZL.set(start, data.running ? "Stop capture" : "Start capture");
        ZL.set(status, data.running ? `${data.count} packets on ${data.interface}` : data.count ? `Stopped, ${data.count} packets` : "Off");
        const key = `${data.rows[0]?.id}/${data.rows.length}/${selected}/${view.packetSearch}/${view.showControl}/${data.running}`;
        if (key === lastKey) return;
        lastKey = key;
        if (!data.rows.length) {
          body.replaceChildren(h("div.empty", h("h3", data.count ? "No matching packets" : data.running ? "Waiting for traffic" : "Capture is off"),
            h("p", "See what programs send and receive. Encrypted content cannot be read, only its destination.")));
          return;
        }
        body.replaceChildren(table(
          [["Time", "88px"], ["", "88px"], ["Program", "17%"], ["Type", "78px"], ["Website or address", "27%"], ["Content"]],
          data.rows.map((p) => h("tr", {
            tabIndex: 0, class: p.id === selected ? "selected" : "",
            onclick: () => showDetail(p.id), onkeydown: (e) => { if (e.key === "Enter") showDetail(p.id); },
          }, h("td.num", p.time), h("td.muted", p.outbound ? "Sent" : "Received"), h("td.ltr", { title: p.process }, ZL.raw(p.process)), h("td", p.protocol), h("td.ltr", { title: p.address }, ZL.raw(p.address)), h("td.muted", { title: p.summary }, p.summary)))));
      } catch (error) {
        ZL.set(status, error.message);
      } finally {
        busy = false;
      }
    }

    refresh();
    const timer = setInterval(() => { if (state.capture.running) refresh(); }, 700);
    return { status: refresh, unmount: () => clearInterval(timer) };
  }

  ZL.pages.activity = {
    mount(root) {
      const tabs = h("div.tabs"), content = h("div");
      let current = null;
      const show = (name) => {
        view.tab = name;
        current?.unmount?.();
        content.replaceChildren();
        for (const button of tabs.children) button.setAttribute("aria-pressed", String(button.value === name));
        current = (name === "packets" ? packetsTab : connectionsTab)(content);
      };
      tabs.append(
        h("button", { type: "button", value: "connections", onclick: () => show("connections") }, "Connections"),
        h("button", { type: "button", value: "packets", onclick: () => show("packets") }, "Packets"));
      root.append(ZL.pageHead("activity", "Activity", "Which program uses the internet, where it connects, and by which route.", tabs), content);
      show(view.tab);
      return { telemetry: () => current.telemetry?.(), status: () => current.status?.(), unmount: () => current.unmount?.() };
    },
  };
})();
