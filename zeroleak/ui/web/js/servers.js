/* Servers: sortable list with import, tests and connect. */
"use strict";

(() => {
  const { h, icon, raw, call, run, state } = ZL;

  const COLUMNS = [
    { key: "name", label: "Name", value: (s) => s.name.toLowerCase() },
    { key: "protocol", label: "Protocol", width: "118px", value: (s) => s.protocol.toLowerCase() },
    { key: "address", label: "Address", width: "22%", value: (s) => `${s.server}:${s.port}`.toLowerCase() },
    { key: "ping", label: "Ping", width: "104px", numeric: true, value: (s) => (s.ping > 0 ? s.ping : null) },
    { key: "kbps", label: "100 KB test", width: "124px", numeric: true, descending: true, value: (s) => (s.kbps > 0 ? s.kbps : null) },
  ];

  const view = { sort: "", reverse: false, search: "" };
  const progress = { ping: "", speed: "" };

  function sorted(items) {
    const column = COLUMNS.find((c) => c.key === view.sort);
    if (!column) return items;
    return [...items].sort((left, right) => {
      const a = column.value(left), b = column.value(right);
      if (a === null || b === null) return (a === null) - (b === null); // untested servers stay at the end
      const order = typeof a === "number" ? a - b : a.localeCompare(b);
      return view.reverse ? -order : order;
    });
  }

  const pingCell = (s) =>
    s.problem ? h("span.muted", { title: s.problem }, "Not supported") :
    s.needs ? h("span.muted", { title: "This server needs one more part. Press Connect to install it." }, s.needs === "xray" ? "Needs Xray" : "Needs libcronet") :
    s.testing_ping ? h("span.muted", "Testing") : s.ping > 0 ? ZL.ms(s.ping) : s.ping === 0 ? h("span.stop", "No answer") : h("span.muted", "—");
  const speedCell = (s) =>
    s.testing_speed ? h("span.muted", "Testing") : s.kbps > 0 ? ZL.kbps(s.kbps) : s.kbps === 0 ? h("span.stop", "Failed") : h("span.muted", "—");

  async function remove(server) {
    if (await ZL.confirm(`Delete ${server.name}?`, "The server is removed from your list.", "Delete server")) {
      await run(null, "servers.delete", { ids: [server.id] }, "Server deleted");
    }
  }

  const copyLinks = (ids) => run(null, "servers.copy_links", { ids }, (count) => (count === 1 ? "Link copied" : `${count} links copied`));

  ZL.pages.servers = {
    mount(root) {
      const search = h("input", { type: "search", placeholder: "Search servers", value: view.search, "aria-label": "Search servers" });
      const count = h("span.muted");
      const pingAll = h("button.btn", { type: "button", onclick: () => run(null, "servers.toggle_batch", { kind: "ping" }) });
      const speedAll = h("button.btn", { type: "button", onclick: () => run(null, "servers.toggle_batch", { kind: "speed" }) });
      const refresh = h("button.btn", { type: "button" }, "Update subscription");
      const table = h("div.table-wrap");
      const notes = h("p.muted");
      const goal = ZL.selectBox([{ value: "balanced", label: "Balanced" }, { value: "ping", label: "Low ping" }, { value: "speed", label: "High speed" }], state.settings.smart_goal,
        () => run(null, "settings.update", { smart_goal: goal.value }));
      goal.style.width = "auto";

      refresh.addEventListener("click", async () => {
        refresh.disabled = true;
        refresh.classList.add("busy");
        try {
          ZL.importResult(await ZL.withCertificateCheck((allow) => call("servers.refresh_subscription", { allow_invalid_certificate: allow })));
        } catch (error) {
          ZL.toast(error.message, "error");
        } finally {
          refresh.disabled = false;
          refresh.classList.remove("busy");
        }
      });
      search.addEventListener("input", () => { view.search = search.value; renderTable(); });

      root.append(
        ZL.pageHead("servers", "Servers", "Double-click a server to connect. Right-click it for more options.",
          refresh, h("button.btn.primary", { type: "button", onclick: () => ZL.serverForm() }, icon("plus"), "Add server")),
        h("div.toolbar", search, count, h("span.spacer"), pingAll, speedAll,
          h("button.btn.icon-only", {
            type: "button", "aria-label": "More options",
            onclick: (event) => ZL.menu(event, [
              { label: "Copy all server links", run: () => copyLinks([]) },
              { label: "Delete servers that failed", run: deleteFailed },
              { label: "Forget anti-filter methods", run: () => run(null, "tactics.forget", {}, "The app will search for the best method again") },
              { label: "Delete all servers", danger: true, run: deleteAll },
            ]),
          }, icon("more"))),
        table,
        notes,
        h("section.panel",
          ZL.toggle("auto_failover", "Switch servers automatically", "If a server stops answering, ZeroLeak reconnects through the next best one. Your traffic stays blocked meanwhile."),
          h("div.toggle-row", h("div.toggle", h("span.toggle-text", h("strong", "What matters most for the best server?"), h("small", "Used by the button Connect to the best server.")),
            goal), ZL.helpButton("smart"))),
      );

      async function deleteAll() {
        const total = state.servers.items.length;
        if (total && (await ZL.confirm(`Delete all ${total} servers?`, "Subscriptions can be loaded again, manually added servers cannot.", "Delete all"))) {
          run(null, "servers.clear", {}, "All servers deleted");
        }
      }

      async function deleteFailed() {
        const failed = state.servers.items.filter((s) => s.kbps === 0 || (s.ping === 0 && s.kbps < 0));
        if (!failed.length) return ZL.toast("No server has failed a test");
        if (await ZL.confirm(`Delete ${failed.length} failed servers?`, "They did not pass their last ping or 100 KB test.", "Delete failed")) {
          run(null, "servers.delete", { ids: failed.map((s) => s.id) }, "Failed servers deleted");
        }
      }

      function contextMenu(event, server) {
        run(null, "servers.select", { id: server.id });
        ZL.menu(event, [
          { label: "Connect", run: () => ZL.connect(server.id) },
          { label: "Edit", run: () => ZL.serverForm({ id: server.id }) },
          { label: "Copy link", run: () => copyLinks([server.id]) },
          "-",
          { label: "Test ping", run: () => run(null, "test.ping", { id: server.id }) },
          { label: "Test 100 KB download", run: () => run(null, "test.speed", { id: server.id }) },
          "-",
          { label: "Delete", danger: true, run: () => remove(server) },
        ]);
      }

      function row(server) {
        const active = server.id === state.status.active_id && state.status.phase === "connected";
        const selected = server.id === state.servers.selected;
        return h("tr", {
          tabIndex: 0,
          class: `${selected ? "selected" : ""} ${active ? "active" : ""}`,
          onclick: () => { if (!selected) run(null, "servers.select", { id: server.id }); },
          ondblclick: () => ZL.connect(server.id),
          oncontextmenu: (event) => contextMenu(event, server),
          onkeydown: (event) => {
            if (event.target !== event.currentTarget) return;
            if (event.key === "Enter") ZL.connect(server.id);
            if (event.key === "Delete") remove(server);
          },
        },
          h("td", { title: raw(server.name) }, h("bdi", raw(server.name)), active && h("span.tag.safe", { style: "margin-left:8px" }, "Connected")),
          h("td", server.protocol),
          h("td.mono.ltr", { title: `${server.server}:${server.port}` }, `${server.server}:${server.port}`),
          h("td.right.num", pingCell(server)),
          h("td.right.num", speedCell(server)),
          h("td.right",
            h("button.btn.small", { type: "button", onclick: (event) => { event.stopPropagation(); ZL.connect(server.id); } }, active ? "Reconnect" : "Connect"),
            h("button.btn.small.quiet.icon-only", { type: "button", "aria-label": `More options for ${server.name}`, onclick: (event) => { event.stopPropagation(); contextMenu(event, server); } }, icon("more"))));
      }

      function renderTable() {
        const { items, batch } = state.servers;
        const needle = view.search.trim().toLowerCase();
        const visible = sorted(items.filter((s) => `${s.name} ${s.protocol} ${s.server}`.toLowerCase().includes(needle)));
        ZL.set(count, needle ? `${visible.length} of ${items.length}` : `${items.length} servers`);
        notes.hidden = !state.servers.notes.length;
        ZL.set(notes, raw(state.servers.notes.join("   ")));
        refresh.hidden = !state.servers.has_subscription;
        ZL.set(pingAll, batch.includes("ping") ? `Stop ping test ${progress.ping}` : "Ping all");
        ZL.set(speedAll, batch.includes("speed") ? `Stop 100 KB test ${progress.speed}` : "Test all (100 KB)");
        pingAll.disabled = speedAll.disabled = !items.length;

        if (!visible.length) {
          table.replaceChildren(h("div.empty",
            h("h3", items.length ? "No server matches your search" : "No servers yet"),
            h("p", items.length ? "Try a different name or protocol." : "Paste a server link or a subscription address from your provider."),
            !items.length && h("button.btn.primary", { type: "button", onclick: () => ZL.serverForm() }, "Add server")));
          return;
        }
        const focusedRow = document.activeElement?.closest?.("tr");
        const focusedIndex = focusedRow && table.contains(focusedRow) ? focusedRow.sectionRowIndex : -1;
        const head = COLUMNS.map((c) =>
          h("th", { style: c.width ? `width:${c.width}` : "", class: c.numeric ? "right" : "", "aria-sort": view.sort === c.key ? (view.reverse ? "descending" : "ascending") : null },
            h("button", { type: "button", onclick: () => {
              view.reverse = view.sort === c.key ? !view.reverse : Boolean(c.descending);
              view.sort = c.key;
              renderTable();
            } }, c.label, view.sort === c.key ? (view.reverse ? " ↓" : " ↑") : "")));
        const body = h("tbody", visible.map(row));
        table.replaceChildren(h("table.servers", h("thead", h("tr", head, h("th", { style: "width:var(--action-column)" }, h("span", " ")))), body));
        if (focusedIndex >= 0) body.rows[focusedIndex]?.focus({ preventScroll: true });
      }

      renderTable();
      return {
        servers: () => { for (const kind of ["ping", "speed"]) if (!state.servers.batch.includes(kind)) progress[kind] = ""; renderTable(); },
        server_tested: (data) => { progress[data.kind] = `${data.done}/${data.total}`; renderTable(); },
        status: renderTable,
        settings: renderTable,
      };
    },
  };
})();
