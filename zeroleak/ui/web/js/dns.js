/* The DNS changer: a list of DNS servers, the one in use, and the check after every change. */
"use strict";

(() => {
  const { h, icon, raw, run, state } = ZL;

  const GROUPS = { own: "Own", standard: "Standard", secure: "Blocks dangerous sites", family: "For families" };
  const COLUMNS = [
    { key: "name", label: "Name", value: (d) => d.name.toLowerCase() },
    { key: "group", label: "Kind", width: "184px", value: (d) => Object.keys(GROUPS).indexOf(d.group) },
    { key: "servers", label: "Addresses", width: "30%", value: (d) => d.servers[0] },
    { key: "ms", label: "Answer time", width: "118px", numeric: true, value: (d) => state.dnsTimes[d.id] || null },
  ];
  const view = { sort: "", reverse: false, search: "", group: "", testing: false };

  state.dnsTimes = {}; // id: milliseconds, 0 when there is no answer
  ZL.dnsMode = () => state.settings?.app_mode === "dns";

  const short = (item) => item.servers.filter((address) => !address.includes(":")).join(", ");

  // ------------------------------------------------------------------ change and check

  const adapterList = (adapters) => h("ul.list", adapters.map((a) => h("li", h("div.grow", h("strong", raw(a.name)), h("small", h("bdi.mono", raw(a.servers || "—")))))));

  function resultOf(result) {
    const body = h("div",
      result.operator && h("p.muted", "Websites now see questions from: ", h("strong", raw(result.operator))),
      adapterList(result.adapters),
    );
    const report = [`DNS: ${result.name}`, ...result.adapters.map((a) => `${a.name}: ${a.servers}`), `${result.ms} ms`, result.operator].filter(Boolean).join("\n");
    if (result.redirected) return { verdict: "warn", title: "Changed, but the same operator answers", text: "Windows uses the new servers. Your provider seems to answer in their place, so blocked websites may stay blocked. The VPN mode helps against that.", body, report };
    if (result.others.length) return { verdict: "warn", title: "Changed, with one exception", text: `Your router also offers a DNS over IPv6 (${result.others.join(", ")}), and Windows may ask it too. Choose a DNS that has IPv6 addresses to avoid that.`, body, report };
    return { verdict: "safe", title: `Windows uses ${result.name}`, text: "Everything was read again from Windows after the change.", body, report };
  }

  ZL.useDns = (item) => ZL.runJob({
    kind: "dns_change", title: raw(`DNS: ${item.name}`), text: "Only the DNS of Windows changes. Your former DNS is saved first.",
    command: "dns.apply", payload: { id: item.id }, finish: resultOf,
  });

  const checkAgain = () => ZL.runJob({ kind: "dns_check", title: "Check the DNS", text: "Reads everything from Windows again. Nothing is changed.", command: "dns.check", finish: resultOf });

  ZL.restoreDns = () => ZL.runJob({
    kind: "dns_back", title: "Restore my former DNS", text: "Every network adapter gets back what it had before.", command: "dns.restore",
    finish: (result) => ({
      verdict: result.works ? "safe" : "warn", title: "Your former DNS is back",
      text: result.works ? "Everything was read again from Windows after the change." : "Windows finds no websites at the moment. Check your internet connection.",
      body: adapterList(result.adapters),
    }),
  });

  // ------------------------------------------------------------------ list

  function addForm() {
    const name = h("input", { type: "text", maxLength: 60, placeholder: "My DNS" });
    const servers = h("input", { type: "text", dir: "ltr", placeholder: "1.1.1.1, 1.0.0.1", autocomplete: "off", spellcheck: false });
    ZL.dialog({
      title: "Add DNS",
      body: h("div.form", ZL.field("Name", name), ZL.field("Addresses", servers, "One to four addresses with a comma between them. IPv6 addresses are allowed too.")),
      actions: [
        { label: "Cancel", value: null },
        { label: "Add", kind: "primary", run: () => ZL.call("dns.add", { name: name.value, servers: servers.value }) },
      ],
    });
    name.focus();
  }

  async function remove(item) {
    const text = item.group === "own" ? "You can add it again at any time." : "You can bring the entries of the original list back at any time.";
    if (await ZL.confirm(raw(`${ZL.translate("Delete")} ${item.name}?`), text, "Delete")) await run(null, "dns.delete", { id: item.id }, "DNS deleted");
  }

  function sorted(items) {
    const column = COLUMNS.find((c) => c.key === view.sort);
    if (!column) return items;
    return [...items].sort((left, right) => {
      const a = column.value(left), b = column.value(right);
      if (a === null || b === null) return (a === null) - (b === null); // no answer: at the end
      const order = typeof a === "number" ? a - b : a.localeCompare(b, undefined, { numeric: true });
      return view.reverse ? -order : order;
    });
  }

  function timeCell(item) {
    const ms = state.dnsTimes[item.id];
    if (ms === undefined) return h("span.muted", view.testing ? "Testing" : "—");
    return ms ? ZL.ms(ms) : h("span.stop", "No answer");
  }

  ZL.pages.dns = {
    mount(root) {
      const headline = h("h1"), sub = h("p.sub.selectable"), actions = h("div.hero-actions"), facts = h("ul.list"), former = h("section.panel", ZL.panelHead("dns_former", "Your former DNS", "It comes back when you press the button above or close ZeroLeak."), facts);
      const notice = h("div");
      const search = h("input", { type: "search", placeholder: "Search DNS", value: view.search, "aria-label": "Search DNS" });
      const group = ZL.selectBox([{ value: "", label: "All kinds" }, ...Object.entries(GROUPS).map(([value, label]) => ({ value, label }))], view.group, () => { view.group = group.value; renderTable(); });
      group.setAttribute("aria-label", ZL.translate("Kind"));
      const testAll = h("button.btn", { type: "button", onclick: test }, "Find the fastest");
      const table = h("div.table-wrap");
      search.addEventListener("input", () => { view.search = search.value; renderTable(); });

      root.append(
        h("section.hero", h("div", h("div.title-line", headline, ZL.helpButton("dns_changer")), sub), actions),
        notice,
        former,
        h("section",
          h("div.toolbar", search, group, h("span.spacer"), testAll,
            h("button.btn.primary", { type: "button", onclick: addForm }, icon("plus"), "Add DNS"),
            h("button.btn.icon-only", {
              type: "button", "aria-label": "More options",
              onclick: (event) => ZL.menu(event, [{ label: "Bring back deleted entries", run: () => run(null, "dns.bring_back", {}, "The original list is complete again") }]),
            }, icon("more"))),
          table),
      );

      async function test() {
        view.testing = true;
        state.dnsTimes = {};
        testAll.disabled = true;
        testAll.classList.add("busy");
        renderTable();
        await run(null, "dns.test", {}, (count) => `${count} DNS servers answer`);
        Object.assign(view, { testing: false, sort: "ms", reverse: false });
        if (!root.contains(table)) return;
        testAll.disabled = false;
        testAll.classList.remove("busy");
        renderTable();
      }

      function renderHero() {
        const { active, items, adapters, changed_by_others: changed } = state.dns, off = state.status.phase === "disconnected";
        const button = (label, onclick, kind = "") => h("button.btn", { type: "button", class: kind, onclick }, label);
        ZL.set(headline, active ? raw(active.name) : off ? "DNS changer" : "The VPN is on");
        headline.className = active ? "safe" : "";
        if (active) sub.replaceChildren(h("bdi.ltr", raw(active.servers.join("  ·  "))));
        else ZL.set(sub, off ? "Choose a DNS below. Your address and your traffic stay as they are." : "Windows uses the DNS inside the tunnel. Disconnect the VPN to choose another one.");
        const last = items.find((d) => d.id === state.settings.dns_choice);
        actions.replaceChildren(...(active
          ? [button("Restore my former DNS", ZL.restoreDns, "primary"), button("Check again", checkAgain)]
          : off
            ? [last && button(`Use ${last.name}`, () => ZL.useDns(last), "primary")]
            : [button("Open the VPN", () => ZL.setMode("vpn"), "primary")]).filter(Boolean));
        former.hidden = !active;
        facts.replaceChildren(...adapters.map((a) => h("li", h("div.grow", h("strong", raw(a.name)), h("small", a.own ? raw(a.former) : "Automatic, from the router")))));
        notice.replaceChildren(...(active && changed
          ? [h("div.notice", icon("warning"), h("div", h("strong", "Another program has changed the DNS"), h("p", "Windows no longer uses the DNS that you chose here.")),
            h("button.btn.small", { type: "button", onclick: () => ZL.useDns(active) }, "Use it again"))]
          : []));
      }

      function row(item) {
        const active = item.id === state.dns.active?.id;
        return h("tr", {
          tabIndex: 0, class: active ? "active" : "", ondblclick: () => ZL.useDns(item),
          onkeydown: (event) => {
            if (event.target !== event.currentTarget) return;
            if (event.key === "Enter") ZL.useDns(item);
            if (event.key === "Delete") remove(item);
          },
        },
          h("td", { title: raw(item.name) }, h("bdi", raw(item.name)), active && h("span.tag.safe", { style: "margin-inline-start:8px" }, "In use")),
          h("td.muted", GROUPS[item.group]),
          h("td.mono.ltr", { title: raw(item.servers.join("\n")) }, raw(short(item))),
          h("td.right.num", timeCell(item)),
          h("td.right",
            h("button.btn.small", { type: "button", onclick: () => ZL.useDns(item) }, active ? "Set again" : "Use"),
            h("button.btn.small.quiet.icon-only", { type: "button", disabled: active, "aria-label": `Delete ${item.name}`, onclick: () => remove(item) }, icon("cross"))));
      }

      function renderTable() {
        const needle = view.search.trim().toLowerCase();
        const visible = sorted(state.dns.items.filter((d) => (!view.group || d.group === view.group) && `${d.name} ${d.servers.join(" ")}`.toLowerCase().includes(needle)));
        if (!visible.length) {
          table.replaceChildren(h("div.empty", h("h3", "No DNS found"), h("p", "Change the search, or add your own DNS.")));
          return;
        }
        const head = COLUMNS.map((c) =>
          h("th", { style: c.width ? `width:${c.width}` : "", class: c.numeric ? "right" : "", "aria-sort": view.sort === c.key ? (view.reverse ? "descending" : "ascending") : null },
            h("button", { type: "button", onclick: () => {
              view.reverse = view.sort === c.key && !view.reverse;
              view.sort = c.key;
              renderTable();
            } }, c.label, view.sort === c.key ? (view.reverse ? " ↓" : " ↑") : "")));
        table.replaceChildren(h("table.dns-list", h("thead", h("tr", head, h("th", { style: "width:148px" }, h("span", " ")))), h("tbody", visible.map(row))));
      }

      const render = () => { renderHero(); renderTable(); };
      testAll.disabled = view.testing;
      render();
      return { dns: render, dns_tested: renderTable, status: renderHero, settings: renderHero };
    },
  };
})();
