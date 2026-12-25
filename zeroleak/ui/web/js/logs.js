/* Logs: live view and the export that is sent for support. */
"use strict";

(() => {
  const { h, run, state } = ZL;
  const view = { search: "", problems: false };
  const TONES = { warning: "warn", error: "stop", critical: "stop" };

  const lineText = (l) => `${l.time} ${l.level.toUpperCase()} ${l.source}: ${l.text}`;

  ZL.pages.logs = {
    mount(root) {
      const box = h("div.log-view", { tabIndex: 0, "aria-label": "Log" });
      const search = h("input", { type: "search", placeholder: "Search the log", value: view.search, oninput: () => { view.search = search.value; render(); } });
      const problems = h("input", { type: "checkbox", checked: view.problems, onchange: () => { view.problems = problems.checked; render(); } });

      const visible = (l) => (!view.problems || TONES[l.level]) && lineText(l).toLowerCase().includes(view.search.trim().toLowerCase());
      const line = (l) => h("div", { class: TONES[l.level] || "" }, h("time", ZL.raw(`${l.time}  `)), h("span.muted", ZL.raw(`${l.source}  `)), ZL.raw(l.text));
      const atEnd = () => box.scrollHeight - box.scrollTop - box.clientHeight < 40;

      root.append(
        ZL.pageHead("logs", "Logs", "If something goes wrong, export the logs and send the file. Links, passwords and keys are removed; website and server addresses can still appear.",
          h("button.btn", { type: "button", onclick: () => run(null, "logs.open_folder") }, "Open folder"),
          h("button.btn.primary", { type: "button", onclick: (e) => run(e.currentTarget, "logs.export", {}, (path) => `Saved to ${path}`) }, "Export logs")),
        h("div.toolbar", search, h("label.row", { style: "cursor:pointer" }, problems, "Only problems"), h("span.spacer"),
          h("button.btn", { type: "button", onclick: () => ZL.copy(state.logs.filter(visible).map(lineText).join("\n"), "Log copied") }, "Copy"),
          h("button.btn", { type: "button", onclick: async () => { if ((await run(null, "logs.clear")) !== undefined) { state.logs = []; render(); } } }, "Clear view")),
        box,
      );

      function render() {
        box.replaceChildren(...state.logs.filter(visible).map(line));
        box.scrollTop = box.scrollHeight;
      }

      render();
      return {
        log: (entry) => {
          if (!visible(entry)) return;
          const follow = atEnd();
          box.append(line(entry));
          while (box.childElementCount > 1500) box.firstChild.remove();
          if (follow) box.scrollTop = box.scrollHeight;
        },
      };
    },
  };
})();
