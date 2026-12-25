/* Repair: find the cause of a problem, fix it, and manage backups. */
"use strict";

(() => {
  const { h, icon, call, run, toast, state } = ZL;

  const STATUS_ICONS = { ok: ["check", "safe"], warn: ["warning", "warn"], fail: ["warning", "stop"], info: ["info", "muted"] };
  const memory = { reference: "", result: null };

  function references() {
    const targets = ZL.restoreTargets().filter((t) => t.value !== "session").map((t) => ({ value: t.value, label: t.value === "home" ? `My default location (${t.text})` : t.title }));
    const others = ZL.restorableBackups().filter((b) => b.kind !== "first_run").map((b) => ({ value: b.id, label: ZL.list([ZL.translate(ZL.backupName(b)), ZL.when(b.created_at)]) }));
    return [...targets, ...others];
  }

  ZL.pages.repair = {
    mount(root, options = {}) {
      const referenceHolder = h("div", { style: "flex:1;min-width:240px" });
      const start = h("button.btn.primary", { type: "button", onclick: () => diagnose() }, "Find the problem");
      const progress = h("p.muted", { "aria-live": "polite", hidden: true });
      const result = h("div.stack", { style: "margin-top:18px" });
      const backups = h("ul.list");
      let referenceBox;

      const backUp = h("button.btn", { type: "button", onclick: async () => {
        const label = h("input", { type: "text", maxLength: 80, placeholder: "Before a Windows update" });
        const saved = await ZL.dialog({
          title: "Back up now",
          text: "Saves DNS, firewall defaults, time zone, region, format and location service.",
          body: ZL.field("Name (optional)", label),
          actions: [{ label: "Cancel", value: null }, { label: "Create backup", kind: "primary", run: () => call("backups.create", { label: label.value }) }],
        });
        if (saved) toast("Backup created", "success");
      } }, "Back up now");

      const tool = (name, label, question) => h("button.btn", { type: "button", onclick: async (event) => {
        const button = event.currentTarget;
        if (question && !(await ZL.confirm(`${label}?`, question, label, "primary"))) return;
        run(button, "repair.tool", { name }, (message) => message);
      } }, label);

      root.append(
        ZL.pageHead("repair", "Repair", "Find out why the internet or the VPN does not work, and undo any change to Windows."),
        h("section.panel",
          ZL.panelHead("diagnose", "What is wrong?", "Checks VPN, internet, DNS, firewall and Windows settings. Nothing is changed until you choose a fix."),
          h("div.row", { style: "align-items:flex-end" }, referenceHolder, start), progress, result),
        h("section.panel",
          ZL.panelHead("backups", "Backups", "The first one is kept forever. A new one is made before every connection.", backUp),
          backups),
        h("section.panel",
          ZL.panelHead("tools", "Network tools"),
          h("div.row",
            tool("flush_dns", "Clear DNS cache"),
            tool("renew", "Request a new address", "The internet connection is interrupted for a few seconds."),
            tool("reset_stack", "Reset network", "Resets the Windows network components. Fixed IP settings are removed and you have to restart the computer. Use it only when nothing else helps."))),
      );

      function renderReferences() {
        const options = references();
        if (!options.some((o) => o.value === memory.reference)) memory.reference = options[0]?.value || "";
        referenceBox = ZL.selectBox(options, memory.reference, () => { memory.reference = referenceBox.value; });
        referenceHolder.replaceChildren(ZL.field("Compare Windows with", referenceBox));
        start.disabled = !options.length;
      }

      async function diagnose() {
        progress.hidden = false;
        ZL.set(progress, "Checking");
        result.replaceChildren();
        const answer = await run(start, "repair.diagnose", { reference: memory.reference });
        progress.hidden = true;
        if (answer) { memory.result = answer; renderResult(); }
      }

      async function repair(fixes, button) {
        progress.hidden = false;
        const answer = await run(button, "repair.run", { fixes, reference: memory.reference });
        progress.hidden = true;
        if (!answer) return;
        const failed = answer.filter((a) => !a.ok);
        if (failed.length) toast(ZL.raw(failed.map((f) => `${ZL.translate(f.title)}: ${ZL.translate(f.error)}`).join("\n")), "error");
        else toast(answer.length === 1 ? "Repaired. Checking again." : `${answer.length} problems repaired. Checking again.`, "success");
        diagnose();
      }

      function fixButton(check) {
        if (!check.fix || !["warn", "fail"].includes(check.status)) return h("span");
        return h("button.btn.small", { type: "button", onclick: (e) => (check.fix === "core" ? ZL.coreDialog(diagnose) : repair([check.fix], e.currentTarget)) }, check.fix === "core" ? "Install" : "Fix");
      }

      function renderResult() {
        const data = memory.result;
        if (!data) return;
        const fixes = data.fixes.filter((f) => f !== "core");
        const groups = [...new Set(data.checks.map((c) => c.group))];
        const connected = state.status.phase === "connected";
        result.replaceChildren(
          data.cause
            ? h("div.callout", { class: data.checks.some((c) => c.status === "fail") ? "stop" : "warn" },
                h("div.row", h("div", { style: "flex:1;min-width:260px" }, h("h3", `Most likely cause: ${data.cause.title}`), h("p", data.cause.detail), data.cause.advice && h("p", data.cause.advice)),
                  fixes.length ? h("button.btn.primary", { type: "button", disabled: connected, onclick: (e) => repair(fixes, e.currentTarget) }, fixes.length === 1 ? "Fix it" : `Fix all ${fixes.length}`) : null),
                connected && fixes.length ? h("p", "Disconnect the VPN before repairing Windows settings.") : null)
            : h("div.callout.safe", h("h3", "No problem found"), h("p", `Your internet and Windows settings are fine, compared with ${data.reference}.`)),
          ...groups.map((group) => h("div", h("h3", { style: "margin-top:6px" }, group),
            h("ul.checks", data.checks.filter((c) => c.group === group).map((c) => {
              const [name, tone] = STATUS_ICONS[c.status];
              return h("li", icon(name, tone), h("div", h("h3", c.title), h("p", c.detail, " ", c.advice)), fixButton(c));
            })))));
      }

      async function restore(backup) {
        const target = backup.kind === "first_run" ? "first_run" : backup.id;
        const preview = await run(null, "backups.preview", { target });
        if (!preview) return;
        const connected = state.status.phase === "connected";
        await ZL.dialog({
          title: `Restore the backup from ${ZL.when(backup.created_at)}?`,
          text: connected ? "The VPN is disconnected first." : preview.differences.length ? "These settings will change:" : "These settings already match. The firewall and DNS are set again anyway.",
          body: h("div.stack",
            backup.taint.length ? h("div.callout.warn", h("h3", "Made while a VPN was active"), h("p", backup.taint.map((reason) => ZL.translate(reason)).join(". "))) : null,
            preview.differences.length ? ZL.differenceList(preview.differences) : null),
          actions: [{ label: "Cancel", value: null }, { label: "Restore", kind: "primary", run: () => call("backups.restore", { target }) }],
        });
      }

      function renderBackups() {
        const ordered = [...state.backups].sort((a, b) => (b.kind === "first_run" && b.this_machine) - (a.kind === "first_run" && a.this_machine));
        backups.replaceChildren(...(ordered.length ? ordered.map((b) =>
          h("li",
            h("div.grow", h("strong", ZL.backupName(b)), " ", b.kind === "first_run" && h("span.tag", "Kept forever"), " ", b.taint.length > 0 && h("span.tag.warn", { title: b.taint.join(". ") }, "VPN was active"), " ", !b.this_machine && h("span.tag", "Other computer"),
              h("small", ZL.raw(`${ZL.when(b.created_at)}. ${ZL.list([b.timezone, ZL.translate(b.region), `DNS ${ZL.translate(b.dns)}`])}`))),
            b.this_machine && h("button.btn.small", { type: "button", onclick: () => restore(b) }, "Restore"),
            !(b.kind === "first_run" && b.this_machine) && h("button.btn.small.quiet.icon-only", { type: "button", "aria-label": `Delete backup from ${ZL.when(b.created_at)}`, onclick: async () => {
              if (await ZL.confirm("Delete this backup?", `${ZL.backupName(b)}, ${ZL.when(b.created_at)}. This cannot be undone.`, "Delete backup")) run(null, "backups.delete", { id: b.id }, "Backup deleted");
            } }, icon("cross"))))
          : [h("li.muted", state.ready ? "No backup yet." : "Making the first backup.")]));
      }

      renderReferences();
      renderBackups();
      renderResult();
      if (options.diagnose && !start.disabled) diagnose();
      return {
        backups: () => { renderBackups(); renderReferences(); },
        settings: renderReferences,
        ready: () => { renderBackups(); renderReferences(); },
        status: renderResult,
        diagnosis_progress: (text) => { ZL.set(progress, text); },
      };
    },
  };
})();
