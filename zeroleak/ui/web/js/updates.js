/* Versions of the app: what is new, installing one, going back. */
"use strict";

(() => {
  const { h, icon, raw, call, run, toast, dialog, state } = ZL;

  const find = (version) => state.update.versions.find((item) => item.version === version);
  // The list begins with the newest version.
  const isOlder = (version) => state.update.versions.indexOf(find(version)) > state.update.versions.indexOf(find(state.update.version));
  const notesOf = (version) => find(version)?.notes || [];
  const notesList = (version) => h("ul.version-notes", notesOf(version).map((line) => h("li", { dir: "auto" }, ZL.prose(line))));

  // ------------------------------------------------------------------ dialogs

  ZL.showNotes = (version) => dialog({
    title: `What is new in version ${version}`,
    body: notesList(version),
    actions: [{ label: "Got it", kind: "primary", value: true }],
  });

  /** Asks first, downloads if necessary, and lets the app start again with the other version. */
  ZL.installVersion = async (version) => {
    const item = find(version), older = isOlder(version), connected = state.status.phase === "connected";
    const text = h("p.muted", { hidden: true, "aria-live": "polite" }), bar = h("i", { style: "width:0" }), meter = h("div.meter", { hidden: true }, bar);
    const facts = [
      "ZeroLeak closes and opens again by itself. That takes about half a minute.",
      connected && (state.status.firewall_locked
        ? "The Kill Switch keeps the internet closed for that time. Then ZeroLeak connects again."
        : "The VPN is off for that time, so your real address is visible until ZeroLeak connects again."),
      older && "Your servers and settings stay.",
      older && `Version ${state.update.version} is not installed automatically any more. You can install it from this list.`,
    ];
    const box = h("div.stack", facts.filter(Boolean).map((fact) => h("p", fact)), !older && notesOf(version).length > 0 && h("div", h("h3", "What is new"), notesList(version)), text, meter);
    const install = async () => {
      if (!item.here) {
        ZL.set(text, "Starting the download");
        text.hidden = meter.hidden = false;
        ZL.onUpdateProgress = (progress) => {
          if (progress.version !== version) return;
          bar.style.width = `${Math.round(progress.ratio * 100)}%`;
          ZL.set(text, progress.stage === "check" ? "Testing whether this version runs on your computer" : `Downloaded ${ZL.bytes(progress.done)} of ${ZL.bytes(progress.total)}`);
        };
        await call("update.prepare", { version });
      }
      if (!box.isConnected) return; // closed in the meantime, so nothing may happen any more
      await call("update.install", { version });
    };
    const done = await dialog({
      title: older ? `Go back to version ${version}?` : `Install version ${version}?`,
      body: box,
      actions: [{ label: "Cancel", value: null }, { label: older ? "Go back" : "Install", kind: "primary", run: install }],
    });
    ZL.onUpdateProgress = null;
    if (done) toast("ZeroLeak closes now and opens again by itself");
  };

  /** Once after a change: what is new, or why the version from before is back. */
  ZL.showArrival = async () => {
    const change = state.update.arrival;
    if (!change) return;
    state.update.arrival = null;
    const failed = change.stage === "failed", older = !failed && Boolean(find(change.before)) && !isOlder(change.before);
    await dialog({
      title: failed ? `Version ${change.after} did not work` : `ZeroLeak has version ${change.after} now`,
      body: h("div.stack", failed
        ? [h("p", `Version ${change.before} is back, with your servers and settings.`), h("p.muted", change.error), h("p", `Version ${change.after} is not installed automatically any more. The next one is.`)]
        : older ? h("p", `Version ${change.before} is not installed automatically any more. You can install it in Settings.`) : notesList(change.after)),
      actions: [{ label: "Got it", kind: "primary", value: true }],
    });
    call("update.seen").catch(() => {});
  };

  ZL.updateNotice = (notice, button) => {
    const { newest, ready, wanted, installable } = state.update;
    if (!newest || !wanted || !installable || (!ready && state.settings.auto_update)) return null; // it is on its way
    return notice("info", ready ? `Version ${newest} is ready` : `There is a new version, ${newest}`,
      ready && state.settings.auto_update ? "It is installed the next time you start ZeroLeak." : "",
      notesOf(newest).length > 0 && button("What is new", () => ZL.showNotes(newest)), button("Install now", () => ZL.installVersion(newest)));
  };

  // ------------------------------------------------------------------ settings

  function statusText() {
    const { source, installable, newest, ready, error, checked_at: checked } = state.update;
    if (!installable) return "ZeroLeak runs from its source code here. Update it with: git pull";
    if (!source) return "This copy of ZeroLeak does not know where new versions are published.";
    if (newest) return ready ? `Version ${newest} is ready.` : `There is a new version, ${newest}`;
    if (error) return error;
    return checked ? "You have the newest version." : "ZeroLeak has not looked for a new version yet.";
  }

  function row(item) {
    const { version } = item, current = version === state.update.version;
    const facts = [ZL.when(item.date), current ? "" : item.here ? "on this computer" : item.size && ZL.bytes(item.size)].filter(Boolean);
    return h("li",
      h("div.grow", h("strong", h("bdi.num", raw(version))), " ", current && h("span.tag.safe", "In use"), version === state.update.newest && h("span.tag.warn", "New"),
        facts.length > 0 && h("small", facts.flatMap((fact, index) => (index ? [raw(" · "), fact] : [fact])))),
      notesOf(version).length > 0 && h("button.btn.small.quiet", { type: "button", onclick: () => ZL.showNotes(version) }, "What is new"),
      !current && state.update.installable && h("button.btn.small", { type: "button", onclick: () => ZL.installVersion(version) }, isOlder(version) ? "Go back" : "Install"));
  }

  ZL.updatesPanel = () => {
    const status = h("p"), checked = h("p.muted"), list = h("ul.list.scroll-list");
    const look = h("button.btn", { type: "button", onclick: async () => {
      const newest = await run(look, "update.check");
      if (newest === "") toast("You have the newest version.", "success");
    } }, "Check now");
    const render = () => {
      ZL.set(status, statusText());
      ZL.set(checked, state.update.checked_at ? `Last check: ${ZL.when(state.update.checked_at)}` : "");
      look.disabled = !state.update.source;
      list.replaceChildren(...state.update.versions.map(row));
    };
    render();
    const element = h("section.panel", { id: "updates" }, ZL.panelHead("updates", "Updates and versions", "New versions come from GitHub. You can go back to every version in this list."),
      h("div.row", h("div.grow", status, checked), look),
      ZL.toggle("auto_update", "Install new versions automatically", "A new version is downloaded in the background and installed the next time you start ZeroLeak."),
      list);
    return { element, render };
  };
})();
