/* Modes: choose, change, reset and create sets of switches. */
"use strict";

(() => {
  const { h, icon, raw, run, call, dialog, state } = ZL;

  const BUILT_IN = {
    guardian: ["Guardian (strictest mode, made to keep you unidentified)", "The highest security. Watches everything, repairs small problems by itself and blocks the internet before anything can leak."],
    daily: ["Everyday", "A good balance of protection and speed."],
    gaming: ["Gaming", "The best server is the one with the lowest ping."],
    streaming: ["Streaming", "Highest speed for films and music, without ads."],
    work: ["Work", "Windows keeps your own time zone, so the times in your calendar stay right."],
    banking: ["Local banking", "Iranian banks and shops open directly, Windows keeps your own region."],
    privacy: ["Maximum privacy", "Strict Kill Switch, everything through the VPN, no ads or trackers."],
  };

  // key: [title, explanation]
  const SWITCHES = {
    killswitch: ["Kill Switch", "Blocks the internet whenever the tunnel is down."],
    strict_killswitch: ["Strict Kill Switch", "Closes the home network too, for example printers and shared folders."],
    anti_geo: ["Use only the VPN's DNS", "Nobody else learns which websites you look up."],
    webrtc_guard: ["WebRTC guard", "Browsers cannot search for your real address."],
    full_os_spoof: ["Match Windows to the VPN location", "Time zone and region fit the country of the server."],
    smart_iran_bypass: ["Open Iranian websites directly", "Banks and local services see your real address."],
    adblock: ["Block ads, trackers and malware", "In all programs."],
    auto_failover: ["Switch servers automatically", "Uses the next best server when one stops answering."],
    auto_tune: ["Get past filtering automatically", "Tries several methods when a server is blocked."],
    keepalive_mtu: ["Keep the tunnel awake and tune packet size", "Notices a lost connection sooner."],
  };
  const GOALS = [{ value: "balanced", label: "Balanced" }, { value: "ping", label: "Lowest ping" }, { value: "speed", label: "Highest speed" }];

  ZL.MODE_SWITCHES = SWITCHES;
  /** The name in narrow places, such as a table heading. */
  ZL.modeShortName = (mode) => (mode.id === "guardian" ? "Guardian" : ZL.modeName(mode));
  ZL.modeName = (mode) => (mode.builtin ? BUILT_IN[mode.id][0] : raw(mode.label));
  ZL.modeText = (mode) => (mode.builtin ? BUILT_IN[mode.id][1] : raw(mode.text || ZL.translate("Your own mode")));

  // ------------------------------------------------------------------ choosing

  async function askForGuardian() {
    const connected = state.status.phase === "connected";
    const point = (name, text) => h("li", icon(name, name === "check" ? "safe" : "warn"), h("p", text));
    return dialog({
      title: "Turn on Guardian?",
      text: "The strictest protection ZeroLeak can offer. It decides by fixed rules on this computer, and nothing about you is sent anywhere.",
      wide: true,
      body: h("div.stack",
        h("ul.points",
          point("check", "Checks the country of a server before Windows uses it, and refuses servers in restricted countries or in your own country."),
          point("check", "Sets time zone and region before the first byte leaves, and switches off location access in Chrome, Edge, Brave and Firefox."),
          point("check", "Looks at the Kill Switch, DNS, WebRTC and your address all the time. Small changes are repaired in seconds."),
          point("check", "Blocks the internet at once when something cannot be repaired, and continues through another server.")),
        h("div.callout.warn", h("h3", "What you should know"), h("ul.points",
          point("info", "Your direct websites and programs are paused, so local banks may not open."),
          point("info", "Some video calls in the browser do not work."),
          point("info", "Connecting takes a little longer, because the country of the server is checked first. Open browsers may have to be started again.")))),
      actions: [{ label: "Cancel", value: null }, { label: connected ? "Turn on and reconnect" : "Turn on", kind: "primary", run: () => call("modes.use", { id: "guardian" }) }],
    });
  }

  async function choose(mode) {
    if (state.settings.mode === mode.id) return;
    if (mode.id === "guardian") return askForGuardian();
    if (state.settings.guardian && !(await ZL.confirm("Leave Guardian?", "The watching stops, and your direct websites are used again after the tunnel is reloaded.", "Leave Guardian"))) return;
    await run(null, "modes.use", { id: mode.id });
  }

  /** The row on the home page. Returns {element, render}. */
  ZL.modeBar = () => {
    const chips = h("div.modes"), text = h("p.muted");
    const element = h("section.panel.mode-panel",
      ZL.panelHead("modes", "Mode", "",
        h("button.btn.small", { type: "button", onclick: () => ZL.editMode() }, icon("plus"), "New mode"),
        h("button.btn.small", { type: "button", onclick: () => ZL.manageModes() }, "Edit modes")),
      chips, text);

    function render() {
      const current = state.modes.find((m) => m.id === state.settings.mode);
      chips.replaceChildren(...state.modes.map((mode) => h("button", {
        type: "button", class: mode.id === "guardian" ? "guardian" : "", "aria-pressed": String(mode.id === state.settings.mode), onclick: () => choose(mode),
      }, mode.id === "guardian" && icon("shield"), ZL.modeName(mode), mode.changed && h("i.changed", { title: "Changed by you" }))));
      ZL.set(text, current ? ZL.modeText(current) : "Your own combination of switches. Press New mode to keep it.");
    }
    render();
    return { element, render };
  };

  // ------------------------------------------------------------------ editing

  /** Change a mode, or create one from the present switches when no mode is given. */
  ZL.editMode = async (mode = null) => {
    const values = { ...(mode ? mode.values : Object.fromEntries([...Object.keys(SWITCHES), "smart_goal"].map((key) => [key, state.settings[key]]))) };
    const own = !mode?.builtin;
    const name = h("input", { type: "text", maxLength: 30, dir: "auto", value: mode?.label || "", placeholder: "For example: University" });
    const text = h("input", { type: "text", maxLength: 140, dir: "auto", value: mode?.text || "", placeholder: "What is it for?" });
    const goal = ZL.selectBox(GOALS, values.smart_goal, () => { values.smart_goal = goal.value; });
    const switches = Object.entries(SWITCHES).map(([key, [title, about]]) => {
      const input = h("input", { type: "checkbox", checked: Boolean(values[key]), onchange: () => { values[key] = input.checked; } });
      return h("div.toggle-row", h("label.toggle", h("span.toggle-text", h("strong", title), h("small", about)), input, h("span.toggle-track")), ZL.helpButton(key));
    });
    return dialog({
      title: !mode ? "New mode" : own ? raw(mode.label) : ZL.modeName(mode),
      text: mode?.builtin ? "Your changes stay until you press Back to default." : "Choose the switches this mode should set with one click.",
      wide: true,
      body: h("div.form", own && h("div.form-row", ZL.field("Name", name), ZL.field("Description (optional)", text)), ZL.field("The best server is", goal), h("div.switch-grid", switches)),
      actions: [
        { label: "Cancel", value: null },
        ...(mode?.changed ? [{ label: "Back to default", run: () => call("modes.reset", { id: mode.id }) }] : []),
        { label: "Save", kind: "primary", run: () => call("modes.save", { id: mode?.id || "", label: name.value, text: text.value, values }) },
      ],
    });
  };

  ZL.manageModes = async () => {
    for (;;) {
      let next = null;
      const pick = (action, mode) => (event) => { next = { action, mode }; event.currentTarget.closest("dialog").close(); };
      const button = (label, action, mode, kind = "") => h("button.btn.small", { type: "button", class: kind, onclick: pick(action, mode) }, label);
      await dialog({
        title: "Edit modes",
        text: "Change the ready-made modes, bring them back, or add your own.",
        wide: true,
        body: h("ul.list", state.modes.map((mode) => h("li",
          h("div.grow", h("strong", ZL.modeName(mode), " ", mode.changed && h("span.tag.warn", "Changed by you"), !mode.builtin && h("span.tag", "Your own mode")), h("small", ZL.modeText(mode))),
          mode.locked ? h("span.muted", "Always strictest") : [
            mode.changed && button("Back to default", "reset", mode),
            !mode.builtin && button("Delete", "delete", mode, "danger"),
            button("Edit", "edit", mode)]))),
        actions: [
          ...(state.modes.some((m) => m.changed) ? [{ label: "All back to default", run: () => { next = { action: "reset_all" }; } }] : []),
          { label: "New mode", run: () => { next = { action: "new" }; } },
          { label: "Done", kind: "primary", value: null },
        ],
      });
      if (!next) return;
      const { action, mode } = next;
      if (action === "edit") await ZL.editMode(mode);
      else if (action === "new") await ZL.editMode();
      else if (action === "reset") await run(null, "modes.reset", { id: mode.id }, "The mode has its original switches again");
      else if (action === "reset_all") {
        if (await ZL.confirm("Bring all ready-made modes back?", "Your own modes are kept.", "Back to default", "primary")) await run(null, "modes.reset", {}, "All modes have their original switches again");
      } else if (await ZL.confirm(`Delete ${mode.label}?`, "Only the mode is deleted. Your present switches stay as they are.", "Delete")) await run(null, "modes.delete", { id: mode.id });
      // The new list arrives with the next event.
      await new Promise((done) => setTimeout(done, 250));
    }
  };
})();
