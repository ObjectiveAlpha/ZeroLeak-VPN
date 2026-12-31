/* Start-up, navigation, event loop and app-wide notices. */
"use strict";

(() => {
  const { h, icon, raw, call, run, toast, state } = ZL;

  const NAVIGATION = [
    ["home", "Home"], ["servers", "Servers"], ["map", "Map"], ["sites", "What opens?"],
    null,
    ["routes", "Direct routes"], ["block", "Ad blocking"], ["privacy", "Privacy"],
    null,
    ["activity", "Activity"], ["quality", "Quality"], ["usage", "Data usage"],
    null,
    ["learn", "Learn"], ["repair", "Repair"], ["settings", "Settings"], ["logs", "Logs"], ["exit", "Exit"],
  ];

  const DNS_NAVIGATION = [["dns", "DNS"], null, ["learn", "Learn"], ["settings", "Settings"], ["logs", "Logs"], ["exit", "Exit"]];

  let current = "", handlers = {};

  // ------------------------------------------------------------------ navigation

  ZL.open = (name, options) => {
    ZL.closeMenu();
    if (name === "home" && ZL.dnsMode()) name = "dns";
    handlers.unmount?.();
    current = name;
    const page = document.getElementById("page");
    page.replaceChildren();
    page.className = "stack";
    for (const button of document.querySelectorAll("#nav button")) {
      if (button.value === name) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    handlers = {};
    handlers = ZL.pages[name].mount(page, options) || {};
    document.getElementById("main").scrollTop = 0;
    welcome();
  };

  function buildNavigation() {
    const mode = document.getElementById("mode");
    mode.setAttribute("aria-label", ZL.translate("Mode"));
    mode.replaceChildren(...[["vpn", "VPN"], ["dns", "DNS"]].map(([value, label]) =>
      h("button", { type: "button", "aria-pressed": String((state.settings.app_mode === "dns") === (value === "dns")), onclick: () => ZL.setMode(value) }, raw(label))));
    document.getElementById("nav").replaceChildren(...(ZL.dnsMode() ? DNS_NAVIGATION : NAVIGATION).map((item) =>
      item ? h("button", { type: "button", value: item[0], onclick: () => (item[0] === "exit" ? run(null, "app.exit") : ZL.open(item[0])), "aria-current": item[0] === current ? "page" : null }, icon(item[0]), item[1]) : h("div.gap")));
    const version = document.getElementById("version");
    ZL.set(version, `Version ${state.app.version}`);
    version.onclick = () => ZL.open("settings", { section: "updates" });
  }

  /** The app has two modes: the VPN, and only another DNS. */
  ZL.setMode = (mode) => mode !== state.settings.app_mode && run(null, "settings.update", { app_mode: mode });

  function showPhase() {
    const { phase } = state.status;
    document.documentElement.dataset.phase = ZL.dnsMode() && phase === "disconnected" && state.dns.active ? "connected" : phase;
  }

  // ------------------------------------------------------------------ theme and notices

  const darkMode = matchMedia("(prefers-color-scheme: dark)");
  let titleBarIsDark = null;

  function applyTheme() {
    const theme = state.settings.theme, dark = theme === "system" ? darkMode.matches : theme === "dark";
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    if (dark !== titleBarIsDark) {
      titleBarIsDark = dark;
      call("ui.theme", { dark }).catch(() => {});
    }
    ZL.applyFont(state.settings.font).then(() => handlers.theme?.());
  }
  darkMode.addEventListener("change", () => state.settings && applyTheme());

  ZL.refreshNotices = () => {
    const { phase, session_open: open, routes_changed: changed } = state.status;
    const notice = (kind, title, text, ...buttons) => h("div.notice", { class: kind }, icon(kind === "info" ? "info" : "warning"), h("div", h("strong", title), text && h("p", text)), buttons);
    const button = (label, onclick) => h("button.btn.small", { type: "button", onclick }, label);
    const items = [];
    if (state.conflict && phase !== "connected") {
      items.push(notice("", "Another VPN is active", `${state.conflict} Until then ZeroLeak changes nothing on this computer.`));
    }
    if (state.ready && open && phase === "disconnected") {
      items.push(notice("", "Windows still has VPN settings", "Time zone, region or DNS were changed and not restored yet.", button("Restore now", () => ZL.disconnect({ alwaysAsk: true }))));
    }
    if (changed) {
      items.push(notice("", "Your settings have changed", "Reload the tunnel to use them. The Kill Switch stays on.", button("Reload tunnel", (e) => run(e.currentTarget, "connection.apply_routes"))));
    }
    if (state.dns.active && !ZL.dnsMode()) {
      items.push(notice("info", raw(`DNS: ${state.dns.active.name}`), "The DNS changer is in use. Your former DNS comes back as soon as you connect the VPN.", button("Restore my former DNS", ZL.restoreDns)));
    }
    if (state.ready && !state.core.ready && !ZL.dnsMode()) {
      items.push(notice("", "The VPN core is missing", "It has to be installed before you can connect.", button("Install", () => ZL.coreDialog())));
    }
    items.push(ZL.updateNotice(notice, button) || "");
    document.getElementById("notices").replaceChildren(...items);
  };

  // ------------------------------------------------------------------ language

  /** Texts are created once per page, so a new language draws everything again. */
  const applyLanguage = ZL.applyLanguage = () => {
    ZLi18n.setLanguage(state.settings.language);
    buildNavigation();
    if (current) ZL.open(current);
    ZL.refreshNotices();
  };

  // ------------------------------------------------------------------ closing

  let closeDialogOpen = false;

  async function askBeforeClose(status) {
    if (closeDialogOpen) return;
    closeDialogOpen = true;
    const locked = status.phase === "locked", onlyDns = status.phase === "disconnected" && status.dns;
    const keepBlocked = h("input", { type: "checkbox" }), always = h("input", { type: "checkbox" });
    const close = (action) => call("app.close", { action, always: always.checked });
    await ZL.dialog({
      title: "Close ZeroLeak?",
      text: onlyDns ? "Windows gets your former DNS back." : locked ? "The Kill Switch is released and your Windows settings are restored." : "The VPN is turned off and your Windows settings are restored.",
      body: [
        status.firewall_locked && h("label.check-line", keepBlocked, "Keep the internet blocked until I start ZeroLeak again"),
        h("label.check-line", always, "Use this every time (you can change it in Settings)"),
      ],
      actions: [
        { label: "Cancel", value: null },
        ...(state.tray ? [{ label: "Keep running next to the clock", run: () => close("tray") }] : []),
        { label: locked || onlyDns ? "Restore and close" : "Disconnect and close", kind: "primary", run: () => close(keepBlocked.checked ? "locked" : "close") },
      ],
    });
    closeDialogOpen = false;
  }

  // ------------------------------------------------------------------ events

  let introduced = false, welcomed = false;

  const REDUCERS = {
    status(data) {
      const before = state.status.phase;
      state.status = data;
      state.retryAt = data.retry_in > 0 ? performance.now() + data.retry_in * 1000 : 0;
      showPhase();
      if (data.exit?.ip) state.exitChecking = false;
      if (data.phase !== "connected") { state.connections = []; state.telemetry = null; }
      if (before !== data.phase) {
        state.last_ping = state.last_speed = "";
        if (data.phase === "connected" || data.phase === "disconnected") state.traffic = [];
        if (data.phase === "disconnected") state.exitChecking = false;
      }
      ZL.refreshNotices();
    },
    servers(data) { state.servers = data; },
    server_tested({ server }) {
      const index = server ? state.servers.items.findIndex((s) => s.id === server.id) : -1;
      if (index >= 0) state.servers.items[index] = server;
    },
    settings(data) {
      const before = state.settings.language, mode = state.settings.app_mode;
      state.settings = data;
      ZL.refreshNotices();
      applyTheme();
      if (mode !== data.app_mode) {
        showPhase();
        buildNavigation();
        if (current !== "settings") ZL.open("home");
      }
      if (before !== data.language) applyLanguage();
    },
    steps(data) { state.steps = data; },
    dns(data) { state.dns = data; showPhase(); ZL.refreshNotices(); },
    dns_tested({ id, ms }) { state.dnsTimes[id] = ms; },
    blocked(data) { state.blocked = data; },
    site_result(data) { ZL.siteEvents.result(data); },
    sites_done(data) { ZL.siteEvents.done(data); },
    sites(data) { state.sites = data; },
    modes(data) { state.modes = data; },
    guardian(data) { state.guardian = data; },
    update(data) { state.update = data; ZL.refreshNotices(); },
    update_progress(data) { ZL.onUpdateProgress?.(data); },
    matrix(data) { state.matrix = data; },
    matrix_row(data) { ZL.matrixEvents.row(data); },
    matrix_cell(data) { ZL.matrixEvents.cell(data); },
    job(data) { ZL.onJob(data); },
    route_counts(data) { state.settings.custom_bypass_counts = data; },
    telemetry(data) {
      state.telemetry = data;
      state.connections = data.connections;
      state.usage = { ...state.usage, used: data.usage_used, percent: data.usage_percent, today: data.usage_today };
      ZL.addTrafficSample({ down: data.down, up: data.up });
    },
    backups(data) { state.backups = data; },
    privacy(data) { state.privacy = data; state.privacyScanning = false; },
    privacy_scanning() { state.privacyScanning = true; },
    exit_checking() { state.exitChecking = true; },
    log(data) { state.logs.push(data); if (state.logs.length > 1500) state.logs.shift(); },
    toast(data) { toast(data.text, data.kind); },
    core_progress(data) { ZL.onCoreProgress?.(data); },
    core_done(data) { ZL.onCoreDone?.(data); },
    restored(data) { ZL.showRestoreReport(data); },
    ready(data) {
      state.ready = true;
      state.core.ready = data.core_ready;
      state.conflict = data.conflict;
      ZL.refreshNotices();
      welcome();
    },
    close_requested: askBeforeClose,
  };

  /** The first questions about this computer. They wait while somebody is reading the tutorial. */
  async function welcome() {
    if (welcomed || !introduced || !state.ready || current === "learn") return;
    welcomed = true;
    const first = state.backups.find((b) => b.kind === "first_run" && b.this_machine);
    if (!state.settings.home.confirmed && first) await ZL.confirmHome(first.taint);
    if (!state.core.ready && !ZL.dnsMode()) ZL.coreDialog();
  }

  function dispatch(topic, data) {
    try {
      REDUCERS[topic]?.(data);
      handlers[topic]?.(data);
    } catch (error) {
      console.error(topic, error);
      call("ui.log", { message: `Event ${topic} on page ${current}: ${error.stack || error}` }).catch(() => {});
    }
  }

  async function load() {
    const data = await call("bootstrap");
    Object.assign(state, data);
    showPhase();
    return data.cursor;
  }

  async function listen(cursor) {
    for (;;) {
      try {
        const batch = await call("poll", { cursor });
        cursor = batch.cursor;
        if (batch.lost) {
          cursor = await load();
          ZL.open(current);
          continue;
        }
        for (const event of batch.events) dispatch(event.topic, event.data);
      } catch (error) {
        console.error(error);
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
  }

  // Another VPN can be started or stopped at any time.
  setInterval(async () => {
    if (state.status?.phase !== "disconnected" || document.hidden) return;
    const conflict = await call("app.conflict").catch(() => null);
    if (conflict !== null && conflict !== state.conflict) { state.conflict = conflict; ZL.refreshNotices(); }
  }, 6000);

  // ------------------------------------------------------------------ start

  function nativeBridge() {
    return new Promise((resolve) => {
      const find = () => window.pywebview?.api?.call;
      if (find()) return resolve((name, payload) => window.pywebview.api.call(name, payload));
      addEventListener("pywebviewready", () => resolve((name, payload) => window.pywebview.api.call(name, payload)), { once: true });
    });
  }

  /** A missing part would go unnoticed until somebody needs it. The app loads a page again that does not start. */
  function checkParts() {
    const parts = [...document.querySelectorAll("script[src], link[rel=stylesheet]")].map((part) => part.src || part.href);
    const missing = parts.filter((address) => {
      const status = performance.getEntriesByName(address)[0]?.responseStatus;
      return status === 0 || status >= 400;
    });
    if (missing.length) throw new Error(`These files did not load: ${missing.map((address) => address.split("/").pop()).join(", ")}`);
  }

  async function start() {
    // Opened as a plain file in a browser: show the interface with sample data.
    const demo = location.protocol === "file:";
    ZL.setBackend(demo ? ZL.demoBackend() : await nativeBridge());
    if (!demo) checkParts();
    const cursor = await load();
    applyTheme();
    ZLi18n.setLanguage(state.settings.language);
    buildNavigation();
    ZL.open("home");
    ZL.refreshNotices();
    listen(cursor);
    for (const { text, kind } of state.toasts) toast(text, kind); // from before the page was there
    await ZL.showArrival();
    await ZL.inviteToLearn();
    introduced = true;
    welcome();
  }

  start().catch((error) => {
    document.getElementById("page").replaceChildren(h("div.callout.stop", h("h3", "The interface could not start"), h("p", String(error.message || error))));
    call("ui.log", { message: `Start-up: ${error.stack || error}` }).catch(() => {});
  });
})();
