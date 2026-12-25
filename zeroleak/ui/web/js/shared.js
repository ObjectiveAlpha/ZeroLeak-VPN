/* Pieces used by several pages: toggles, server form, location form, restore dialogs. */
"use strict";

(() => {
  const { h, icon, raw, call, run, toast, dialog, state } = ZL;

  // ------------------------------------------------------------------ help

  const HELP_PARTS = [["what", "What is it?"], ["when", "When do you need it?"], ["example", "Example"], ["tip", "Good to know"]];

  ZL.showHelp = (topic) => {
    const text = ZL.HELP[topic]?.[ZLi18n.language] || ZL.HELP[topic]?.en;
    if (!text) return toast("There is no help for this part yet");
    dialog({
      title: raw(text.title),
      body: h("div.help", HELP_PARTS.filter(([part]) => text[part]).map(([part, label]) =>
        h("section", { class: `help-${part}` }, h("h3", label), text[part].split("\n").map((line) => h("p", ZL.prose(line)))))),
      actions: [{ label: "Got it", kind: "primary", value: true }],
    });
  };

  ZL.helpButton = (topic) =>
    h("button.help-button", { type: "button", title: "Help", "aria-label": "Help", onclick: (event) => { event.preventDefault(); event.stopPropagation(); ZL.showHelp(topic); } }, "?");

  ZL.pageHead = (topic, title, text, ...actions) =>
    h("header.page-head", h("div", h("h1", title), text && h("p", text)), actions.length ? h("div.row", actions) : null, ZL.helpButton(topic));

  ZL.panelHead = (topic, title, text, ...actions) =>
    h("div.panel-head", h("div", h("h2", title), text && h("p", text)), h("span.spacer"), actions, topic && ZL.helpButton(topic));

  /** A switch bound to one setting. */
  ZL.toggle = (key, title, text) => {
    // Guardian decides these itself, so the switch shows its state but cannot be moved.
    const locked = () => state.settings.guardian && key in (state.modes.find((m) => m.id === "guardian")?.values || {});
    const input = h("input", { type: "checkbox", checked: Boolean(state.settings[key]) });
    input.addEventListener("change", async () => {
      if (locked()) {
        input.checked = !input.checked;
        toast("Guardian keeps this switch at its strictest. Choose another mode first.", "info");
        return;
      }
      if ((await run(null, "settings.update", { [key]: input.checked })) === undefined) input.checked = !input.checked;
    });
    return h("div.toggle-row",
      h("label.toggle", h("span.toggle-text", h("strong", title), text && h("small", text)), input, h("span.toggle-track")),
      ZL.helpButton(key));
  };

  ZL.field = (label, control, hint) => h("label.field", h("span", label), control, hint && h("small", hint));

  ZL.selectBox = (options, value, onchange) => {
    const box = h("select", { onchange }, options.map((o) => h("option", { value: String(o.value) }, o.label)));
    if (value !== undefined && value !== null) box.value = String(value);
    return box;
  };

  ZL.navigate = (name) => ZL.open(name);

  // ------------------------------------------------------------------ connecting

  ZL.selectedServer = () => state.servers.items.find((s) => s.id === state.servers.selected);

  ZL.connect = async (id, { smart = false } = {}) => {
    try {
      await call(smart ? "connection.smart" : "connection.connect", { id: id || "" });
      ZL.open("home");
    } catch (error) {
      if (error.code === "no_server") {
        ZL.serverForm({ connectAfter: true, text: "You have no server yet. Paste a link from your provider to start." });
      } else if (!ZL.offerCore(error, () => ZL.connect(id, { smart }))) {
        toast(error.message, "error");
      }
    }
  };

  // ------------------------------------------------------------------ server form

  ZL.importResult = (result) => {
    if (!result) return;
    if (result.subscription) toast(`Subscription loaded: ${result.added} servers`, "success");
    else if (result.added > 1) toast(`${result.added} servers added`, "success");
    else if (result.added === 1) toast("Server added", "success");
  };

  /** Repeats an import after the user accepted a server without a valid certificate. */
  ZL.withCertificateCheck = async (action) => {
    try {
      return await action(false);
    } catch (error) {
      if (error.code !== "invalid_certificate") throw error;
      const accepted = await ZL.confirm(
        "Load this subscription without a security check?",
        `${error.message} Someone on your network could replace the server list. Continue only if you trust this provider and network.`,
        "Load anyway",
      );
      return accepted ? action(true) : null;
    }
  };

  // Kinds of servers that can be typed in. "login": which of user name and password there are.
  const FLAVORS = [["anyconnect", "Cisco AnyConnect"], ["gp", "GlobalProtect"], ["fortinet", "Fortinet"], ["pulse", "Pulse Secure"], ["nc", "Network Connect"], ["f5", "F5"]];
  const NO_CHECK = ["insecure", "check", "Do not check the certificate", "Only when your provider asks for it."];
  const KINDS = {
    socks: { label: "SOCKS5", port: 1080, login: "optional" },
    "http-proxy": { label: "HTTP proxy", login: "optional", options: [["tls", "check", "Encrypted (HTTPS)"], ["sni", "text", "Server name (SNI)"], NO_CHECK] },
    ikev2: { label: "IKEv2", port: 500, login: "required", fixedPort: true, note: "Windows makes this connection itself. If your provider gave you a certificate, first install it in Windows for the local computer, under Trusted Root Certification Authorities." },
    openconnect: { label: "OpenConnect (Cisco AnyConnect and others)", port: 443, login: "required", options: [["flavor", "select", "Kind of server", FLAVORS], ["group", "text", "Group (optional)"], ["fingerprint", "text", "Certificate fingerprint (optional)"], NO_CHECK] },
    ssh: { label: "SSH", port: 22, login: "required", options: [["private_key", "area", "Private key (instead of a password)"], ["passphrase", "secret", "Password of the private key"], ["host_key", "text", "Public key of the server (optional)", "With it, nobody on the way can pretend to be the server."]] },
    tailscale: { label: "Tailscale", port: 443, login: "secret", secret: "Auth key", host: "Control server (only for Headscale)", options: [["exit_node", "text", "Exit node", "Name or address of the computer in your network that leads to the internet."]], note: "Create the auth key in the admin page of Tailscale." },
    anytls: { label: "AnyTLS", port: 443, login: "secret", options: [["sni", "text", "Server name (SNI)"], NO_CHECK] },
    snell: { label: "Snell", login: "secret", secret: "Password (PSK)", options: [["version", "select", "Version", [["4", "4"], ["5", "5"], ["6", "6"]]], ["obfs", "select", "Disguise", [["", "None"], ["http", "HTTP"]]], ["obfs-host", "text", "Website of the disguise"]] },
  };

  /** The fields for one server without a link: {element, values()}. */
  const typedPanel = (form) => {
    const text = (value, more = {}) => h("input", { type: "text", dir: "ltr", value: String(value ?? ""), autocomplete: "off", spellcheck: false, ...more });
    const secret = (value) => text(value, { type: "password" });
    const host = text(form.host), port = text(form.port, { inputMode: "numeric" }), username = text(form.username), password = secret(form.password);
    const hostField = h("div"), portField = h("div"), login = h("div.form-row"), options = h("div.form"), note = h("p.muted");
    let inputs = {};

    const optionField = ([id, type, label, extra]) => {
      const saved = form.options?.[id];
      if (type === "check") {
        const box = inputs[id] = h("input", { type: "checkbox", checked: ["1", "true", "yes"].includes(String(saved ?? "").toLowerCase()) });
        return h("label.choice", box, h("span", h("strong", label), extra && h("small", extra)));
      }
      if (type === "select") inputs[id] = ZL.selectBox(extra.map(([value, name]) => ({ value, label: name })), saved || undefined);
      else inputs[id] = type === "area" ? h("textarea", { dir: "ltr", value: saved || "", spellcheck: false, placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----" }) : type === "secret" ? secret(saved) : text(saved);
      return ZL.field(label, inputs[id], type === "select" ? undefined : extra);
    };

    const show = () => {
      const spec = KINDS[kind.value];
      inputs = {};
      port.placeholder = spec.port ? String(spec.port) : "";
      host.placeholder = spec.host ? "controlplane.tailscale.com" : kind.value === "socks" ? "185.120.45.10" : "vpn.example.com";
      hostField.replaceChildren(ZL.field(spec.host || "Address", host));
      portField.replaceChildren(ZL.field("Port", port));
      portField.hidden = Boolean(spec.fixedPort);
      login.replaceChildren(
        ...(spec.login === "secret" ? [] : [ZL.field(spec.login === "optional" ? "User name (optional)" : "User name", username)]),
        ZL.field(spec.secret || (spec.login === "optional" ? "Password (optional)" : "Password"), password));
      options.replaceChildren(...(spec.options || []).map(optionField));
      options.hidden = !spec.options;
      ZL.set(note, spec.note || "");
      note.hidden = !spec.note;
    };
    const kind = ZL.selectBox(Object.entries(KINDS).map(([value, spec]) => ({ value, label: spec.label })), KINDS[form.kind] ? form.kind : "socks", show);
    show();
    return {
      element: h("div.form", ZL.field("Kind of server", kind), note, h("div.form-row", hostField, portField), login, options),
      values: () => ({
        kind: kind.value, host: host.value, port: KINDS[kind.value].fixedPort ? "" : port.value, username: username.value, password: password.value,
        ...Object.fromEntries(Object.entries(inputs).map(([id, input]) => [id, input.type === "checkbox" ? (input.checked ? "1" : "") : input.value])),
      }),
    };
  };

  ZL.serverForm = async ({ id = "", connectAfter = false, text = "" } = {}) => {
    let form = { kind: "link", name: "", text: "", host: "", port: "", username: "", password: "" };
    if (id) {
      const loaded = await run(null, "servers.edit_form", { id });
      if (loaded === undefined) return;
      form = { ...form, ...loaded };
    }
    let kind = form.kind === "link" ? "link" : "typed";
    const name = h("input", { type: "text", value: form.name, dir: "auto", maxLength: 80, placeholder: "Taken from the link when empty" });
    const link = h("textarea", { dir: "ltr", value: form.text, spellcheck: false, placeholder: "vless://…  vmess://…  trojan://…  ss://…  hy2://…  tuic://…  anytls://…  naive+https://…\nor a subscription address: https://…\nor the text of a .conf (WireGuard) or .ovpn (OpenVPN) file" });
    const preview = h("p.muted", { "aria-live": "polite" });
    const loginUser = h("input", { type: "text", value: form.username, dir: "ltr", autocomplete: "off" });
    const loginPassword = h("input", { type: "password", value: form.password, dir: "ltr", autocomplete: "off" });
    const login = h("div.form", { hidden: true },
      h("p.muted", "This OpenVPN server needs the user name and password that your provider gave you."),
      h("div.form-row", ZL.field("User name", loginUser), ZL.field("Password", loginPassword)));

    let previewRun = 0;
    const refreshPreview = async () => {
      const current = ++previewRun;
      const info = await call("servers.preview", { text: link.value }).catch(() => null);
      if (!info || current !== previewRun) return;
      ZL.set(preview, info.message);
      login.hidden = !(info.needs_login || (loginUser.value && info.message.startsWith("OpenVPN")));
      preview.className = info.kind === "invalid" ? "stop" : info.kind === "empty" ? "muted" : "safe";
    };
    link.addEventListener("input", refreshPreview);

    const paste = h("button.btn.small", {
      type: "button",
      onclick: async () => {
        const clip = await run(null, "clipboard.read");
        if (clip) { link.value = clip.trim(); refreshPreview(); } else if (clip === "") toast("The clipboard is empty", "info");
      },
    }, "Paste from clipboard");
    const open = h("button.btn.small", {
      type: "button",
      onclick: async () => {
        const file = await run(null, "servers.open_file");
        if (!file?.text) return;
        link.value = file.text.trim();
        if (file.name && !name.value) name.value = file.name;
        refreshPreview();
      },
    }, "Open file");

    const linkPanel = h("div.form", ZL.field("Link, subscription address, or WireGuard and OpenVPN file", link), h("div.row", open, paste), preview, login);
    const typed = typedPanel(form);
    const tabs = h("div.tabs");
    const showKind = (next) => {
      kind = next;
      linkPanel.hidden = kind !== "link";
      typed.element.hidden = kind !== "typed";
      for (const button of tabs.children) button.setAttribute("aria-pressed", String(button.value === kind));
    };
    tabs.append(
      h("button", { type: "button", value: "link", onclick: () => showKind("link") }, "Link, subscription or file"),
      h("button", { type: "button", value: "typed", onclick: () => showKind("typed") }, "Type it in"),
    );
    showKind(kind);
    refreshPreview();

    let saved = null;
    const save = async () => {
      saved = kind === "link"
        ? await ZL.withCertificateCheck((allow) => call("servers.save_text", { id, name: name.value, text: link.value, username: loginUser.value, password: loginPassword.value, allow_invalid_certificate: allow }))
        : await call("servers.save_typed", { id, name: name.value, ...typed.values() });
      return saved ? true : false;
    };
    const choice = await dialog({
      title: id ? "Edit server" : "Add server",
      text,
      body: h("div.form", h("div.row", tabs, h("span.spacer"), ZL.helpButton("add_server")), linkPanel, typed.element, ZL.field("Name (optional)", name)),
      actions: [
        { label: "Cancel", value: null },
        { label: "Save", value: "save", run: save, kind: connectAfter ? "" : "primary" },
        { label: "Save and connect", value: "connect", run: save, kind: connectAfter ? "primary" : "" },
      ],
    });
    if (!choice) return;
    ZL.importResult(saved);
    if (choice === "connect") ZL.connect(saved.first_id);
  };

  // ------------------------------------------------------------------ core installation

  const CORES = {
    sing_box: {
      title: "Install the VPN core", file: "sing-box.exe", choose: "Choose sing-box.exe", page: "releases_url", done: "The VPN core is ready",
      text: "ZeroLeak uses the open-source sing-box core to run the tunnel. It is not on this computer yet.",
      source: "The download comes from the official sing-box release page and takes about a minute.",
      incomplete: "The core is not complete yet. Choose sing-box.exe or use the automatic download.",
    },
    xray: {
      title: "Install the Xray core", file: "xray.exe", choose: "Choose xray.exe", page: "xray_url", done: "The Xray core is ready",
      text: "This server uses XHTTP. ZeroLeak reaches such servers through a second open-source core, Xray, which is not on this computer yet.",
      source: "The download comes from the official Xray release page (17 MB).",
      incomplete: "Xray is not installed yet. Choose xray.exe or use the automatic download.",
    },
    cronet: {
      title: "Install libcronet.dll", file: "libcronet.dll", choose: "Choose libcronet.dll", page: "releases_url", done: "libcronet.dll is ready",
      text: "This is a NaiveProxy server. The core reaches such servers through the network library of Chrome, which is not on this computer yet.",
      source: "The download comes from the official sing-box release page (33 MB).",
      incomplete: "libcronet.dll is not installed yet. Choose the file or use the automatic download.",
    },
  };

  /** Commands can fail because a core is missing. Offers to install it; returns false for every other error. */
  ZL.offerCore = (error, retry) => {
    const name = { core_missing: "sing_box", xray_missing: "xray", cronet_missing: "cronet" }[error.code];
    if (!name) return false;
    ZL.coreDialog(retry, name);
    return true;
  };

  ZL.coreDialog = async (onReady, name = "sing_box") => {
    const core = CORES[name];
    const text = h("p.muted", core.source);
    const bar = h("i", { style: "width:0" });
    const meter = h("div.meter", { hidden: true }, bar);
    let finish;
    const download = () =>
      new Promise((resolve, reject) => {
        meter.hidden = false;
        finish = (result) => (result.ok ? resolve(true) : reject(new Error(result.error)));
        ZL.onCoreProgress = (progress) => { ZL.set(text, progress.text); bar.style.width = `${Math.round(progress.ratio * 100)}%`; };
        ZL.onCoreDone = finish;
        call("core.download", { name }).catch(reject);
      });
    const result = await dialog({
      title: core.title,
      text: core.text,
      body: h("div.form", text, meter,
        h("div.row",
          h("button.btn.small", { type: "button", onclick: () => run(null, "ui.open_url", { url: state.core[core.page] }) }, "Open download page"),
          h("button.btn.small", { type: "button", onclick: () => run(null, "core.open_folder") }, "Open core folder"))),
      actions: [
        { label: "Not now", value: null },
        { label: core.choose, value: true, run: async () => { if (!(await call("core.browse", { name }))) throw new Error(core.incomplete); } },
        { label: "Download and install", kind: "primary", value: true, run: download },
      ],
    });
    ZL.onCoreProgress = ZL.onCoreDone = null;
    if (result) {
      state.core = await call("core.status");
      toast(core.done, "success");
      ZL.refreshNotices();
      onReady?.();
    }
  };

  // ------------------------------------------------------------------ default location

  let catalog = null;

  ZL.homeForm = async () => {
    catalog = catalog || (await call("settings.catalog"));
    const home = state.settings.home;
    const withCurrent = (options, value, label) =>
      value && !options.some((o) => String(o.value) === String(value)) ? [{ value, label: label || String(value) }, ...options] : options;

    const sorted = (options, name) => options.map((o) => ({ value: o.value, label: name(o) })).sort((a, b) => a.label.localeCompare(b.label, ZLi18n.language));
    const formatNames = new Intl.DisplayNames(ZLi18n.language, { type: "language", languageDisplay: "standard", fallback: "none" });
    const formatName = ({ value, label }) => {
      try { return formatNames.of(value) || label; } catch { return label; } // Windows has some formats of its own
    };

    const timezone = ZL.selectBox(withCurrent(catalog.timezones, home.timezone), home.timezone);
    const region = ZL.selectBox(withCurrent(sorted(catalog.regions, (o) => ZL.translate(o.label)), home.geo_id > 0 ? home.geo_id : "", home.geo_name), home.geo_id);
    const format = ZL.selectBox(withCurrent(sorted(catalog.formats, formatName), home.culture), home.culture);
    const servers = h("input", { type: "text", value: home.dns_servers.join(", "), placeholder: "1.1.1.1, 8.8.8.8" });
    const serversField = ZL.field("DNS servers", servers, "Separate several addresses with commas.");
    const mode = ZL.selectBox(
      [
        { value: "keep", label: "As they were in the backup" },
        { value: "auto", label: "Automatic from the router" },
        { value: "custom", label: "Fixed servers" },
      ],
      home.dns_mode,
      () => { serversField.hidden = mode.value !== "custom"; },
    );
    serversField.hidden = mode.value !== "custom";
    const location = h("input", { type: "checkbox", checked: home.location_service !== false });
    return {
      element: h("div.form",
        ZL.field("Time zone", timezone),
        h("div.form-row", ZL.field("Country or region", region), ZL.field("Regional format", format)),
        ZL.field("DNS after disconnecting", mode), serversField,
        h("label.check-line", { style: "margin-top:0" }, location, "Programs may use the Windows location service")),
      save: () =>
        call("settings.home", {
          timezone: timezone.value,
          geo_id: Number(region.value) || -1,
          geo_name: catalog.regions.find((item) => String(item.value) === region.value)?.label || home.geo_name, // the English name
          culture: format.value,
          dns_mode: mode.value,
          location_service: location.checked,
          dns_servers: mode.value === "custom" ? servers.value.split(/[,\s]+/).filter(Boolean) : [],
        }),
    };
  };

  ZL.confirmHome = async (taint) => {
    let form;
    try {
      form = await ZL.homeForm();
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    const warning = taint?.length
      ? h("div.callout.warn", h("h3", "Please check these values, they may not be your real settings"), h("p", taint.map((reason) => ZL.translate(reason)).join(". ")))
      : null;
    const saved = await dialog({
      title: "Where is this computer?",
      text: "A backup of your Windows settings is saved. After every disconnect, ZeroLeak can bring Windows back to this location.",
      body: h("div.stack", warning, form.element),
      actions: [
        { label: "Later", value: null },
        { label: "Save as default location", kind: "primary", run: form.save },
      ],
    });
    if (saved) toast("Default location saved", "success");
  };

  // ------------------------------------------------------------------ restore

  const KIND_NAMES = { first_run: "First run", pre_connect: "Before connecting", manual: "Manual" };
  ZL.backupName = (b) => (b.kind === "manual" && b.label ? b.label : KIND_NAMES[b.kind] || b.kind);
  ZL.restorableBackups = () => state.backups.filter((b) => b.this_machine);

  const describeHome = () => {
    const home = state.settings.home;
    return ZL.list([home.timezone, ZL.translate(home.geo_name)]) || "Not set yet";
  };

  /** All places Windows can be restored to, as [{value, title, text}]. */
  ZL.restoreTargets = () => {
    const first = ZL.restorableBackups().find((b) => b.kind === "first_run");
    const targets = [];
    if (state.settings.home.timezone) targets.push({ value: "home", title: "My default location", text: describeHome() });
    if (ZL.restorableBackups().some((b) => b.kind === "pre_connect")) {
      targets.push({ value: "session", title: "As it was before connecting", text: "The backup made right before this connection" });
    }
    if (first) {
      targets.push({
        value: "first_run",
        title: "First-run backup",
        text: `${ZL.list([ZL.when(first.created_at), first.timezone])}${first.taint.length ? ". Made while another VPN was active." : ""}`,
      });
    }
    return targets;
  };

  ZL.disconnect = async ({ alwaysAsk = false } = {}) => {
    const policy = state.settings.restore_policy;
    if (policy !== "ask" && !alwaysAsk) return run(null, "connection.disconnect", {});

    const targets = ZL.restoreTargets();
    const older = ZL.restorableBackups().filter((b) => b.kind !== "first_run");
    const olderBox = ZL.selectBox(older.map((b) => ({ value: b.id, label: ZL.list([ZL.when(b.created_at), ZL.translate(ZL.backupName(b)), b.timezone]) })));
    const recommended = policy !== "ask" ? policy : state.settings.home.confirmed ? "home" : "session";
    const choices = h("div.choices",
      targets.map((t) => h("label.choice", h("input", { type: "radio", name: "target", value: t.value, checked: t.value === recommended }), h("span", h("strong", t.title), h("small", t.text)))),
      older.length ? h("label.choice", h("input", { type: "radio", name: "target", value: "other" }), h("span", { style: "flex:1" }, h("strong", "Another backup"), olderBox)) : null);
    olderBox.addEventListener("focus", () => { choices.querySelector("[value=other]").checked = true; });
    if (!choices.querySelector("input:checked")) { const firstChoice = choices.querySelector("input"); if (firstChoice) firstChoice.checked = true; }
    const remember = h("input", { type: "checkbox" });
    const chosen = () => choices.querySelector("input:checked")?.value || "";
    const connected = state.status.phase === "connected";
    const guarded = connected && state.settings.guardian;
    const accepted = await dialog({
      title: connected ? "Disconnect and restore Windows" : "Restore Windows",
      text: connected
        ? "Which settings should Windows have after the VPN is off? Time zone, region, DNS and firewall are restored."
        : "Which settings should Windows have? Time zone, region, DNS and firewall are restored.",
      body: h("div",
        guarded && h("div.callout.warn", { style: "margin-bottom:14px" }, h("p", "Guardian is on. After disconnecting, websites and programs see your real address and location again. Close your browser and messengers first.")),
        choices, h("label.check-line", remember, "Use this every time (you can change it in Settings)")),
      actions: [
        { label: connected ? "Stay connected" : "Cancel", value: null },
        { label: connected ? "Disconnect" : "Restore", kind: "primary", run: () => {
          const target = chosen();
          return call("connection.disconnect", target === "other" ? { target: olderBox.value } : { target, remember: remember.checked });
        } },
      ],
    });
    return accepted;
  };

  const differenceList = (differences) =>
    h("ul.list", differences.map((d) => h("li", h("div.grow", h("strong", d.label), h("small", `Now ${d.actual}, should be ${d.expected}`)))));
  ZL.differenceList = differenceList;

  ZL.showRestoreReport = (report) => {
    if (report.complete && !report.differences.length) {
      toast(`Windows is back to ${report.label}`, "success");
      return;
    }
    dialog({
      title: report.complete ? "Most settings were restored" : "Windows was not fully restored",
      text: report.complete ? "Your internet works normally. These settings did not change:" : "Open Repair to find the cause and fix it.",
      body: report.differences.length ? differenceList(report.differences) : (report.errors.length ? report.errors : ["The firewall or DNS still has VPN settings."]).map((error) => h("p.muted", error)),
      actions: [{ label: "Close", value: null }, { label: "Open Repair", kind: "primary", value: "repair" }],
    }).then((choice) => choice && ZL.open("repair"));
  };
})();
