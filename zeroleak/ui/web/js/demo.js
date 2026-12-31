/* Sample data for looking at the interface without the app.
   Only used when index.html is opened directly as a file. Nothing here touches the computer. */
"use strict";

ZL.demoBackend = () => {
  const queue = [];
  let cursor = 0, timer = null, capture = { running: false, interface: "Wi-Fi", count: 0 };
  const publish = (topic, data) => queue.push({ topic, data });
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const items = [
    ["Germany 1", "VLESS", "de1.example.net", 443, 84, 1450], ["Finland 2", "Trojan", "fi2.example.net", 443, 112, 980],
    ["Netherlands CDN", "VMess", "nl.example.net", 2083, 139, 610], ["France fast", "Hysteria2", "fr.example.net", 8443, -1, 2210],
    ["Turkey 1", "Shadowsocks", "tr1.example.net", 8388, 0, 0], ["Office proxy", "SOCKS5", "192.0.2.10", 1080, 41, -1], ["Sweden XHTTP", "VLESS", "se1.example.net", 443, -1, -1],
  ].map(([name, protocol, server, port, ping, kbps], index) => ({ id: `s${index}`, name, protocol, server, port, ping, kbps, from_subscription: index < 4, testing_ping: false, testing_speed: false, problem: "", needs: name.includes("XHTTP") ? "xray" : "", ...[{ country: "Germany", lat: 50.1, lon: 8.7 }, { country: "Finland", lat: 60.2, lon: 24.9 }, { country: "Netherlands", lat: 52.4, lon: 4.9 }, { country: "France", lat: 48.9, lon: 2.4 }, { country: "Türkiye", lat: 41, lon: 29 }, { country: "", lat: null, lon: null }, { country: "", lat: null, lon: null }][index] }));
  const servers = { items, selected: "s0", has_subscription: true, batch: [], notes: ["⏳ 257.4/500GB  📅 90 days"] };
  const status = { phase: "disconnected", detail: "", active_id: "", active_label: "", connected_seconds: 0, firewall_locked: false, session_open: false, routes_changed: false, from_lock: false, retry_in: 0, exit: {} };
  const settings = {
    app_mode: "vpn", dns_choice: "cloudflare", auto_reconnect: true, auto_failover: true, tls_fragment: true, mux_enabled: false, smart_iran_bypass: true, killswitch: true, anti_geo: true, webrtc_guard: true, keepalive_mtu: true,
    full_os_spoof: true, split_safety_lock: true, strict_killswitch: false, restore_policy: "ask", theme: "system", language: "en", mode: "daily", auto_tune: true, smart_goal: "balanced", adblock: true, adblock_exceptions: ["example.com"], keep_awake: "connected", keep_display_on: false, close_action: "ask", block_shutdown: true, start_with_windows: false, connect_on_start: false, hotkey: true, font: "mix", guardian: false, auto_update: true,
    custom_bypass_domains: ["digikala.com"], custom_bypass_ips: ["185.143.232.0/22"], custom_bypass_counts: { "digikala.com": 18 }, split_direct_apps: ["C:\\Program Files\\Example\\backup.exe"],
    home: { confirmed: true, timezone: "Iran Standard Time", geo_id: 116, geo_name: "Iran", culture: "fa-IR", dns_mode: "auto", dns_servers: [], location_service: true },
  };
  const blocked = { count: 128, top: [{ host: "ads.example.com", count: 61 }, { host: "tracker.example.net", count: 40 }], recent: [{ time: "09:14:02", host: "ads.example.com" }], lists: 3, updated: "2026-12-20" };
  const sites = [["chatgpt", "ChatGPT", "AI"], ["gemini", "Gemini", "AI"], ["youtube", "YouTube", "Video and music"], ["spotify", "Spotify", "Video and music"], ["telegram", "Telegram", "Social"], ["steam", "Steam", "Games"]].map(([id, name, group]) => ({ id, name, group, host: `${id}.example.com`, custom: false }));
  const guardian = { enabled: false, watching: true, risk: 0, level: "safe", looks: 214, repaired: 1,
    checks: [["firewall", "Only the tunnel may leave"], ["dns", "All adapters ask inside the tunnel"], ["identity", "Windows shows W. Europe Standard Time"], ["browsers", "Location and direct WebRTC are off"], ["address", "Websites see 203.0.113.24, Germany"], ["webrtc", "Browsers show no other address"]].map(([id, detail]) => ({ id, ok: true, detail })),
    feed: [{ time: "09:20:11", kind: "fixed", text: "Repaired: DNS goes through the tunnel again" }, { time: "09:20:09", kind: "warning", text: "Ethernet uses another DNS server" }, { time: "09:14:02", kind: "info", text: "Guardian is watching this connection" }] };
  let matrix = { running: false, finished: "", rows: [] }, matrixRun = 0;
  const base = { killswitch: true, strict_killswitch: false, anti_geo: true, webrtc_guard: true, full_os_spoof: true, smart_iran_bypass: true, adblock: false, auto_failover: true, auto_tune: true, keepalive_mtu: true, smart_goal: "balanced", guardian: false };
  const defaults = {
    guardian: { ...base, strict_killswitch: true, smart_iran_bypass: false, adblock: true, guardian: true }, daily: base, gaming: { ...base, smart_goal: "ping" }, streaming: { ...base, smart_goal: "speed", adblock: true },
    work: { ...base, full_os_spoof: false }, banking: { ...base, full_os_spoof: false, adblock: true }, privacy: { ...base, strict_killswitch: true, smart_iran_bypass: false, adblock: true },
  };
  const edited = {}, own = {};
  const modes = () => [
    ...Object.keys(defaults).map((id) => ({ id, builtin: true, locked: id === "guardian", changed: Boolean(edited[id]), label: "", text: "", values: edited[id] || defaults[id] })),
    ...Object.entries(own).map(([id, mode]) => ({ id, builtin: false, locked: false, changed: false, ...mode })),
  ];
  const publishModes = () => { publish("modes", modes()); publish("settings", { ...settings }); };
  /** Plays the steps of a test window. */
  async function job(kind, steps) {
    const list = steps.map(([id]) => ({ id, status: "pending", detail: "", ms: 0 }));
    for (const [index, [, detail, status = "done"]] of steps.entries()) {
      list[index].status = "active";
      publish("job", { kind, steps: structuredClone(list) });
      await wait(700);
      Object.assign(list[index], { status, detail, ms: 700 });
    }
    publish("job", { kind, steps: structuredClone(list) });
  }
  let steps = { kind: "", running: false, steps: [] };
  const notes = ["The X button closes the app completely", "The computer can be kept from shutting down"];
  const update = {
    version: "1.1.0", newest: "1.2.0", ready: true, wanted: true, checked_at: "2026-12-24 09:12:44", error: "", source: true, installable: true, arrival: null,
    versions: [
      { version: "1.2.0", date: "2027-03-02", notes, size: 22.4e6, here: true }, { version: "1.1.0", date: "2027-01-20", notes, size: 22.1e6, here: true },
      { version: "1.0.0", date: "2026-12-25", notes, size: 22e6, here: false },
    ],
  };
  const usage = { used: 21.4e9, today: 1.3e9, lifetime: 96e9, limit_gb: 50, alert_percent: 80, auto_disconnect: false, percent: 39.9, servers: [{ name: "Germany 1", bytes: 14.1e9 }, { name: "Finland 2", bytes: 5.9e9 }, { name: "Netherlands CDN", bytes: 1.4e9 }] };
  const backup = (id, kind, created_at, extra = {}) => ({ id, kind, label: "", created_at, taint: [], this_machine: true, timezone: "Iran Standard Time", region: "Iran", culture: "fa-IR", dns: "Automatic", ...extra });
  const backups = [backup("pre_connect_2", "pre_connect", "2026-12-23 09:12:40"), backup("manual_1", "manual", "2026-12-20 18:02:11", { label: "Before Windows update" }), backup("first_run_1", "first_run", "2026-12-18 11:30:05")];
  const connections = [["chrome.exe", "www.wikipedia.org", "443", false, 482000, 31000], ["Telegram.exe", "149.154.167.51", "443", false, 128000, 90400], ["backup.exe", "files.example.ir", "443", true, 9100, 2210000]]
    .map(([app, host, port, direct, down, up], id) => ({ id, app, host, port, network: "TCP", direct, down, up }));
  const check = (id, group, title, state, detail, advice = "", fix = "") => ({ id, group, title, status: state, detail, advice, fix });

  const set = (changes) => { Object.assign(status, changes); publish("status", { ...status }); };

  async function walk(kind, phase, details, ids) {
    steps = { kind, running: true, steps: ids.map((id) => ({ id, status: "pending", detail: "", ms: 0 })) };
    for (const step of steps.steps) {
      Object.assign(step, { status: "active", detail: details[step.id] || "" });
      publish("steps", structuredClone(steps));
      await wait(650);
      if (status.phase !== phase) return false;
      Object.assign(step, { status: "done", ms: 650 });
    }
    steps.running = false;
    publish("steps", structuredClone(steps));
    return true;
  }

  async function connect(id) {
    clearInterval(timer);
    servers.selected = id || servers.selected;
    publish("servers", servers);
    set({ phase: "connecting", active_id: servers.selected, session_open: true, exit: {} });
    if (!(await walk("connect", "connecting", { lookup: "Germany 1", ping: "84 ms", tune: "Standard connection", core: "Standard connection", adapter: "ZeroLeakNext", verify: "92 ms" }, ["backup", "lookup", "ping", "tune", "lock", "core", "adapter", "dns", "verify", "identity"]))) return;
    const server = items.find((s) => s.id === servers.selected);
    set({ phase: "connected", firewall_locked: true, tactic: "Standard connection", ping: 92, detail: `${server.protocol} • ${server.server}:${server.port}`, exit: { ip: "203.0.113.24", city: "Frankfurt", country: "Germany", isp: "Example Hosting", latency_ms: 92, lat: 50.1, lon: 8.7 } });
    let seconds = 0, session = 0;
    timer = setInterval(() => {
      const down = 9e5 + 7e5 * Math.sin(seconds / 4) + Math.random() * 3e5, up = 1.6e5 + Math.random() * 1.2e5;
      seconds += 1;
      session += down + up;
      publish("telemetry", { down, up, session, seconds, ping: 90 + Math.round(Math.random() * 8), usage_used: usage.used + session, usage_percent: 39.9, usage_today: usage.today + session, connections });
    }, 1000);
  }

  async function disconnect() {
    clearInterval(timer);
    set({ phase: "disconnecting", detail: "" });
    await walk("disconnect", "disconnecting", {}, ["stop", "adapter_off", "firewall", "dns_back", "identity_back", "check"]);
    set({ phase: "disconnected", detail: "", active_id: "", session_open: false, firewall_locked: false, exit: {} });
    publish("restored", { label: "your default location", complete: true, differences: [], errors: [] });
  }

  const refuse = (error, code) => { throw Object.assign(new Error(error), { code }); };
  const core = { ready: true, xray_ready: false, cronet_ready: true, folder: "", releases_url: "", xray_url: "" };
  const dns = { active: null, hidden: [], items: [
    ["own-1", "Office", "own", "10.0.0.53"], ["google", "Google", "standard", "8.8.8.8 8.8.4.4 2001:4860:4860::8888"], ["cloudflare", "Cloudflare", "standard", "1.1.1.1 1.0.0.1 2606:4700:4700::1111"],
    ["opendns", "OpenDNS", "standard", "208.67.222.222 208.67.220.220"], ["shecan", "Shecan", "standard", "178.22.122.100 185.51.200.2"], ["quad9", "Quad9", "secure", "9.9.9.9 149.112.112.112"],
    ["adguard", "AdGuard", "secure", "94.140.14.14 94.140.15.15"], ["cloudflare-family", "Cloudflare Family", "family", "1.1.1.3 1.0.0.3"],
  ].map(([id, name, group, servers]) => ({ id, name, group, servers: servers.split(" ") })) };
  const dnsView = () => ({ items: dns.items.filter((d) => !dns.hidden.includes(d.id)), hidden: dns.hidden.length, active: dns.active, changed_by_others: false, adapters: dns.active ? [{ name: "Wi-Fi", former: "", own: false }] : [] });
  const dnsResult = () => ({ name: dns.active.name, ms: 24, adapters: [{ name: "Wi-Fi", servers: dns.active.servers.join(", ") }], others: [], operator: `Germany - ${dns.active.name}`, redirected: false });
  const commands = {
    "dns.apply": async ({ id }) => {
      const item = dns.items.find((d) => d.id === id);
      await job("dns_change", [["dns_try", `${item.servers[0]}: 24 ms`], ["dns_before", "Wi-Fi: 192.168.1.1"], ["dns_set", item.name], ["dns_read", `Wi-Fi: ${item.servers.join(", ")}`], ["dns_lookup", "31 ms"], ["dns_seen", `Germany - ${item.name}`]]);
      dns.active = item;
      settings.dns_choice = id;
      publish("dns", dnsView());
      return dnsResult();
    },
    "dns.check": async () => { await job("dns_check", [["dns_try", "24 ms"], ["dns_read", `Wi-Fi: ${dns.active.servers.join(", ")}`], ["dns_lookup", "31 ms"], ["dns_seen", `Germany - ${dns.active.name}`]]); return dnsResult(); },
    "dns.restore": async () => { await job("dns_back", [["dns_former", "Wi-Fi"], ["dns_read_former", "Wi-Fi: 192.168.1.1"], ["dns_lookup", "18 ms"]]); dns.active = null; publish("dns", dnsView()); return { adapters: [{ name: "Wi-Fi", servers: "192.168.1.1" }], works: true }; },
    "dns.test": async () => { for (const [index, item] of dnsView().items.entries()) { await wait(150); publish("dns_tested", { id: item.id, ms: item.group === "own" ? 0 : 12 + ((index * 37) % 90) }); } await wait(200); return dnsView().items.length - 1; },
    "dns.add": ({ name, servers }) => { dns.items.unshift({ id: `own-${Date.now()}`, name: name || servers, group: "own", servers: servers.split(/[\s,]+/) }); publish("dns", dnsView()); },
    "dns.delete": ({ id }) => { dns.hidden.push(id); publish("dns", dnsView()); },
    "dns.bring_back": () => { dns.hidden = []; publish("dns", dnsView()); },
    "connection.reconnect": () => { connect(servers.selected); },
    "connection.cancel": () => { disconnect(); },
    bootstrap: () => ({
      cursor, app: { name: "ZeroLeak VPN", version: "1.1.0" }, status: { ...status }, servers, settings: { ...settings }, dns: dnsView(), usage, backups, capture, conflict: "", ready: true, first_run: false, steps, modes: modes(), guardian, update, matrix, blocked, sites, tray: true,
      toasts: [],
      privacy: { score: 0, checks: [
        ["Exit address", 20, false, "The VPN is off, so websites see your real address."], ["Kill Switch", 20, false, "Traffic can leave without the VPN."], ["DNS", 15, false, "Adapters use 192.168.1.1."],
        ["WebRTC", 10, false, "Browsers can search for your real address."], ["Direct routes", 10, false, "Iranian websites and your own list (3) open without the VPN and see your real address."],
        ["Time zone", 10, false, "Iran Standard Time"], ["Home region", 5, false, "Iran"], ["Format and location sensor", 10, false, "Format fa-IR, location service running"],
      ].map(([title, points, passed, detail]) => ({ title, points, passed, detail })) },
      logs: [{ time: "09:12:38", level: "info", source: "app", text: "Sample log line" }, { time: "09:12:40", level: "warning", source: "connection", text: "Sample warning" }],
      core: { ...core },
    }),
    "update.check": async () => { await wait(800); return update.newest; },
    "update.prepare": async ({ version }) => {
      const { size } = update.versions.find((item) => item.version === version);
      for (let part = 1; part <= 10; part += 1) { publish("update_progress", { version, stage: "download", ratio: part / 10, done: (size * part) / 10, total: size }); await wait(150); }
      publish("update_progress", { version, stage: "check", ratio: 1 });
      await wait(700);
    },
    "core.status": () => ({ ...core }),
    "core.download": async ({ name }) => {
      for (let part = 1; part <= 10; part += 1) { publish("core_progress", { text: `Downloading ${name === "xray" ? "Xray-windows-64.zip" : "sing-box.zip"} (${(part * 1.6).toFixed(1)} MB)`, ratio: part / 10 }); await wait(150); }
      if (name === "xray") { core.xray_ready = true; for (const server of items) server.needs = ""; publish("servers", servers); }
      publish("core_done", { ok: true });
    },
    poll: async () => {
      if (!queue.length) await wait(150);
      const events = queue.splice(0);
      cursor += events.length;
      return { cursor, lost: false, events };
    },
    "connection.connect": ({ id }) => {
      if (items.find((s) => s.id === (id || servers.selected))?.needs) refuse("This server uses XHTTP. ZeroLeak needs a second core for it, Xray, which is not installed yet.", "xray_missing");
      connect(id);
    },
    "connection.smart": () => { connect("s0"); },
    "modes.use": ({ id }) => { const mode = modes().find((m) => m.id === id); Object.assign(settings, mode.values, { mode: id }); publish("settings", { ...settings }); publish("guardian", guardian); },
    "modes.save": ({ id, label, text, values }) => { if (defaults[id]) edited[id] = values; else own[id || `my_${Date.now()}`] = { label, text, values }; publishModes(); },
    "modes.reset": ({ id }) => { for (const key of id ? [id] : Object.keys(edited)) delete edited[key]; publishModes(); },
    "modes.delete": ({ id }) => { delete own[id]; publishModes(); },
    "sites.add": ({ address, name }) => { sites.push({ id: `my_${address}`, name: name || address, group: "My websites", host: address, custom: true }); publish("sites", [...sites]); return address; },
    "sites.remove": ({ id }) => { sites.splice(sites.findIndex((s) => s.id === id), 1); publish("sites", [...sites]); },
    "sites.matrix_start": async () => {
      const mine = (matrixRun += 1);
      matrix = { running: true, finished: "", rows: items.map((s) => ({ id: s.id, name: s.name, state: "waiting", ping: 0, cells: {} })) };
      publish("matrix", structuredClone(matrix));
      (async () => {
        for (const [index, server] of items.entries()) {
          if (mine !== matrixRun) return;
          publish("matrix_row", { id: server.id, state: "connecting" });
          await wait(300);
          if (server.ping === 0) { publish("matrix_row", { id: server.id, state: "no_traffic" }); continue; }
          publish("matrix_row", { id: server.id, state: "testing", ping: 90 + index * 35 });
          for (const [column, site] of sites.entries()) {
            await wait(120);
            if (mine !== matrixRun) return;
            publish("matrix_cell", { server: server.id, id: site.id, result: ["open", "open", "refused", "open", "closed"][(index + column) % 5], code: 200, ms: 180 + column * 40 });
          }
          publish("matrix_row", { id: server.id, state: "done" });
        }
        await wait(120); // until the page has the last cell
        publish("matrix", { ...structuredClone(ZL.state.matrix), running: false, finished: "09:30" });
      })();
    },
    "sites.matrix_stop": () => { matrixRun += 1; publish("matrix", { ...structuredClone(ZL.state.matrix), running: false }); },
    "routes.add_target": async ({ target }) => {
      await job("route", [["rule_save", `${target} and everything below it`], ["rule_core", ""], ["rule_move", "2 open connections"], ["rule_test", `${target} is opened without the VPN`], ["rule_ip", "Still 203.0.113.24"]]);
      settings.custom_bypass_domains = [...settings.custom_bypass_domains, target];
      publish("settings", { ...settings });
      return { change: `${target} added`, target, is_address: false, live: true, verified: true };
    },
    "test.ping_steps": async () => { await job("ping", [["target", "Germany 1"], ["measure", "Request 3 of 3, last 91 ms"], ["average", "92 ms"]]); return { ok: true, avg_ms: 92, min_ms: 88, max_ms: 101 }; },
    "test.speed_steps": async () => { await job("speed", [["target", "Germany 1"], ["download", "70 ms"], ["result", "1.42 MB/s"]]); return { ok: true, kbps: 1450, bytes: 102400, elapsed_ms: 70 }; },
    "servers.locate": () => 5, "servers.copy_links": ({ ids }) => ids.length || items.length,
    "block.add_exception": ({ site }) => { settings.adblock_exceptions.push(site); publish("settings", { ...settings }); },
    "sites.test": ({ target }) => {
      sites.forEach((site, index) => setTimeout(() => {
        publish("site_result", { id: site.id, target, result: ["open", "refused", "open", "open", "closed", "open"][index], ms: 240 + index * 60 });
        if (index === sites.length - 1) publish("sites_done", { target, error: "" });
      }, 400 * (index + 1)));
    },
    "quality.report": ({ hours }) => {
      const until = Math.floor(Date.now() / 1000), since = until - hours * 3600, bucket = (hours * 3600) / 180;
      return {
        since, until, bucket,
        points: Array.from({ length: 180 }, (_, i) => ({ time: since + i * bucket, ping: i > 60 && i < 75 ? 0 : Math.round(110 + 50 * Math.sin(i / 14) + Math.random() * 25), down: 1e6, lost: 0 })),
        drops: [{ time: since + 60 * bucket, name: "Germany 1", reason: "The server stopped answering." }],
        servers: [{ name: "Germany 1", seconds: 41000, ok: 6, drops: 1, failed: 0, ping: 104 }, { name: "Turkey 1", seconds: 0, ok: 0, drops: 0, failed: 3, ping: 0 }],
        sessions: [{ name: "Germany 1", started: until - 7200, seconds: 7100, result: "ok", reason: "" }, { name: "Germany 1", started: until - 40000, seconds: 22000, result: "drop", reason: "The server stopped answering." }, { name: "Turkey 1", started: until - 50000, seconds: 0, result: "failed", reason: "The server does not answer. It may be switched off or blocked by your provider." }],
      };
    },
    "connection.disconnect": () => { disconnect(); },
    "app.exit": () => { if (status.phase !== "disconnected") publish("close_requested", { ...status }); },
    "app.close": ({ action, always }) => {
      if (always) { settings.close_action = action; publish("settings", { ...settings }); }
      if (action === "tray") return;
      publish("toast", { text: action === "locked" ? "The internet stays blocked, ZeroLeak closes by itself" : "Restoring Windows, ZeroLeak closes by itself", kind: "info" });
      disconnect();
    },
    "servers.select": ({ id }) => { servers.selected = id; publish("servers", servers); },
    "servers.preview": ({ text }) => (/^\s*remote\s/m.test(text) ? { kind: "links", message: "OpenVPN (UDP) • nl1.example.net:1194 • Netherlands", count: 1, needs_login: true } : text.trim() ? { kind: "links", message: "VLESS (TCP + REALITY) • de1.example.net:443 • Germany 1", count: 1 } : { kind: "empty", message: "Paste a server link, a list of links, a subscription address, or the text of a WireGuard or OpenVPN file.", count: 0 }),
    "servers.open_file": () => ({ name: "Netherlands", text: "client\ndev tun\nremote nl1.example.net 1194 udp\nauth-user-pass" }),
    "servers.edit_form": ({ id }) => ({ id, kind: "link", name: items.find((s) => s.id === id).name, text: "vless://sample" }),
    "settings.update": (changes) => { Object.assign(settings, changes); publish("settings", { ...settings }); },
    "settings.home": (home) => { settings.home = { ...home, confirmed: true }; publish("settings", { ...settings }); },
    "settings.catalog": () => ({
      timezones: [{ value: "Iran Standard Time", label: "(UTC+03:30) Tehran" }, { value: "W. Europe Standard Time", label: "(UTC+01:00) Berlin" }],
      regions: [{ value: 116, label: "Iran" }, { value: 94, label: "Germany" }], formats: [{ value: "fa-IR", label: "Persian (Iran)" }, { value: "en-US", label: "English (United States)" }],
    }),
    "test.ping": async () => { await wait(600); return { ok: true, avg_ms: 92, min_ms: 88, max_ms: 101 }; },
    "test.speed": async () => { await wait(900); return { ok: true, kbps: 1450, bytes: 102400, elapsed_ms: 70 }; },
    "test.dns_leak": async () => { await job("dns", [["adapter_dns", "Wi-Fi: 172.19.64.2"], ["dns_ask_1", "203.0.113.53 (Germany)"], ["dns_ask_2", "203.0.113.53 (Germany)"], ["dns_judge", "Only the DNS of the VPN answered."]]); return { verdict: "safe", status: "Only the DNS of the VPN answered.", resolvers: [{ ip: "203.0.113.53", info: "Germany (Example)" }], adapter_dns: "Wi-Fi: 172.19.64.2", exit_ip: "203.0.113.24" }; },
    "test.deep_leak": async () => { await job("deep", [["webrtc", "WebRTC reveals 198.51.100.7 instead of 203.0.113.24.", "failed"], ["ipv6", "No IPv6 leaves this computer."], ["adapter_dns", "Wi-Fi: 172.19.64.2"], ["dns_ask_1", "203.0.113.53 (Germany)"], ["dns_ask_2", "203.0.113.53 (Germany)"], ["dns_judge", "Only the DNS of the VPN answered."]]); return { verdict: "leak", exit_ip: "203.0.113.24", webrtc: { verdict: "leak", status: "WebRTC reveals 198.51.100.7 instead of 203.0.113.24." }, ipv6: { verdict: "safe", status: "No IPv6 leaves this computer." }, dns: { verdict: "safe", status: "Only the DNS of the VPN answered.", resolvers: [{ ip: "203.0.113.53", info: "Germany (Example)" }], adapter_dns: "Wi-Fi: 172.19.64.2" } }; },
    "usage.get": () => usage, "usage.configure": () => usage, "usage.reset": () => usage,
    "privacy.harden": () => ["home region Germany", "regional format en-US", "location sensor paused", "time zone W. Europe Standard Time"],
    "routes.running_apps": () => [{ name: "chrome.exe", path: "C:\\Program Files\\Google\\Chrome\\chrome.exe" }, { name: "Telegram.exe", path: "C:\\Apps\\Telegram.exe" }],
    "capture.start": () => (capture = { running: true, interface: "ZeroLeakNext", count: 3 }), "capture.stop": () => (capture = { ...capture, running: false }),
    "capture.rows": () => ({ ...capture, rows: capture.count ? [
      { id: 3, time: "09:14:02", outbound: true, process: "chrome.exe", protocol: "HTTPS", address: "www.wikipedia.org:443", summary: "TLS connection to www.wikipedia.org", size: 517 },
      { id: 2, time: "09:14:02", outbound: false, process: "System", protocol: "DNS", address: "172.19.64.2:53", summary: "DNS answer: www.wikipedia.org", size: 96 },
    ] : [] }),
    "capture.detail": ({ id }) => ({ id, time: "09:14:02", outbound: true, process: "chrome.exe", protocol: "HTTPS", address: "www.wikipedia.org:443", remote_ip: "198.51.100.20", size: 517, text: "", hex: "0000   16 03 01 02 00 01 00 01 FC 03 03 5A 1C 77 0B 9E   ...........Z.w.." }),
    "backups.preview": () => ({ label: "", differences: [{ key: "timezone", label: "Time zone", actual: "W. Europe Standard Time", expected: "Iran Standard Time" }] }),
    "backups.restore": () => { disconnect(); },
    "repair.diagnose": async () => {
      for (const text of ["Reading your Windows settings", "Testing your internet connection"]) { publish("diagnosis_progress", text); await wait(700); }
      return {
        reference: "your default location", problems: 2, fixes: ["dns", "timezone"],
        cause: { title: "Website names (DNS)", detail: "Website names cannot be found.", advice: "Your internet works, but the DNS settings do not. Repair DNS." },
        checks: [
          check("core", "VPN", "VPN core", "ok", "Installed"), check("firewall", "VPN", "Firewall", "ok", "Normal"),
          check("adapter", "Internet", "Network adapter", "ok", "Wi-Fi connected"), check("internet", "Internet", "Internet access", "ok", "Reachable"),
          check("dns_lookup", "Internet", "Website names (DNS)", "fail", "Website names cannot be found.", "Your internet works, but the DNS settings do not. Repair DNS.", "dns"),
          check("timezone", "Windows settings", "Time zone", "warn", "W. Europe Standard Time, should be Iran Standard Time", "", "timezone"), check("region", "Windows settings", "Home region", "ok", "Matches the reference"),
        ],
      };
    },
    "repair.run": async ({ fixes }) => { await wait(900); return fixes.map((id) => ({ id, title: id, ok: true, error: "" })); },
    "repair.tool": () => "Done", "logs.export": () => "Desktop\\ZeroLeak_logs.zip", "app.conflict": () => "",
    "clipboard.read": () => navigator.clipboard?.readText?.().catch(() => "") ?? "", "clipboard.write": ({ text }) => { navigator.clipboard?.writeText?.(text).catch(() => {}); },
  };

  return async (name, payload) => {
    const command = commands[name];
    try {
      return { ok: true, data: command ? ((await command(payload || {})) ?? null) : null };
    } catch (error) {
      return { ok: false, error: error.message, code: error.code || "" };
    }
  };
};
