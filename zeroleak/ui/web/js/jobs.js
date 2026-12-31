/* Tests and changes that run in a window: live steps first, then the result in the same place. */
"use strict";

(() => {
  const { h, icon, raw, call, dialog, state } = ZL;

  // id: [title, explanation while the step is running]
  const STEPS = {
    adapter_dns: ["Read the DNS settings of Windows", "Every network adapter has its own list of name servers."],
    dns_ask_1: ["Ask a question and see who answers", "A name that nobody has ever used is looked up, so the answer cannot come from a memory."],
    dns_ask_2: ["Ask a second, independent test server", "Four more made-up names. The test server writes down who asked."],
    dns_judge: ["Compare the answers", "Only the DNS of the VPN may appear here."],
    webrtc: ["WebRTC", "Asks two public servers which address a video call would reveal."],
    ipv6: ["IPv6", "Tries to leave the computer over the newer kind of address."],
    target: ["Choose what is measured", "The present connection, or the selected server."],
    measure: ["Measure the time there and back", "Three small requests are sent."],
    average: ["Calculate the average", ""],
    download: ["Download 100 KB", "Uses little of your data and is still enough to compare servers."],
    result: ["Calculate the speed", ""],
    dns_try: ["Ask the DNS server", "A server that does not answer would cut you off from every website."],
    dns_before: ["Save your present DNS", "It is written down before anything changes."],
    dns_set: ["Give the new DNS to Windows", "Every connected adapter gets it, and old answers are forgotten."],
    dns_read: ["Read the settings again", "Windows is asked anew which servers it uses."],
    dns_lookup: ["Find a website", "The way every program does it."],
    dns_seen: ["See who really answers", "A name that nobody has ever used is looked up, so the answer cannot come from a memory."],
    dns_former: ["Give the former DNS back", "Only adapters that still have the DNS from here are touched."],
    dns_read_former: ["Read the settings again", "Windows is asked anew which servers it uses."],
    rule_save: ["Save the website", "Everything that belongs to the same address is included."],
    rule_core: ["Hand it to the running tunnel", "The tunnel reads the new rule without a restart."],
    rule_move: ["Move open connections", "Only connections to this website are opened again. Everything else stays."],
    rule_test: ["Test the way of the website", "Opens the website and asks the tunnel which way it went."],
    rule_ip: ["Check that the VPN stayed connected", "Your protection must not have been interrupted."],
  };
  const KINDS = {
    dns: ["adapter_dns", "dns_ask_1", "dns_ask_2", "dns_judge"],
    deep: ["webrtc", "ipv6", "adapter_dns", "dns_ask_1", "dns_ask_2", "dns_judge"],
    ping: ["target", "measure", "average"],
    speed: ["target", "download", "result"],
    dns_change: ["dns_try", "dns_before", "dns_set", "dns_read", "dns_lookup", "dns_seen"],
    dns_check: ["dns_try", "dns_read", "dns_lookup", "dns_seen"],
    dns_back: ["dns_former", "dns_read_former", "dns_lookup"],
    route: ["rule_save", "rule_core", "rule_move", "rule_test", "rule_ip"],
  };

  let listener = null;
  ZL.onJob = (data) => listener?.(data);

  /**
   * Open a window, run a command and show its steps live. `finish(result)` returns
   * {verdict, title, text, body, report}. Resolves with the result when the window is closed.
   */
  ZL.runJob = ({ kind, title, text, command, payload = {}, finish }) => {
    let steps = [], started = 0, activeId = "", clock = null, answer, report = "", busy = false;
    const bar = h("i"), meter = h("div.meter.warn", bar), list = h("ol.steps.single"), outcome = h("div.stack", { "aria-live": "polite" });
    const body = h("div.job", meter, list, outcome);

    function render() {
      const active = steps.find((s) => s.status === "active");
      if ((active?.id || "") !== activeId) { activeId = active?.id || ""; started = performance.now(); }
      const finished = steps.filter((s) => !["pending", "active"].includes(s.status)).length;
      bar.style.width = `${(100 * (finished + (active ? 0.5 : 0))) / Math.max(1, steps.length)}%`;
      const tone = steps.some((s) => s.status === "failed") ? "stop" : busy || steps.some((s) => s.status === "warn") ? "warn" : "safe";
      meter.className = `meter ${tone}`;
      clock = null;
      list.replaceChildren(...steps.map((step) => {
        const { row, time } = ZL.stepRow(step, STEPS[step.id] || [step.id, ""]);
        if (step.status === "active") clock = time;
        return row;
      }));
    }

    async function start(box) {
      busy = true;
      answer = undefined;
      steps = KINDS[kind].map((id) => ({ id, status: "pending", detail: "", ms: 0 }));
      outcome.replaceChildren();
      box.classList.add("working");
      listener = (data) => { if (data.kind === kind) { steps = data.steps; render(); } };
      render();
      try {
        answer = await call(command, payload);
        // The last step travels with the event stream and can arrive after the answer.
        for (let i = 0; i < 12 && steps.some((s) => ["pending", "active"].includes(s.status)); i += 1) await new Promise((done) => setTimeout(done, 100));
        for (const step of steps) if (step.status === "active") step.status = "done";
        const { verdict, title: heading, text: summary, body: details, report: copy } = finish(answer);
        report = ZL.translate(copy || "");
        outcome.replaceChildren(h("div.callout.job-result", { class: verdict },
          icon({ safe: "check", warn: "info", stop: "warning" }[verdict] || "info", verdict), h("div", h("h3", heading), summary && h("p", summary))), details || "");
      } catch (error) {
        for (const step of steps) if (step.status === "active") Object.assign(step, { status: "failed", detail: "" });
        outcome.replaceChildren(h("div.callout.stop.job-result", icon("warning", "stop"), h("div", h("h3", "It did not work"), h("p", error.message))));
      }
      busy = false;
      box.classList.remove("working");
      box.classList.toggle("no-report", !report);
      render();
      outcome.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }

    const timer = setInterval(() => { if (clock) ZL.set(clock, raw(ZL.seconds(performance.now() - started))); }, 100);
    const closed = dialog({
      title, text, wide: true, body,
      actions: [
        { label: "Copy report", kind: "copy-report", run: async () => { await ZL.copy(report, "Report copied"); return false; } },
        ...(["route", "dns_change", "dns_back"].includes(kind) ? [] : [{ label: "Run again", kind: "run-again", run: () => { if (!busy) start(box); return false; } }]),
        { label: "Close", kind: "primary", value: null },
      ],
    });
    const box = body.closest("dialog");
    box.classList.add("no-report");
    start(box);
    return closed.then(() => {
      clearInterval(timer);
      listener = null;
      return answer;
    });
  };

  // ------------------------------------------------------------------ leak tests

  const VERDICTS = {
    safe: ["safe", "No leak found"],
    leak: ["stop", "Leak found"],
    unknown: ["warn", "No clear result"],
  };

  const dnsDetails = (dns) =>
    h("ul.list",
      dns.resolvers.map((r) => h("li", h("div.grow", h("span.mono", raw(r.ip)), h("small", r.info)))),
      h("li", h("div.grow", "Adapter settings", h("small", dns.adapter_dns))));

  const dnsReport = (dns) => [`DNS: ${dns.status}`, ...dns.resolvers.map((r) => `  ${r.ip} - ${r.info}`), `Adapter DNS: ${dns.adapter_dns}`].join("\n");
  const exitLine = (result) => `Exit IP: ${result.exit_ip || "unknown"}`;

  ZL.testDns = () => ZL.runJob({
    kind: "dns", title: "DNS leak test", text: "Who learns the names of the websites you open?", command: "test.dns_leak",
    finish: (result) => ({
      verdict: VERDICTS[result.verdict][0], title: VERDICTS[result.verdict][1], text: result.status,
      body: dnsDetails(result), report: `${exitLine(result)}\n${dnsReport(result)}`,
    }),
  });

  ZL.testDeep = () => ZL.runJob({
    kind: "deep", title: "Full leak test", text: "Tries every known way around the tunnel, one after the other.", command: "test.deep_leak",
    finish: (result) => ({
      verdict: VERDICTS[result.verdict][0], title: VERDICTS[result.verdict][1], text: `Exit address: ${result.exit_ip || "unknown"}`,
      body: dnsDetails(result.dns),
      report: [exitLine(result), `WebRTC: ${result.webrtc.status}`, `IPv6: ${result.ipv6.status}`, dnsReport(result.dns)].join("\n"),
    }),
  });

  // ------------------------------------------------------------------ ping and speed

  const bigNumber = (value, unit) => h("div.job-number.num", h("bdi.ltr", h("b", raw(value)), h("small", unit)));

  ZL.testPing = async () => {
    const result = await ZL.runJob({
      kind: "ping", title: "Ping test", text: "How long a message needs to the server and back. Less is better.", command: "test.ping_steps",
      finish: (r) => ({
        verdict: r.avg_ms < 400 ? "safe" : "warn",
        title: r.avg_ms < 150 ? "Very quick, also for games and calls" : r.avg_ms < 400 ? "Good for websites, films and messages" : "Slow, websites start with a delay",
        body: bigNumber(r.avg_ms, "ms"),
      }),
    });
    if (result) state.last_ping = `${ZL.ms(result.avg_ms)} (${ZL.ms(result.min_ms ?? result.avg_ms)} to ${ZL.ms(result.max_ms ?? result.avg_ms)})`;
  };

  ZL.testSpeed = async () => {
    const result = await ZL.runJob({
      kind: "speed", title: "Speed test", text: "A small file is downloaded. It uses only 100 KB of your data.", command: "test.speed_steps",
      finish: (r) => ({
        verdict: r.kbps >= 150 ? "safe" : "warn",
        title: r.kbps >= 800 ? "Fast enough for high-quality video" : r.kbps >= 150 ? "Enough for websites and normal video" : "Slow, try another server",
        body: bigNumber(...ZL.resultOfTest(r.kbps)),
      }),
    });
    if (result) state.last_speed = ZL.kbps(result.kbps);
  };

  // ------------------------------------------------------------------ direct websites

  /** Adds a website and proves that it works, while the VPN stays connected. */
  ZL.addDirectSite = (target) => ZL.runJob({
    kind: "route", title: "Open a website without the VPN", text: raw(target), command: "routes.add_target", payload: { target },
    finish: (result) => {
      const known = !result.change;
      const cover = result.is_address ? "" : h("p.muted", "Also included: ", h("span.mono.ltr", raw(`www.${result.target}  ·  m.${result.target}  ·  *.${result.target}`)));
      if (state.settings.guardian) return { verdict: "warn", title: "Saved, but paused", text: "Guardian lets nothing leave without the VPN. The website is used as soon as you choose another mode.", body: cover };
      if (!state.status || state.status.phase !== "connected") return { verdict: "safe", title: known ? "Already in the list" : "Saved", text: "It is used from the next connection on.", body: cover };
      if (!result.live) return { verdict: "warn", title: "Saved", text: "Reload the tunnel once to use it.", body: cover };
      if (!result.verified) return { verdict: "warn", title: "The rule is active", text: "The website did not answer the test. Open it in your browser to check.", body: cover };
      return { verdict: "safe", title: "Everything works", text: "The website opens directly, and the VPN stayed connected the whole time.", body: cover };
    },
  });
})();
