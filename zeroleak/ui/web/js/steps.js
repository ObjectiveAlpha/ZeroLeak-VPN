/* The live list of what happens while connecting and disconnecting. */
"use strict";

(() => {
  const { h, icon, state } = ZL;

  // id: [title, explanation while the step is running]
  const TEXTS = {
    backup: ["Save your Windows settings", "So everything can be put back later."],
    choose: ["Choose the best server", "Ping and a small download decide which server is best right now."],
    lookup: ["Find the server's address", "Asks the internet's phone book where the server is."],
    ping: ["Check the server's ping", "Makes sure the server is alive before anything is changed."],
    tune: ["Find a way past filtering", "Sends a small test. If it is blocked, other methods are tried."],
    lock: ["Turn on the Kill Switch", "From now on nothing can leave without protection."],
    core: ["Start the encrypted engine", "Loads the program that encrypts your traffic."],
    adapter: ["Create the network adapter", "Windows gets a virtual network card for the VPN."],
    dns: ["Secure DNS", "Your provider can no longer see which websites you look up."],
    verify: ["Test the tunnel", "Real data is sent through the server and back."],
    identity: ["Match time zone and region", "So websites see no contradiction to the VPN's country."],
    stop: ["Close the tunnel", "The encrypted connection is ended."],
    adapter_off: ["Remove the network adapter", "The virtual network card is taken out of Windows."],
    firewall: ["Unblock the internet", "The rules of the Kill Switch are removed."],
    dns_back: ["Restore DNS", "Your network adapters get their own DNS back."],
    identity_back: ["Restore time zone and region", "Windows returns to your own location."],
    check: ["Check the result", "Compares every setting with the saved one."],
  };

  /** One line of a step list, also used by the test windows. Returns {row, time}. */
  ZL.stepRow = (step, [name, why]) => {
    const time = h("span.muted.num.ltr", step.ms ? ZL.raw(ZL.seconds(step.ms)) : "");
    const mark = { done: icon("check", "safe"), warn: icon("warning", "warn"), failed: icon("cross", "stop"), active: h("i.spinner") }[step.status] || h("i.dot");
    const row = h("li", { class: step.status }, h("span.mark", mark),
      h("div", h("strong", name), step.detail ? [" ", h("span.step-detail", step.detail)] : null, step.status === "active" && h("small", why)), time);
    return { row, time };
  };

  /** Returns {element, render, stop}. The running step counts its seconds. */
  ZL.stepList = () => {
    const title = h("h2"), bar = h("i"), list = h("ol.steps");
    const element = h("section.panel.step-panel", { "aria-live": "polite" },
      h("div.panel-head", title, h("span.spacer"), ZL.helpButton("steps")), h("div.meter.warn", bar), list);
    let started = 0, activeId = "", clock = null;

    function render() {
      const { kind, running, steps } = state.steps;
      const failed = steps.some((s) => s.status === "failed");
      ZL.set(title, failed ? "Connecting did not work" : running ? (kind === "connect" ? "Building a safe connection" : "Putting everything back") : kind === "connect" ? "Connected safely" : "Everything is back");
      const active = steps.find((s) => s.status === "active");
      if ((active?.id || "") !== activeId) { activeId = active?.id || ""; started = performance.now(); }
      const finished = steps.filter((s) => ["done", "skipped"].includes(s.status)).length;
      bar.style.width = `${(100 * (finished + (active ? 0.4 : 0))) / Math.max(1, steps.length)}%`;
      bar.parentElement.className = `meter ${failed ? "stop" : running ? "warn" : "safe"}`;
      clock = null;
      list.replaceChildren(...steps.map((step) => {
        const { row, time } = ZL.stepRow(step, TEXTS[step.id] || [step.id, ""]);
        if (step.status === "active") clock = time;
        return row;
      }));
      tick();
    }

    function tick() {
      if (clock) ZL.set(clock, ZL.raw(seconds(performance.now() - started)));
    }

    const timer = setInterval(tick, 100);
    return { element, render, stop: () => clearInterval(timer) };
  };
})();
