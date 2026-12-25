/* Guardian: what it watches at the moment, and what it has done. */
"use strict";

(() => {
  const { h, icon, raw, state } = ZL;

  const CHECKS = {
    firewall: "Kill Switch",
    dns: "DNS",
    address: "Your address on the internet",
    webrtc: "WebRTC",
    identity: "Time zone and region",
    browsers: "Location in browsers",
  };
  const LEVELS = {
    off: ["", "Guardian is waiting", "It starts watching as soon as you connect."],
    safe: ["safe", "Everything is under control", "Guardian checks Windows every few seconds."],
    watch: ["warn", "Guardian is repairing something", "It looks more often until everything is quiet again."],
    danger: ["stop", "Danger", "Guardian blocks the internet when it cannot repair this."],
  };
  const FEED = { info: ["info", "muted"], fixed: ["check", "safe"], warning: ["warning", "warn"], danger: ["cross", "stop"] };

  /** Panel on the home page; hidden while another mode is used. Returns {element, render}. */
  ZL.guardianPanel = () => {
    const shield = h("div.guardian-shield", icon("shield")), title = h("h2"), text = h("p.muted"), checks = h("ul.guardian-checks"), feed = h("ul.guardian-feed"), numbers = h("div.figures.num");
    const element = h("section.panel.guardian-panel",
      h("div.help-corner", h("div.guardian-head", shield, h("div", title, text), h("span.spacer"), numbers), ZL.helpButton("guardian")),
      h("div.guardian-body", checks, h("div", h("h3", "What Guardian did"), feed)));

    const figure = (value, label) => h("div.figure", h("b", raw(value)), h("span", label));

    function render() {
      const data = state.guardian;
      element.hidden = !state.settings.guardian;
      if (element.hidden) return;
      const [tone, heading, about] = LEVELS[data.level] || LEVELS.off;
      element.dataset.level = data.level;
      shield.className = `guardian-shield ${tone}`;
      ZL.set(title, heading);
      ZL.set(text, about);
      const risk = (data.risk / 100).toLocaleString(ZLi18n.locale(), { style: "percent" });
      numbers.replaceChildren(figure(ZL.count(data.looks), "checks made"), figure(ZL.count(data.repaired), "repaired"), figure(risk, "risk"));
      const known = Object.fromEntries(data.checks.map((c) => [c.id, c]));
      checks.replaceChildren(...Object.entries(CHECKS).map(([id, name]) => {
        const check = data.watching ? known[id] : null;
        return h("li", check ? icon(check.ok ? "check" : "warning", check.ok ? "safe" : "warn") : h("i.dot"), h("div", h("strong", name), h("small", check ? check.detail : data.watching ? "Checking" : "Waiting for the connection")));
      }));
      feed.replaceChildren(...(data.feed.length
        ? data.feed.map((line) => h("li", h("time.num.ltr", raw(line.time)), icon(...FEED[line.kind]), h("span", line.text)))
        : [h("li.muted", "Nothing yet.")]));
    }
    render();
    return { element, render };
  };
})();
