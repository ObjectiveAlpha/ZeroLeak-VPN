/* Privacy: score, what still reveals the location, and identity protection. */
"use strict";

(() => {
  const { h, icon, run, state } = ZL;

  ZL.pages.privacy = {
    mount(root) {
      const scoreValue = h("div.score-value"), summary = h("p.muted"), checks = h("ul.checks");
      const scan = h("button.btn", { type: "button", onclick: () => run(null, "privacy.scan") }, "Check again");
      const harden = h("button.btn.primary", { type: "button" }, "Hide my location now");
      harden.addEventListener("click", async () => {
        if (state.status.phase !== "connected") {
          const accepted = await ZL.confirm(
            "Change Windows while the VPN is off?",
            "Region, format and time zone are set to neutral values and the location service is paused. A backup is made first, and you can undo it any time.",
            "Change settings", "primary");
          if (!accepted) return;
        }
        await run(harden, "privacy.harden", {}, (applied) => (applied.length ? `Changed: ${applied.join("; ")}` : "Nothing was changed. See Logs."));
      });

      root.append(
        ZL.pageHead("privacy", "Privacy", "What websites and programs could use to find out where you really are.", scan, harden),
        h("section.panel", h("div.help-corner", h("div.score", scoreValue, h("div", h("h2", "Privacy score"), summary)), ZL.helpButton("score")), h("div", { style: "margin-top:14px" }, checks)),
        h("section.panel",
          ZL.toggle("full_os_spoof", "Match Windows to the VPN location", "On every connection: time zone and region of the exit country, format en-US, location service paused. Everything is restored when you disconnect.")),
        h("section.panel",
          ZL.panelHead("leaks", "Leak tests", "Best run while connected. They contact public test servers."),
          h("div.row",
            h("button.btn", { type: "button", onclick: ZL.testDns }, "DNS leak test"),
            h("button.btn", { type: "button", onclick: ZL.testDeep }, "Full test: WebRTC, IPv6 and DNS"))),
      );

      function render() {
        const { score, checks: items } = state.privacy;
        const known = score !== null;
        scoreValue.className = `score-value ${!known ? "" : score >= 85 ? "safe" : score >= 50 ? "warn" : "stop"}`;
        scoreValue.replaceChildren(known ? ZL.count(score) : "–", h("small", ` / ${ZL.count(100)}`));
        const open = items.filter((c) => !c.passed).length;
        ZL.set(summary, !known ? "Checking your settings" : open === 0 ? "Nothing gives your location away." : `${open} of ${items.length} checks can still reveal it.`);
        checks.replaceChildren(...items.map((c) =>
          h("li", icon(c.passed ? "check" : "warning", c.passed ? "safe" : "warn"), h("div", h("h3", c.title), h("p", c.detail)), h("span.muted.num", c.passed ? `${c.points} points` : `0 of ${c.points}`))));
        scan.disabled = Boolean(state.privacyScanning);
        scan.classList.toggle("busy", Boolean(state.privacyScanning));
      }

      render();
      return { privacy: render, privacy_scanning: render };
    },
  };
})();
