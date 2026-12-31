/* Settings: protection, tunnel, default location, disconnect behaviour and appearance. */
"use strict";

(() => {
  const { h, raw, run, toast, state } = ZL;

  ZL.pages.settings = {
    mount(root, options = {}) {
      const updates = ZL.updatesPanel();
      const homePanel = h("section.panel", ZL.panelHead("home_location", "My default location", "What Windows should look like without the VPN."), h("p.muted", "Loading"));
      const coreText = h("p.muted"), xrayText = h("p.muted");
      const installXray = h("button.btn", { type: "button", onclick: () => ZL.coreDialog(renderCore, "xray") }, "Install Xray");
      const policy = ZL.selectBox(
        [
          { value: "ask", label: "Ask me every time" },
          { value: "home", label: "Restore my default location" },
          { value: "session", label: "Restore the state before connecting" },
          { value: "first_run", label: "Restore the first-run backup" },
        ],
        state.settings.restore_policy,
        () => run(null, "settings.update", { restore_policy: policy.value }));
      const theme = ZL.selectBox(
        [{ value: "system", label: "Same as Windows" }, { value: "dark", label: "Dark" }, { value: "light", label: "Light" }],
        state.settings.theme,
        () => run(null, "settings.update", { theme: theme.value }));

      const closeAction = ZL.selectBox(
        [
          { value: "ask", label: "Ask me while the VPN is on" },
          { value: "close", label: "Disconnect and close" },
          { value: "locked", label: "Close and keep the internet blocked" },
          ...(state.tray || state.settings.close_action === "tray" ? [{ value: "tray", label: "Keep running next to the clock" }] : []),
        ],
        state.settings.close_action,
        () => run(null, "settings.update", { close_action: closeAction.value }));
      closeAction.setAttribute("aria-label", ZL.translate("When I press the X"));
      const awake = ZL.selectBox(
        [{ value: "off", label: "Off" }, { value: "connected", label: "Only while the VPN is connected" }, { value: "always", label: "Always while ZeroLeak is running" }],
        state.settings.keep_awake,
        () => run(null, "settings.update", { keep_awake: awake.value }));
      const language = ZL.selectBox(
        ZLi18n.choices,
        ZLi18n.language,
        () => run(null, "settings.update", { language: language.value }));
      const persian = ZLi18n.language === "fa", font = h("span", { hidden: !persian });
      const renderFonts = () => {
        const box = ZL.selectBox(ZL.fontOptions(), state.settings.font, () => run(null, "settings.update", { font: box.value }));
        font.replaceChildren(ZL.field("Persian font", box));
      };
      renderFonts();
      ZL.fontsReady.then(renderFonts);
      const manual = h("div", { hidden: state.settings.auto_tune },
        ZL.toggle("tls_fragment", "Bypass filtering", "Splits the start of encrypted connections so filters cannot read the server name. Also uses TCP Fast Open."),
        ZL.toggle("mux_enabled", "Combine connections", "Bundles many connections into a few (h2mux with padding). The server has to support it."));

      root.append(
        ZL.pageHead("settings", "Settings", "Changes to protection and tunnel are used the next time you connect."),
        h("div.columns",
          h("div",
            h("section.panel",
              ZL.panelHead("protection", "Protection"),
              ZL.toggle("killswitch", "Kill Switch", "Blocks the internet whenever the tunnel is down, so nothing leaves unprotected. Devices at home, such as a printer, stay reachable."),
              ZL.toggle("auto_reconnect", "Reconnect by itself while the internet is blocked", "ZeroLeak tries again every now and then. Until the VPN is back, only ZeroLeak itself may reach your servers."),
              ZL.toggle("strict_killswitch", "Strict Kill Switch", "Closes the home network too: printer, router page, shared folders and TV. For networks you do not trust, such as a hotel or a café."),
              ZL.toggle("anti_geo", "Use only the VPN's DNS", "All network adapters use the DNS inside the tunnel. Windows also stops asking other computers nearby for the addresses of websites."),
              ZL.toggle("webrtc_guard", "WebRTC guard", "Closes the ports that browsers use to find your real address, also when the Kill Switch is off. Calls through the VPN work.")),
            h("section.panel", ZL.panelHead("close_action", "When I press the X", "While the VPN is off, ZeroLeak closes without a question."), closeAction),
            h("section.panel", ZL.panelHead("keep_awake", "Sleep and shutdown", "Downloads and connections go on while you are away."),
              ZL.field("Prevent sleep", awake),
              h("div", { style: "margin-top:14px" },
                ZL.toggle("block_shutdown", "Prevent shutdown and restart as well", "Windows then asks before it shuts down. Only together with the setting above."),
                ZL.toggle("keep_display_on", "Keep the screen on as well", "Only together with the setting above."))),
            h("section.panel", ZL.panelHead("startup", "Start and shortcut"),
              ZL.toggle("start_with_windows", "Start with Windows", "ZeroLeak waits next to the clock."),
              ZL.toggle("connect_on_start", "Connect as soon as ZeroLeak starts", "Uses the selected server, or the best one when none is selected."),
              ZL.toggle("hotkey", "Shortcut Ctrl+Alt+V", "Connects and disconnects from anywhere.")),
            h("section.panel",
              ZL.panelHead("tunnel", "Tunnel"),
              ZL.toggle("auto_tune", "Get past filtering automatically", "Tries several methods when a server is blocked and remembers what works in each network."),
              manual,
              ZL.toggle("keepalive_mtu", "Keep the tunnel awake and tune packet size", "Checks the tunnel every few seconds and fits packets to your network."))),
          h("div",
            updates.element,
            homePanel,
            h("section.panel", ZL.panelHead("restore_policy", "When I disconnect"), ZL.field("Windows settings", policy)),
            h("section.panel", ZL.panelHead("appearance", "Language and appearance"), h("div.form-row", ZL.field("Language", language), ZL.field("Theme", theme), font),
              persian && h("p.font-sample", raw("نمونه: اینترنت امن، بدون نشتی ۱۲۳۴۵۶۷۸۹۰"))),
            h("section.panel", ZL.panelHead("core", "VPN core"), coreText, xrayText,
              h("div.row", { style: "margin-top:12px" },
                h("button.btn", { type: "button", onclick: () => ZL.coreDialog(renderCore) }, "Install or replace"),
                installXray,
                h("button.btn", { type: "button", onclick: () => run(null, "core.open_folder") }, "Open folder"))))),
      );

      function renderCore() {
        ZL.set(coreText, state.core.ready ? "sing-box and the network driver are installed." : "The core is missing. The VPN cannot connect without it.");
        ZL.set(xrayText, state.core.xray_ready ? "Xray for XHTTP servers is installed as well." : "Xray is not installed. Only XHTTP servers need it.");
        installXray.hidden = state.core.xray_ready;
      }
      renderCore();

      ZL.homeForm().then((form) => {
        const save = h("button.btn.primary", { type: "button", onclick: async () => {
          save.disabled = true;
          try {
            await form.save();
            toast("Default location saved", "success");
          } catch (error) {
            toast(error.message, "error");
          } finally {
            save.disabled = false;
          }
        } }, "Save location");
        homePanel.lastChild.replaceWith(h("div.form", form.element, h("div", save)));
      }).catch((error) => { ZL.set(homePanel.lastChild, error.message); });

      // After the page itself has scrolled to its top.
      if (options.section) requestAnimationFrame(() => document.getElementById(options.section)?.scrollIntoView({ block: "start" }));

      return {
        update: updates.render,
        settings: () => {
          policy.value = state.settings.restore_policy;
          closeAction.value = state.settings.close_action;
          manual.hidden = state.settings.auto_tune;
        },
      };
    },
  };
})();
