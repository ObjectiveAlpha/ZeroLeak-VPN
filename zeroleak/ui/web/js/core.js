/* Foundation: DOM builder, native bridge, dialogs, toasts, menus, movement, numbers.
   Server names, log lines and packets are untrusted. They only reach the page as text
   nodes through h(); innerHTML is never used. */
"use strict";

window.ZL = (() => {
  const ICONS = {
    home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z",
    servers: "M5 4h14v7H5zM5 13h14v7H5zM8.5 7.5h.01M8.5 16.5h.01",
    routes: "M6 20a2 2 0 100-4 2 2 0 000 4zM18 8a2 2 0 100-4 2 2 0 000 4zM8 18h7a3 3 0 003-3V8M16 6H9a3 3 0 00-3 3v7",
    privacy: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
    activity: "M3 12h4l3-8 4 16 3-8h4",
    dns: "M4 5h16v5H4zM4 14h16v5H4zM12 10v4M7.500 7.500h.01M7.500 16.500h.01",
    usage: "M5 20V10M12 20V4M19 20v-7",
    repair: "M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z",
    settings: "M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",
    logs: "M5 4h14v16H5zM8 8h8M8 12h8M8 16h5",
    computer: "M3 5h18v11H3zM9 20h6M12 16v4",
    globe: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3.5 3.5 3.5 14.500 0 18M12 3c-3.500 3.500-3.500 14.500 0 18",
    check: "M5 12.500l4.500 4.500L19 7.500",
    cross: "M6 6l12 12M18 6L6 18",
    warning: "M12 4l9 16H3zM12 10v4M12 17h.01",
    info: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 11v5M12 8h.01",
    more: "M6 12h.01M12 12h.01M18 12h.01",
    plus: "M12 5v14M5 12h14",
    map: "M9 4L3 6v14l6-2 6 2 6-2V4l-6 2zM9 4v14M15 6v14",
    sites: "M4 5h16v14H4zM4 9h16M7 7h.01M9.500 14l2 2 3.500-4",
    block: "M12 3a9 9 0 100 18 9 9 0 000-18zM5.700 5.700l12.600 12.600",
    quality: "M4 19V5M4 19h16M7 14l4-5 3 3 5-6",
    exit: "M14 4h5v16h-5M10 8l-4 4 4 4M6 12h9",
    bolt: "M13 3L5 14h6l-1 7 8-11h-6z",
    learn: "M12 6c-2-1.500-5-2-8-2v14c3 0 6 .5 8 2 2-1.500 5-2 8-2V4c-3 0-6 .5-8 2zM12 6v14",
    shield: "M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6zM8.500 12l2.500 2.500 4.500-5",
    lock: "M6 11h12v9H6zM9 11V8a3 3 0 016 0v3",
    eye: "M2 12c3-5 6-7 10-7s7 2 10 7c-3 5-6 7-10 7s-7-2-10-7zM12 9a3 3 0 100 6 3 3 0 000-6z",
    clock: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5l3 2",
    book: "M5 4h12a2 2 0 012 2v14H7a2 2 0 01-2-2zM5 18a2 2 0 012-2h12",
    language: "M4 6h9M8.500 4v2M11 6c-1 4-4 7-7 8M6 9c1 2 3 4 6 5M12 20l4-10 4 10M13.500 17h5",
  };

  function icon(name, className = "") {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", `icon ${className}`.trim());
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", ICONS[name] || ICONS.info);
    svg.append(path);
    return svg;
  }

  const { translate, Raw, ltr } = window.ZLi18n;
  const TRANSLATED = new Set(["title", "placeholder", "aria-label"]);

  /** A text that exists in every language already, such as the tutorial. */
  const prose = (text) => new Raw(window.ZLi18n.tidy(text));

  /** Data such as server names or log lines: shown exactly as it is. */
  const raw = (text) => new Raw(text);

  function set(element, text) {
    element.textContent = text instanceof Raw ? text.text : translate(String(text ?? ""));
  }

  /** h("div.panel", {onclick}, "text", child) - strings always become text nodes. */
  function h(selector, props, ...children) {
    const [tag, ...classes] = selector.split(".");
    const element = document.createElement(tag || "div");
    if (classes.length) element.className = classes.join(" ");
    if (props !== null && (typeof props !== "object" || props instanceof Node || props instanceof Raw || Array.isArray(props))) {
      children.unshift(props);
      props = null;
    }
    for (const [key, original] of Object.entries(props || {})) {
      if (original === undefined || original === null || original === false) continue;
      const value = original instanceof Raw ? original.text : TRANSLATED.has(key) ? translate(original) : original;
      if (key.startsWith("on")) element.addEventListener(key.slice(2), value);
      else if (key === "class") element.className = `${element.className} ${value}`.trim();
      else if (key in element && !["list", "form", "width", "height"].includes(key)) element[key] = value;
      else element.setAttribute(key, value === true ? "" : value);
    }
    for (const child of children.flat(3)) {
      if (child === null || child === undefined || child === false) continue;
      element.append(child instanceof Node ? child : child instanceof Raw ? child.text : translate(String(child)));
    }
    return element;
  }

  // ------------------------------------------------------------------ native bridge

  class CommandError extends Error {
    constructor(message, code) {
      super(message);
      this.code = code;
    }
  }

  let backend = null;

  function setBackend(call) {
    backend = call;
  }

  async function call(name, payload = {}) {
    const answer = await backend(name, payload);
    if (!answer || !answer.ok) throw new CommandError(answer?.error || "The app did not answer.", answer?.code || "");
    return answer.data;
  }

  /** Run a command from a button: shows progress, reports errors, returns undefined on failure. */
  async function run(button, name, payload, success) {
    if (button) {
      button.disabled = true;
      button.classList.add("busy");
    }
    try {
      const data = await call(name, payload);
      if (success) toast(typeof success === "function" ? success(data) : success, "success");
      return data === undefined ? null : data;
    } catch (error) {
      if (!window.ZL.offerCore(error, () => run(button, name, payload, success))) toast(error.message, "error");
      return undefined;
    } finally {
      if (button) {
        button.disabled = false;
        button.classList.remove("busy");
      }
    }
  }

  // ------------------------------------------------------------------ toasts

  const TOAST_ICONS = { success: "check", error: "warning", warning: "warning", info: "info" };

  function toast(text, kind = "info") {
    if (!text) return;
    const host = document.getElementById("toasts");
    const item = h("div.toast", { class: kind }, icon(TOAST_ICONS[kind] || "info"), h("span", text));
    host.append(item);
    while (host.children.length > 4) host.firstChild.remove();
    // A popover is painted above open dialogs.
    if (host.showPopover) {
      host.popover = "manual";
      if (host.matches(":popover-open")) host.hidePopover();
      host.showPopover();
    }
    setTimeout(() => {
      item.remove();
      if (!host.children.length && host.hidePopover && host.matches(":popover-open")) host.hidePopover();
    }, kind === "error" ? 9000 : 5000);
  }

  // ------------------------------------------------------------------ dialogs

  /**
   * Open a dialog. Each action is {label, kind, value, run}. `run` may be async; when it
   * throws, the message is shown inside the dialog and it stays open.
   * Resolves with the action's value, or null when the dialog was dismissed.
   */
  function dialog({ title, text, body, actions, wide = false, dismissable = true }) {
    return new Promise((resolve) => {
      const problem = h("p.dialog-error", { role: "alert", hidden: true });
      let result = null;
      const buttons = (actions || [{ label: "Close", value: null }]).map((action) => {
        const button = h("button.btn", { type: "button", class: action.kind || "" }, action.label);
        button.addEventListener("click", async () => {
          problem.hidden = true;
          if (action.run) {
            button.disabled = true;
            button.classList.add("busy");
            try {
              if ((await action.run()) === false) return;
            } catch (error) {
              set(problem, error.message);
              problem.hidden = false;
              problem.scrollIntoView({ block: "nearest" });
              return;
            } finally {
              button.disabled = false;
              button.classList.remove("busy");
            }
          }
          result = action.value === undefined ? true : action.value;
          element.close();
        });
        return button;
      });
      const element = h(
        "dialog",
        { class: wide ? "wide" : "", "aria-label": title },
        h("div.dialog-head", h("h2", title), text && h("p", text)),
        h("div.dialog-body", body, problem),
        h("div.dialog-actions", buttons),
      );
      element.addEventListener("cancel", (event) => {
        if (!dismissable) event.preventDefault();
      });
      element.addEventListener("close", () => {
        element.remove();
        resolve(result);
      });
      document.body.append(element);
      element.showModal();
    });
  }

  function confirm(title, text, label, kind = "danger") {
    return dialog({
      title,
      text,
      actions: [
        { label: "Cancel", value: null },
        { label, kind, value: true },
      ],
    });
  }

  // ------------------------------------------------------------------ menus

  let openMenu = null;

  function closeMenu() {
    openMenu?.remove();
    openMenu = null;
  }

  /** Items are {label, run, danger} or "-" for a separator. */
  function menu(event, items) {
    event.preventDefault();
    closeMenu();
    const element = h(
      "div.menu",
      { role: "menu" },
      items.map((item) =>
        item === "-"
          ? h("hr")
          : h("button", { type: "button", role: "menuitem", class: item.danger ? "danger" : "", onclick: () => { closeMenu(); item.run(); } }, item.label),
      ),
    );
    // Inside a modal dialog only its own descendants can be used.
    (event.target.closest("dialog") || document.body).append(element);
    const box = element.getBoundingClientRect();
    const anchor = event.type === "click" ? event.currentTarget.getBoundingClientRect() : null;
    const x = anchor ? anchor.right - box.width : event.clientX;
    const y = anchor ? anchor.bottom + 4 : event.clientY;
    element.style.left = `${Math.max(8, Math.min(x, innerWidth - box.width - 8))}px`;
    element.style.top = `${Math.max(8, Math.min(y, innerHeight - box.height - 8))}px`;
    openMenu = element;
    element.querySelector("button")?.focus();
  }

  addEventListener("pointerdown", (event) => {
    if (openMenu && !openMenu.contains(event.target)) closeMenu();
  });
  addEventListener("keydown", (event) => {
    if (event.key === "Escape" && openMenu) {
      event.preventDefault();
      closeMenu();
    }
  });
  addEventListener("blur", closeMenu);

  async function copy(text, message = "Copied") {
    await run(null, "clipboard.write", { text }, message);
  }

  function insertText(field, text) {
    field.focus();
    field.setRangeText(text, field.selectionStart ?? field.value.length, field.selectionEnd ?? field.value.length, "end");
    field.dispatchEvent(new Event("input", { bubbles: true }));
  }

  // The web view has no context menu of its own, so text fields get one here.
  addEventListener("contextmenu", (event) => {
    if (event.defaultPrevented) return;
    const field = event.target.closest("input[type=text], input[type=search], input[type=password], textarea");
    if (field) {
      const start = field.selectionStart, end = field.selectionEnd;
      const selected = field.type === "password" ? "" : field.value.slice(start, end);
      menu(event, [
        { label: "Paste", run: async () => { const text = await run(null, "clipboard.read"); if (text) { field.setSelectionRange(start, end); insertText(field, text); } } },
        ...(selected ? [
          { label: "Copy", run: () => copy(selected) },
          { label: "Cut", run: async () => { await copy(selected); field.setSelectionRange(start, end); insertText(field, ""); } },
        ] : []),
        { label: "Select all", run: () => { field.focus(); field.select(); } },
      ]);
      return;
    }
    event.preventDefault();
    const selection = String(getSelection());
    if (selection) menu(event, [{ label: "Copy", run: () => copy(selection) }]);
  });

  // ------------------------------------------------------------------ movement

  /*
   * Everything that moves by itself shares one clock: about 30 pictures a second, 4 while another
   * window is in front, and none while nobody can see it. An endless CSS animation of a line would
   * paint as often as the monitor can show, all day long.
   */
  const movers = new Map(); // element: {step, active, visible}
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  let clock = 0;

  function tick() {
    clock = 0;
    const now = performance.now();
    for (const item of movers.values()) if (item.active && item.visible) item.active = item.step(now) !== false;
    startClock();
  }

  function startClock() {
    if (clock || document.hidden || ![...movers.values()].some((item) => item.active && item.visible)) return;
    clock = setTimeout(() => requestAnimationFrame(tick), document.hasFocus() ? 26 : 250);
  }

  const onScreen = new IntersectionObserver((entries) => {
    for (const { target, isIntersecting } of entries) if (movers.has(target)) movers.get(target).visible = isIntersecting;
    startClock();
  });
  document.addEventListener("visibilitychange", startClock);

  /** step(now) paints one picture and returns false when nothing moves any more. Returns {wake, stop}. */
  function mover(element, step) {
    const item = { step, active: true, visible: false };
    movers.set(element, item);
    onScreen.observe(element);
    return {
      wake: () => { item.active = true; startClock(); },
      stop: () => { onScreen.unobserve(element); movers.delete(element); },
    };
  }

  /** Small dots that travel along the lines of a drawing while moves() is true. */
  function flow(drawing, moves) {
    return mover(drawing, (now) => {
      if (calm.matches || !moves()) return false;
      drawing.style.setProperty("--flow", `${-((now * 0.0145) % 112).toFixed(1)}px`); // 112: whole patterns, so nothing jumps
      return true;
    });
  }

  // ------------------------------------------------------------------ formatting

  /** [number, unit] */
  function amount(value) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let index = 0;
    while (Math.abs(value) >= 1024 && index < units.length - 1) {
      value /= 1024;
      index += 1;
    }
    return [index === 0 ? String(Math.round(value)) : value.toFixed(1), units[index]];
  }

  function perSecond(value) {
    const [number, unit] = amount(value);
    return [number, `${unit}/s`];
  }

  /** The result of the 100 KB test. */
  const testSpeed = (value) => (value >= 1024 ? [(value / 1024).toFixed(2), "MB/s"] : [String(Math.round(value)), "KB/s"]);

  const bytes = (value) => ltr(amount(value).join(" "));
  const speed = (value) => ltr(perSecond(value).join(" "));
  const kbps = (value) => ltr(testSpeed(value).join(" "));
  const gigabytes = (value) => ltr(`${value} GB`);
  const ms = (value) => ltr(`${value} ms`);
  const seconds = (milliseconds) => ltr(`${(milliseconds / 1000).toFixed(1)} s`);

  const count = (value) => Number(value).toLocaleString(window.ZLi18n.locale());

  function duration(seconds) {
    const part = (value) => String(value).padStart(2, "0");
    return `${part(Math.floor(seconds / 3600))}:${part(Math.floor(seconds / 60) % 60)}:${part(seconds % 60)}`;
  }

  return {
    h, icon, raw, prose, set, translate, call, run, setBackend, toast, dialog, confirm, menu, closeMenu, copy, CommandError,
    calm, mover, flow, amount, perSecond, resultOfTest: testSpeed, bytes, gigabytes, speed, kbps, ms, seconds, count, duration,
    when: window.ZLi18n.when, list: window.ZLi18n.list,
    state: { traffic: [], connections: [] },
    pages: {},
  };
})();

addEventListener("error", (event) => {
  window.ZL?.call("ui.log", { message: `${event.message} at ${event.filename}:${event.lineno}\n${event.error?.stack || ""}` }).catch(() => {});
});
addEventListener("unhandledrejection", (event) => {
  window.ZL?.call("ui.log", { message: `Unhandled rejection: ${event.reason?.stack || event.reason}` }).catch(() => {});
});
