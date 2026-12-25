/* Learning page: complete guide, how it works, and searchable questions and answers. */
"use strict";

(() => {
  const { h, icon, prose, run, state } = ZL;
  const memory = { tab: "guide", open: { guide: "start", how: "idea" } };
  const TABS = [["guide", "Complete guide", "book"], ["how", "How the VPN works", "shield"], ["faq", "Questions and answers", "info"]];

  const goTo = (page, label) => h("button.btn.small", { type: "button", onclick: () => ZL.open(page) }, label);

  function block(item) {
    if (typeof item === "string") return h("p", prose(item));
    if (item.h) return h("h3", prose(item.h));
    if (item.steps) return h("ol.learn-steps", item.steps.map((text) => h("li", h("p", prose(text)))));
    if (item.points) return h("ul.learn-points", item.points.map((text) => h("li", h("p", prose(text)))));
    if (item.terms) return h("dl.learn-terms", item.terms.map(([term, meaning]) => h("div", h("dt", prose(term)), h("dd", prose(meaning)))));
    if (item.tip) return h("div.callout.safe.learn-note", icon("check", "safe"), h("p", prose(item.tip)));
    if (item.warn) return h("div.callout.warn.learn-note", icon("warning", "warn"), h("p", prose(item.warn)));
    if (item.figure) return ZL.figure(item.figure);
    if (item.go) return h("div", goTo(item.go[0], prose(item.go[1])));
    return null;
  }

  /** Persian letters have look-alikes, people search without half-spaces, and few write the Russian ё. */
  const plain = (text) => String(text).toLowerCase().replace(/[يى]/g, "ی").replace(/ك/g, "ک").replace(/ё/g, "е").replace(/[\u200c\u200e\u200f]/g, " ").replace(/[«»“”"'؟?!.,،:]/g, " ").replace(/\s+/g, " ").trim();
  const contains = (text, words) => { const source = plain(text); return words.every((word) => source.includes(word)); };
  const textOf = (blocks) => blocks.map((b) => (typeof b === "string" ? b : [b.h, b.tip, b.warn, ...(b.steps || []), ...(b.points || []), ...(b.terms || []).flat()].filter(Boolean).join(" "))).join(" ");

  const markSeen = () => { if (!state.settings.tutorial_seen) run(null, "settings.update", { tutorial_seen: true }); };

  /** Shown at every start until the tutorial was opened or the user ticked the box. The first window of all, so it also offers the languages. */
  ZL.inviteToLearn = async () => {
    if (state.settings.tutorial_seen) return;
    const never = h("input", { type: "checkbox" });
    let chosen = "";
    const about = {
      guide: "Every page and every button, step by step. Start here.",
      how: "Pictures that show what happens on your computer.",
      faq: "Answers to common questions and error messages, with a search.",
    };
    const cards = h("div.invite-tabs", TABS.map(([id, label, symbol]) =>
      h("button", { type: "button", onclick: () => { chosen = id; cards.closest("dialog").close(); } }, icon(symbol), h("span", h("strong", label), h("small", about[id])))));
    let otherLanguage = false;
    const language = ZL.selectBox(ZLi18n.choices, ZLi18n.language, async () => {
      if ((await run(language, "settings.update", { language: language.value })) === undefined) return;
      state.settings.language = language.value;
      ZL.applyLanguage();
      otherLanguage = true;
      cards.closest("dialog").close();
    });
    const logo = document.querySelector(".brand .logo").cloneNode(true);
    const open = await ZL.dialog({
      title: "Welcome to ZeroLeak",
      text: "We have a complete tutorial in simple words. Please read all three parts, so that you know the app completely and use it safely.",
      body: h("div.stack.invite", logo, ZL.field("Language", language), cards,
        h("p.muted", "You find it at any time in the menu under Learn. The ? mark on every page explains that page."),
        h("label.check-line", never, "Do not show this again")),
      actions: [{ label: "Later", value: false }, { label: "Open the tutorial", kind: "primary", value: true }],
    });
    if (otherLanguage) return ZL.inviteToLearn();
    if (open || chosen) ZL.open("learn", { tab: chosen || "guide" });
    else if (never.checked) markSeen();
    else ZL.toast("The tutorial is waiting for you in the menu under Learn");
  };

  ZL.pages.learn = {
    mount(root, options = {}) {
      markSeen();
      const content = ZL.LEARN[ZLi18n.language] || ZL.LEARN.en;
      if (options.tab) memory.tab = options.tab;
      if (options.chapter) memory.open[memory.tab] = options.chapter;
      const search = h("input", { type: "search", placeholder: "Search the tutorial or paste an error message", "aria-label": "Search the tutorial or paste an error message" });
      const tabs = h("div.learn-tabs", TABS.map(([id, label, symbol]) => h("button", { type: "button", value: id, onclick: () => { search.value = ""; show(id); } }, icon(symbol), label)));
      const body = h("div.learn-body");

      root.append(
        ZL.pageHead("learn", "Learn", "From the first connection to every detail, in simple words."),
        h("div.learn-search", search), tabs, body,
      );

      const question = ([title, answer, page], open = false) =>
        h("details.learn-question", { open }, h("summary", prose(title)), h("div", h("p.selectable", prose(answer)), page && goTo(page, "Open this page")));

      /** Chapters on the side, the chosen one next to them. */
      function showChapters(tab) {
        const chapters = content[tab];
        const list = h("nav.learn-chapters", { "aria-label": "Chapters" }), article = h("article.panel.learn-article");
        const open = (id) => {
          const index = Math.max(0, chapters.findIndex((c) => c.id === id)), chapter = chapters[index], next = chapters[index + 1];
          memory.open[tab] = chapter.id;
          for (const button of list.children) button.setAttribute("aria-pressed", String(button.value === chapter.id));
          article.replaceChildren(
            h("div.learn-title", h("span.learn-number.num", ZL.count(index + 1)), h("h2", prose(chapter.title)), chapter.level && h("span.tag", prose(chapter.level))),
            ...chapter.blocks.map(block).filter(Boolean),
            h("div.learn-next", next && h("button.btn", { type: "button", onclick: () => { open(next.id); document.getElementById("main").scrollTop = 0; } }, prose(`${ZL.translate("Next")}: ${next.title}`))));
        };
        list.append(...chapters.map((c, index) => h("button", { type: "button", value: c.id, onclick: () => open(c.id) }, h("span.num", ZL.count(index + 1)), prose(c.title))));
        body.replaceChildren(h("div.learn-columns", list, article));
        open(memory.open[tab]);
      }

      function showQuestions() {
        body.replaceChildren(h("div.stack", content.faq.map((group) => h("section.panel", h("h2", prose(group.title)), group.items.map((item) => question(item)))),
          h("section.panel.learn-help", h("div", h("h2", "Is your problem not here?"), h("p.muted", "The repair page finds most causes by itself. The logs help when someone else should look at it.")), h("div.row", goTo("repair", "Find the problem"), goTo("logs", "Logs")))));
      }

      function show(tab) {
        memory.tab = tab;
        for (const button of tabs.children) button.setAttribute("aria-pressed", String(button.value === tab));
        if (tab === "faq") showQuestions();
        else showChapters(tab);
      }

      search.addEventListener("input", () => {
        const words = plain(search.value).split(" ").filter((word) => word.length > 1);
        if (!words.length) return show(memory.tab);
        for (const button of tabs.children) button.setAttribute("aria-pressed", "false");
        const all = content.faq.flatMap((group) => group.items);
        let questions = all.filter(([title, answer]) => contains(`${title} ${answer}`, words));
        if (!questions.length && words.length > 3) {
          // A pasted error message has extra words such as names and numbers, so the closest answers are shown.
          const score = ([title, answer]) => words.filter((word) => plain(`${title} ${answer}`).includes(word)).length / words.length;
          questions = all.map((item) => [score(item), item]).filter(([value]) => value >= 0.5).sort((a, b) => b[0] - a[0]).slice(0, 5).map(([, item]) => item);
        }
        const chapters = ["guide", "how"].flatMap((tab) => content[tab].filter((c) => contains(`${c.title} ${textOf(c.blocks)}`, words)).map((chapter) => ({ tab, chapter })));
        const found = questions.length + chapters.length;
        body.replaceChildren(h("div.stack",
          questions.length ? h("section.panel", h("h2", "Questions and answers"), questions.slice(0, 20).map((item, index) => question(item, index === 0))) : null,
          chapters.length ? h("section.panel", h("h2", "In the tutorial"), h("ul.list", chapters.map(({ tab, chapter }) => h("li", h("span.grow", prose(chapter.title)),
            h("button.btn.small", { type: "button", onclick: () => { memory.open[tab] = chapter.id; search.value = ""; show(tab); } }, "Read"))))) : null,
          found ? null : h("section.panel.empty", h("h3", "Nothing found"), h("p", "Try a single word, for example DNS or bank."), goTo("repair", "Find the problem"))));
      });

      show(memory.tab);
      return {
        // The comparison of modes shows the user's own changes.
        modes: () => { if (memory.tab !== "faq" && !search.value && state.modes) body.querySelector('[data-figure="modes"]')?.replaceWith(ZL.figure("modes")); },
      };
    },
  };
})();
