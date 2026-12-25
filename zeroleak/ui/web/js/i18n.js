/* Translation. English text is the key, for the interface and for messages of the app.

   Keys may contain placeholders: "{count} servers added" matches "12 servers added".
   h() translates every text it creates; ZL.raw() marks data that must stay as it is.

   Numbers in a Persian sentence get Persian digits. Measurements such as "84 ms" and versions keep
   theirs. In Russian the units of measurements are translated: "84 мс". */
"use strict";

window.ZLi18n = (() => {
  const LANGUAGES = {
    en: { name: "English", locale: "en-GB", comma: ", ", semicolon: "; " },
    ru: { name: "Русский", locale: "ru-RU", comma: ", ", semicolon: "; " },
    fa: { name: "فارسی", locale: "fa-IR", comma: "، ", semicolon: "؛ ", rtl: true },
  };
  const dictionaries = { ru: {}, fa: {} };
  let language = "en";
  let exact = new Map(), templates = new Map(), generic = [];
  const misses = new Map();

  class Raw {
    constructor(text) { this.text = String(text ?? ""); }
    toString() { return this.text; }
  }

  function add(name, entries) {
    Object.assign(dictionaries[name], entries);
    if (name === language) compile();
  }

  function compile() {
    exact = new Map();
    templates = new Map();
    generic = [];
    misses.clear();
    for (const [key, value] of Object.entries(dictionaries[language] || {})) {
      if (!/\{\w+\}/.test(key)) { exact.set(key, value); continue; }
      const names = [], weight = key.replace(/\{\w+\}/g, "").length;
      // "{a} of {b}" would fit half of all English sentences, so such patterns take single words and measurements only.
      const placeholder = key.startsWith("{") && weight < 6 ? "(\\S+|\u2066[^\u2069]+\u2069|[\\d.]+ \\S{1,4})" : "([\\s\\S]+?)";
      const source = key.split(/(\{\w+\})/).map((part) => {
        const match = /^\{(\w+)\}$/.exec(part);
        if (match) { names.push(match[1]); return placeholder; }
        return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      }).join("");
      const template = { pattern: new RegExp(`^${source}$`), names, value, weight };
      const first = /^([^\s{]+)\s/.exec(key)?.[1];
      if (first) templates.set(first, [...(templates.get(first) || []), template]);
      else generic.push(template);
    }
    // The most specific template wins.
    const order = (a, b) => b.weight - a.weight;
    for (const list of templates.values()) list.sort(order);
    generic.sort(order);
    if (language !== "en") addCountries();
    if (language === "ru") for (const [unit, own] of Object.entries(UNITS)) exact.set(unit, own).set(`${unit}/s`, `${own}/с`);
  }

  /** The browser knows the names of all countries. The dictionary only has shorter ones and other spellings. */
  function addCountries() {
    const [english, own] = ["en", language].map((name) => new Intl.DisplayNames(name, { type: "region", fallback: "none" }));
    const letters = [..."ABCDEFGHIJKLMNOPQRSTUVWXYZ"];
    for (const code of letters.flatMap((first) => letters.map((second) => first + second))) {
      const key = english.of(code);
      for (const spelling of key ? [key, key.replace(" & ", " and ")] : []) if (!exact.has(spelling)) exact.set(spelling, (own.of(code) || key).replace(/\u0654/g, ""));
    }
  }

  // ------------------------------------------------------------------ numbers and dates

  // Not inside file names such as backup-2026-12-24.json.
  const MOMENT = /(?<![\w\\/.-])(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::\d\d)?)?(?![\w\\/-]|\.\w)/g;
  // Pieces that read from left to right in a Persian sentence too: 84 ms, vless://, .exe, --restore
  const LATIN = /(?<![\w.\u2066])\d+(?:[.,]\d+)*\s?(?:ms|[KMGT]?B(?:\/s)?|s)(?!\w)|(?<![\w\u2066])[a-z][a-z\d]*:\/\/[\w./…-]*|(?<=^|[\s(«])(?:\.[a-z]{2,5}(?![\w.])|--[a-z-]+)/g;
  const STYLES = {
    long: { year: "numeric", month: "long", day: "numeric", hour: "2-digit", minute: "2-digit" },
    date: { year: "numeric", month: "long", day: "numeric" },
    short: { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" },
    clock: { hour: "2-digit", minute: "2-digit" },
  };

  const UNITS = { ms: "мс", s: "с", B: "Б", KB: "КБ", MB: "МБ", GB: "ГБ", TB: "ТБ" };
  const MEASUREMENT = /(?<![\w.])(\d+(?:[.,]\d+)*\s?)(ms|[KMGT]?B|s)(\/s)?(?!\w)/g;
  const russianUnits = (text) => text.replace(MEASUREMENT, (whole, number, unit, each) => `${number}${UNITS[unit]}${each ? "/с" : ""}`);

  const locale = () => LANGUAGES[language].locale;
  const persianDigits = (text) => text.replace(/\d/g, (digit) => "۰۱۲۳۴۵۶۷۸۹"[digit]).replace(".", "٫");
  const isPlainNumber = (text) => /^\d+(?:[./]\d+)?$/.test(text);

  /** A measurement. In Persian text the browser would turn "84 ms" into "ms 84". Two invisible marks keep it together. */
  const ltr = (text) => (language === "fa" ? `\u2066${text}\u2069` : language === "ru" ? russianUnits(String(text)) : String(text));

  /** A moment in the calendar of the user: seconds, or local time such as "2026-12-24 09:12:44". */
  function when(moment, style = "long") {
    if (typeof moment === "number") return new Date(moment * 1000).toLocaleString(locale(), STYLES[style]);
    return String(moment ?? "").replace(MOMENT, (whole, year, month, day, hour, minute) =>
      new Date(year, month - 1, day, hour || 0, minute || 0).toLocaleString(locale(), STYLES[hour ? style : "date"]));
  }

  /** The last touch for a translated text: its dates, and the measurements and Latin pieces. */
  const tidy = (text) => (language === "fa" ? when(text).replace(LATIN, ltr) : language === "ru" ? russianUnits(when(text)) : text);

  // ------------------------------------------------------------------ texts

  function match(text, depth) {
    for (const template of [...(templates.get(text.split(/\s/, 1)[0]) || []), ...generic]) {
      const found = template.pattern.exec(text);
      if (!found) continue;
      const values = Object.fromEntries(template.names.map((name, index) => {
        const value = found[index + 1];
        return [name, isPlainNumber(value) ? (language === "fa" ? persianDigits(value) : value) : depth ? look(value, depth - 1) : value];
      }));
      return template.value.replace(/\{(\w+)\}/g, (whole, name) => values[name] ?? whole);
    }
    return null;
  }

  /** Several texts in one: lines, a list, or "name: message". */
  function pieces(text, depth) {
    for (const [mark, own] of [["\n", "\n"], ["; ", LANGUAGES[language].semicolon]]) {
      if (!text.includes(mark)) continue;
      const parts = text.split(mark), known = parts.map((part) => look(part, depth));
      if (known.some((part, index) => part !== parts[index])) return known.join(own);
    }
    const [, name, message] = /^([^:]+): ([\s\S]+)$/.exec(text) || [];
    const own = name && look(name, depth);
    return own === name ? null : `${own}: ${look(message, depth)}`;
  }

  const translate = (text) => (language === "en" || typeof text !== "string" ? text : tidy(look(text, 2)));

  function look(text, depth) {
    const trimmed = text.trim();
    if (exact.has(trimmed)) return text.replace(trimmed, () => exact.get(trimmed));
    if (trimmed.length < 5 || !/[A-Za-z]{2}/.test(trimmed) || !trimmed.includes(" ") || misses.has(trimmed)) return text;
    const result = match(trimmed, depth) ?? pieces(trimmed, depth);
    if (result !== null) return text.replace(trimmed, () => result);
    if (misses.size > 4000) misses.clear();
    misses.set(trimmed, true);
    return text;
  }

  function setLanguage(name) {
    language = name in LANGUAGES ? name : "en";
    document.documentElement.lang = language;
    document.documentElement.dir = LANGUAGES[language].rtl ? "rtl" : "ltr";
    compile();
  }

  return {
    add, translate, tidy, setLanguage, Raw, ltr, when, locale,
    /** "a, b" */
    list: (items) => items.filter(Boolean).join(LANGUAGES[language].comma),
    /** For a list to choose from: every language by its own name. */
    choices: Object.entries(LANGUAGES).map(([value, { name }]) => ({ value, label: new Raw(name) })),
    get language() { return language; },
  };
})();
