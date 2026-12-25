/* Persian fonts: two are bundled, others are offered when they are installed in Windows. */
"use strict";

(() => {
  // id: [label, family, installed names for regular and bold]
  const INSTALLED = {
    kalameh: ["کلمه", "ZL Kalameh", ["Kalameh Regular", "Kalameh-Regular"], ["Kalameh Bold", "Kalameh-Bold"]],
    yekanbakh: ["یکان بخ", "ZL Yekan Bakh", ["Yekan Bakh Regular", "YekanBakh-Regular"], ["Yekan Bakh Bold", "YekanBakh-Bold"]],
  };
  const available = new Set();

  const face = (family, names, weight) => new FontFace(family, names.map((name) => `local("${name}")`).join(", "), { weight });

  /** Loading an installed font fails quietly when Windows does not have it. */
  ZL.fontsReady = Promise.all(Object.entries(INSTALLED).map(async ([id, [, family, regular, bold]]) => {
    try {
      const faces = await Promise.all([face(family, regular, "400 500").load(), face(family, bold, "600 900").load()]);
      faces.forEach((loaded) => document.fonts.add(loaded));
      available.add(id);
    } catch { /* not installed */ }
  }));

  ZL.fontOptions = () => [
    { value: "mix", label: "وزیرمتن + لاله‌زار" },
    { value: "vazirmatn", label: "وزیرمتن" },
    ...Object.entries(INSTALLED).filter(([id]) => available.has(id)).map(([value, [label]]) => ({ value, label })),
  ];

  ZL.applyFont = async (id) => {
    await ZL.fontsReady;
    const root = document.documentElement, family = available.has(id) && INSTALLED[id][1];
    root.dataset.font = family || id === "vazirmatn" ? id : "mix";
    if (family) root.style.setProperty("--user-font", `"${family}"`);
    else root.style.removeProperty("--user-font");
  };
})();
