/* Map: where your traffic enters and leaves, drawn from built-in outlines without internet. */
"use strict";

(() => {
  const { h, raw, run, state } = ZL;

  // Simplified coastlines as [longitude, latitude, ...]. Good enough for a dotted map.
  const LAND = [
    [-168,66,-162,70,-156,71,-141,70,-128,70,-115,68,-108,68,-95,68,-94,72,-85,69,-82,67,-87,64,-94,61,-94,58,-88,56,-82,55,-80,51,-79,54,-77,57,-78,62,-73,62,-69,59,-65,60,-61,56,-56,53,-60,50,-66,50,-70,47,-65,48,-61,46,-66,44,-70,43,-70,41,-74,40,-76,37,-76,35,-81,31,-80,25,-82,27,-84,30,-90,29,-97,28,-97,22,-94,18,-91,19,-90,21,-87,21,-88,16,-83,15,-83,10,-80,9,-77,8,-80,7,-85,10,-88,13,-95,16,-105,20,-106,23,-112,29,-110,23,-113,27,-117,33,-121,35,-124,40,-124,47,-128,51,-133,56,-140,60,-150,60,-158,57,-163,55,-157,59,-165,62,-161,65],
    [-73,78,-60,82,-35,83,-18,80,-20,73,-25,70,-40,65,-44,60,-50,62,-54,68,-58,75],
    [-90,73,-80,73,-68,69,-62,66,-66,62,-75,65,-78,69], [-90,77,-80,82,-62,82,-78,76], [-117,71,-105,73,-102,69,-115,69],
    [-77,8,-72,12,-62,10,-51,4,-50,0,-44,-2,-35,-6,-35,-9,-39,-14,-41,-22,-48,-26,-53,-33,-58,-35,-57,-38,-62,-39,-65,-43,-68,-50,-68,-54,-72,-53,-75,-47,-73,-38,-71,-30,-70,-18,-76,-14,-81,-6,-80,-2,-78,2],
    [-17,15,-16,20,-13,28,-6,35,10,37,11,33,20,31,25,32,32,31,35,28,37,21,43,12,51,12,47,4,41,-2,39,-7,40,-15,35,-20,35,-24,32,-29,27,-34,18,-34,15,-27,12,-17,13,-8,9,-1,9,4,4,6,-5,5,-8,4,-13,8],
    [44,-17,49,-12,50,-16,47,-25,44,-24],
    [-9,37,-9,43,-2,43,-1,46,-5,48,2,51,5,53,8,54,8,57,11,57,10,54,14,54,19,55,21,57,24,59,30,60,23,60,21,61,25,65,22,66,17,61,19,60,16,56,13,56,11,59,7,58,5,61,12,66,18,70,28,71,41,67,33,67,40,64,44,68,54,69,60,69,68,69,68,73,73,72,81,73,87,75,104,78,113,74,130,71,140,73,160,70,170,70,180,69,180,65,177,62,170,60,163,60,162,56,157,51,156,57,163,62,155,59,143,59,135,55,141,53,140,48,135,43,130,42,127,39,129,36,126,34,126,38,121,39,118,39,122,37,119,35,122,31,120,26,114,22,108,21,106,18,109,13,105,9,100,13,99,9,104,1,101,3,98,8,98,16,94,16,91,22,87,21,80,15,80,11,77,8,73,16,72,21,67,25,57,27,51,30,48,30,50,26,52,24,56,26,60,22,55,17,45,13,42,15,39,21,35,28,34,31,36,36,30,36,27,37,27,40,33,42,41,41,38,45,39,47,35,46,31,46,28,44,28,41,23,41,24,38,22,37,19,41,13,45,18,40,16,38,9,44,3,43,0,39,-2,37],
    [-5,50,1,51,0,53,-2,56,-3,58,-6,58,-5,55,-3,53,-5,52], [-10,52,-6,52,-6,55,-9,54], [-24,65,-22,64,-14,65,-16,66,-22,66],
    [130,31,135,33,140,35,142,40,145,44,141,45,140,40,136,37,131,34], [142,46,144,49,143,54,142,52], [80,6,82,7,80,10], [120,22,122,25,121,25],
    [120,18,122,18,126,8,124,6,122,10,120,14], [95,6,104,-2,106,-6,102,-4], [105,-6,114,-7,114,-9,106,-8], [109,1,117,7,119,5,116,-4,110,-3],
    [119,-5,120,1,125,1,121,-1,123,-5], [131,-1,141,-3,150,-10,143,-9,138,-8,133,-4],
    [114,-22,122,-18,130,-12,136,-12,136,-16,140,-17,142,-11,146,-19,153,-26,150,-37,143,-39,138,-35,131,-31,124,-33,115,-34],
    [145,-41,148,-41,147,-43], [173,-35,178,-38,175,-41,173,-41,168,-46,167,-45,172,-41,174,-39], [-85,22,-75,20,-77,20,-82,23], [-74,19,-69,19,-71,18],
    [52,71,57,71,68,76,60,76], [12,79,25,80,20,77],
  ];
  const WATER = [[47,45,53,46,53,41,54,37,50,37,49,41]]; // Caspian Sea

  // Centre of the countries people most often live in, for the "you" marker.
  const HOMES = {
    Iran: [51.4, 35.7], Afghanistan: [69.2, 34.5], Iraq: [44.4, 33.3], "Türkiye": [32.9, 39.9], Turkey: [32.9, 39.9], "United Arab Emirates": [55.3, 25.2], Azerbaijan: [49.9, 40.4],
    Armenia: [44.5, 40.2], Georgia: [44.8, 41.7], Pakistan: [73.1, 33.7], India: [77.2, 28.6], Russia: [37.6, 55.8], China: [116.4, 39.9], Germany: [13.4, 52.5], France: [2.3, 48.9],
    "United Kingdom": [-0.1, 51.5], Netherlands: [4.9, 52.4], Sweden: [18.1, 59.3], Italy: [12.5, 41.9], Spain: [-3.7, 40.4], Austria: [16.4, 48.2], Switzerland: [7.4, 46.9],
    Canada: [-79.4, 43.7], "United States": [-77, 38.9], Australia: [151.2, -33.9], Qatar: [51.5, 25.3], Kuwait: [48, 29.4], Oman: [58.4, 23.6], "Saudi Arabia": [46.7, 24.7],
    Syria: [36.3, 33.5], Lebanon: [35.5, 33.9], Tajikistan: [68.8, 38.6], Turkmenistan: [58.4, 38], Uzbekistan: [69.2, 41.3], Kazakhstan: [71.4, 51.2], Malaysia: [101.7, 3.1],
  };

  const TOP = 80, BOTTOM = -56, STEP = 2.25;
  const x = (lon) => ((lon + 180) / 360) * 100;
  const y = (lat) => ((TOP - lat) / (TOP - BOTTOM)) * 100;

  function inside(polygon, lon, lat) {
    let hit = false;
    for (let i = 0, j = polygon.length - 2; i < polygon.length; j = i, i += 2) {
      const [xi, yi, xj, yj] = [polygon[i], polygon[i + 1], polygon[j], polygon[j + 1]];
      if (yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi) hit = !hit;
    }
    return hit;
  }

  let dots = null;
  function landDots() {
    if (dots) return dots;
    dots = [];
    for (let lat = TOP - STEP / 2; lat > BOTTOM; lat -= STEP) {
      for (let lon = -180 + STEP / 2; lon < 180; lon += STEP) {
        if (LAND.some((p) => inside(p, lon, lat)) && !WATER.some((p) => inside(p, lon, lat))) dots.push([x(lon), y(lat)]);
      }
    }
    return dots;
  }
  ZL.landDots = landDots;

  function svg(tag, attributes, ...children) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
    element.append(...children);
    return element;
  }

  ZL.pages.map = {
    mount(root) {
      const canvas = h("canvas"), overlay = svg("svg", { viewBox: "0 0 100 100", preserveAspectRatio: "none", "aria-hidden": "true" });
      const markers = h("div.markers"), map = h("div.map", canvas, overlay, markers), list = h("ul.list"), caption = h("p.muted");
      const locate = h("button.btn", { type: "button" }, "Find all server locations");
      const flow = ZL.flow(overlay, () => overlay.childElementCount > 0);
      let selected = "";

      locate.addEventListener("click", async () => {
        const accepted = await ZL.confirm("Look up the server locations?", "The addresses of your servers are sent to the service ip-api.com, which answers with their countries. Servers you have connected to are already on the map.", "Look up", "primary");
        if (accepted) run(locate, "servers.locate", {}, (count) => `${count} servers found`);
      });

      root.append(
        ZL.pageHead("map", "Map", "The way your traffic takes around the world.", locate),
        h("section.panel.map-panel", map, caption),
        h("section.panel", h("div.panel-head", h("h2", "Servers by country")), list),
      );

      function drawLand() {
        const width = map.clientWidth, height = map.clientHeight, ratio = devicePixelRatio || 1;
        if (!width) return;
        canvas.width = width * ratio;
        canvas.height = height * ratio;
        const ctx = canvas.getContext("2d");
        ctx.scale(ratio, ratio);
        ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue("--map-dot").trim();
        const radius = Math.max(1, (width / 360) * STEP * 0.32);
        ctx.beginPath();
        for (const [left, top] of landDots()) {
          const cx = (left * width) / 100, cy = (top * height) / 100;
          ctx.moveTo(cx + radius, cy);
          ctx.arc(cx, cy, radius, 0, Math.PI * 2);
        }
        ctx.fill();
      }

      function places() {
        const groups = new Map();
        for (const server of state.servers.items) {
          if (server.lat === null || server.lat === undefined) continue;
          const key = server.country || "?";
          const group = groups.get(key) || { country: key, lat: server.lat, lon: server.lon, servers: [] };
          group.servers.push(server);
          groups.set(key, group);
        }
        return [...groups.values()].sort((a, b) => b.servers.length - a.servers.length);
      }

      const marker = (lon, lat, className, label, onclick) =>
        h(onclick ? "button.marker" : "div.marker", { type: onclick ? "button" : null, class: className, title: raw(label), onclick, style: `left:${x(lon)}%;top:${y(lat)}%` });

      function render() {
        const home = HOMES[state.settings.home.geo_name];
        const { phase, active_id: activeId, exit } = state.status;
        const groups = places();
        const active = state.servers.items.find((s) => s.id === activeId);
        const target = phase === "connected" && exit.lat != null ? [exit.lon, exit.lat] : phase === "connecting" && active?.lat != null ? [active.lon, active.lat] : null;

        overlay.replaceChildren();
        if (home && target) {
          const [x1, y1, x2, y2] = [x(home[0]), y(home[1]), x(target[0]), y(target[1])];
          const lift = Math.min(28, Math.hypot(x2 - x1, y2 - y1) * 0.45);
          const d = `M${x1} ${y1}Q${(x1 + x2) / 2} ${Math.min(y1, y2) - lift} ${x2} ${y2}`;
          overlay.append(svg("path", { class: "arc", d }), svg("path", { class: "arc flow", d }));
        }
        flow.wake();
        markers.replaceChildren(
          ...groups.map((g) => {
            const isActive = active && g.servers.includes(active);
            return marker(g.lon, g.lat, `server ${isActive ? "active" : ""} ${selected === g.country ? "chosen" : ""}`, `${ZL.translate(g.country)}: ${ZL.count(g.servers.length)}`, () => { selected = g.country; render(); });
          }),
          home ? marker(home[0], home[1], "home", ZL.translate("You are here"), null) : "",
        );

        const from = state.settings.home.geo_name;
        ZL.set(caption, target && phase === "connected"
          ? raw(`${ZL.translate(from)} ${document.documentElement.dir === "rtl" ? "←" : "→"} ${ZL.list([exit.city, ZL.translate(exit.country)])}`)
          : home ? "Connect to see your route." : "Set your country in Settings to see yourself on the map.");

        const shown = selected ? groups.filter((g) => g.country === selected) : groups;
        const unknown = state.servers.items.filter((s) => !s.problem && (s.lat === null || s.lat === undefined)).length;
        list.replaceChildren(
          ...(selected ? [h("li", h("button.btn.small", { type: "button", onclick: () => { selected = ""; render(); } }, "Show all countries"))] : []),
          ...shown.flatMap((g) => g.servers.map((s) =>
            h("li", h("div.grow", h("bdi", raw(s.name)), h("small", raw(ZL.list([ZL.translate(g.country), s.protocol, s.ping > 0 && ZL.ms(s.ping)])))),
              h("button.btn.small", { type: "button", onclick: () => ZL.connect(s.id) }, "Connect")))),
          unknown && !selected ? h("li.muted", `${unknown} servers are not on the map yet. They appear after you connect to them or look them up.`) : "",
        );
      }

      const observer = new ResizeObserver(drawLand);
      observer.observe(map);
      render();
      return { status: render, servers: render, settings: render, theme: drawLand, unmount: () => { flow.stop(); observer.disconnect(); } };
    },
  };
})();
