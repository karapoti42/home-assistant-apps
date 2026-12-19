"use strict";

const REFRESH_MS = 10_000;
const OLDER_AFTER_S = 7 * 86400; // Devices not seen for this long are hidden until asked for

// Line icons for each Device Type (24x24, drawn with currentColor).
const ICONS = {
  "Network": '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 13V6M17 13V6"/><circle cx="8" cy="16.5" r=".8"/><circle cx="12" cy="16.5" r=".8"/>',
  "Computer": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M9 20h6M12 16v4"/>',
  "Phone": '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  "Tablet": '<rect x="4" y="3" width="16" height="18" rx="2.5"/><path d="M11 18h2"/>',
  "TV/Media": '<rect x="2.5" y="5" width="19" height="12" rx="2"/><path d="M8 21l2-4M16 21l-2-4"/>',
  "Printer": '<path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="2"/><path d="M7 14h10v7H7z"/>',
  "Camera": '<rect x="2.5" y="6" width="19" height="13" rx="2.5"/><circle cx="12" cy="12.5" r="3.5"/><path d="M8 6l1.5-2.5h5L16 6"/>',
  "Smart-home": '<path d="M3 11l9-7 9 7"/><path d="M5 9.5V20h14V9.5"/><circle cx="12" cy="14.5" r="2"/>',
  "Game console": '<path d="M7 8h10a4 4 0 0 1 4 4.5l-.6 4a2.5 2.5 0 0 1-4.3 1.3L14.5 16h-5l-1.6 1.8a2.5 2.5 0 0 1-4.3-1.3l-.6-4A4 4 0 0 1 7 8z"/><path d="M8 11v3M6.5 12.5h3"/><circle cx="16" cy="12.5" r=".8"/>',
  "NAS/Server": '<rect x="4" y="3" width="16" height="7" rx="1.5"/><rect x="4" y="14" width="16" height="7" rx="1.5"/><path d="M8 6.5h.01M8 17.5h.01"/>',
  "Unknown": '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5v.7M12 17h.01"/>',
};

const DETAIL_LABELS = {
  type: "Device Type", model: "Model", manufacturer: "Manufacturer", os: "OS", firmware: "Firmware",
  system: "System", hostname: "Hostname", name: "Announced name", vendor: "MAC vendor",
};
const SOURCE_LABELS = {
  user: "set by you", route: "network config", snmp: "SNMP", ssdp: "UPnP", mdns: "mDNS",
  nmap: "nmap", arp: "ARP", inferred: "inferred",
};

let data = { devices: [], device_types: [], scanner: { problems: [] } };
let openMac = null;
let loadFailed = false;
let showOlder = false;
let pageVersion = null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const child of children.flat()) {
    if (child != null && child !== false) node.append(child);
  }
  return node;
}

function icon(type) {
  const span = el("span", { class: "icon", "aria-hidden": "true" });
  span.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${ICONS[type] || ICONS.Unknown}</svg>`;
  return span;
}

function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

function newPill(d) {
  return d.new && el("span", { class: "pill new" }, "New");
}

// The tile's colours show its Status (see .tile.offline), which leaves room for the IP address.
function tile(d) {
  return el("button",
    { class: `tile ${d.status.toLowerCase()}`, type: "button", onclick: () => openPanel(d.mac),
      title: `${d.name} — ${d.type}, ${d.status}` },
    icon(d.type),
    el("span", { class: "tile-text" },
      el("div", { class: "title" }, el("span", { class: "name" }, d.name), newPill(d)),
      el("div", { class: "desc" }, d.is_scanner ? "This Scanner" : (d.description || d.type)),
      el("div", { class: "meta" },
        el("span", { class: "ip" }, d.ip),
        d.status === "Offline" && el("span", { class: "muted" }, ago(d.last_seen)))));
}

function compareDevices(a, b) {
  if (a.status !== b.status) return a.status === "Online" ? -1 : 1;
  return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
}

// Devices whose IP address contains the search text. A complete address finds only that Device,
// so 192.168.1.1 doesn't also bring up 192.168.1.10.
function searchByIp(devices, text) {
  const exact = devices.filter((d) => d.ip === text);
  return exact.length ? exact : devices.filter((d) => d.ip.includes(text));
}

function render() {
  const { devices, device_types: types, scanner } = data;

  const online = devices.filter((d) => d.status === "Online").length;
  const swept = scanner.last_sweep ? `last sweep ${ago(scanner.last_sweep)}` : "waiting for first sweep";
  document.getElementById("summary").textContent =
    `${online} of ${devices.length} Devices online · ${scanner.subnet || "no subnet"} · ${swept}`;

  const problems = [...(scanner.problems || [])];
  if (loadFailed) problems.unshift("Cannot reach the Scanner; showing the last data received.");
  document.getElementById("problems").replaceChildren(...problems.map((p) => el("p", {}, p)));

  const search = document.getElementById("search").value.trim();
  const older = devices.filter((d) => Date.now() / 1000 - d.last_seen > OLDER_AFTER_S);
  const toggle = document.getElementById("older");
  toggle.hidden = !older.length || search !== ""; // a search looks through every Device
  toggle.textContent = `${showOlder ? "Hide" : "Show"} ${older.length} older ${older.length === 1 ? "Device" : "Devices"}`;
  const shown = search ? searchByIp(devices, search)
    : showOlder ? devices : devices.filter((d) => !older.includes(d));

  // Each Device Type group starts on its own row: a label in the first column, its tiles to the right.
  const groups = types
    .map((type) => [type, shown.filter((d) => d.type === type).sort(compareDevices)])
    .filter(([, list]) => list.length);
  document.getElementById("groups").replaceChildren(
    ...groups.flatMap(([type, list]) => [
      el("div", { class: "group-label" }, el("span", {}, type), el("span", { class: "count" }, String(list.length))),
      ...list.map(tile),
    ]));
  const empty = document.getElementById("empty");
  empty.hidden = shown.length > 0;
  empty.textContent = !devices.length ? "No Devices found yet."
    : search ? `No Device has an IP address matching “${search}”.` : "No Device has been seen in the last 7 days.";

  fit();
  if (openMac) renderPanel();
}

// Size the grid so every group fits in the window with the tallest tiles possible.
// On phones (the same breakpoint as style.css) the page scrolls instead: see fitPhone().
const PHONE = window.matchMedia("(max-width: 600px)");
const PHONE_TILE_HEIGHT = 72;
const TILE_RATIO = 2.4; // width : height
const GAP = 8;
const MIN_HEIGHT = 46; // below this text stops being readable, so the page scrolls instead
const MAX_HEIGHT = 120;

// Pick tile columns and size for groups of `counts` tiles, each group starting a new row.
function layoutGroups(counts, width, height) {
  const labelW = Math.round(Math.min(150, Math.max(84, width * 0.11)));
  const tileArea = width - labelW;
  const rowsFor = (cols) => counts.reduce((sum, n) => sum + Math.ceil(n / cols), 0);

  let best = { h: 0, cols: 1 };
  for (let cols = 1; cols <= Math.max(...counts); cols++) {
    const rows = rowsFor(cols);
    const cellW = (tileArea - GAP * cols) / cols; // a gap after the label column, then between tiles
    const cellH = (height - GAP * (rows - 1)) / rows;
    const h = Math.min(cellH, cellW / TILE_RATIO);
    if (h > best.h) best = { h, cols };
  }

  let { h, cols } = best;
  if (h < MIN_HEIGHT) {
    h = MIN_HEIGHT;
    cols = Math.max(1, Math.floor(tileArea / (MIN_HEIGHT * TILE_RATIO + GAP)));
  }
  h = Math.min(h, MAX_HEIGHT);
  const w = Math.min((tileArea - GAP * cols) / cols, h * TILE_RATIO * 1.5);
  return { h, w, cols, labelW };
}

function fit() {
  const grid = document.getElementById("groups");
  if (!grid.children.length) return;

  // Read the groups back from the DOM: each label is followed by its tiles.
  const groups = [];
  for (const cell of grid.children) {
    if (cell.classList.contains("group-label")) groups.push({ label: cell, tiles: [] });
    else groups[groups.length - 1].tiles.push(cell);
  }

  const width = grid.clientWidth;
  grid.classList.toggle("phone", PHONE.matches);
  if (PHONE.matches) {
    fitPhone(grid, groups, width);
    return;
  }

  const height = window.innerHeight - (grid.getBoundingClientRect().top + window.scrollY) - 12;
  const { h, w, cols, labelW } = layoutGroups(groups.map((g) => g.tiles.length), width, height);

  let row = 1;
  for (const { label, tiles } of groups) {
    const rows = Math.ceil(tiles.length / cols);
    label.style.gridArea = `${row} / 1 / span ${rows} / 2`;
    tiles.forEach((t, i) => {
      t.style.gridRow = String(row + Math.floor(i / cols));
      t.style.gridColumn = String(2 + (i % cols));
    });
    row += rows;
  }

  grid.style.gridTemplateColumns = `${labelW}px repeat(${cols}, ${w}px)`;
  grid.style.gridAutoRows = `${h}px`;
  grid.style.setProperty("--h", `${h}px`);
  grid.classList.toggle("compact", h < 70);
  grid.classList.toggle("tiny", h < 54);
}

// Phones: each group's label is a full-width heading, tiles keep a readable fixed size, and the page scrolls.
function fitPhone(grid, groups, width) {
  const cols = width < 340 ? 1 : 2;
  for (const { label, tiles } of groups) {
    label.style.gridArea = "";
    label.style.gridColumn = "1 / -1"; // a full row, so every group starts on a new row
    tiles.forEach((t) => { t.style.gridRow = ""; t.style.gridColumn = ""; });
  }
  grid.style.gridTemplateColumns = `repeat(${cols}, minmax(0, 1fr))`;
  grid.style.gridAutoRows = "auto";
  grid.style.setProperty("--h", `${PHONE_TILE_HEIGHT}px`);
  grid.classList.remove("compact", "tiny");
}

window.addEventListener("resize", fit);
PHONE.addEventListener("change", fit); // e.g. rotating the phone

function renderPanel() {
  const d = data.devices.find((x) => x.mac === openMac);
  const panel = document.getElementById("panel");
  if (!d) { panel.close(); return; }

  document.getElementById("panel-head").replaceChildren(
    icon(d.type),
    el("div", {},
      el("div", { class: "name" }, d.name),
      el("div", { class: "meta" },
        el("span", { class: `pill ${d.status.toLowerCase()}` }, d.status), newPill(d), el("span", { class: "ip" }, d.ip))));

  const rows = d.details.map((x) => el("tr", { class: x.best ? "" : "alt" },
    el("th", {}, x.best ? (DETAIL_LABELS[x.key] || x.key) : ""),
    el("td", {}, x.value, " ",
      el("span", { class: "source" }, `${SOURCE_LABELS[x.source] || x.source}${x.kind === "guessed" ? ", guessed" : ""}`))));

  const facts = [
    [d.macs.length > 1 ? "MAC addresses" : "MAC address", d.macs.join(", ")], ["IP address", d.ip], ["First seen", ago(d.first_seen)],
    ["Last seen", ago(d.last_seen)], ["Last Deep Probe", ago(d.last_deep_probe)],
  ].map(([k, v]) => el("tr", {}, el("th", {}, k), el("td", {}, v)));

  document.getElementById("panel-body").replaceChildren(
    el("h3", {}, "Device Details"),
    rows.length ? el("table", {}, rows) : el("p", { class: "muted" }, "Nothing found yet; a Deep Probe is queued."),
    el("h3", {}, "Services"),
    d.services.length
      ? el("table", {}, d.services.map((s) => el("tr", {},
          el("th", {}, `${s.port}/${s.proto}`), el("td", {}, s.name || "unknown"))))
      : el("p", { class: "muted" }, d.last_deep_probe ? "No open ports among the 100 most common." : "Not probed yet."),
    el("h3", {}, "Network"),
    el("table", {}, facts));
}

function openPanel(mac) {
  openMac = mac;
  const d = data.devices.find((x) => x.mac === mac);
  const form = document.getElementById("edit");
  const userType = d.details.find((x) => x.key === "type" && x.source === "user");
  form.nickname.value = d.nickname || "";
  form.type.replaceChildren(
    el("option", { value: "" }, "Detected automatically"),
    ...data.device_types.map((t) => el("option", { value: t }, t)));
  form.type.value = userType ? userType.value : "";
  presenceDay = startOfDay(new Date());
  presence = { day: null, slotSeconds: 300, slots: new Set() };
  renderPanel();
  loadPresence();
  document.getElementById("panel").showModal();
}

async function send(method, body) {
  const res = await fetch(`api/devices/${encodeURIComponent(openMac)}`, {
    method, headers: { "Content-Type": "application/json" }, body: body && JSON.stringify(body),
  });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText);
}

document.getElementById("edit").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  try {
    await send("PATCH", { nickname: form.nickname.value, type: form.type.value || null });
    await load();
  } catch (err) {
    alert(`Could not save: ${err.message}`);
  }
});

document.getElementById("forget").addEventListener("click", async () => {
  const d = data.devices.find((x) => x.mac === openMac);
  if (!d || !confirm(`Forget ${d.name}? Its Nickname and Details are deleted. If it is seen again it comes back as New.`)) return;
  try {
    await send("DELETE");
    document.getElementById("panel").close();
    await load();
  } catch (err) {
    alert(`Could not forget: ${err.message}`);
  }
});

document.getElementById("panel").addEventListener("close", () => { openMac = null; });

// ---- Presence chart: one local day of 5-minute Presence Slots for the open Device ----

const KEEP_DAYS = 90;
let presenceDay = startOfDay(new Date());
let presence = { day: null, slotSeconds: 300, slots: new Set() };
let presenceRequest = 0;

function startOfDay(date) {
  const d = new Date(date);
  d.setHours(0, 0, 0, 0);
  return d;
}

function addDays(date, n) {
  const d = new Date(date);
  d.setDate(d.getDate() + n);
  return startOfDay(d);
}

function isToday(day) {
  return day.getTime() === startOfDay(new Date()).getTime();
}

function clock(seconds) {
  return new Date(seconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function duration(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.round((seconds % 3600) / 60);
  return h ? `${h} h ${m} min` : `${m} min`;
}

async function loadPresence() {
  const mac = openMac;
  const day = presenceDay;
  const start = day.getTime() / 1000;
  const end = addDays(day, 1).getTime() / 1000; // not +86400: DST days are 23 or 25 hours
  const request = ++presenceRequest;
  try {
    const res = await fetch(`api/devices/${encodeURIComponent(mac)}/presence?start=${start}&end=${end}`, { cache: "no-store" });
    if (!res.ok) throw new Error(res.statusText);
    const body = await res.json();
    if (request !== presenceRequest) return; // a newer request (other day or Device) won
    presence = { day, slotSeconds: body.slot_seconds, slots: new Set(body.slots) };
  } catch {
    if (request !== presenceRequest) return;
    presence = { day, slotSeconds: 300, slots: new Set(), failed: true };
  }
  renderPresence();
}

function renderPresence() {
  const day = presence.day;
  if (!day) return;
  const step = presence.slotSeconds;
  const start = day.getTime() / 1000;
  const end = addDays(day, 1).getTime() / 1000;
  const n = Math.round((end - start) / step);
  const now = Date.now() / 1000;

  // Collapse present slots into runs so the chart draws one bar per period.
  const runs = [];
  for (let i = 0; i < n; i++) {
    if (!presence.slots.has(start + i * step)) continue;
    const last = runs[runs.length - 1];
    if (last && last.to === i) last.to = i + 1;
    else runs.push({ from: i, to: i + 1 });
  }

  const futureFrom = Math.min(n, Math.max(0, Math.ceil((now - start) / step)));
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${n} 1`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `Presence on ${dayLabel(day)}; the periods are listed below the chart.`);
  const rect = (x, w, cls) => {
    const r = document.createElementNS(svgNS, "rect");
    Object.entries({ x, y: 0, width: w, height: 1, class: cls }).forEach(([k, v]) => r.setAttribute(k, v));
    svg.append(r);
  };
  if (futureFrom < n) rect(futureFrom, n - futureFrom, "future");
  runs.forEach((r) => rect(r.from, r.to - r.from, "on"));

  const chart = document.getElementById("presence-chart");
  const tip = el("div", { class: "presence-tip", hidden: "" });
  chart.replaceChildren(svg, tip);
  chart.onmousemove = (event) => {
    const box = chart.getBoundingClientRect();
    const i = Math.min(n - 1, Math.max(0, Math.floor(((event.clientX - box.left) / box.width) * n)));
    const slot = start + i * step;
    const state = i >= futureFrom ? "Not yet" : presence.slots.has(slot) ? "Present" : "Not seen";
    tip.textContent = `${clock(slot)}–${clock(slot + step)} · ${state}`;
    tip.hidden = false;
    tip.style.left = `${Math.min(Math.max(event.clientX - box.left, 60), box.width - 60)}px`;
  };
  chart.onmouseleave = () => { tip.hidden = true; };

  // Hour labels sit where local 00/06/12/18/24 fall, which shifts on DST days.
  document.getElementById("presence-axis").replaceChildren(...[0, 6, 12, 18, 24].map((h) => {
    const at = new Date(day);
    at.setHours(h, 0, 0, 0);
    const pct = h === 24 ? 100 : ((at.getTime() / 1000 - start) / (end - start)) * 100;
    return el("span", { style: `left:${pct}%` }, String(h).padStart(2, "0"));
  }));

  const total = presence.slots.size * step;
  document.getElementById("presence-total").textContent = presence.failed
    ? "Could not load Presence History."
    : total ? `Present for ${duration(total)}` : "Not seen on the network this day.";
  document.getElementById("presence-periods").textContent = runs
    .map((r) => `${clock(start + r.from * step)}–${clock(start + r.to * step)}`)
    .join(", ");

  document.getElementById("day-label").textContent = dayLabel(day);
  document.getElementById("day-next").disabled = isToday(day);
  document.getElementById("day-prev").disabled = day <= addDays(new Date(), -KEEP_DAYS);
}

function dayLabel(day) {
  if (isToday(day)) return "Today";
  if (day.getTime() === addDays(new Date(), -1).getTime()) return "Yesterday";
  return day.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
}

function changeDay(n) {
  presenceDay = addDays(presenceDay, n);
  loadPresence();
}

document.getElementById("day-prev").addEventListener("click", () => changeDay(-1));
document.getElementById("day-next").addEventListener("click", () => changeDay(1));

document.getElementById("search").addEventListener("input", render);
document.getElementById("older").addEventListener("click", () => { showOlder = !showOlder; render(); });

async function load() {
  try {
    const res = await fetch("api/devices", { cache: "no-store" });
    if (!res.ok) throw new Error(res.statusText);
    data = await res.json();
    loadFailed = false;
    // A reinstall changed the page itself: reload to pick it up (the tab may have been open for days).
    if (pageVersion && data.page_version !== pageVersion) location.reload();
    pageVersion = data.page_version;
  } catch {
    loadFailed = true;
  }
  render();
  if (openMac && isToday(presenceDay)) loadPresence(); // today's chart grows as slots fill in
}

load();
setInterval(load, REFRESH_MS);
