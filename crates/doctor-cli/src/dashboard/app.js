"use strict";
const el = (id) => document.getElementById(id);
const data = JSON.parse(el("payload").textContent);
const { components, summary } = data.inventory;
const scope = data.scope.text;
const versions = new Map();
const unresolved = (item) =>
  item.unsupported ||
  item.relationship === "unknown" ||
  item.dependency_use === "unknown";
for (const row of components) {
  if (!row.name) continue;
  if (!versions.has(row.name)) versions.set(row.name, new Set());
  if (row.version) versions.get(row.name).add(row.version);
}
const count = (row) => versions.get(row.name)?.size || 0;
const cap = (value) => value[0].toUpperCase() + value.slice(1);
function tag(name, text, css) {
  const item = document.createElement(name);
  if (text !== undefined) item.textContent = text;
  if (css) item.className = css;
  return item;
}
function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "#" + name);
  svg.setAttribute("aria-hidden", "true");
  svg.append(use);
  return svg;
}
const size = components.length;
const multi = [...versions.values()].filter((v) => v.size > 1).length;
const number = (value) => value.toLocaleString("en-US");
document.title = scope + " · Forktail Doctor";
el("scope").textContent = scope;
el("total").textContent = el("allCount").textContent = number(size);
el("unique").textContent = number(versions.size) + " distinct package names";
el("multiCount").textContent = number(multi);
el("unknownCount").textContent = number(summary.unresolved);
const warnings = [];
if (!size) warnings.push("No lockfile entries were found.");
if (summary.workspace)
  warnings.push(
    "Workspace membership is unknown. Check each workspace manifest.",
  );
if (summary.missing_edges)
  warnings.push(
    "Some dependency links are missing or inferred. Check that the manifest matches this lockfile.",
  );
if (warnings.length) {
  el("warning").hidden = false;
  el("warning").textContent = warnings.join(" ");
}
const chartButtons = [];
function chart(root, key, field, choices) {
  let offset = 0;
  const segments = [];
  for (const [i, value] of choices.entries()) {
    const amount = components.filter((r) => r[key] === value).length;
    if (i === 2 && !amount) continue;
    const pct = size ? (amount * 100) / size : 0;
    const color = ["var(--mint)", "var(--blue)", "var(--gold)"][i];
    const btn = tag("button");
    btn.title = "Filter by " + value;
    const symbol = tag("i", undefined, "dot");
    symbol.style.background = color;
    if (root === "legend") {
      btn.append(symbol);
      if (amount)
        segments.push(color + " " + offset + "% " + (offset + pct) + "%");
      offset += pct;
      if (i === 0) el("ratio").textContent = size ? Math.round(pct) + "%" : "–";
    }
    btn.append(cap(value), tag("b", number(amount)));
    if (root === "bars") {
      const track = tag("span", undefined, "track");
      const bar = tag("i");
      bar.style.width = pct + "%";
      bar.style.background = color;
      track.append(bar);
      btn.append(track);
    }
    btn.onclick = () => {
      field.value = field.value === value ? "" : value;
      refresh();
    };
    chartButtons.push(() =>
      btn.setAttribute("aria-pressed", field.value === value),
    );
    el(root).append(btn);
  }
  if (root === "legend")
    el("donut").style.background = size
      ? "conic-gradient(" + segments.join(",") + ")"
      : "#e4e8ea";
}
chart("legend", "dependency_use", el("usage"), [
  "runtime",
  "development",
  "unknown",
]);
chart("bars", "relationship", el("relation"), [
  "direct",
  "transitive",
  "unknown",
]);
let view = "all",
  page = 0,
  order = "name",
  sign = 1,
  filtered = [];
const perPage = 20;
const tabs = document.querySelectorAll("[data-view]");
const sorters = document.querySelectorAll("[data-sort]");
const collate = new Intl.Collator("en", { numeric: true });
function refresh() {
  page = 0;
  const q = el("q").value.trim().toLowerCase();
  const usage = el("usage").value,
    relation = el("relation").value;
  for (const update of chartButtons) update();
  for (const tab of tabs)
    tab.setAttribute("aria-pressed", tab.dataset.view === view);
  for (const sorter of sorters)
    sorter.parentNode.setAttribute(
      "aria-sort",
      sorter.dataset.sort === order
        ? sign === 1
          ? "ascending"
          : "descending"
        : "none",
    );
  el("reset").hidden = !q && !usage && !relation && view === "all";
  filtered = components.filter(
    (row) =>
      (view === "all" ||
        (view === "multi" ? count(row) > 1 : unresolved(row))) &&
      (!usage || usage === row.dependency_use) &&
      (!relation || relation === row.relationship) &&
      (!q || [row.name, row.version].some((v) => v?.toLowerCase().includes(q))),
  );
  filtered.sort(
    (a, b) =>
      sign * collate.compare(a[order] ?? "", b[order] ?? "") ||
      collate.compare(a.name ?? "", b.name ?? "") ||
      collate.compare(a.version ?? "", b.version ?? ""),
  );
  render();
}
function render() {
  const start = page * perPage;
  const len = filtered.length;
  const pages = Math.max(1, Math.ceil(len / perPage));
  el("rows").replaceChildren();
  for (const item of filtered.slice(start, start + perPage)) {
    const row = tag("tr");
    const field = (child) => {
      const cell = tag("td");
      cell.append(child);
      row.append(cell);
    };
    const btn = tag("button", undefined, "package");
    btn.append(icon("cube"), tag("span", item.name || "Unknown package"));
    btn.title = "View " + (item.name || "unresolved package") + " details";
    field(btn);
    field(tag("code", item.version || "Unknown"));
    field(tag("span", cap(item.dependency_use), "pill " + item.dependency_use));
    field(cap(item.relationship));
    const n = count(item);
    field(tag("span", n ? String(n) : "–", n > 1 ? "pill multiple" : ""));
    field(icon("arrow"));
    row.onclick = () => showPackage(item);
    el("rows").append(row);
  }
  el("empty").hidden = len !== 0;
  el("result").textContent =
    number(len) + (len === 1 ? " component" : " components");
  el("range").textContent =
    (len
      ? number(start + 1) + "–" + number(Math.min(start + perPage, len))
      : "0") +
    " of " +
    number(len) +
    " components";
  el("page").textContent = page + 1 + " / " + pages;
  el("prev").disabled = !page;
  el("next").disabled = page + 1 >= pages;
}
function move(delta) {
  page += delta;
  render();
  el("tabs").scrollIntoView({ block: "start" });
}
el("prev").onclick = () => move(-1);
el("next").onclick = () => move(1);
for (const tab of tabs)
  tab.onclick = () => {
    view = tab.dataset.view;
    refresh();
  };
for (const btn of sorters)
  btn.onclick = () => {
    sign = order === btn.dataset.sort ? -sign : 1;
    order = btn.dataset.sort;
    refresh();
  };
el("usage").onchange = el("relation").onchange = el("q").oninput = refresh;
el("reset").onclick = () => {
  el("q").value = el("usage").value = el("relation").value = "";
  view = "all";
  refresh();
};
const dialog = el("dialog");
function openDetails(title, description) {
  el("caption").textContent = title;
  el("body").replaceChildren(tag("p", description));
  dialog.showModal();
}
function showPackage(item) {
  const entries = item.name
    ? components.filter((c) => c.name === item.name)
    : [item];
  openDetails(
    item.name || "Unknown package",
    "All recorded entries for this package in " + scope + ".",
  );
  for (const c of entries) {
    const article = tag("article");
    const labels = tag("div");
    labels.append(
      tag("span", cap(c.dependency_use), "pill " + c.dependency_use),
      tag("span", cap(c.relationship), "pill"),
    );
    if (c.unsupported)
      labels.append(tag("span", "Unsupported", "pill multiple"));
    article.append(tag("code", c.version || "Version unknown"), labels);
    el("body").append(article);
  }
  el("body").append(
    tag(
      "p",
      "Runtime means the package is reachable from runtime dependencies. Execution has not been verified.",
    ),
  );
}
el("details").onclick = () => {
  openDetails(
    "Report details",
    "This offline snapshot lists Yarn Classic dependencies in " +
      scope +
      ". It does not check for security vulnerabilities.",
  );
  for (const [name, hash] of [
    ["yarn.lock", summary.lockfile_sha256],
    ["package.json", summary.manifest_sha256],
  ]) {
    const article = tag("article");
    article.append(tag("small", name + " · SHA-256"), tag("code", hash));
    el("body").append(article);
  }
  el("body").append(
    tag(
      "p",
      "Each component represents a package and version. Multiple versions counts package names with more than one recorded version. Unresolved includes unsupported entries and unknown usage or type.",
    ),
  );
};
el("close").onclick = () => dialog.close();
dialog.onclick = (event) => {
  const box = dialog.getBoundingClientRect();
  if (
    event.target === dialog &&
    (event.clientX < box.left ||
      event.clientX > box.right ||
      event.clientY < box.top ||
      event.clientY > box.bottom)
  )
    dialog.close();
};
document.onkeydown = (e) => {
  if (
    e.key === "/" &&
    !e.metaKey &&
    !e.ctrlKey &&
    !dialog.open &&
    document.activeElement !== el("q")
  ) {
    e.preventDefault();
    el("q").focus();
  }
};
el("export").onclick = () => {
  const link = tag("a");
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
  );
  link.href = url;
  link.download = "forktail-inventory.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
refresh();
