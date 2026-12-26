"use strict";
const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"];
const SEVERITY = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
  unknown: "Not rated",
};
const CATEGORY = {
  dependencies: "Dependencies",
  source_security: "Source code",
  secrets: "Secrets",
  infrastructure: "Infrastructure",
  container: "Containers",
  code_quality: "Code quality",
  unknown: "Other",
};
const STATUS = {
  open: "Open",
  acknowledged: "Acknowledged",
  accepted_risk: "Accepted risk",
  false_positive: "False positive",
  verified_fixed: "Marked as fixed",
  ignored_by_tool: "Ignored by the tool",
};
const CHANGE = {
  new: "New",
  reopened: "Came back",
  worsened: "More severe",
  persistent: "Still reported",
};
const USE = {
  runtime: "Runtime",
  development: "Development only",
  unknown: "Unknown",
};
const STATE = {
  checked: "Checked",
  excluded: "Excluded",
  not_evaluated: "Outside policy",
  unconfirmed: "Checked, not confirmed",
  incomplete: "Partly checked",
  failed: "Failed",
  not_scanned: "Not scanned",
  nothing_to_check: "Nothing to check",
};
const PAGE_SIZE = 50;
const FIRST_STEPS = 8;
const MAX_COLUMNS = 24;
const FILTERS = ["q", "severity", "category", "status", "change", "use"];

const get = (id) => document.getElementById(id);
const number = (value) => value.toLocaleString("en-US");
const plural = (count, one, many) =>
  number(count) + " " + (count === 1 ? one : many || one + "s");
const total = (counts) =>
  SEVERITIES.reduce((sum, name) => sum + counts[name], 0);
const dateTime = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "medium",
  timeStyle: "short",
});
const date = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium" });
const time = (value) => (value ? dateTime.format(new Date(value)) : "Unknown");

const state = {
  projects: [],
  report: null,
  body: "",
  view: "overview",
  params: new URLSearchParams(),
  page: 0,
  allSteps: false,
};

function make(name, options, ...children) {
  const { text, css, on, ...rest } = options || {};
  const node = document.createElement(name);
  if (css) node.className = css;
  if (text !== undefined && text !== null) node.textContent = text;
  for (const [key, value] of Object.entries(rest)) {
    if (value !== undefined && value !== null && value !== false)
      node.setAttribute(key, value === true ? "" : value);
  }
  for (const [event, run] of Object.entries(on || {}))
    node.addEventListener(event, run);
  node.append(...children.filter((child) => child || child === 0));
  return node;
}

function link(view, changes) {
  const params = new URLSearchParams();
  const project = state.params.get("project");
  if (project) params.set("project", project);
  for (const [key, value] of Object.entries(changes || {}))
    if (value) params.set(key, value);
  const query = params.toString();
  return "#" + view + (query ? "?" + query : "");
}

const tip = get("tip");
function hint(node, text) {
  const show = (x, y) => {
    tip.textContent = text;
    tip.hidden = false;
    const box = tip.getBoundingClientRect();
    tip.style.left =
      Math.max(8, Math.min(x + 12, innerWidth - box.width - 8)) + "px";
    tip.style.top = Math.max(8, y - box.height - 12) + "px";
  };
  const hide = () => {
    tip.hidden = true;
  };
  node.addEventListener("pointermove", (event) =>
    show(event.clientX, event.clientY),
  );
  node.addEventListener("focus", () => {
    const box = node.getBoundingClientRect();
    if (node.matches(":focus-visible")) show(box.left, box.top);
  });
  node.addEventListener("pointerleave", hide);
  node.addEventListener("blur", hide);
  node.setAttribute("aria-label", text.replaceAll("\n", ", "));
  return node;
}

const swatch = (severity) =>
  make("i", { css: "swatch " + severity, "aria-hidden": "true" });
const rating = (severity) =>
  make("span", { css: "rating" }, swatch(severity), SEVERITY[severity]);

function headline(counts) {
  const all = total(counts);
  if (!all) return "The checks that ran report nothing open";
  const urgent = ["critical", "high"].filter((name) => counts[name]);
  if (urgent.length) {
    const words = urgent.map((name) => number(counts[name]) + " " + name);
    const sum = counts.critical + counts.high;
    return (
      words.join(" and ") + (sum === 1 ? " issue is open" : " issues are open")
    );
  }
  if (counts.unknown === all)
    return plural(all, "result") + " to review, not rated by the tool";
  return (
    plural(all, "issue") +
    (all === 1 ? " is" : " are") +
    " open, none rated critical or high"
  );
}

function outlook(report) {
  const counts = report.summary.dependencies;
  const updates = report.steps.filter((step) => step.target);
  if (!counts && whyEmpty(report, "dependencies"))
    return "Dependencies were not scanned, so known issues in your packages are missing here.";
  if (!counts || !updates.length) return null;
  const settled = updates.reduce(
    (sum, step) => sum + step.findings.length - step.without_target,
    0,
  );
  const all = total(counts);
  const isCertain = updates.every(
    (step) => step.target.source === "reported_fix",
  );
  const packages = new Set(updates.map((step) => step.subject)).size;
  return (
    "Updating " +
    plural(packages, "package") +
    " would settle " +
    (settled === all ? "all " : number(settled) + " of ") +
    plural(all, "dependency issue") +
    (isCertain ? "." : ", if the suggested versions exist.")
  );
}

function when(report) {
  let text = "Newest check " + time(report.checked_at);
  if (report.revision) text += " at commit " + report.revision.slice(0, 7);
  if (report.revision && report.has_uncommitted_changes)
    text += ", with changes that are not committed";
  return text + ".";
}

function isGap(row) {
  return (
    !row.scope_state &&
    (row.is_old ||
      ["failed", "not_scanned", "incomplete", "unconfirmed"].includes(
        row.state,
      ))
  );
}

function rowState(row) {
  if (row.scope_state) return STATE[row.scope_state];
  if (row.state === "failed") return STATE.failed;
  if (row.data_freshness === "stale") return "Advisory data expired";
  if (row.data_freshness === "unknown") return "Advisory age unknown";
  if (row.is_old) return "Report expired";
  return STATE[row.state];
}

function coverageSummary(report, overview) {
  const { assessment, coverage_policy: policy, gate } = report;
  const box = make("div", { css: "scope-summary" });
  const counts = Object.entries(assessment.totals).map(
    ([category, total]) =>
      CATEGORY[category] +
      " · " +
      total.usable +
      "/" +
      total.expected +
      " usable" +
      (total.excluded ? " · " + total.excluded + " excluded" : ""),
  );
  const title = assessment.scope
    ? "Declared coverage · " + assessment.coverage
    : "Coverage unknown · No scope declared";
  box.append(
    make("strong", { text: title }),
    ...counts.map((text) => make("span", { text })),
  );
  if (overview)
    box.append(
      make("a", { href: link("coverage"), text: "Review coverage →" }),
    );
  else {
    const policyText =
      (gate ? "Last gate policy" : "Default policy") +
      " · " +
      policy.name +
      " · " +
      plural(policy.max_age_hours, "hour") +
      " maximum age" +
      (policy.enforced ? " · verified reports required" : "");
    box.append(make("span", { css: "dim", text: policyText }));
    if (gate)
      box.append(
        make("span", {
          css: "dim",
          text:
            "Recorded decision · " +
            gate.verdict +
            " at " +
            time(gate.evaluated_at),
        }),
      );
    if (assessment.scope)
      for (const key of policy.required_categories) {
        if (!assessment.totals[key]?.expected)
          box.append(
            make("span", {
              css: "state-failed",
              text:
                CATEGORY[key] +
                " requires at least one declared, non-excluded scope.",
            }),
          );
      }
  }
  return box;
}

function whyEmpty(report, category) {
  const issue = report.coverage.find(
    (row) => row.category === category && isGap(row),
  );
  return issue ? rowState(issue) : null;
}

function tracks(report) {
  const grid = make("div", { css: "tracks" });
  const known = Object.keys(CATEGORY).filter((name) => name in report.summary);
  const largest = Math.max(
    1,
    ...known.map((name) =>
      report.summary[name] ? total(report.summary[name]) : 0,
    ),
  );
  for (const category of known) {
    const counts = report.summary[category];
    const track = make("div", { css: "track" });
    const sum = counts ? total(counts) : 0;
    const reason = whyEmpty(report, category);
    if (counts && sum) {
      for (const severity of SEVERITIES.filter((name) => counts[name])) {
        const mark = make("button", {
          css: "mark " + severity,
          type: "button",
          on: {
            click: () => {
              location.hash = link("issues", {
                category,
                severity,
                status: "open",
              });
            },
          },
        });
        mark.style.width = (counts[severity] * 100) / largest + "%";
        track.append(
          hint(
            mark,
            CATEGORY[category] +
              "\n" +
              SEVERITY[severity] +
              ": " +
              number(counts[severity]),
          ),
        );
      }
    } else if (counts && !reason) {
      track.append(make("span", { css: "none", text: "Nothing open" }));
    } else {
      const text = reason || STATE.nothing_to_check;
      track.append(
        make(
          "div",
          { css: "gap" },
          make("a", { href: link("coverage"), text }),
        ),
      );
    }
    grid.append(
      make(
        "div",
        { css: "area" },
        make("span", { text: CATEGORY[category] }),
        track,
        make("span", { css: "amount", text: counts ? number(sum) : "–" }),
      ),
    );
  }
  return grid;
}

function severityLegend(counts, asLinks) {
  const names = SEVERITIES.filter(
    (name) => counts[name] || !["info", "unknown"].includes(name),
  );
  return make(
    "div",
    { css: "legend" },
    ...names.map((severity) =>
      asLinks
        ? make(
            "a",
            { href: link("issues", { severity, status: "open" }) },
            swatch(severity),
            SEVERITY[severity],
            make("b", { text: number(counts[severity]) }),
          )
        : make("span", { css: "rating" }, swatch(severity), SEVERITY[severity]),
    ),
  );
}

function stepTitle(step) {
  const name =
    step.subject + (step.installed ? " " + step.installed : "");
  if (step.kind === "update_package")
    return step.target
      ? "Update " +
          name +
          " to " +
          (step.target.version
            ? step.target.version + " or later"
            : "a version later than " + step.target.later_than)
      : "Replace or review " + name;
  if (step.kind === "remove_secret")
    return "Revoke and remove the secret found by " + step.subject;
  if (step.kind === "check_public_key")
    return "Check the public key found by " + step.subject;
  return "Review the code found by " + step.subject;
}

function shortList(items) {
  const rest = items.length - 3;
  return items.slice(0, 3).join(", ") + (rest > 0 ? " and " + rest + " more" : "");
}

function stepFacts(step) {
  const facts = [plural(step.findings.length, "result")];
  if (step.dependency_use !== "unknown")
    facts.push(
      step.dependency_use === "runtime" ? "used at runtime" : "development only",
    );
  if (step.brought_in_by && step.brought_in_by !== step.subject)
    facts.push("brought in by " + step.brought_in_by);
  if (step.target?.is_major) facts.push("may contain breaking changes");
  const lines = [facts.join(", ")];
  if (step.exposed_at)
    lines.push(step.exposed_at + " opens the development server to the network");
  if (step.kind === "check_public_key")
    lines.push(
      "Web pages give this kind of key to every visitor, so it need not be revoked. Limit what an API key may do at its provider",
    );
  if (step.advisories.length) lines.push(shortList(step.advisories));
  if (step.places.length) lines.push(shortList(step.places));
  if (!step.target && step.kind === "update_package")
    lines.push("The report gives no fixed version");
  else if (step.without_target)
    lines.push(
      "The report gives no fixed version for " + number(step.without_target),
    );
  if (step.target?.source === "outside_affected_range")
    lines.push(
      "This version comes from the affected range, so check that it exists",
    );
  return lines;
}

function steps(report) {
  const section = make(
    "section",
    { "aria-labelledby": "steps-title" },
    make("h2", { id: "steps-title", text: "What to do first" }),
  );
  if (!report.steps.length) {
    section.append(
      make("p", {
        css: "empty dim",
        text: "There is nothing open to work on. This does not show that the project is free of problems. Look at the areas that were not scanned.",
      }),
    );
    return section;
  }
  const shown = state.allSteps
    ? report.steps
    : report.steps.slice(0, FIRST_STEPS);
  section.append(
    make(
      "ol",
      { css: "steps" },
      ...shown.map((step, index) =>
        make(
          "li",
          {},
          make("span", { css: "place", text: index + 1 }),
          make("a", {
            css: "title",
            text: stepTitle(step),
            href: link("issues", {
              q: step.subject,
              category: step.category,
              status: "open",
            }),
          }),
          rating(step.severity),
          ...stepFacts(step).map((text) => make("div", { css: "more", text })),
        ),
      ),
    ),
  );
  if (report.steps.length > FIRST_STEPS)
    section.append(
      make("button", {
        css: "plain below",
        type: "button",
        text: state.allSteps
          ? "Show the first " + FIRST_STEPS
          : "Show all " + number(report.steps.length),
        on: {
          click: () => {
            state.allSteps = !state.allSteps;
            render();
          },
        },
      }),
    );
  return section;
}

function facts(pairs) {
  return make(
    "dl",
    { css: "facts" },
    ...pairs.flatMap(([name, value]) => [
      make("dt", { text: name }),
      make("dd", { text: number(value) }),
    ]),
  );
}

const changePairs = (changes) => [
  ["New", changes.new],
  ["Came back", changes.reopened],
  ["Resolved", changes.resolved],
  ["Still reported", changes.still_reported],
  ["Gone, not confirmed", changes.no_longer_reported],
];

function sideNotes(report) {
  const last = report.history[0];
  const changes = make(
    "section",
    {},
    make("h2", { text: "Since the check before" }),
    last?.changes
      ? facts(changePairs(last.changes))
      : make("p", {
          css: "dim below",
          text: "There is no earlier check of the same area to compare with.",
        }),
  );
  const gaps = report.coverage.filter(isGap);
  const missing = make(
    "section",
    {},
    make("h2", { text: "Not fully checked" }),
    gaps.length
      ? make(
          "ul",
          { css: "notes" },
          ...gaps.map((row) =>
            make(
              "li",
              {},
              make("b", {
                text:
                  CATEGORY[row.category] +
                  (row.scope && row.scope !== "project"
                    ? " in " + row.scope
                    : ""),
              }),
              make("span", {
                css: "dim",
                text:
                  rowState(row) +
                  ". " +
                  (row.detail || row.next_actions?.[0] || ""),
              }),
            ),
          ),
        )
      : make("p", { css: "dim below", text: "No gaps are known." }),
  );
  const aside = make("aside", {}, changes, missing);
  if (report.set_aside)
    aside.append(
      make(
        "section",
        {},
        make("h2", { text: "Not counted" }),
        make("p", {
          css: "dim below",
          text:
            plural(report.set_aside, "result") +
            " left out because of a decision or a setting of the tool. The Issues view still lists them.",
        }),
      ),
    );
  return aside;
}

function overview(report) {
  const counts = report.summary.total;
  const plan = outlook(report);
  return [
    make(
      "section",
      { css: "stream" },
      make(
        "div",
        { css: "wrap" },
        make("h1", {
          text: !report.history.length
            ? "Waiting for the first report"
            : !total(counts) && report.coverage.some(isGap)
              ? "No open issues reported · Coverage gaps remain"
              : headline(counts),
        }),
        plan && make("p", { css: "lead", text: plan }),
        make("p", { css: "when dim", text: when(report) }),
        coverageSummary(report, true),
        severityLegend(counts, true),
        tracks(report),
      ),
    ),
    make("div", { css: "wrap columns" }, steps(report), sideNotes(report)),
  ];
}

const subjectOf = (finding) => finding.package || finding.title || finding.rule;

function haystack(finding) {
  return [
    finding.package,
    finding.title,
    finding.rule,
    finding.place,
    finding.installed,
    finding.brought_in_by,
    ...finding.advisories,
  ]
    .filter(Boolean)
    .join("\n")
    .toLowerCase();
}

function matching(report) {
  const wanted = Object.fromEntries(
    FILTERS.map((name) => [name, state.params.get(name) || ""]),
  );
  const q = wanted.q.trim().toLowerCase();
  return report.findings.filter(
    (finding) =>
      ["severity", "category", "status", "change", "use"].every(
        (name) => !wanted[name] || finding[name] === wanted[name],
      ) &&
      (!q || haystack(finding).includes(q)),
  );
}

function setFilter(name, value) {
  if (value) state.params.set(name, value);
  else state.params.delete(name);
  state.page = 0;
  history.replaceState(null, "", "#issues?" + state.params);
  refreshIssues();
}

function choice(name, label, names, report) {
  const present = new Set(report.findings.map((finding) => finding[name]));
  const current = state.params.get(name) || "";
  const select = make(
    "select",
    {
      "aria-label": label,
      "data-filter": name,
      on: { change: (event) => setFilter(name, event.target.value) },
    },
    make("option", { value: "", text: label }),
    ...Object.entries(names)
      .filter(([value]) => present.has(value) || value === current)
      .map(([value, text]) => make("option", { value, text })),
  );
  select.value = current;
  return select;
}

function issueRow(finding) {
  const open = () => showDetails(finding);
  const subject =
    subjectOf(finding) + (finding.installed ? " " + finding.installed : "");
  const second = finding.package ? finding.title : finding.place;
  const cells = [
    rating(finding.severity),
    make(
      "div",
      {},
      make("button", { css: "link", type: "button", text: subject }),
      second && make("span", { css: "sub", text: second }),
    ),
    CATEGORY[finding.category],
    make(
      "div",
      {},
      STATUS[finding.status],
      finding.change &&
        finding.change !== "persistent" &&
        make("span", { css: "sub", text: CHANGE[finding.change] }),
    ),
    finding.first_reported
      ? date.format(new Date(finding.first_reported))
      : "Unknown",
  ];
  return make(
    "tr",
    { on: { click: open } },
    ...cells.map((cell, index) =>
      make("td", { css: index === 4 ? "nowrap" : "" }, cell),
    ),
  );
}

function refreshIssues() {
  const box = get("issue-list");
  const found = matching(state.report);
  const pages = Math.max(1, Math.ceil(found.length / PAGE_SIZE));
  state.page = Math.min(state.page, pages - 1);
  const start = state.page * PAGE_SIZE;
  const tally =
    number(found.length) +
    " of " +
    plural(state.report.findings.length, "result");
  get("issue-tally").textContent = tally;
  get("issue-reset").hidden = !FILTERS.some((name) => state.params.get(name));
  if (!found.length) {
    box.replaceChildren(
      make("p", {
        css: "empty dim",
        text: state.report.findings.length
          ? "No result matches these filters. Reset them or search for something else."
          : "The checks that ran reported nothing. Look at Coverage for the areas that were not scanned.",
      }),
    );
    return;
  }
  const names = ["Severity", "Issue", "Area", "Status", "First reported"];
  const move = (step) => {
    state.page += step;
    refreshIssues();
    get("main").scrollIntoView();
  };
  box.replaceChildren(
    make(
      "table",
      { css: "issues" },
      make(
        "thead",
        {},
        make("tr", {}, ...names.map((text) => make("th", { scope: "col", text }))),
      ),
      make(
        "tbody",
        {},
        ...found.slice(start, start + PAGE_SIZE).map(issueRow),
      ),
    ),
    pages > 1 &&
      make(
        "div",
        { css: "pager" },
        make("button", {
          css: "plain",
          type: "button",
          text: "Previous",
          disabled: state.page === 0,
          on: { click: () => move(-1) },
        }),
        make("span", {
          css: "dim",
          text: "Page " + (state.page + 1) + " of " + pages,
        }),
        make("button", {
          css: "plain",
          type: "button",
          text: "Next",
          disabled: state.page + 1 >= pages,
          on: { click: () => move(1) },
        }),
      ) || "",
  );
}

function issues(report) {
  const search = make("input", {
    type: "search",
    placeholder: "Package, CVE, rule or file",
    "aria-label": "Search issues",
    "data-filter": "q",
    autocomplete: "off",
    spellcheck: "false",
    on: { input: (event) => setFilter("q", event.target.value) },
  });
  search.value = state.params.get("q") || "";
  const reset = make("button", {
    css: "plain",
    id: "issue-reset",
    type: "button",
    text: "Reset filters",
    on: {
      click: () => {
        for (const name of FILTERS) state.params.delete(name);
        history.replaceState(null, "", "#issues?" + state.params);
        render();
      },
    },
  });
  const page = make(
    "div",
    { css: "wrap page" },
    make("h1", { text: "Issues" }),
    make(
      "div",
      { css: "filters" },
      search,
      choice("severity", "Any severity", SEVERITY, report),
      choice("category", "Any area", CATEGORY, report),
      choice("status", "Any status", STATUS, report),
      choice("change", "Any change", CHANGE, report),
      choice("use", "Any use", USE, report),
      reset,
    ),
    make("p", { css: "tally dim", id: "issue-tally", role: "status" }),
    make("div", { id: "issue-list" }),
  );
  queueMicrotask(refreshIssues);
  return [page];
}

function decideCommand(finding, choice) {
  const words = [
    "forktail-doctor decide",
    "--finding " + finding.id,
    "--disposition " + choice,
  ];
  if (choice !== "acknowledged") words.push('--reason "Say why"');
  if (choice === "accepted-risk") {
    const end = new Date(Date.now() + 90 * 86400000);
    words.push("--expires " + end.toISOString().slice(0, 10) + "T00:00:00Z");
  }
  return words.join(" ");
}

async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Select the text and copy it";
  }
  setTimeout(() => {
    button.textContent = "Copy command";
  }, 2000);
}

function commandBox(finding) {
  const code = make("code", { text: decideCommand(finding, "acknowledged") });
  const select = make(
    "select",
    {
      "aria-label": "Decision",
      on: {
        change: (event) => {
          code.textContent = decideCommand(finding, event.target.value);
        },
      },
    },
    make("option", { value: "acknowledged", text: "Acknowledge" }),
    make("option", { value: "false-positive", text: "False positive" }),
    make("option", { value: "accepted-risk", text: "Accept the risk" }),
    make("option", { value: "verified-fixed", text: "Mark as fixed" }),
  );
  const button = make("button", {
    css: "plain",
    type: "button",
    text: "Copy command",
    on: { click: () => copy(code.textContent, button) },
  });
  return make(
    "section",
    { css: "command" },
    make("h2", { text: "Record a decision" }),
    make("p", {
      css: "dim",
      text: "This page is only for reading. Run the command in the project folder.",
    }),
    code,
    make("div", { css: "filters" }, select, button),
  );
}

function showDetails(finding) {
  const dialog = get("details");
  const known = state.report.steps.find((step) =>
    step.findings.includes(finding.id) &&
    (!finding.package || step.subject === finding.package),
  );
  const reference = finding.reference;
  const rows = [
    ["Severity", rating(finding.severity)],
    [
      "Rated by the tool",
      finding.reported_level !== finding.severity && finding.reported_level,
    ],
    ["Status", STATUS[finding.status]],
    ["Reason", finding.reason],
    ["Until", finding.expires_at && time(finding.expires_at)],
    ["Installed", finding.installed],
    ["Affected", finding.affected],
    ["Fixed in", finding.fixes.join(", ")],
    [
      "Next step",
      known &&
        (finding.package || known.kind === "check_public_key") &&
        stepTitle(known),
    ],
    [
      "Exposure",
      known?.exposed_at &&
        known.exposed_at + " opens the development server to the network",
    ],
    ["Use", finding.package && USE[finding.use]],
    ["Brought in by", finding.brought_in_by !== finding.package && finding.brought_in_by],
    ["Place", finding.place && make("code", { text: finding.place })],
    ["Advisories", finding.advisories.join(", ")],
    ["Rule", make("code", { text: finding.rule })],
    ["Tool", finding.tool],
    ["Scope", finding.scope],
    ["Last change", CHANGE[finding.change]],
    ["First reported", time(finding.first_reported)],
    [
      "Read more",
      reference &&
        make("a", {
          href: reference,
          target: "_blank",
          rel: "noopener noreferrer",
          text: reference,
        }),
    ],
  ].filter(([, value]) => value);
  dialog.replaceChildren(
    make(
      "div",
      { css: "top" },
      make("h2", { id: "details-title", text: subjectOf(finding) }),
      make("button", {
        css: "plain",
        type: "button",
        text: "Close",
        on: { click: () => dialog.close() },
      }),
    ),
    make("p", {
      css: "words dim",
      text: finding.package ? finding.title : CATEGORY[finding.category],
    }),
    make(
      "dl",
      { css: "sheet" },
      ...rows.flatMap(([name, value]) => [
        make("dt", { text: name }),
        make("dd", {}, value),
      ]),
    ),
    commandBox(finding),
  );
  dialog.showModal();
  dialog.scrollTop = 0;
}

function chart(events) {
  const shown = events.slice(0, MAX_COLUMNS).reverse();
  const sums = shown.map((event) => total(event.reported));
  const largest = Math.max(1, ...sums);
  const present = SEVERITIES.filter((name) =>
    shown.some((event) => event.reported[name]),
  );
  const plot = make("div", { css: "plot" });
  const days = [shown[0].at, shown.at(-1).at].map((at) =>
    date.format(new Date(at)),
  );
  const ends = make(
    "div",
    { css: "ends" },
    ...[...new Set(days)].map((text) => make("span", { text })),
  );
  const width = Math.max(shown.length * 64, 280) + "px";
  plot.style.maxWidth = ends.style.maxWidth = width;
  shown.forEach((event, index) => {
    const lines = present.map(
      (name) => SEVERITY[name] + ": " + number(event.reported[name]),
    );
    const column = make("button", { css: "column", type: "button" });
    if (index === shown.length - 1 || sums[index] === largest)
      column.append(make("small", { text: number(sums[index]) }));
    for (const name of present.filter((name) => event.reported[name])) {
      const mark = make("i", { css: "mark " + name });
      mark.style.height = (event.reported[name] * 82) / largest + "%";
      column.append(mark);
    }
    plot.append(hint(column, [time(event.at), ...lines].join("\n")));
  });
  const legend = make(
    "div",
    { css: "legend" },
    ...present.map((name) => rating(name)),
  );
  return make(
    "section",
    { css: "chart" },
    make("h2", { text: "Results reported after each check" }),
    make("p", {
      css: "dim",
      text: "Counts every reported result, including the ones you decided to set aside. The first check of a new area adds to the total.",
    }),
    legend,
    plot,
    ends,
  );
}

function historyRow(event) {
  const { changes } = event;
  const cell = (value) =>
    make("td", { css: "number", text: changes ? number(value) : "–" });
  const what = event.is_scan ? "Scan" : "Imported report";
  const details = [
    [...new Set(event.tools)].join(", "),
    event.gaps ? plural(event.gaps, "part") + " not scanned or failed" : "",
    event.revision ? "commit " + event.revision.slice(0, 7) : "",
  ].filter(Boolean);
  return make(
    "tr",
    {},
    make("td", { css: "nowrap", text: time(event.at) }),
    make(
      "td",
      {},
      what,
      make("span", { css: "sub", text: details.join(", ") }),
    ),
    make("td", { css: "number", text: number(total(event.reported)) }),
    cell(changes?.new),
    cell(changes?.reopened),
    cell(changes?.resolved),
    cell(changes?.no_longer_reported),
  );
}

function historyView(report) {
  const names = [
    ["When", ""],
    ["What ran", ""],
    ["Reported", "number"],
    ["New", "number"],
    ["Came back", "number"],
    ["Resolved", "number"],
    ["Gone, not confirmed", "number"],
  ];
  return [
    make(
      "div",
      { css: "wrap page" },
      make("h1", { text: "History" }),
      report.history.length > 1 && chart(report.history),
      make(
        "div",
        { css: "scroll" },
        make(
          "table",
          {},
          make(
            "thead",
            {},
            make(
              "tr",
              {},
              ...names.map(([text, css]) =>
                make("th", { scope: "col", text, css }),
              ),
            ),
          ),
          make("tbody", {}, ...report.history.map(historyRow)),
        ),
      ),
      make("p", {
        css: "dim below",
        text:
          "A result counts as resolved only when the same tool finished a comparable check without it. " +
          (report.history_is_shortened ? "Older checks are not shown." : ""),
      }),
    ),
  ];
}

function coverageDetail(row) {
  const cell = make("td", { css: "dim coverage-detail" });
  const details = [row.detail, row.scope_note];
  if (row.data) {
    const d = row.data;
    details.push(
      "Advisory data · " +
        d.source.text +
        " · " +
        (d.revision?.text || "Unknown revision") +
        " · " +
        row.data_freshness,
      "Published " +
        time(d.published_at) +
        " · Acquired " +
        time(d.acquired_at),
    );
  }
  for (const reason of row.scope_reasons || []) {
    if (!row.data_gaps?.includes(reason))
      details.push(reason.toLowerCase().replaceAll("_", " "));
  }
  details.push(...(row.next_actions || []));
  for (const detail of new Set(details.filter(Boolean)))
    cell.append(make("div", { text: detail }));
  return cell;
}

function coverageRow(row) {
  const amounts = [
    row.checked === null || row.checked === undefined
      ? ""
      : number(row.checked) + " checked",
    row.skipped ? number(row.skipped) + " skipped" : "",
  ].filter(Boolean);
  return make(
    "tr",
    {},
    make(
      "td",
      {},
      CATEGORY[row.category],
      row.scope && row.scope !== "project"
        ? make("span", { css: "sub", text: row.scope })
        : "",
    ),
    make("td", { text: row.tool || "–" }),
    make(
      "td",
      { css: "nowrap" },
      make("span", {
        css: isGap(row) ? "state-failed" : "state-" + row.state,
        text: rowState(row),
      }),
      amounts.length
        ? make("span", { css: "sub", text: amounts.join(", ") })
        : "",
    ),
    coverageDetail(row),
    make(
      "td",
      { css: "nowrap" },
      row.at ? time(row.at) : "–",
      row.is_old ? make("span", { css: "sub", text: "Outside age limit" }) : "",
    ),
  );
}

function coverageView(report) {
  const names = ["Area", "Tool", "Result", "What to know", "When"];
  return [
    make(
      "div",
      { css: "wrap page" },
      make("h1", { text: "Coverage" }),
      coverageSummary(report, false),
      make("p", {
        css: "dim below",
        text: "Usable scopes are counted once per area. Coverage reflects the current age of the evidence.",
      }),
      make(
        "div",
        { css: "scroll below" },
        make(
          "table",
          {},
          make(
            "thead",
            {},
            make(
              "tr",
              {},
              ...names.map((text) => make("th", { scope: "col", text })),
            ),
          ),
          make("tbody", {}, ...report.coverage.map(coverageRow)),
        ),
      ),
    ),
  ];
}

const VIEWS = {
  overview,
  issues,
  history: historyView,
  coverage: coverageView,
};

function firstRun() {
  return make(
    "div",
    { css: "wrap page empty" },
    make("h1", { text: "Run a first scan" }),
    make("p", {
      css: "below",
      text: "There are no stored results for this project. Run this command in the project folder, then come back to this page.",
    }),
    make("code", { text: "forktail-doctor scan" }),
  );
}

function render() {
  tip.hidden = true;
  const { report } = state;
  for (const item of get("views").children) {
    const view = item.dataset.view;
    item.href = link(view);
    if (view === state.view) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  }
  const main = get("main");
  if (
    !report?.history.length &&
    !(report?.assessment.scope && ["overview", "coverage"].includes(state.view))
  ) {
    main.replaceChildren(firstRun());
    return;
  }
  document.title =
    state.view[0].toUpperCase() +
    state.view.slice(1) +
    ", " +
    report.project.name +
    ", Forktail Doctor";
  main.replaceChildren(...VIEWS[state.view](report));
}

function complain(message) {
  const box = get("problem");
  box.textContent = message;
  box.hidden = !message;
}

async function load(path) {
  let answer;
  try {
    answer = await fetch(path);
  } catch {
    throw new Error(
      "The web app is not running. Start it again with forktail-doctor web and open the new address.",
    );
  }
  const text = await answer.text();
  if (answer.ok) return text;
  if (answer.status === 404) return null;
  throw new Error(JSON.parse(text).error.message);
}

function fillPicker() {
  const picker = get("project");
  picker.replaceChildren(
    ...state.projects.map((project) =>
      make("option", { value: project.id, text: project.name }),
    ),
  );
  picker.parentNode.hidden = !state.projects.length;
  picker.value = state.params.get("project") || "";
}

async function refresh(isQuiet) {
  try {
    state.projects = JSON.parse(await load("api/projects")).projects;
    if (!state.params.get("project") && state.projects.length)
      state.params.set("project", state.projects[0].id);
    fillPicker();
    const id = state.params.get("project");
    const body = id && (await load("api/projects/" + encodeURIComponent(id)));
    complain("");
    if (isQuiet && body === state.body) return;
    state.body = body;
    state.report = body ? JSON.parse(body) : null;
    if (isQuiet && get("details").open) return;
    render();
  } catch (error) {
    complain(error.message);
  }
}

function readAddress() {
  const [view, query] = location.hash.slice(1).split("?");
  const before = state.params.get("project");
  const params = new URLSearchParams(query || "");
  if (!params.get("project") && before) params.set("project", before);
  state.view = Object.hasOwn(VIEWS, view) ? view : "overview";
  state.params = params;
  state.page = 0;
  return params.get("project") !== before;
}

async function follow() {
  const isOther = readAddress();
  if (get("details").open) get("details").close();
  if (isOther) await refresh();
  else render();
  scrollTo(0, 0);
}

get("project").addEventListener("change", (event) => {
  state.params = new URLSearchParams({ project: event.target.value });
  state.report = null;
  state.allSteps = false;
  history.pushState(null, "", link(state.view));
  refresh();
});
get("skip").addEventListener("click", (event) => {
  event.preventDefault();
  get("main").focus();
});
get("details").addEventListener("click", (event) => {
  if (event.target === event.currentTarget) event.currentTarget.close();
});
addEventListener("hashchange", follow);
addEventListener("focus", () => {
  if (state.view !== "issues" || document.activeElement === document.body)
    refresh(true);
});
readAddress();
refresh();
