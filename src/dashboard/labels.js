"use strict";

const source = document.getElementById("labels-source");
const protocols = ["https", "tls", "tcp", "udp"];
const directPrefix = /^netbird\.(https|tls|tcp|udp)\./;
const headingPattern = /^(#{1,5})\s+(.+)$/;
const listPattern = /^(?:([-*])|(\d+)\.)\s+(.+)$/;
const byId = (id) => document.getElementById(id);

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function tableCells(line) {
  return line.trim().slice(1, -1).split(/(?<!\\)\|/).map((cell) => cell.trim().replaceAll("\\|", "|"));
}

function parseSections(markdown) {
  const lines = markdown.split(/\r?\n/);
  const sections = [{ title: "", blocks: [] }];
  let blocks = sections[0].blocks;
  for (let index = 0; index < lines.length;) {
    const line = lines[index++];
    if (!line.trim()) continue;
    if (line.startsWith("```")) {
      const code = [];
      while (index < lines.length && !lines[index].startsWith("```")) code.push(lines[index++]);
      index++;
      blocks.push({ kind: "code", value: code.join("\n") });
    } else if (line.startsWith("## ")) {
      blocks = [];
      sections.push({ title: line.slice(3), blocks });
    } else if (line.startsWith("|") && /^\|[\s:|-]+\|$/.test(lines[index] || "")) {
      index++;
      const rows = [];
      while (lines[index]?.startsWith("|")) rows.push(tableCells(lines[index++]));
      blocks.push({ kind: "table", headers: tableCells(line), rows });
    } else if (listPattern.test(line)) {
      const first = listPattern.exec(line);
      const ordered = Boolean(first[2]);
      const items = [first[3]];
      for (let next; (next = listPattern.exec(lines[index] || "")) && Boolean(next[2]) === ordered; index++) {
        items.push(next[3]);
      }
      blocks.push({ kind: "list", ordered, items });
    } else {
      blocks.push({ kind: "paragraph", value: line });
    }
  }
  return sections;
}

function appendInline(parent, text) {
  const pattern = /`([^`]+)`|\[([^\]]+)\]\(([^)]+)\)/g;
  let end = 0;
  for (const match of text.matchAll(pattern)) {
    parent.append(text.slice(end, match.index));
    if (match[1]) {
      parent.append(element("code", match[1]));
    } else if (match[3].startsWith("https://")) {
      const anchor = element("a", match[2]);
      anchor.href = match[3];
      parent.append(anchor);
    } else {
      const reference = element("span", match[2]);
      reference.title = match[3];
      parent.append(reference);
    }
    end = match.index + match[0].length;
  }
  parent.append(text.slice(end));
}

function labelOf(row) {
  return row[0].match(/`([^`]+)`/)?.[1] || row[0];
}

function searchable(text) {
  return text.toLowerCase().normalize("NFD").replace(/\p{M}+/gu, "").replace(/[^a-z0-9]+/g, " ").trim();
}

function searchQuery(query) {
  const serviceLabel = /^\s*(netbird\.(https|tls|tcp|udp))\.[\w<>-]+(\.[\w.]+)(?:\s*[=:][\s\S]*)?\s*$/i;
  const routerLabel = /^\s*((?:netbird|traefik)\.http\.routers\.)[\w<>-]+(\.[\w.]+)(?:\s*[=:][\s\S]*)?\s*$/i;
  const service = /^\s*(traefik\.http\.services\.)[\w<>-]+(\.[\w.]+)(?:\s*[=:][\s\S]*)?\s*$/i;
  const direct = serviceLabel.exec(query);
  const key = direct ? direct[1] + direct[3] : query.replace(routerLabel, "$1$2").replace(service, "$1$2");
  return { words: searchable(key).split(" ").filter(Boolean), mode: direct?.[2].toLowerCase() };
}

function referenceTable(headers, rows, scope, group) {
  const wrap = element("div", null, "labels-reference-wrap");
  const table = element("table", null, "labels-reference");
  const header = table.createTHead().insertRow();
  for (const headerText of headers) {
    const cell = element("th", headerText);
    cell.scope = "col";
    header.append(cell);
  }
  const body = table.createTBody();
  for (const row of rows) {
    const item = body.insertRow();
    for (const [index, cellText] of row.entries()) {
      const cell = element(index === 0 ? "th" : "td");
      if (index === 0) cell.scope = "row";
      appendInline(cell, cellText);
      item.append(cell);
    }
    if (group) group.rows.push({ element: item, text: searchable(scope + " " + row.join(" ")) });
  }
  wrap.append(table);
  return wrap;
}

function example(code, title = "Compose example") {
  const panel = element("div", null, "labels-example");
  const heading = element("div", null, "labels-example-heading");
  const button = element("button", "Copy YAML", "labels-copy");
  button.type = "button";
  const feedback = element("span", null, "labels-copy-feedback");
  feedback.setAttribute("role", "status");
  const text = element("code", code);
  const pre = element("pre");
  pre.append(text);
  heading.append(element("strong", title), button);
  panel.append(heading, pre, feedback);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(code);
      feedback.textContent = "Copied to clipboard";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(text);
      const selection = window.getSelection();
      selection?.removeAllRanges();
      selection?.addRange(range);
      feedback.textContent = "YAML selected. Use your keyboard to copy it.";
    }
  });
  return panel;
}

function showBlocks(container, blocks, group, scope = "") {
  for (const block of blocks) {
    if (block.kind === "table") {
      container.append(referenceTable(block.headers, block.rows, scope, group));
    } else if (block.kind === "code") {
      container.append(example(block.value));
    } else if (block.kind === "list") {
      const list = element(block.ordered ? "ol" : "ul");
      for (const item of block.items) {
        const entry = element("li");
        appendInline(entry, item);
        list.append(entry);
      }
      container.append(list);
    } else {
      const heading = headingPattern.exec(block.value);
      const paragraph = element(heading ? "h3" : "p");
      appendInline(paragraph, heading ? heading[2] : block.value);
      container.append(paragraph);
    }
  }
}

function quickstart(sections, mode) {
  for (const section of sections) {
    for (const block of section.blocks) {
      if (block.kind !== "code") continue;
      const lines = block.value.split("\n").filter((line) => line.trimStart().startsWith(`netbird.${mode}.`));
      if (lines.some((line) => /\.domain\s*:/.test(line))) {
        return ["labels:", ...lines.map((line) => "  " + line.trimStart())].join("\n");
      }
    }
  }
  return "";
}

function group(content, id, heading) {
  const section = element("section", null, "labels-group panel");
  section.id = id;
  section.setAttribute("aria-labelledby", `${id}-title`);
  const title = element("h2", heading);
  title.id = `${id}-title`;
  section.append(title);
  content.append(section);
  return { element: section, rows: [] };
}

function renderReference() {
  const sections = parseSections(source.textContent);
  const labelTable = sections.flatMap((section) => section.blocks).find((block) =>
    block.kind === "table" && block.rows.some((row) => directPrefix.test(labelOf(row))));
  if (!labelTable) throw new Error("Label reference is missing");

  const content = document.createDocumentFragment();
  const groups = [];
  for (const mode of protocols) {
    const reference = group(content, mode, mode.toUpperCase());
    const rows = labelTable.rows.filter((row) => labelOf(row).match(directPrefix)?.[1] === mode);
    const layout = element("div", null, "labels-mode-layout");
    const wrap = referenceTable(labelTable.headers, rows, mode, reference);
    layout.append(wrap);
    const snippet = quickstart(sections, mode);
    if (snippet) layout.append(example(snippet, "Quickstart · Compose"));
    reference.element.append(layout);
    groups.push(reference);
  }

  const filters = sections.find((section) => section.blocks.some((block) =>
    block.kind === "table" && block.rows.some((row) => labelOf(row) === "crowdsec_mode")));
  if (filters) {
    const reference = group(content, "connection-filters", "Connection filters");
    const detail = element("div", null, "label-docs");
    showBlocks(detail, filters.blocks, reference, "netbird https tls tcp udp http routers");
    reference.element.append(detail);
    groups.push(reference);
    byId("labels-filters-nav").hidden = false;
  }

  const legacy = group(content, "coolify-traefik", "Coolify / Traefik");
  const legacyBody = element("div", null, "label-docs");
  for (const section of sections.filter(({ title }) => /^(Scope|Paths and conflicts|Other labels|Compatible Compose)/.test(title))) {
    const detail = element("details", null, "labels-detail");
    detail.append(element("summary", section.title));
    showBlocks(detail, section.blocks);
    legacyBody.append(detail);
  }
  const legacyRows = labelTable.rows.filter((row) => !directPrefix.test(labelOf(row)));
  legacy.element.append(referenceTable(labelTable.headers, legacyRows, "coolify traefik", legacy), legacyBody);
  groups.push(legacy);

  byId("labels-content").replaceChildren(content);
  const input = byId("labels-query");
  function filter() {
    const { words, mode } = searchQuery(input.value);
    let matches = 0;
    for (const reference of groups) {
      const inScope = !mode || reference.element.id === mode || reference.element.id === "connection-filters";
      let visible = 0;
      for (const row of reference.rows) {
        row.element.hidden = !inScope || !words.every((word) => row.text.includes(word));
        if (!row.element.hidden) visible++;
      }
      reference.element.hidden = visible === 0;
      matches += visible;
    }
    byId("labels-empty").hidden = matches > 0;
    byId("labels-result-count").textContent = words.length ? `${matches} matching ${matches === 1 ? "label" : "labels"}` : "";
  }

  input.addEventListener("input", filter);
  byId("labels-clear").addEventListener("click", () => {
    input.value = "";
    filter();
    input.focus();
  });
  const jumps = [...byId("labels-tools").querySelectorAll('a[href^="#"]')];
  for (const jump of jumps) {
    jump.addEventListener("click", () => {
      if (!input.value) return;
      input.value = "";
      filter();
    });
  }
  function updateNavigation() {
    for (const jump of jumps) {
      if (jump.hash === window.location.hash) jump.setAttribute("aria-current", "location");
      else jump.removeAttribute("aria-current");
    }
  }
  window.addEventListener("hashchange", updateNavigation);
  updateNavigation();
  filter();
  byId("labels-loading").hidden = true;
  byId("labels-tools").hidden = false;
  if (window.location.hash) byId(window.location.hash.slice(1))?.scrollIntoView();
}

try {
  renderReference();
} catch {
  byId("labels-loading").textContent = "The formatted reference is unavailable. Open the Markdown reference below.";
  byId("labels-fallback").open = true;
}
