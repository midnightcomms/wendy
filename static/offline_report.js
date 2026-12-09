"use strict";

const archive = JSON.parse(document.getElementById("report-data").textContent);
const scan = archive.scan || {};
const responses = scan.responses || [];
const headers = archive.response_headers || [];
const previews = archive.response_previews || {};
const images = archive.images || {};
const availableFiles = new Set(archive.available_files || []);
const cveSignals = (scan.dast?.findings || []).filter(item =>
  /^CVE-\d{4}-\d{4,}$/i.test(String(item.cve_id || "")) &&
  item.assessment === "potential_exposure");
const byResponse = new Map();
for (const field of headers) {
  const index = Number(field.response_index);
  if (!byResponse.has(index)) byResponse.set(index, []);
  byResponse.get(index).push(field);
}
const $ = selector => document.querySelector(selector);
const panel = $("#panel");
const tabs = $("#tabs");
const search = $("#report-search");

function element(tag, className = "", value = null) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (value !== null && value !== undefined) item.textContent = String(value);
  return item;
}
function append(parent, ...children) { for (const child of children) parent.append(child); return parent; }
function valueText(value) {
  if (value === null || value === undefined || value === "") return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}
function timestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}
function bytes(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "—";
  if (number >= 1048576) return (number / 1048576).toFixed(1) + " MiB";
  if (number >= 1024) return (number / 1024).toFixed(1) + " KiB";
  return number + " B";
}
function heading(title, description = "") {
  panel.append(element("h2", "", title));
  if (description) panel.append(element("p", "panel-intro", description));
}
function empty(message) { return element("p", "empty", message); }
function facts(entries) {
  const list = element("dl", "facts");
  for (const [label, value] of entries) append(list, element("dt", "", label), element("dd", "", valueText(value)));
  return list;
}
function card(title, content) {
  const block = element("section", "card filter-row");
  block.append(element("h3", "", title));
  if (content instanceof Node) block.append(content);
  else block.append(element("p", "", valueText(content)));
  return block;
}
function safeArchiveLink(label, path) {
  if (typeof path !== "string" || !availableFiles.has(path) || path.startsWith("/") || path.includes("..") || !/^[A-Za-z0-9_./-]+$/.test(path)) return null;
  const link = element("a", "action", label);
  link.href = path;
  link.download = path.split("/").at(-1);
  return link;
}
function jsonDetails(title, value, open = false) {
  const details = element("details", "json-card filter-row");
  details.open = open;
  details.append(element("summary", "", title));
  details.append(element("pre", "", JSON.stringify(value ?? null, null, 2)));
  return details;
}
function table(columns, rows, rowBuilder) {
  if (!rows.length) return empty("No captured entries.");
  const wrap = element("div", "table-wrap");
  const table = element("table");
  const head = element("thead"), headRow = element("tr");
  for (const title of columns) headRow.append(element("th", "", title));
  head.append(headRow);
  const body = element("tbody");
  for (const row of rows) {
    const tr = element("tr", "filter-row");
    for (const cell of rowBuilder(row)) {
      const td = element("td");
      if (cell instanceof Node) td.append(cell);
      else td.textContent = valueText(cell);
      tr.append(td);
    }
    body.append(tr);
  }
  table.append(head, body);
  wrap.append(table);
  return wrap;
}
function status(value) {
  const code = Number(value);
  return element("span", code >= 400 ? "status-bad" : "status-ok", valueText(value));
}
function openImage(source, title) {
  if (typeof source !== "string" || !source.startsWith("data:image/")) return;
  $("#dialog-image").src = source;
  $("#dialog-title").textContent = title;
  $("#image-dialog").showModal();
}
function imageButton(source, title, className = "hero-shot") {
  const button = element("button", className);
  button.type = "button";
  button.setAttribute("aria-label", "Enlarge " + title);
  const picture = element("img");
  picture.src = source;
  picture.alt = title;
  button.append(picture);
  if (className === "hero-shot") button.append(element("span", "", "View full screenshot"));
  button.addEventListener("click", () => openImage(source, title));
  return button;
}
function responseDetail(item) {
  const details = element("details");
  details.id = `response-${item.response_index}`;
  details.append(element("summary", "", item.response_url || item.url || "Response"));
  const content = element("div", "detail-body");
  const index = Number(item.response_index);
  const preview = previews[String(index)];
  if (preview?.kind === "image") content.append(imageButton(preview.src, item.filename || "Captured image", "image-preview-button"));
  if (preview?.kind === "text") {
    content.append(element("h4", "", "Saved body preview"));
    content.append(element("pre", "text-preview", preview.text));
    if (preview.truncated) content.append(element("p", "tiny", "Preview shortened; download the saved response for the full body."));
  }
  const download = safeArchiveLink("↓ Download saved response", item.archive_path);
  if (download) content.append(download);
  const headerDetails = jsonDetails("Response headers", byResponse.get(index) || []);
  headerDetails.classList.add("response-headers-detail");
  content.append(jsonDetails("Response metadata", item), headerDetails);
  details.append(content);
  return details;
}

function highlightCapturedText(preview, marker) {
  if (!preview || !marker) return;
  const text = preview.textContent;
  const start = text.toLowerCase().indexOf(String(marker).toLowerCase());
  if (start < 0) return;
  const match = element("mark", "", text.slice(start, start + marker.length));
  preview.replaceChildren(document.createTextNode(text.slice(0, start)), match,
    document.createTextNode(text.slice(start + marker.length)));
  match.scrollIntoView({block: "center"});
}

function openCapturedEvidence(reference) {
  if (reference.kind === "performance") {
    showSection("performance");
    const detail = document.getElementById("section-traffic-statistics");
    if (detail) {
      detail.open = true;
      highlightCapturedText(detail.querySelector("pre"), reference.response_url || reference.marker);
      detail.scrollIntoView({block: "start"});
    }
    return;
  }
  if (reference.kind === "tls") {
    showSection("security");
    const detail = document.getElementById("section-tls-and-certificates");
    if (detail) {
      detail.open = true;
      highlightCapturedText(detail.querySelector("pre"), reference.field || reference.marker);
      detail.scrollIntoView({block: "start"});
    }
    return;
  }
  const index = Number(reference.response_index);
  if (!Number.isSafeInteger(index) || !responses.some(item => item.response_index === index)) return;
  showSection("http");
  const detail = document.getElementById(`response-${index}`);
  if (!detail) return;
  detail.open = true;
  detail.scrollIntoView({block: "start"});
  if (reference.kind === "header") {
    const headerDetails = detail.querySelector(".response-headers-detail");
    if (headerDetails) {
      headerDetails.open = true;
      highlightCapturedText(headerDetails.querySelector("pre"), reference.field);
    }
  } else if (reference.kind === "body") {
    highlightCapturedText(detail.querySelector(".text-preview"), reference.marker);
  }
}

function capturedEvidenceLinks(finding) {
  const refs = Array.isArray(finding.evidence_refs) ? finding.evidence_refs : [];
  const fallback = refs.length ? refs : [{label: "Captured response", response_index: finding.response_index}];
  const list = element("div", "evidence-links");
  for (const ref of fallback) {
    if (ref.kind === "performance" || ref.kind === "tls") {
      const action = element("button", "action evidence-link", `${ref.label || "Captured evidence"} →`);
      action.type = "button";
      action.addEventListener("click", () => openCapturedEvidence(ref));
      list.append(action);
      continue;
    }
    const index = Number(ref.response_index);
    if (!Number.isSafeInteger(index) || !responses.some(item => item.response_index === index)) continue;
    const action = element("button", "action evidence-link", `${ref.label || "Captured response"} · response #${index} →`);
    action.type = "button";
    action.addEventListener("click", () => openCapturedEvidence(ref));
    list.append(action);
  }
  return list;
}
function sectionData(title, data) {
  panel.append(element("h3", "section-heading", title));
  if (data === null || data === undefined || (Array.isArray(data) && !data.length)) {
    panel.append(empty("No data captured."));
    return;
  }
  const detail = jsonDetails("View complete " + title.toLowerCase(), data);
  detail.id = `section-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;
  panel.append(detail);
}

function potentialCveNotice(summary = false) {
  if (!cveSignals.length) return null;
  const notice = element("section", "cve-notice filter-row");
  notice.append(element("strong", "cve-notice-label",
    cveSignals.length === 1 ? "Potential CVE exposure" : `${cveSignals.length} potential CVE exposures`));
  for (const finding of cveSignals) {
    notice.append(element("h3", "", finding.title || finding.cve_id));
    notice.append(element("p", "", `Patch status: ${finding.patch_status || "unknown"}. This is an observed platform signal, not a confirmed vulnerability.`));
    if (!summary) notice.append(facts([
      ["CVE", finding.cve_id], ["Observed evidence", finding.evidence]
    ]));
    if (!summary) notice.append(capturedEvidenceLinks(finding));
  }
  if (summary) {
    const action = element("button", "action", "Review security evidence →");
    action.type = "button";
    action.addEventListener("click", () => showSection("security"));
    notice.append(action);
  }
  return notice;
}

function renderSummary() {
  heading("Summary", "Page identity, observed delivery, and captured evidence.");
  const cveNotice = potentialCveNotice(true);
  if (cveNotice) panel.append(cveNotice);
  const grid = element("div", "section-grid");
  grid.append(card("Page information", facts([
    ["Target", scan.target], ["Final URL", scan.final_url], ["HTTP status", scan.status_code],
    ["Scanned", timestamp(scan.created_at)], ["Completed", timestamp(scan.finished_at)],
    ["Browser", scan.user_agent_label], ["Route", scan.network_mode],
    ["Site fingerprint", scan.site_fingerprint], ["Tranco rank", scan.tranco_rank ? "#" + scan.tranco_rank : "—"]
  ])));
  const risk = scan.risk || {};
  const score = element("div", "score");
  score.append(element("strong", "", risk.score ?? "—"), element("span", "", "/ 100 attention points"));
  const scoredSections = (risk.sections || []).filter(item => Number(item.points) > 0)
    .map(item => `${item.name} +${item.points}`);
  grid.append(card("Attention score", append(element("div"), score,
    element("p", "", risk.label || "No score available"),
    element("p", "", scoredSections.join(" · ") || "No scored signals"))));
  const evidence = card("Evidence", facts([
    ["HTTP responses", responses.length], ["Saved bodies", responses.filter(item => item.body_available).length],
    ["Technologies", (scan.components || []).length],
    ["Potential CVE signals", cveSignals.length], ["Versioned advisories", (scan.vulnerabilities || []).length],
    ["Connected IPs", new Set((scan.connections || []).map(item => item.ip).filter(Boolean)).size],
    ["DNS snapshots", (scan.dns_records || []).length]
  ]));
  grid.append(evidence);
  panel.append(grid);
  if (scan.serving) sectionData("Serving stack and CDN", scan.serving);
  if (scan.hosting) sectionData("Hosting and load balancer", scan.hosting);
  if (scan.target_attempts?.length) sectionData("Navigation attempts", scan.target_attempts);
}

function renderHttp() {
  heading("HTTP transactions", "Every observed response, its headers, timing, hash, and saved body.");
  panel.append(table(["HTTP", "Request and details", "Type", "Time", "Size", "SHA-1"], responses, item => [
    status(item.status_code), responseDetail(item), item.file_type || item.resource_type,
    item.duration_ms == null ? "—" : item.duration_ms + " ms", bytes(item.body_size),
    element("code", "", item.body_sha1 || "—")
  ]));
  sectionData("Main-page headers", scan.headers);
}

function renderFiles() {
  heading("Files", "Saved HTTP response bodies are grouped by type. Downloads use the archive files beside this page.");
  const saved = responses.filter(item => item.archive_path);
  const groups = [...new Set(saved.map(item => item.file_group || "other"))].sort();
  for (const group of groups) {
    const items = saved.filter(item => (item.file_group || "other") === group);
    panel.append(element("h3", "section-heading", group[0].toUpperCase() + group.slice(1) + " (" + items.length + ")"));
    panel.append(table(["Preview", "File", "Request", "Type", "Size", "SHA-1", "Download"], items, item => {
      const preview = previews[String(item.response_index)];
      const image = preview?.kind === "image" ? element("img", "image-thumb") : "—";
      if (image instanceof Node) { image.src = preview.src; image.alt = "Captured image preview"; }
      return [image, item.filename, element("code", "", item.response_url), item.file_type || item.type_label,
              bytes(item.body_size), element("code", "", item.body_sha1 || "—"),
              safeArchiveLink("↓ Download", item.archive_path) || "—"];
    }));
  }
  if (!saved.length) panel.append(empty("No response bodies were saved."));
}

function renderDefinitions() {
  heading("Definitions", "Variables, functions, and other values extracted from saved content.");
  const report = scan.extractions || {};
  if (report.counts) panel.append(card("By type", facts(Object.entries(report.counts))));
  const items = report.items || [];
  panel.append(table(["Type", "Name and value", "Source", "Response"], items, item => {
    const detail = element("details");
    detail.append(element("summary", "mono", item.name || "Unnamed"));
    detail.append(element("pre", "text-preview", item.value ?? "No value captured"));
    return [item.kind, detail, item.url || item.source, item.response_index ?? "—"];
  }));
  sectionData("Extraction metadata", Object.fromEntries(Object.entries(report).filter(([key]) => key !== "items")));
}

function renderInfrastructure() {
  heading("Domains & IPs", "Connections and network intelligence saved with the scan.");
  panel.append(table(["Domain", "IP", "Port"], scan.connections || [], item => [item.host, element("code", "", item.ip), item.port]));
  sectionData("IP and ASN intelligence", scan.ip_intel);
  sectionData("Shodan InternetDB", scan.shodan_intel);
  sectionData("Delivery stack", scan.serving);
}

function renderTechnologies() {
  heading("Technologies", "Identified components and source evidence.");
  panel.append(table(["Technology", "Version", "Source", "Confidence", "Evidence"], scan.components || [], item => [
    item.name, item.version, item.source, item.confidence, element("code", "", item.evidence || "—")
  ]));
  sectionData("Technology analysis", scan.technology_analysis);
}

function renderSecurity() {
  heading("Security", "Captured findings and lookups at the time this archive was exported.");
  const cveNotice = potentialCveNotice();
  if (cveNotice) panel.append(cveNotice);
  panel.append(element("h3", "section-heading", "Version-matched advisories"));
  panel.append(table(["Advisory", "Severity", "Match", "Component", "Summary"], scan.vulnerabilities || [], item => [
    item.cve_id || item.vuln_id, item.severity, item.match_status, item.component_name || item.component_index,
    item.summary
  ]));
  const groups = [
    ["Attention methodology", scan.risk], ["Security rules and OWASP", scan.dast],
    ["FIRST EPSS", scan.epss], ["Google Safe Browsing", scan.safe_browsing],
    ["TLS and certificates", scan.tls], ["Content security policies", scan.content_security_policies],
    ["Cookies", scan.cookies], ["API key candidates", scan.technology_analysis?.api_keys]
  ];
  for (const [title, data] of groups) sectionData(title, data);
}

function renderContent() {
  heading("Captured content", "Inert previews of saved page text and images.");
  const links = element("div", "inline-actions");
  for (const [label, path] of [["↓ Raw HTML", "raw.html"], ["↓ Rendered DOM", "rendered.html"],
                               ["↓ Full screenshot", "full-page.jpg"], ["↓ Viewport", "viewport.jpg"]]) {
    const link = safeArchiveLink(label, path);
    if (link) links.append(link);
  }
  panel.append(links);
  if (images.full) panel.append(imageButton(images.full, "Full-page screenshot", "content-shot"));
  panel.append(element("h3", "section-heading", "Extracted page text"));
  const text = String(scan.dom_text || "");
  const textSearch = element("input", "secondary-search");
  textSearch.type = "search";
  textSearch.placeholder = "Find in page text…";
  const result = element("p", "tiny", text.length.toLocaleString() + " characters");
  const preview = element("pre", "text-preview", text || "No extracted text was saved.");
  textSearch.addEventListener("input", () => {
    const query = textSearch.value.toLowerCase();
    const index = query ? text.toLowerCase().indexOf(query) : -1;
    result.textContent = !query ? text.length.toLocaleString() + " characters" : index < 0 ? "No matches" : "First match at character " + (index + 1);
    if (index >= 0) {
      const before = text.slice(Math.max(0, index - 200), index);
      const match = text.slice(index, index + query.length);
      const after = text.slice(index + query.length, index + query.length + 200);
      const mark = element("mark", "", match);
      preview.replaceChildren(document.createTextNode(before), mark, document.createTextNode(after));
    } else preview.textContent = text || "No extracted text was saved.";
  });
  panel.append(textSearch, result, preview);
  sectionData("Favicon hashes", {sha256: scan.favicon_sha256, md5: scan.favicon_md5,
                                 shodan: scan.favicon_shodan, source: scan.favicon_url});
}

function renderUrlscan() {
  heading("urlscan.io", "Cached results captured before export. This page makes no live queries.");
  const records = archive.urlscan_records || [];
  for (const record of records) panel.append(jsonDetails(record.key + " · " + timestamp(record.fetched_at), record.result));
  if (!records.length) panel.append(empty("No cached urlscan.io results were saved."));
}

function renderAllData() {
  heading("Complete scan data", "Every saved report value, response header, and cached urlscan result in this export.");
  panel.append(jsonDetails("Scan data", scan), jsonDetails("All response headers (" + headers.length + ")", headers),
               jsonDetails("Cached urlscan results", archive.urlscan_records || []));
}

const sections = [
  ["summary", "Summary", renderSummary], ["http", "HTTP", renderHttp], ["files", "Files", renderFiles],
  ["qr", "QR codes", () => { heading("QR codes"); sectionData("Decoded URLs and references", scan.qr_codes); }],
  ["definitions", "Definitions", renderDefinitions],
  ["traffic", "Traffic", () => { heading("Traffic"); sectionData("Zeek and Suricata", scan.traffic); }],
  ["performance", "Performance", () => { heading("Performance"); sectionData("Traffic statistics", scan.performance); }],
  ["browser", "Browser", () => { heading("Browser observations"); sectionData("Captured browser events", scan.browser); }],
  ["surface", "Page surface", () => { heading("Page surface"); sectionData("Forms, storage, and PWA data", scan.surface); }],
  ["infrastructure", "Domains & IPs", renderInfrastructure],
  ["dns", "DNS records", () => { heading("DNS records"); sectionData("Resolver snapshots", scan.dns_records); }],
  ["whois", "Registration", () => { heading("Registration"); sectionData("RDAP and WHOIS", scan.whois); }],
  ["technologies", "Technologies", renderTechnologies],
  ["api", "API keys", () => { heading("API key candidates"); sectionData("Extracted findings", scan.technology_analysis?.api_keys); }],
  ["security", "Security", renderSecurity], ["content", "Content", renderContent],
  ["urlscan", "urlscan.io", renderUrlscan], ["data", "Complete data", renderAllData]
];

function filterSection() {
  const query = search.value.trim().toLowerCase();
  const rows = [...panel.querySelectorAll(".filter-row")];
  let shown = 0;
  for (const row of rows) {
    row.hidden = Boolean(query) && !row.textContent.toLowerCase().includes(query);
    if (!row.hidden) shown++;
  }
  $("#search-count").textContent = query ? shown + " of " + rows.length + " entries" : "";
}
function showSection(id, updateHash = true) {
  const section = sections.find(entry => entry[0] === id) || sections[0];
  panel.replaceChildren();
  section[2]();
  search.value = "";
  $("#search-count").textContent = "";
  for (const button of tabs.querySelectorAll("button")) {
    const selected = button.dataset.section === section[0];
    button.classList.toggle("active", selected);
    button.setAttribute("aria-current", selected ? "page" : "false");
  }
  if (updateHash) location.hash = section[0];
}
for (const [id, label] of sections) {
  const button = element("button", "", label);
  button.type = "button";
  button.dataset.section = id;
  button.addEventListener("click", () => showSection(id));
  tabs.append(button);
}

document.title = (scan.host || "Site") + " · Wendy archive";
if (images.brand) $("#brand-mark").src = images.brand;
const hero = $("#hero"), identity = element("div", "site-identity"), copy = element("div");
if (images.favicon) {
  const icon = element("img", "site-icon");
  icon.src = images.favicon;
  icon.alt = "Site favicon";
  identity.append(icon);
}
copy.append(element("div", "eyebrow", "Site analysis"), element("h1", "", scan.host || "Site report"),
            element("div", "subtitle mono", scan.final_url || scan.target || ""));
const pills = element("div", "hero-facts");
for (const label of [scan.status, scan.status_code ? "HTTP " + scan.status_code : null,
                     scan.user_agent_label, scan.network_mode === "tor" ? "Via Tor" : "Direct",
                     timestamp(scan.created_at)]) if (label) pills.append(element("span", "pill", label));
copy.append(pills);
identity.append(copy);
hero.append(identity);
if (images.viewport || images.full) hero.append(imageButton(images.viewport || images.full, "Captured site screenshot"));
const metrics = [
  [responses.length, "HTTP responses", "http"],
  [responses.filter(item => item.body_available).length, "Saved files", "files"],
  [(scan.components || []).length, "Technologies", "technologies"],
  [(scan.vulnerabilities || []).length, "Versioned advisories", "security"],
  [new Set((scan.connections || []).map(item => item.ip).filter(Boolean)).size, "Connected IPs", "infrastructure"],
  [scan.risk?.score ?? "—", "Attention score", "security"]
];
for (const [value, label, target] of metrics) {
  const metric = element("button", "metric");
  metric.type = "button";
  metric.append(element("strong", "", value), element("span", "", label));
  metric.addEventListener("click", () => showSection(target));
  $("#metrics").append(metric);
}
search.addEventListener("input", filterSection);
$("#dialog-close").addEventListener("click", () => $("#image-dialog").close());
$("#image-dialog").addEventListener("click", event => { if (event.target.id === "image-dialog") event.target.close(); });
$("#theme-toggle").addEventListener("click", () => {
  const light = document.documentElement.dataset.theme !== "light";
  document.documentElement.dataset.theme = light ? "light" : "dark";
  $("#theme-toggle").textContent = light ? "Dark mode" : "Light mode";
});
window.addEventListener("hashchange", () => {
  const target = location.hash.slice(1);
  if (tabs.querySelector("button.active")?.dataset.section !== target) showSection(target, false);
});
showSection(location.hash.slice(1) || "summary", false);
