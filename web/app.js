"use strict";

const byId = id => document.getElementById(id);
const workspace = byId("workspace");
const loginView = byId("login-view");
const importDialog = byId("import-dialog");
const batchRenameDialog = byId("batch-rename-dialog");
const batchRenameForm = byId("batch-rename-form");
const batchRenameControls = byId("batch-rename-controls");
const batchRenameSummary = byId("batch-rename-summary");
const batchRenamePreview = byId("batch-rename-preview");
const batchRenameRefresh = byId("batch-rename-refresh");
const batchRenameApply = byId("batch-rename-apply");
const nodeDialog = byId("node-dialog");
const subscriptionDialog = byId("subscription-dialog");
const confirmation = byId("confirm-dialog");
const backupDialog = byId("backup-dialog");
const backupForm = byId("backup-form");
const subscriptionForm = byId("subscription-form");
const deploymentForm = byId("deployment-form");
const randomDeploymentSNI = byId("random-deployment-sni");
const state = {
  nodes: [],
  subscriptions: [],
  selected: new Set(),
  health: "",
  page: 1,
  filtered: [],
  pageNodes: [],
  loaded: false,
  generation: 0,
};
const schemes = {
  vless: "VLESS", vmess: "VMess", trojan: "Trojan", ss: "Shadowsocks",
  hysteria2: "Hysteria2", tuic: "TUIC", anytls: "AnyTLS",
};
const renamePresets = {
  "region-protocol": ["region", "protocol"],
  "region-network-protocol": ["region", "network", "protocol"],
  "protocol-region": ["protocol", "region"],
  tags: ["tags"],
};
const renameFieldLabels = new Map([
  ["region", "地区"], ["network", "线路"], ["protocol", "协议"],
  ["manual", "手动标签"], ["tags", "全部标签"],
]);
const installerURL = "https://raw.githubusercontent.com/DmLeaves/Rx-ui/main/install-core.sh";
const deploymentSNIDefaults = {
  hysteria2: "留空使用 tls", vless: "留空使用 www.microsoft.com",
  anytls: "留空根据证书选择", tuic: "留空根据证书选择",
};
const realitySNICandidates = [
  "dl-cdn.alpinelinux.org", "deb.debian.org", "download.opensuse.org", "cdn.openbsd.org",
  "fastly.linuxmint.io", "repo.almalinux.org", "mirror.pkgbuild.com", "mirrors.kernel.org",
  "crates.io", "index.crates.io", "static.rust-lang.org", "nodejs.org", "registry.npmjs.org",
  "pypi.org", "files.pythonhosted.org", "rubygems.org", "www.cpan.org", "go.dev",
  "proxy.golang.org", "repo.maven.apache.org", "api.nuget.org", "repo.packagist.org",
  "cran.r-project.org", "docs.rs", "julialang-s3.julialang.org", "download.racket-lang.org",
  "addons.mozilla.org", "formulae.brew.sh", "dlcdn.apache.org", "download.docker.com",
  "packages.microsoft.com", "packages.gitlab.com", "registry.terraform.io", "releases.hashicorp.com",
  "packages.adoptium.net",
];
let editedNode;
let editedSubscription;
let pendingConfirmation;
let activeBatchRename;
let toastTimer;
let fingerprint;
let enrollmentKey;
let nodeSettings;
let settingsGeneration = 0;
let registrationBusy = false;
let deploymentGeneration = 0;
let deploymentBusy = false;
let testTagsJob;
let testTagsTimer;
let testTagsVisit = 0;
let testTagsStarting = false;

function browserFamily() {
  const userAgent = navigator.userAgent;
  if (/\b(?:EdgA?|EdgiOS)\//i.test(userAgent)) return "edge";
  if (/\b(?:Firefox|FxiOS)\//i.test(userAgent)) return "firefox";
  if (/\b(?:OPR|Opera)\//i.test(userAgent)) return "opera";
  if (/\b(?:Chrome|Chromium|CriOS)\//i.test(userAgent)) return "chromium";
  if (/\bSafari\//i.test(userAgent)) return "safari";
  return "other";
}

function canvasSignal() {
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 220;
    canvas.height = 32;
    const context = canvas.getContext("2d");
    if (!context) return "";
    context.fillStyle = "#293f7a";
    context.fillRect(3, 5, 83, 19);
    context.font = "15px Arial, sans-serif";
    context.fillStyle = "#a4ebcb";
    context.fillText("RXControl Aa9 Ω 中文", 7, 20);
    context.font = "13px monospace";
    context.fillStyle = "rgba(46,161,105,0.7)";
    context.fillText("Aa0123Ж", 112, 17);
    return canvas.toDataURL();
  } catch {
    return "";
  }
}

function graphicsSignals() {
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl2") || canvas.getContext("webgl");
    if (!gl) return ["", ""];
    const renderer = gl.getExtension("WEBGL_debug_renderer_info");
    const hardware = renderer ? [gl.getParameter(renderer.UNMASKED_VENDOR_WEBGL), gl.getParameter(renderer.UNMASKED_RENDERER_WEBGL)] : "";
    const limits = [gl.getParameter(gl.MAX_TEXTURE_SIZE), gl.getParameter(gl.MAX_RENDERBUFFER_SIZE),
      gl.getParameter(gl.MAX_COMBINED_TEXTURE_IMAGE_UNITS), gl.getParameter(gl.MAX_VERTEX_ATTRIBS)];
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return [hardware, limits];
  } catch {
    return ["", ""];
  }
}

async function deviceFingerprint() {
  if (!window.isSecureContext || !window.crypto?.subtle) {
    throw new Error("请使用 HTTPS 或在 localhost 打开管理后台。");
  }
  const platform = navigator.userAgentData?.platform || navigator.platform || "other";
  const dimensions = [screen.width, screen.height].sort((left, right) => left - right);
  const [graphics, graphicsLimits] = graphicsSignals();
  const signals = [browserFamily(), platform.toLowerCase(), navigator.languages || [navigator.language],
    Intl.DateTimeFormat().resolvedOptions().timeZone, [...dimensions, screen.colorDepth],
    [navigator.hardwareConcurrency, navigator.deviceMemory ?? null], canvasSignal(), graphics,
    graphicsLimits, navigator.maxTouchPoints ?? null];
  const encoder = new TextEncoder();
  const blocks = await Promise.all(signals.map(async signal => {
    if (signal === "" || signal == null) return new Uint8Array(16);
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(JSON.stringify(signal)));
    return new Uint8Array(digest, 0, 16);
  }));
  return "v2." + btoa(blocks.map(block => String.fromCharCode(...block)).join(""))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function element(tag, className, content) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (content != null) item.textContent = content;
  return item;
}

function button(label, className, action) {
  const item = element("button", `button ${className}`, label);
  item.type = "button";
  item.addEventListener("click", action);
  return item;
}

function feedback(target, message = "") {
  target.textContent = message;
  target.hidden = !message;
}

function notify(message) {
  const toast = byId("toast");
  feedback(toast, message);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => feedback(toast), 3300);
}

async function request(path, method = "GET", payload, recoverSession = true) {
  const headers = { "X-RXControl-Fingerprint": fingerprint };
  const init = { method, headers, credentials: "same-origin", cache: "no-store" };
  if (payload !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(payload);
  }
  let response;
  try {
    response = await fetch(`/api${path}`, init);
  } catch {
    throw new Error("暂时无法连接后台，请稍后重试。");
  }
  const data = await response.json().catch(() => null);
  if (response.status === 423 && ["/login", "/enroll", "/enroll/prepare"].includes(path)) {
    showLogin(data?.error, false, true);
  }
  if (response.status === 401 && !["/login", "/session", "/enroll", "/enroll/prepare"].includes(path)) {
    const session = recoverSession ? await request("/session").catch(() => null) : null;
    if (session?.authenticated) return request(path, method, payload, false);
    showLogin(session?.locked ? "" : "请重新输入验证器验证码。", session?.enrollmentRequired, session?.locked);
  }
  if (!response.ok) throw new Error(data?.error || `请求失败（${response.status}）`);
  return data;
}

function clearEnrollment() {
  enrollmentKey = undefined;
  byId("enrollment-key-form").reset();
  byId("enrollment-code-form").reset();
  const qr = byId("enrollment-qr");
  qr.removeAttribute("src");
  qr.hidden = true;
  byId("enrollment-secret").value = "";
}

function showAuthenticatorProfile(profile, qr, secretField) {
  if (typeof profile?.secret !== "string" || !profile.secret) throw new Error("验证器信息不完整。");
  if (typeof profile.qrDataURL === "string" && /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(profile.qrDataURL)) {
    qr.src = profile.qrDataURL;
    qr.hidden = false;
  }
  secretField.value = profile.secret;
}

function showEnrollmentKey() {
  clearEnrollment();
  byId("login-title").textContent = "绑定认证器";
  byId("login-form").hidden = true;
  byId("enrollment-code-form").hidden = true;
  byId("enrollment-key-form").hidden = false;
  feedback(byId("login-error"));
  byId("enrollment-key").focus();
}

function showLogin(message = "", enrollmentRequired = false, locked = false) {
  state.generation += 1;
  state.nodes = [];
  state.subscriptions = [];
  state.selected.clear();
  state.filtered = [];
  state.pageNodes = [];
  for (const toggle of document.querySelectorAll(".mobile-toggle")) toggle.setAttribute("aria-expanded", "false");
  byId("node-picker").replaceChildren();
  byId("tag-picker").replaceChildren();
  state.loaded = false;
  editedNode = undefined;
  editedSubscription = undefined;
  pendingConfirmation = undefined;
  resetBatchRename();
  stopTestTagsWatch();
  testTagsJob = undefined;
  feedback(byId("test-tags-error"));
  settingsGeneration += 1;
  nodeSettings = undefined;
  deploymentForm.reset();
  clearDeploymentResult();
  clearRegistrationToken();
  renderNodeSettings();
  for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
  byId("import-form").reset();
  byId("node-form").reset();
  byId("subscription-form").reset();
  byId("login-form").reset();
  byId("manual-copy").value = "";
  byId("node-rows").replaceChildren();
  byId("subscription-list").replaceChildren();
  byId("boot-state").hidden = true;
  workspace.hidden = true;
  loginView.hidden = false;
  clearEnrollment();
  byId("login-form").hidden = !fingerprint || enrollmentRequired || locked;
  byId("enrollment-code-form").hidden = true;
  byId("enrollment-key-form").hidden = !enrollmentRequired || locked;
  byId("login-locked").hidden = !locked;
  byId("login-title").textContent = locked ? "登录已锁定" : enrollmentRequired ? "绑定认证器" : "登录管理后台";
  feedback(byId("login-error"), message);
  feedback(byId("toast"));
  byId(locked ? "check-login-state" : enrollmentRequired ? "enrollment-key" : "login-code").focus();
}

function currentPage() {
  const page = location.hash.slice(1);
  return ["subscriptions", "node-settings"].includes(page) ? page : "nodes";
}

function renderPage() {
  const page = currentPage();
  byId("nodes-view").hidden = page !== "nodes";
  byId("subscriptions-view").hidden = page !== "subscriptions";
  byId("node-settings-view").hidden = page !== "node-settings";
  for (const link of document.querySelectorAll("[data-page]")) {
    if (link.dataset.page === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (page === "node-settings" && !workspace.hidden) loadNodeSettings();
  joinTestTagsWatch();
  if (page !== "node-settings") {
    clearRegistrationToken();
    clearDeploymentResult();
  }
}

function clearRegistrationToken() {
  byId("registration-token").value = "";
  byId("registration-token-result").hidden = true;
}

function renderRegistration() {
  const status = byId("registration-status");
  const generate = byId("generate-registration-token");
  const revoke = byId("revoke-registration-token");
  const active = !!nodeSettings?.registrationEnabled;
  status.hidden = !nodeSettings;
  status.textContent = active ? "已启用" : "未启用";
  status.classList.toggle("supported", active);
  generate.textContent = active ? "轮换令牌" : "生成令牌";
  generate.disabled = !nodeSettings || registrationBusy;
  revoke.hidden = !active;
  revoke.disabled = registrationBusy;
  const address = byId("registration-url");
  address.value = nodeSettings?.registrationURL ? new URL(nodeSettings.registrationURL, location.href).href : "";
  byId("registration-usage").hidden = !address.value;
}

function renderNodeSettings() {
  const form = byId("monitor-form");
  byId("monitor-controls").disabled = !nodeSettings;
  if (nodeSettings) {
    form.elements.intervalMinutes.value = nodeSettings.intervalMinutes;
    form.elements.deleteAfterMinutes.value = nodeSettings.deleteAfterMinutes;
  }
  renderRegistration();
  renderDeploymentFields();
}

async function loadNodeSettings() {
  const generation = ++settingsGeneration;
  const control = byId("reload-node-settings");
  const error = byId("node-settings-error");
  control.disabled = true;
  nodeSettings = undefined;
  clearDeploymentResult();
  renderNodeSettings();
  feedback(error);
  try {
    const settings = await request("/node-settings");
    if (generation !== settingsGeneration) return;
    nodeSettings = settings;
    renderNodeSettings();
  } catch (err) {
    if (generation === settingsGeneration) feedback(error, err.message);
  } finally {
    if (generation === settingsGeneration) control.disabled = false;
  }
}

async function changeRegistration(method) {
  registrationBusy = true;
  renderRegistration();
  try {
    const result = await request("/node-settings/registration-token", method, method === "POST" ? {} : undefined);
    clearRegistrationToken();
    if (nodeSettings) nodeSettings.registrationEnabled = method === "POST";
    if (method === "POST" && !workspace.hidden && currentPage() === "node-settings") {
      byId("registration-token").value = result.token;
      byId("registration-token-result").hidden = false;
    }
    return method === "POST" ? "登记令牌已生成" : "登记令牌已撤销";
  } finally {
    registrationBusy = false;
    renderRegistration();
  }
}

function clearDeploymentResult() {
  deploymentGeneration += 1;
  byId("deployment-command").value = "";
  byId("deployment-expiry").textContent = "";
  byId("deployment-result").hidden = true;
  feedback(byId("deployment-error"));
}

function renderDeploymentFields() {
  byId("deployment-controls").disabled = deploymentBusy || !nodeSettings?.registrationURL;
  const { protocol, sni } = deploymentForm.elements;
  const isReality = protocol.value === "vless";
  randomDeploymentSNI.hidden = !isReality;
  if (!isReality && sni.value === sni.dataset.suggestion) sni.value = "";
  if (!isReality || sni.value !== sni.dataset.suggestion) delete sni.dataset.suggestion;
  sni.placeholder = deploymentSNIDefaults[protocol.value];
  const certificates = byId("deployment-certificates");
  certificates.hidden = certificates.disabled = !["anytls", "tuic"].includes(protocol.value);
}

function bashArgument(value) {
  return "'" + value.replaceAll("'", "'\"'\"'") + "'";
}

function deploymentCommand(data) {
  const endpoint = new URL(nodeSettings.registrationURL, location.href);
  const localHTTP = endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname);
  if ((!localHTTP && endpoint.protocol !== "https:") || endpoint.pathname !== "/api/nodes/register" ||
      endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new Error("登记地址须使用 HTTPS，本机可使用 HTTP。");
  }
  const value = key => (data.get(key) || "").trim();
  const port = key => value(key) ? String(Number(value(key))) : "";
  const cert = value("cert");
  const key = value("key");
  if (!!cert !== !!key) throw new Error("请同时填写证书链和私钥路径，或两项均留空。");
  const tags = readTags(value("tags"));
  if (tags.length > 20 || tags.some(tag => [...tag].length > 48)) throw new Error("最多填写 20 个标签，每个标签最多 48 个字符。");
  const args = [
    ["control", endpoint.href], ["protocol", value("protocol")], ["start", value("start")],
    ["sni", value("sni")], ["host", value("host")], ["port", port("port")],
    ["public-port", port("publicPort")], ["cert", cert], ["key", key],
    ["name", value("name")], ["node-id", value("nodeId")], ...tags.map(tag => ["tag", tag]),
  ];
  const command = `bash <(curl -fsSL ${installerURL})`;
  return [command, ...args.filter(([, arg]) => arg).map(([flag, arg]) => `--${flag} ${bashArgument(arg)}`)].join(" \\\n  ");
}

async function showWorkspace() {
  byId("boot-state").hidden = true;
  loginView.hidden = true;
  workspace.hidden = false;
  byId("login-form").reset();
  clearEnrollment();
  resetFilters();
  resetSubscriptionFilters();
  renderPage();
  render();
  await reload();
}

async function reload() {
  const generation = ++state.generation;
  byId("load-failure").hidden = true;
  byId("refresh-node-health").disabled = true;
  workspace.setAttribute("aria-busy", "true");
  if (!state.loaded) byId("last-updated").textContent = "正在加载…";
  try {
    const [nodes, subscriptions] = await Promise.all([request("/nodes"), request("/subscriptions")]);
    if (generation !== state.generation) return;
    if (!Array.isArray(nodes) || !Array.isArray(subscriptions)) throw new Error("后台返回的数据不完整。");
    state.nodes = nodes;
    state.subscriptions = subscriptions;
    state.loaded = true;
    const existing = new Set(state.nodes.map(node => node.id));
    for (const id of state.selected) {
      if (!existing.has(id)) state.selected.delete(id);
    }
    render();
    byId("last-updated").textContent = "更新于 " + new Date().toLocaleTimeString("zh-CN", { hour12: false });
  } catch (error) {
    if (generation === state.generation) {
      byId("load-failure").hidden = false;
      byId("load-error").textContent = error.message + (state.loaded ? " 当前显示上次加载的数据。" : "");
      if (!state.loaded) byId("last-updated").textContent = "加载失败";
    }
  } finally {
    if (generation === state.generation) {
      byId("refresh-node-health").disabled = false;
      workspace.setAttribute("aria-busy", "false");
    }
  }
}

function tagsOf(node) {
  return node.tags || [];
}

function testTagsViewActive() {
  return !workspace.hidden && currentPage() === "nodes" && !document.hidden;
}

function stopTestTagsWatch() {
  clearTimeout(testTagsTimer);
  testTagsVisit += 1;
}

function pendingTestCount() {
  return state.nodes.filter(node => tagsOf(node).includes("待测试")).length;
}

function renderTestTags() {
  const selected = state.selected.size;
  const pending = pendingTestCount();
  const target = byId("test-tags-target");
  if (selected) {
    target.textContent = `将测试已勾选的 ${selected} 个节点。`;
  } else if (pending) {
    target.textContent = `未勾选节点时，将测试全部 ${pending} 个待测试节点。`;
  } else {
    target.textContent = "勾选节点进行测试，或测试全部待测试节点。";
  }
  const start = byId("test-tags-button");
  start.disabled = testTagsStarting || !!testTagsJob?.running || (!selected && !pending);
  start.textContent = testTagsJob?.running || testTagsStarting ? "测试中…" : "测试并打标签";

  const status = testTagsJob;
  byId("test-tags-job").hidden = !status || (!status.running && !status.total);
  if (!status) return;
  const progress = byId("test-tags-progress");
  progress.hidden = !status.running;
  progress.max = status.total || 1;
  progress.value = status.processed || 0;
  const counts = [`已打标签 ${status.completed}`, `离线 ${status.offline}`, `信息不全 ${status.incomplete}`, `跳过 ${status.skipped}`];
  const label = status.running ? "测试中" : "测试结果";
  const note = !status.running && status.incomplete ? "。资料未查齐的待测试节点会保留原标签。" : "";
  byId("test-tags-summary").textContent = `${label} ${status.processed}/${status.total} · ${counts.join(" · ")}${note}`;
}

function scheduleTestTagsWatch(visit) {
  if (visit === testTagsVisit && testTagsViewActive()) {
    clearTimeout(testTagsTimer);
    testTagsTimer = setTimeout(() => readTestTagsJob(visit), 1600);
  }
}

function displayTestTagsJob(status, visit, fromStart = false) {
  const wasRunning = testTagsJob?.running;
  testTagsJob = status;
  feedback(byId("test-tags-error"), status.error);
  renderTestTags();
  if (status.running) scheduleTestTagsWatch(visit);
  else if (wasRunning || fromStart) reload();
}

async function readTestTagsJob(visit) {
  if (!testTagsViewActive() || visit !== testTagsVisit) return;
  try {
    const status = await request("/nodes/test-tags");
    if (testTagsViewActive() && visit === testTagsVisit) displayTestTagsJob(status, visit);
  } catch (error) {
    if (!testTagsViewActive() || visit !== testTagsVisit) return;
    feedback(byId("test-tags-error"), error.message);
    if (testTagsJob?.running) scheduleTestTagsWatch(visit);
  }
}

function joinTestTagsWatch() {
  stopTestTagsWatch();
  if (testTagsViewActive()) readTestTagsJob(testTagsVisit);
}

function allTags() {
  return [...new Set(state.nodes.flatMap(tagsOf))].sort((left, right) => left.localeCompare(right, "zh-CN"));
}

function readTags(value) {
  return [...new Set(value.split(/[,，\n]/u).map(tag => tag.trim()).filter(Boolean))];
}

function displayServer(node) {
  const server = node.server.includes(":") && !node.server.startsWith("[") ? `[${node.server}]` : node.server;
  return `${server}:${node.port}`;
}

const nodeFilters = ["node-search", "tag-filter", "scheme-filter", "clash-filter", "node-sort"];
const naturalOrder = new Intl.Collator("zh-CN", { numeric: true, sensitivity: "base" });

function resetFilters() {
  state.health = "";
  state.page = 1;
  for (const id of nodeFilters) byId(id).value = "";
}

function nodeTerms(node) {
  return [node.name, displayServer(node), node.scheme, schemes[node.scheme], ...tagsOf(node),
    node.network?.asnName, node.network?.companyName].join(" ").toLowerCase();
}

function queryWords(input) {
  return input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
}

function filteredNodes() {
  const words = queryWords(byId("node-search"));
  const tag = byId("tag-filter").value;
  const scheme = byId("scheme-filter").value;
  const clash = byId("clash-filter").value;
  const sort = byId("node-sort").value;
  const filtered = state.nodes.filter(node => {
    if (state.health && (node.health?.status || "pending") !== state.health) return false;
    if (tag && !tagsOf(node).includes(tag)) return false;
    if (scheme && node.scheme !== scheme) return false;
    if (clash && !!node.clash !== (clash === "yes")) return false;
    if (!words.length) return true;
    const terms = nodeTerms(node);
    return words.every(word => terms.includes(word));
  });
  if (sort === "name") filtered.sort((a, b) => naturalOrder.compare(a.name, b.name));
  if (["fast", "slow", "longest"].includes(sort)) {
    const rank = node => {
      if (sort === "longest") {
        const since = Date.parse(node.health?.offlineSince);
        return Number.isFinite(since) ? since : Infinity;
      }
      const ms = node.health?.latencyMs;
      return Number.isFinite(ms) && ms >= 0 ? (sort === "fast" ? ms : -ms) : Infinity;
    };
    filtered.sort((a, b) => rank(a) - rank(b));
  }
  return filtered;
}

function renderSelection() {
  const visible = state.pageNodes;
  const visibleSelected = visible.filter(node => state.selected.has(node.id)).length;
  const hidden = state.selected.size - visibleSelected;
  byId("selected-count").textContent = state.selected.size ? `已选 ${state.selected.size} 项` + (hidden ? `（本页外 ${hidden} 项）` : "") : "";
  const selectFiltered = byId("select-filtered");
  selectFiltered.hidden = state.filtered.length === visible.length || !visibleSelected || state.filtered.every(node => state.selected.has(node.id));
  selectFiltered.textContent = `全选匹配的 ${state.filtered.length} 项`;
  byId("clear-selection").hidden = !state.selected.size;
  byId("create-selected").disabled = !state.selected.size;
  byId("batch-rename-button").disabled = !state.selected.size;
  renderTestTags();
  const selectAll = byId("select-all");
  selectAll.disabled = !visible.length;
  selectAll.checked = !!visible.length && visibleSelected === visible.length;
  selectAll.indeterminate = visibleSelected > 0 && visibleSelected < visible.length;
  for (const checkbox of byId("node-rows").querySelectorAll("input[data-node-id]")) {
    checkbox.checked = state.selected.has(Number(checkbox.dataset.nodeId));
    checkbox.closest("tr").classList.toggle("selected", checkbox.checked);
  }
}

function pill(text, style = "") {
  return element("span", `pill ${style}`, text);
}

const networkTypeLabels = new Map([
  ["hosting", "IDC"], ["idc", "IDC"], ["datacenter", "IDC"],
  ["isp", "ISP"], ["business", "企业"],
  ["education", "教育"], ["government", "政府"], ["banking", "金融"], ["other", "其他"],
]);

function nodeNetworkDetails(node) {
  const network = node.network;
  if (!network) return null;
  const fields = [
    ["ASN 所有者", network.asnName, network.asnType],
    ["企业", network.companyName, network.companyType],
  ].map(([label, name, type]) => {
    const rawType = type?.trim();
    const typeLabel = networkTypeLabels.get(rawType?.toLowerCase()) || rawType;
    return [label, [name?.trim(), typeLabel].filter(Boolean).join(" · ")];
  });
  if (!fields.some(([, value]) => value)) return null;

  const details = element("details", "network-details");
  const summary = element("summary", "", "归属详情");
  summary.setAttribute("aria-label", `归属详情（${node.name}）`);
  const list = element("dl");
  for (const [label, value] of fields) {
    list.append(element("dt", "", label), element("dd", "", value || "未查到"));
  }
  details.append(summary, list);
  return details;
}

const healthTimeFormat = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium" });

function healthTime(prefix, value) {
  const date = new Date(value);
  if (!value || Number.isNaN(date.getTime())) return null;
  const line = element("span", "health-time", `${prefix} `);
  const time = element("time", "", healthTimeFormat.format(date));
  time.dateTime = value;
  time.title = date.toISOString();
  line.append(time);
  return line;
}

function nodeHealthCell(health) {
  const cell = element("td", "node-health");
  const states = { online: ["在线", "supported"], offline: ["离线", "offline"], unsupported: ["无法检测"] };
  cell.append(pill(...(states[health?.status] || ["待检查"])));
  if (Number.isFinite(health?.latencyMs) && health.latencyMs >= 0) {
    cell.append(element("span", "health-latency", `${health.latencyMs} ms`));
  }
  const checked = healthTime("检查于", health?.checkedAt);
  if (checked) cell.append(checked);
  const offlineSince = healthTime("离线起始", health?.offlineSince);
  if (offlineSince) cell.append(offlineSince);
  return cell;
}

function renderNodeTable() {
  state.filtered = filteredNodes();
  const size = Number(byId("node-page-size").value);
  const pages = Math.max(1, Math.ceil(state.filtered.length / size));
  state.page = Math.min(pages, Math.max(1, state.page));
  const start = (state.page - 1) * size;
  const nodes = state.pageNodes = state.filtered.slice(start, start + size);
  byId("node-pages").hidden = state.filtered.length <= 25;
  byId("prev-page").disabled = state.page === 1;
  byId("next-page").disabled = state.page === pages;
  byId("page-position").textContent = `${state.page} / ${pages}`;
  byId("result-count").textContent = state.loaded ? `共 ${state.filtered.length} 个节点` : "";
  const activeExtra = nodeFilters.filter(id => id !== "node-search" && byId(id).value).length;
  byId("filters-toggle").textContent = activeExtra ? `筛选 (${activeExtra})` : "筛选";
  byId("reset-filters").hidden = !state.health && !activeExtra && !byId("node-search").value;
  for (const metric of document.querySelectorAll("[data-health]")) {
    metric.setAttribute("aria-pressed", String(metric.dataset.health === state.health));
  }
  const rows = document.createDocumentFragment();
  for (const node of nodes) {
    const row = element("tr");
    const selectCell = element("td", "check-cell");
    const checkbox = element("input");
    checkbox.type = "checkbox";
    checkbox.dataset.nodeId = node.id;
    checkbox.setAttribute("aria-label", `选中 ${node.name}`);
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) state.selected.add(node.id);
      else state.selected.delete(node.id);
      renderSelection();
    });
    selectCell.append(checkbox);
    const identity = element("td", "node-identity");
    const title = element("div", "node-heading");
    title.append(element("strong", "node-name", node.name), pill(schemes[node.scheme] || node.scheme, "protocol"));
    identity.append(title, element("span", "endpoint", displayServer(node)));
    const tags = element("td", "node-tags");
    const networkDetails = nodeNetworkDetails(node);
    if (tagsOf(node).length) {
      const list = element("div", "tag-list");
      for (const tag of tagsOf(node)) list.append(pill(tag, tag === "待测试" ? "unavailable" : ""));
      tags.append(list);
    } else if (!networkDetails) {
      tags.append(element("span", "muted", "—"));
    }
    if (networkDetails) tags.append(networkDetails);
    const clash = element("td", "node-clash");
    clash.append(pill(node.clash ? "可导入" : "会跳过", node.clash ? "supported" : "unavailable"));
    const actions = element("td", "node-actions");
    const actionsList = element("div", "row-actions");
    actionsList.append(
      button("复制", "compact", () => copy(node.uri, "节点链接已复制")),
      button("编辑", "compact", () => openNodeEditor(node)),
      button("删除", "compact danger-text", () => openConfirmation("删除节点", `删除「${node.name}」后，相关订阅会移除该节点。`, "删除", async () => {
        await request(`/nodes/${node.id}`, "DELETE");
        return "节点已删除";
      })),
    );
    actions.append(actionsList);
    row.append(selectCell, identity, tags, nodeHealthCell(node.health), clash, actions);
    rows.append(row);
  }
  byId("node-rows").replaceChildren(rows);
  byId("node-table-wrap").hidden = !nodes.length;
  byId("node-empty").hidden = !!nodes.length || !state.loaded;
  byId("node-empty-title").textContent = state.nodes.length ? "没有符合条件的节点" : "还没有节点";
  byId("node-empty-action").textContent = state.nodes.length ? "清除筛选" : "导入节点";
  renderSelection();
}

function matchingNodes(mode, ids, tags) {
  if (mode === "all") return state.nodes;
  if (mode === "tags") {
    const include = new Set(tags);
    return state.nodes.filter(node => tagsOf(node).some(tag => include.has(tag)));
  }
  const include = new Set(ids);
  return state.nodes.filter(node => include.has(node.id));
}

function nodeSummary(nodes) {
  const eligible = nodes.filter(node => node.clash).length;
  const offline = nodes.filter(node => node.health?.status === "offline").length;
  return `${nodes.length} 个节点 · Clash ${eligible} 个可导入` + (offline ? ` · 离线 ${offline} 个` : "");
}

function resetSubscriptionFilters() {
  byId("subscription-search").value = "";
  byId("subscription-mode").value = "";
}

function renderSubscriptionList() {
  const entries = document.createDocumentFragment();
  const words = queryWords(byId("subscription-search"));
  const scope = byId("subscription-mode").value;
  for (const subscription of state.subscriptions) {
    if (scope && subscription.mode !== scope) continue;
    const terms = [subscription.name, ...(subscription.tags || [])].join(" ").toLowerCase();
    if (!words.every(word => terms.includes(word))) continue;
    const card = element("article", "panel subscription-card");
    const heading = element("div", "subscription-heading");
    heading.append(element("h2", "", subscription.name), pill({ all: "全部节点", selected: "指定节点", tags: "按标签", relay: "临时中转" }[subscription.mode], "protocol"));
    const isRelay = subscription.mode === "relay";
    const detail = element("p", "muted", isRelay
      ? `${subscription.relayCount} 条 Hysteria2 线路 · 仅 TCP · ${new Date(subscription.relayExpires * 1000).toLocaleString("zh-CN", { hour12: false })} 到期`
      : nodeSummary(matchingNodes(subscription.mode, subscription.nodeIds || [], subscription.tags || [])));
    card.append(heading, detail);
    if (subscription.mode === "tags") {
      const labels = element("div", "tag-list");
      for (const tag of subscription.tags || []) labels.append(pill(tag));
      card.append(labels);
    }
    const actions = element("div", "subscription-actions");
    for (const [client, url] of [
      ["小火箭", subscription.shadowrocketURL],
      ["Clash", subscription.clashURL],
      ["v2rayN", subscription.v2raynURL],
    ]) {
      const copyButton = button(`复制 ${client} 链接`, "outlined", () => copySubscriptionURL(url, client));
      copyButton.disabled = !url;
      actions.append(copyButton);
    }
    if (isRelay) actions.append(button("WireGuard 扫码", "primary", () => openWireGuard(subscription)));
    const management = element("div", "subscription-management");
    management.append(
      isRelay ? button("追加线路", "compact", () => openRelay(subscription)) : button("编辑", "compact", () => openSubscription(subscription)),
      button("重置链接", "compact", () => openConfirmation("重置订阅链接", `重置「${subscription.name}」后，所有旧订阅地址都会失效。`, "重置链接", async () => {
        Object.assign(subscription, await request(`/subscriptions/${subscription.id}/rotate`, "POST", {}));
        renderSubscriptionList();
        return "订阅链接已重置";
      })),
      button("删除", "compact danger-text", () => openConfirmation("删除订阅", isRelay ? "删除后将立即断开这份订阅的所有中转线路。" : `删除「${subscription.name}」后，所有订阅地址都会失效。`, "删除", async () => {
        await request(`/subscriptions/${subscription.id}`, "DELETE");
        state.subscriptions = state.subscriptions.filter(item => item.id !== subscription.id);
        render();
        return "订阅已删除";
      })),
    );
    card.append(actions, management);
    entries.append(card);
  }
  const shown = entries.childElementCount;
  const total = state.subscriptions.length;
  byId("subscription-filters").hidden = !total;
  byId("subscription-count").textContent = `${shown} / ${total} 条订阅`;
  byId("subscription-list").replaceChildren(entries);
  byId("subscription-empty").hidden = !!shown || !state.loaded;
  byId("subscription-empty-title").textContent = total ? "没有符合条件的订阅" : "还没有订阅链接";
  byId("subscription-empty-action").textContent = total ? "清除筛选" : "新建订阅";
}

function render() {
  const tags = allTags();
  const tagFilter = byId("tag-filter");
  const previousFilter = tagFilter.value;
  tagFilter.replaceChildren(new Option(`全部标签 (${tags.length})`, ""), ...tags.map(tag => new Option(tag, tag)));
  if (tags.includes(previousFilter)) tagFilter.value = previousFilter;
  const protocols = [...new Set(state.nodes.map(node => node.scheme))].sort();
  const schemeFilter = byId("scheme-filter");
  const previousScheme = schemeFilter.value;
  schemeFilter.replaceChildren(new Option("全部协议", ""), ...protocols.map(key => new Option(schemes[key] || key, key)));
  if (protocols.includes(previousScheme)) schemeFilter.value = previousScheme;
  const clashCount = state.nodes.filter(node => node.clash).length;
  byId("clash-filter").options[1].textContent = `可导入 (${clashCount})`;
  byId("clash-filter").options[2].textContent = `会跳过 (${state.nodes.length - clashCount})`;
  byId("node-count").textContent = state.nodes.length;
  byId("nav-node-count").textContent = state.nodes.length;
  byId("nav-sub-count").textContent = state.subscriptions.length;
  for (const status of ["online", "offline", "unsupported", "pending"]) {
    byId(status + "-count").textContent = state.nodes.filter(node => (node.health?.status || "pending") === status).length;
  }
  renderNodeTable();
  renderSubscriptionList();
}

async function copy(value, message) {
  if (!value) return;
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(value);
      notify(message);
      return;
    }
  } catch {
    // Plain HTTP deployments can use selection-based copying.
  }
  const target = element("textarea", "clipboard-buffer");
  target.value = value;
  target.readOnly = true;
  document.body.append(target);
  target.select();
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } catch {
    // Some clients require manual clipboard access.
  } finally {
    target.remove();
  }
  if (copied) notify(message);
  else {
    const manual = byId("manual-copy");
    manual.value = value;
    byId("copy-dialog").showModal();
    manual.focus();
    manual.select();
  }
}

function copySubscriptionURL(value, client) {
  try {
    const url = new URL(value, location.href);
    if (!["https:", "http:"].includes(url.protocol)) throw new Error();
    copy(url.href, `${client} 订阅链接已复制`);
  } catch {
    notify("订阅地址无效。");
  }
}

function setBusy(form, busy) {
  form.setAttribute("aria-busy", String(busy));
  for (const control of form.querySelectorAll("button[type=submit], [data-close]")) control.disabled = busy;
}

async function runDialogAction(form, run) {
  if (form.getAttribute("aria-busy") === "true") return;
  const target = form.querySelector("[data-error]");
  feedback(target);
  setBusy(form, true);
  try {
    await run();
  } catch (error) {
    if (form.closest("dialog").open) feedback(target, error.message);
  } finally {
    setBusy(form, false);
  }
}

function clearBatchRenamePreview(message = "") {
  if (activeBatchRename) activeBatchRename.preview = undefined;
  batchRenamePreview.replaceChildren();
  batchRenamePreview.hidden = true;
  batchRenameApply.disabled = true;
  batchRenameSummary.textContent = message;
}

function resetBatchRename() {
  activeBatchRename = undefined;
  batchRenameForm.reset();
  batchRenameControls.disabled = false;
  batchRenameRefresh.disabled = true;
  byId("batch-rename-custom").open = false;
  byId("batch-rename-fields").replaceChildren();
  byId("batch-rename-field-add").replaceChildren();
  feedback(batchRenameForm.querySelector("[data-error]"));
  clearBatchRenamePreview();
}

function invalidateBatchRename() {
  const hasFields = !!activeBatchRename.fields.length;
  batchRenameRefresh.disabled = !hasFields;
  feedback(batchRenameForm.querySelector("[data-error]"));
  clearBatchRenamePreview(hasFields ? "规则已修改，请重新预览。" : "请添加至少一个字段。");
}

function renderBatchRenameFields(focusField, preferredAction) {
  const { fields } = activeBatchRename;
  let nextFocus;
  const list = document.createDocumentFragment();
  fields.forEach((field, index) => {
    const label = renameFieldLabels.get(field);
    const item = element("li");
    const row = element("div", "rename-field-row");
    row.append(element("span", "", label));
    const controls = [
      { action: "上移", icon: "↑", offset: -1, disabled: index === 0 },
      { action: "下移", icon: "↓", offset: 1, disabled: index === fields.length - 1 },
      { action: "移除", icon: "×", offset: 0, disabled: false },
    ].map(({ action, icon, offset, disabled }) => {
      const control = element("button", "button compact", icon);
      control.type = "button";
      control.disabled = disabled;
      control.dataset.field = field;
      control.dataset.offset = offset;
      control.setAttribute("aria-label", `${action}${label}`);
      row.append(control);
      return control;
    });
    if (field === focusField) {
      nextFocus = controls.find(control => !control.disabled && Number(control.dataset.offset) === preferredAction) ||
        controls.find(control => !control.disabled);
    }
    item.append(row);
    list.append(item);
  });
  byId("batch-rename-fields").replaceChildren(list);

  const addField = byId("batch-rename-field-add");
  const remaining = [...renameFieldLabels].filter(([field]) => !fields.includes(field));
  addField.disabled = !remaining.length;
  addField.replaceChildren(new Option(remaining.length ? "添加字段" : "已添加全部字段", ""),
    ...remaining.map(([field, label]) => new Option(label, field)));
  nextFocus?.focus();
}

async function runBatchRenameRequest(session, run) {
  if (activeBatchRename !== session || !batchRenameDialog.open || batchRenameControls.disabled) return;
  batchRenameControls.disabled = true;
  batchRenameRefresh.disabled = true;
  try {
    await runDialogAction(batchRenameForm, run);
  } finally {
    if (activeBatchRename === session) {
      batchRenameControls.disabled = false;
      batchRenameRefresh.disabled = !session.fields.length;
      batchRenameApply.disabled = !session.preview;
    }
  }
}

async function previewBatchRename() {
  const session = activeBatchRename;
  if (!session?.fields.length || batchRenameControls.disabled) return;
  const { prefix, separator, numbered } = batchRenameForm.elements;
  const payload = {
    nodeIds: session.nodeIds,
    rule: { fields: [...session.fields], prefix: prefix.value.trim(), separator: separator.value, numbered: numbered.checked },
  };
  clearBatchRenamePreview("正在生成名称预览…");
  await runBatchRenameRequest(session, async () => {
    try {
      const plan = await request("/nodes/batch-rename", "POST", payload);
      if (activeBatchRename !== session || !batchRenameDialog.open) return;
      const info = [`已选 ${payload.nodeIds.length} 个`, `将改名 ${plan.changes.length} 个`];
      if (plan.skipped) info.push(`跳过 ${plan.skipped} 个无可用字段的节点`);
      batchRenameSummary.textContent = info.join(" · ");
      if (!plan.changes.length) return;
      if (!plan.revision) throw new Error("预览缺少校验信息，请重新生成。");
      const entries = document.createDocumentFragment();
      for (const change of plan.changes) {
        const entry = element("li");
        const arrow = element("span", "muted", "→");
        arrow.setAttribute("aria-hidden", "true");
        entry.append(element("span", "muted", change.from), arrow, element("strong", "", change.to));
        entries.append(entry);
      }
      batchRenamePreview.replaceChildren(entries);
      batchRenamePreview.hidden = false;
      session.preview = { ...payload, revision: plan.revision };
    } catch (error) {
      if (activeBatchRename === session && batchRenameDialog.open) batchRenameSummary.textContent = "请重新生成预览。";
      throw error;
    }
  });
}

function openImport() {
  const form = byId("import-form");
  form.reset();
  feedback(form.querySelector("[data-error]"));
  byId("import-rejected").replaceChildren();
  byId("import-result").hidden = true;
  importDialog.showModal();
  form.elements.text.focus();
}

function openNodeEditor(node) {
  const form = byId("node-form");
  editedNode = node.id;
  form.elements.name.value = node.name;
  form.elements.tags.value = tagsOf(node).join("，");
  feedback(form.querySelector("[data-error]"));
  nodeDialog.showModal();
  form.elements.name.focus();
}

function addPickerOption(container, key, value, text, checked, secondary = "") {
  const label = element("label", "picker-option");
  const input = element("input");
  input.type = "checkbox";
  input.name = key;
  input.value = value;
  input.checked = checked;
  label.append(input, element("span", "picker-label", text));
  if (secondary) label.append(element("small", "muted", secondary));
  container.append(label);
  return label;
}

function subscriptionSelection() {
  const data = new FormData(subscriptionForm);
  const mode = data.get("mode");
  return {
    name: data.get("name").trim(),
    mode,
    nodeIds: mode === "selected" ? data.getAll("nodeIds").map(Number) : [],
    tags: mode === "tags" ? data.getAll("tags") : [],
  };
}

function updateSubscriptionPicker() {
  const pick = subscriptionSelection();
  byId("subscription-nodes").hidden = pick.mode !== "selected";
  byId("subscription-tags").hidden = pick.mode !== "tags";
  byId("subscription-preview").textContent = nodeSummary(matchingNodes(pick.mode, pick.nodeIds, pick.tags));
}

function filterPicker() {
  const words = queryWords(byId("picker-search"));
  const picker = byId("node-picker");
  let shown = 0;
  for (const label of picker.querySelectorAll(".picker-option")) {
    label.hidden = !words.every(word => label.dataset.terms.includes(word));
    if (!label.hidden) shown++;
  }
  picker.scrollTop = 0;
  byId("picker-matches").textContent = words.length ? `找到 ${shown} 个节点，筛选不改变已选范围。` : "";
  byId("picker-select").disabled = byId("picker-clear").disabled = !shown;
}

function setPickerSelection(checked) {
  for (const option of byId("node-picker").querySelectorAll(".picker-option:not([hidden]) input")) {
    option.checked = checked;
  }
  updateSubscriptionPicker();
}

function openSubscription(subscription, selection = []) {
  editedSubscription = subscription?.id;
  subscriptionForm.elements.name.value = subscription?.name || "";
  subscriptionForm.elements.mode.value = subscription?.mode || (selection.length ? "selected" : "all");
  byId("subscription-edit-title").textContent = editedSubscription ? "编辑订阅" : "新建订阅";
  const ids = new Set(subscription?.nodeIds || selection);
  const tags = new Set(subscription?.tags || []);
  const nodePicker = byId("node-picker");
  nodePicker.replaceChildren();
  for (const node of state.nodes) {
    const label = addPickerOption(nodePicker, "nodeIds", node.id, node.name, ids.has(node.id), displayServer(node));
    label.dataset.terms = nodeTerms(node);
  }
  if (!state.nodes.length) nodePicker.append(element("p", "muted", "导入节点后即可选择。"));
  byId("picker-search").value = "";
  filterPicker();
  const tagPicker = byId("tag-picker");
  tagPicker.replaceChildren();
  const availableTags = new Set([...allTags(), ...tags]);
  for (const tag of availableTags) addPickerOption(tagPicker, "tags", tag, tag, tags.has(tag));
  if (!availableTags.size) tagPicker.append(element("p", "muted", "添加标签后即可选择。"));
  feedback(subscriptionForm.querySelector("[data-error]"));
  updateSubscriptionPicker();
  subscriptionDialog.showModal();
  subscriptionForm.elements.name.focus();
}

function openConfirmation(title, message, label, action) {
  byId("confirm-title").textContent = title;
  byId("confirm-message").textContent = message;
  const submit = byId("confirm-submit");
  submit.textContent = label;
  feedback(confirmation.querySelector("[data-error]"));
  pendingConfirmation = action;
  confirmation.showModal();
}

for (const dialog of document.querySelectorAll("dialog")) {
  for (const close of dialog.querySelectorAll("[data-close]")) close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("cancel", event => {
    if (dialog.querySelector('[aria-busy="true"]')) event.preventDefault();
  });
}
byId("copy-dialog").addEventListener("close", () => { byId("manual-copy").value = ""; });
backupDialog.addEventListener("close", () => {
  backupForm.reset();
  byId("backup-profile").hidden = true;
  byId("backup-secret").value = "";
  byId("backup-qr").removeAttribute("src");
  byId("backup-qr").hidden = true;
});

byId("add-authenticator").addEventListener("click", () => {
  if (backupForm.getAttribute("aria-busy") === "true") return;
  backupForm.hidden = false;
  feedback(backupForm.querySelector("[data-error]"));
  backupDialog.showModal();
  backupForm.elements.code.focus();
});

backupForm.addEventListener("submit", event => {
  event.preventDefault();
  runDialogAction(backupForm, async () => {
    const profile = await request("/authenticator/export", "POST", { code: backupForm.elements.code.value });
    if (!backupDialog.open) return;
    showAuthenticatorProfile(profile, byId("backup-qr"), byId("backup-secret"));
    backupForm.reset();
    backupForm.hidden = true;
    byId("backup-profile").hidden = false;
    byId("copy-backup-key").focus();
  });
});

byId("copy-backup-key").addEventListener("click", async () => {
  const field = byId("backup-secret");
  if (!field.value) return;
  try {
    await navigator.clipboard.writeText(field.value);
    notify("验证器密钥已复制");
  } catch {
    field.focus();
    field.select();
    notify("请手动复制已选中的密钥。");
  }
});

async function submitAuthentication(event, run) {
  event.preventDefault();
  const form = event.currentTarget;
  if (form.getAttribute("aria-busy") === "true") return;
  setBusy(form, true);
  feedback(byId("login-error"));
  try {
    await run(form);
  } catch (error) {
    feedback(byId("login-error"), error.message);
    form.querySelector("input:not([readonly])")?.focus();
  } finally {
    setBusy(form, false);
  }
}

byId("login-form").addEventListener("submit", event => {
  submitAuthentication(event, async form => {
    await request("/login", "POST", { code: form.elements.code.value });
    await showWorkspace();
  });
});

byId("enrollment-key-form").addEventListener("submit", event => {
  submitAuthentication(event, async form => {
    const key = form.elements.key.value.trim();
    const profile = await request("/enroll/prepare", "POST", { key });
    showAuthenticatorProfile(profile, byId("enrollment-qr"), byId("enrollment-secret"));
    enrollmentKey = key;
    form.reset();
    form.hidden = true;
    byId("enrollment-code-form").hidden = false;
    byId("enrollment-code").focus();
  });
});

byId("enrollment-code-form").addEventListener("submit", event => {
  submitAuthentication(event, async form => {
    await request("/enroll", "POST", { key: enrollmentKey, code: form.elements.code.value });
    await showWorkspace();
  });
});

byId("enrollment-back").addEventListener("click", showEnrollmentKey);
byId("check-login-state").addEventListener("click", async event => {
  const control = event.currentTarget;
  control.disabled = true;
  try {
    await readSession();
  } catch (error) {
    feedback(byId("login-error"), error.message);
  } finally {
    control.disabled = false;
    if (!byId("login-locked").hidden) control.focus();
  }
});

byId("logout-button").addEventListener("click", async event => {
  const control = event.currentTarget;
  control.disabled = true;
  try {
    await request("/logout", "POST", {});
    showLogin();
  } catch (error) {
    if (!workspace.hidden) notify(error.message);
  } finally {
    control.disabled = false;
  }
});

byId("reload-node-settings").addEventListener("click", loadNodeSettings);
byId("monitor-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const fields = byId("monitor-controls");
  if (!nodeSettings || fields.disabled) return;
  const intervalMinutes = form.elements.intervalMinutes.valueAsNumber;
  const deleteAfterMinutes = form.elements.deleteAfterMinutes.valueAsNumber;
  const error = byId("node-settings-error");
  feedback(error);
  const generation = ++settingsGeneration;
  const refresh = byId("reload-node-settings");
  refresh.disabled = fields.disabled = true;
  try {
    const settings = await request("/node-settings", "PUT", { intervalMinutes, deleteAfterMinutes });
    if (generation === settingsGeneration) {
      nodeSettings = settings;
      notify("监测设置已保存");
    }
  } catch (err) {
    if (generation === settingsGeneration) feedback(error, err.message);
  } finally {
    if (generation === settingsGeneration) {
      refresh.disabled = false;
      renderNodeSettings();
    }
  }
});

byId("generate-registration-token").addEventListener("click", async () => {
  if (!nodeSettings || registrationBusy) return;
  const error = byId("node-settings-error");
  feedback(error);
  if (nodeSettings.registrationEnabled) {
    openConfirmation("轮换登记令牌", "轮换后，旧令牌将立即失效。已经登记的节点会保留。", "轮换令牌", () => changeRegistration("POST"));
    return;
  }
  try {
    notify(await changeRegistration("POST"));
  } catch (err) {
    feedback(error, err.message);
  }
});
byId("revoke-registration-token").addEventListener("click", () => {
  openConfirmation("撤销登记令牌", "撤销后，登记请求将停用。已经登记的节点会保留。", "撤销令牌", () => changeRegistration("DELETE"));
});
byId("copy-registration-token").addEventListener("click", () => copy(byId("registration-token").value, "登记令牌已复制"));
byId("copy-registration-url").addEventListener("click", () => copy(byId("registration-url").value, "登记地址已复制"));
randomDeploymentSNI.addEventListener("click", () => {
  const { sni } = deploymentForm.elements;
  const current = sni.value.trim().toLowerCase();
  const choices = realitySNICandidates.filter(domain => domain !== current);
  const domain = choices[Math.floor(Math.random() * choices.length)];
  sni.value = sni.dataset.suggestion = domain;
  sni.dispatchEvent(new Event("input", { bubbles: true }));
});
deploymentForm.addEventListener("input", () => {
  clearDeploymentResult();
  renderDeploymentFields();
});
deploymentForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (deploymentBusy || !nodeSettings) return;
  clearDeploymentResult();
  const generation = deploymentGeneration;
  const data = new FormData(deploymentForm);
  try {
    const command = deploymentCommand(data);
    deploymentBusy = true;
    renderDeploymentFields();
    const { token, expiresAt } = await request("/node-settings/deployment-token", "POST", {});
    if (generation !== deploymentGeneration) return;
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error("生成的登记令牌无效。");
    const expires = new Date(expiresAt);
    if (Number.isNaN(expires.getTime())) throw new Error("无法读取登记令牌的有效期。");
    byId("deployment-command").value = `RXCONTROL_TOKEN=${bashArgument(token)} ${command}`;
    byId("deployment-expiry").textContent = `登记令牌有效至 ${expires.toLocaleString("zh-CN")}`;
    byId("deployment-result").hidden = false;
  } catch (error) {
    if (generation === deploymentGeneration) feedback(byId("deployment-error"), error.message);
  } finally {
    deploymentBusy = false;
    renderDeploymentFields();
  }
});
byId("copy-deployment-command").addEventListener("click", () => copy(byId("deployment-command").value, "部署命令已复制"));
byId("download-deployment-script").addEventListener("click", () => {
  const command = byId("deployment-command").value;
  if (!command) return;
  const file = new Blob(["#!/usr/bin/env bash\n", command, "\n"], { type: "text/x-shellscript;charset=utf-8" });
  const url = URL.createObjectURL(file);
  const anchor = element("a");
  anchor.href = url;
  anchor.download = `rx-ui-${deploymentForm.elements.protocol.value}.sh`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
byId("refresh-node-health").addEventListener("click", reload);
byId("retry-load").addEventListener("click", reload);
byId("test-tags-button").addEventListener("click", async () => {
  const nodeIds = [...state.selected];
  if (testTagsStarting || testTagsJob?.running || (!nodeIds.length && !pendingTestCount())) return;
  testTagsStarting = true;
  stopTestTagsWatch();
  feedback(byId("test-tags-error"));
  renderTestTags();
  try {
    const status = await request("/nodes/test-tags", "POST", { nodeIds });
    if (testTagsViewActive()) {
      stopTestTagsWatch();
      displayTestTagsJob(status, testTagsVisit, true);
    }
  } catch (error) {
    if (testTagsViewActive()) feedback(byId("test-tags-error"), error.message);
  } finally {
    testTagsStarting = false;
    renderTestTags();
  }
});
document.addEventListener("visibilitychange", joinTestTagsWatch);

window.addEventListener("hashchange", () => {
  renderPage();
  if (!workspace.hidden && currentPage() === "nodes") reload();
});
function showFirstPage() {
  state.page = 1;
  renderNodeTable();
}

function changePage(step) {
  state.page += step;
  renderNodeTable();
  byId("node-table-wrap").focus({ preventScroll: true });
  byId("node-table-wrap").scrollIntoView({ block: "start" });
}

function clearNodeFilters() {
  resetFilters();
  renderNodeTable();
  byId("node-search").focus();
}

for (const toggle of document.querySelectorAll(".mobile-toggle")) {
  toggle.addEventListener("click", () => {
    toggle.setAttribute("aria-expanded", String(toggle.getAttribute("aria-expanded") !== "true"));
  });
}
for (const metric of document.querySelectorAll("[data-health]")) {
  metric.addEventListener("click", () => {
    state.health = metric.dataset.health;
    showFirstPage();
  });
}
for (const id of [...nodeFilters, "node-page-size"]) {
  byId(id).addEventListener(id === "node-search" ? "input" : "change", showFirstPage);
}
byId("reset-filters").addEventListener("click", clearNodeFilters);
byId("prev-page").addEventListener("click", () => changePage(-1));
byId("next-page").addEventListener("click", () => changePage(1));
byId("select-filtered").addEventListener("click", () => {
  for (const node of state.filtered) state.selected.add(node.id);
  renderSelection();
});
byId("select-all").addEventListener("change", event => {
  for (const node of state.pageNodes) {
    if (event.currentTarget.checked) state.selected.add(node.id);
    else state.selected.delete(node.id);
  }
  renderSelection();
});
byId("clear-selection").addEventListener("click", () => {
  state.selected.clear();
  renderSelection();
});
byId("create-selected").addEventListener("click", () => openSubscription(undefined, [...state.selected]));
const wgDialog = byId("wg-dialog");
const wgLine = byId("wg-line");
const wgQR = byId("wg-qr");
const wgDownload = byId("wg-download");
let wgSubscription;
let wgRequest = 0;
let wgProfile;
let wgExpiry;

function clearWGProfile() {
  wgRequest++;
  clearTimeout(wgExpiry);
  wgProfile = undefined;
  wgQR.hidden = true;
  wgQR.removeAttribute("src");
  wgDownload.disabled = true;
  byId("wg-status").textContent = "";
  feedback(byId("wg-error"));
}

async function showWGProfile() {
  clearWGProfile();
  const seq = wgRequest;
  const line = Number(wgLine.value);
  byId("wg-status").textContent = "正在生成二维码…";
  try {
    const profile = await request(`/relays/${wgSubscription.id}/wireguard`, "POST", { line });
    if (!wgDialog.open || seq !== wgRequest) return;
    const expiry = new Date(profile.expires * 1000);
    byId("wg-status").textContent = `${expiry.toLocaleString("zh-CN", { hour12: false })} 到期`;
    wgQR.src = profile.qr;
    wgQR.hidden = false;
    wgProfile = profile.config;
    wgDownload.disabled = false;
    wgExpiry = setTimeout(() => {
      clearWGProfile();
      feedback(byId("wg-error"), "该订阅已过期，请重新创建。");
    }, Math.max(0, expiry.getTime() - Date.now()));
  } catch (error) {
    if (seq !== wgRequest) return;
    byId("wg-status").textContent = "";
    feedback(byId("wg-error"), error.message);
  }
}

function openWireGuard(subscription) {
  wgSubscription = subscription;
  wgLine.replaceChildren(...Array.from({ length: subscription.relayCount }, (_, i) =>
    new Option(`${subscription.name}-${String(i + 1).padStart(2, "0")}`, String(i + 1))));
  wgDialog.showModal();
  showWGProfile();
}

wgLine.addEventListener("change", showWGProfile);
wgDialog.addEventListener("close", () => {
  clearWGProfile();
  wgSubscription = undefined;
  wgLine.replaceChildren();
});
wgDownload.addEventListener("click", () => {
  if (!wgProfile) return;
  const link = document.createElement("a");
  const url = URL.createObjectURL(new Blob([wgProfile], { type: "application/octet-stream" }));
  link.href = url;
  link.download = `RXC-${wgSubscription.id}-${wgLine.value}.conf`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
});

const relayDialog = byId("relay-dialog");
const relayForm = byId("relay-form");
const relaySubmit = byId("relay-submit");
let relayID = 0;

function setRelayBatch(id) {
  relayID = id;
  relayForm.elements.name.disabled = !!id;
  relayForm.elements.minutes.disabled = !!id;
  byId("relay-title").textContent = id ? "追加中转线路" : "临时中转";
  relaySubmit.textContent = id ? "检测并追加" : "检测并生成订阅";
  byId("relay-close").textContent = id ? "查看订阅" : "关闭";
}

async function openRelay(subscription) {
  relayForm.reset();
  byId("relay-result").hidden = true;
  feedback(relayForm.querySelector("[data-error]"));
  setRelayBatch(subscription?.id || 0);
  if (subscription) {
    relayForm.elements.name.value = subscription.name;
    relayForm.elements.minutes.value = Math.max(0, Math.ceil((subscription.relayExpires * 1000 - Date.now()) / 60000));
  }
  relaySubmit.disabled = true;
  const status = byId("relay-status");
  status.textContent = "正在读取中转设置…";
  relayDialog.showModal();
  try {
    const { address, wireguard } = await request("/relays");
    if (!address) {
      status.textContent = "尚未启用。在服务器设置 RXCONTROL_RELAY_ADDR 为公网主机:UDP端口，重启 RXControl 后即可使用。";
      return;
    }
    status.textContent = `Hysteria2 · ${address} · 仅转发 TCP。${wireguard ? "生成后可在订阅卡片查看 WireGuard 二维码。" : ""}追加线路不会延长有效期。`;
    relaySubmit.disabled = false;
    relayForm.elements.text.focus();
  } catch (error) {
    status.textContent = error.message;
  }
}

byId("create-relay").addEventListener("click", () => openRelay());
relayDialog.addEventListener("close", () => {
  relayForm.reset();
  byId("relay-lines").replaceChildren();
  byId("relay-status").textContent = "";
  relayID = 0;
});

relayForm.addEventListener("submit", event => {
  event.preventDefault();
  if (relaySubmit.disabled) return;
  runDialogAction(relayForm, async () => {
    const { text, name, mode, minutes } = relayForm.elements;
    const lines = text.value.split("\n");
    byId("relay-result").hidden = true;
    relaySubmit.textContent = "正在检测…";
    text.readOnly = name.readOnly = minutes.readOnly = mode.disabled = true;
    try {
      const result = await request("/relays", "POST", {
        text: text.value, mode: mode.value, name: name.value, minutes: Number(minutes.value), id: relayID,
      });
      if (!relayDialog.open) return;
      const failed = result.results.filter(item => item.reason);
      text.value = failed.map(item => lines[item.line - 1]).join("\n");
      setRelayBatch(result.id);
      if (result.added) {
        resetSubscriptionFilters();
        await reload();
      }
      if (!failed.length && result.id) {
        relayDialog.close();
        const types = ["socks5", "http"].map(kind => {
          const count = result.results.filter(item => item.kind === kind && !item.duplicate).length;
          return count ? `${kind.toUpperCase()} × ${count}` : "";
        }).filter(Boolean).join("，");
        notify(result.added ? `已添加 ${types}，订阅链接可直接复制` : "这些线路已在订阅中");
        return;
      }
      byId("relay-summary").textContent = `已添加 ${result.added} 条 · 请修正输入框中剩余的 ${failed.length} 条后重试`;
      byId("relay-lines").replaceChildren(...result.results.map(item =>
        element("li", "", `第 ${item.line} 行 · ${item.duplicate ? "已跳过重复行" : item.reason || item.kind.toUpperCase()}`)));
      byId("relay-result").hidden = false;
    } finally {
      text.readOnly = name.readOnly = minutes.readOnly = mode.disabled = false;
      setRelayBatch(relayID);
    }
  });
});

byId("create-subscription").addEventListener("click", () => openSubscription());
byId("subscription-search").addEventListener("input", renderSubscriptionList);
byId("subscription-mode").addEventListener("change", renderSubscriptionList);
byId("subscription-empty-action").addEventListener("click", () => {
  if (!state.subscriptions.length) return openSubscription();
  resetSubscriptionFilters();
  renderSubscriptionList();
  byId("subscription-search").focus();
});
byId("import-button").addEventListener("click", openImport);
byId("batch-rename-button").addEventListener("click", () => {
  const nodeIds = [...state.selected];
  if (!nodeIds.length) return;
  resetBatchRename();
  activeBatchRename = { nodeIds, fields: [...renamePresets["region-protocol"]] };
  renderBatchRenameFields();
  batchRenameDialog.showModal();
  previewBatchRename();
});
batchRenameDialog.addEventListener("close", () => {
  if (!batchRenameDialog.open) resetBatchRename();
});
batchRenameForm.elements.preset.addEventListener("change", ({ target }) => {
  if (!activeBatchRename || batchRenameControls.disabled) return;
  if (target.value === "custom") {
    byId("batch-rename-custom").open = true;
    return;
  }
  activeBatchRename.fields = [...renamePresets[target.value]];
  const { prefix, separator, numbered } = batchRenameForm.elements;
  prefix.value = "";
  separator.value = "-";
  numbered.checked = true;
  renderBatchRenameFields();
  invalidateBatchRename();
});
batchRenameForm.addEventListener("input", ({ target }) => {
  if (!activeBatchRename || batchRenameControls.disabled || !["prefix", "separator", "numbered"].includes(target.name)) return;
  batchRenameForm.elements.preset.value = "custom";
  invalidateBatchRename();
});
byId("batch-rename-field-add").addEventListener("change", ({ target }) => {
  if (!target.value || !activeBatchRename || batchRenameControls.disabled) return;
  const field = target.value;
  activeBatchRename.fields.push(field);
  batchRenameForm.elements.preset.value = "custom";
  const addedAll = activeBatchRename.fields.length === renameFieldLabels.size;
  renderBatchRenameFields(addedAll ? field : undefined, -1);
  invalidateBatchRename();
});
byId("batch-rename-fields").addEventListener("click", ({ target }) => {
  const control = target.closest("button[data-field]");
  if (!control || !activeBatchRename || batchRenameControls.disabled) return;
  const { fields } = activeBatchRename;
  const index = fields.indexOf(control.dataset.field);
  const offset = Number(control.dataset.offset);
  const [field] = fields.splice(index, 1);
  if (offset) fields.splice(index + offset, 0, field);
  const focusField = offset ? field : fields[index] || fields[index - 1];
  batchRenameForm.elements.preset.value = "custom";
  renderBatchRenameFields(focusField, offset);
  if (!focusField) byId("batch-rename-field-add").focus();
  invalidateBatchRename();
});
batchRenameRefresh.addEventListener("click", previewBatchRename);
batchRenameForm.addEventListener("submit", event => {
  event.preventDefault();
  const session = activeBatchRename;
  const payload = session?.preview;
  if (!payload || batchRenameControls.disabled) return;
  clearBatchRenamePreview("正在应用命名…");
  runBatchRenameRequest(session, async () => {
    try {
      const plan = await request("/nodes/batch-rename", "POST", payload);
      if (activeBatchRename !== session || !batchRenameDialog.open) return;
      batchRenameDialog.close();
      notify(`已批量命名 ${plan.changes.length} 个节点`);
      reload();
    } catch (error) {
      if (activeBatchRename === session && batchRenameDialog.open) batchRenameSummary.textContent = "请重新预览后重试。";
      throw error;
    }
  });
});
byId("node-empty-action").addEventListener("click", () => {
  if (!state.nodes.length) return openImport();
  clearNodeFilters();
});

byId("import-form").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.currentTarget;
  const text = form.elements.text.value;
  const tags = readTags(form.elements.tags.value);
  runDialogAction(form, async () => {
    if (!text.trim()) throw new Error("请粘贴至少一条分享链接。");
    const result = await request("/nodes/import", "POST", { text, tags });
    const rejected = result.rejected || [];
    const summary = `导入 ${result.added} 条，重复 ${result.duplicates} 条，失败 ${rejected.length} 条。`;
    if (rejected.length) {
      byId("import-result-summary").textContent = summary;
      byId("import-rejected").replaceChildren(...rejected.map(item => element("li", "", `第 ${item.line} 行 · ${item.reason}`)));
      byId("import-result").hidden = false;
    } else {
      importDialog.close();
      form.reset();
      notify(summary);
    }
    if (result.added) await reload();
  });
});

byId("node-form").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.currentTarget;
  const name = form.elements.name.value.trim();
  const tags = readTags(form.elements.tags.value);
  runDialogAction(form, async () => {
    if (!name) throw new Error("请输入节点名称。");
    await request(`/nodes/${editedNode}`, "PUT", { name, tags });
    nodeDialog.close();
    notify("节点已保存");
    await reload();
  });
});

byId("picker-search").addEventListener("input", filterPicker);
byId("picker-search").addEventListener("keydown", event => {
  if (event.key === "Enter") event.preventDefault();
});
byId("picker-select").addEventListener("click", () => setPickerSelection(true));
byId("picker-clear").addEventListener("click", () => setPickerSelection(false));
subscriptionForm.addEventListener("change", updateSubscriptionPicker);
subscriptionForm.addEventListener("submit", event => {
  event.preventDefault();
  const payload = subscriptionSelection();
  runDialogAction(subscriptionForm, async () => {
    if (!payload.name) throw new Error("请输入订阅名称。");
    if (payload.mode === "selected" && !payload.nodeIds.length) throw new Error("请至少勾选一个节点。");
    if (payload.mode === "tags" && !payload.tags.length) throw new Error("请至少勾选一个标签。");
    if (editedSubscription) await request(`/subscriptions/${editedSubscription}`, "PUT", payload);
    else await request("/subscriptions", "POST", payload);
    subscriptionDialog.close();
    resetSubscriptionFilters();
    location.hash = "subscriptions";
    notify("订阅已保存");
    await reload();
  });
});

byId("confirm-form").addEventListener("submit", event => {
  event.preventDefault();
  runDialogAction(event.currentTarget, async () => {
    const message = await pendingConfirmation();
    confirmation.close();
    notify(message);
    await reload();
  });
});

async function readSession() {
  const session = await request("/session");
  if (session?.authenticated) await showWorkspace();
  else showLogin("", session?.enrollmentRequired, session?.locked);
}

async function start() {
  try {
    fingerprint = await deviceFingerprint();
    await readSession();
  } catch (error) {
    showLogin(error.message);
  }
}

start();
