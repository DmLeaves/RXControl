"use strict";

const byId = id => document.getElementById(id);
const schemes = { vless: "VLESS", vmess: "VMess", trojan: "Trojan", ss: "Shadowsocks", hysteria2: "Hysteria2", tuic: "TUIC", anytls: "AnyTLS" };
const slug = decodeURIComponent(location.pathname.replace(/^\/p\/([^/]+).*$/, "$1"));
const apiBase = `/p/${encodeURIComponent(slug)}/api`;

const state = { name: "", tags: [], nodes: [], filtered: [], selected: new Set() };
let toastTimer;

function element(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function button(text, style, onClick) {
  const control = element("button", `button ${style}`.trim(), text);
  control.type = "button";
  control.addEventListener("click", onClick);
  return control;
}

function pill(text, style = "") {
  return element("span", `pill ${style}`.trim(), text);
}

function feedback(target, message = "") {
  target.textContent = message;
  target.hidden = !message;
}

function notify(message) {
  const toast = byId("portal-toast");
  toast.textContent = message;
  toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toast.hidden = true; }, 3200);
}

async function copyText(value, message) {
  if (!value) return;
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(value);
      notify(message);
      return;
    }
  } catch {}
  const area = element("textarea", "clipboard-buffer");
  area.value = value;
  area.readOnly = true;
  document.body.append(area);
  area.select();
  try {
    document.execCommand("copy");
    notify(message);
  } finally {
    area.remove();
  }
}

function triggerDownload(href, filename) {
  const link = document.createElement("a");
  link.href = href;
  link.download = filename;
  link.click();
}

function displayServer(node) {
  const server = node.server.includes(":") && !node.server.startsWith("[") ? `[${node.server}]` : node.server;
  return `${server}:${node.port}`;
}

async function api(path, method = "GET", body) {
  const options = { method, credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const resp = await fetch(apiBase + path, options);
  const text = await resp.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = null; }
  }
  if (resp.status === 401 && path !== "/login" && path !== "/session") {
    showLogin("会话已失效，请重新输入密码");
    throw new Error("请重新登录");
  }
  if (!resp.ok) throw new Error(data?.error || `请求失败 (${resp.status})`);
  return data;
}

function showLogin(message = "", lockedUntil = 0) {
  byId("portal-boot").hidden = true;
  byId("portal-workspace").hidden = true;
  byId("portal-login-view").hidden = false;
  byId("portal-login-brand").textContent = state.name || "节点管理";
  document.title = state.name ? `${state.name} · 节点管理` : "节点管理";
  const input = byId("portal-password");
  const submit = byId("portal-login-form").querySelector("button[type=submit]");
  if (lockedUntil && lockedUntil * 1000 > Date.now()) {
    const untilText = new Date(lockedUntil * 1000).toLocaleString("zh-CN", { hour12: false });
    input.disabled = submit.disabled = true;
    feedback(byId("portal-login-error"), message || `连续输错次数过多，页面已锁定至 ${untilText}，请联系管理员解锁。`);
    return;
  }
  input.disabled = submit.disabled = false;
  feedback(byId("portal-login-error"), message);
  input.focus();
}

async function showWorkspace() {
  byId("portal-boot").hidden = true;
  byId("portal-login-view").hidden = true;
  byId("portal-workspace").hidden = false;
  byId("portal-title").textContent = state.name || "节点管理";
  document.title = state.name ? `${state.name} · 节点管理` : "节点管理";
  const scopeTags = byId("portal-scope-tags");
  scopeTags.replaceChildren(...(state.tags || []).map(tag => pill(tag, "protocol")));
  await loadNodes();
}

function allPortalSubTags() {
  return [...new Set(state.nodes.flatMap(n => n.subTags || []))].sort((a, b) => a.localeCompare(b, "zh-CN"));
}

function readSubTagInput(value) {
  return [...new Set(value.split(/[,，\n]/u).map(t => t.trim()).filter(Boolean))];
}

function refreshPortalFilters() {
  const tags = [...new Set(state.nodes.flatMap(n => n.tags || []))]
    .sort((a, b) => a.localeCompare(b, "zh-CN"));
  const tagFilter = byId("portal-tag-filter");
  const prev = tagFilter.value;
  tagFilter.replaceChildren(new Option(`全部一级标签 (${tags.length})`, ""), ...tags.map(t => new Option(t, t)));
  tagFilter.value = tags.includes(prev) ? prev : "";
  tagFilter.hidden = tags.length <= 1;

  const subTags = allPortalSubTags();
  const subFilter = byId("portal-subtag-filter");
  const prevSub = subFilter.value;
  const opts = [new Option(`全部二级标签 (${subTags.length})`, ""), new Option("未打二级标签", "__none__"), ...subTags.map(t => new Option(t, t))];
  subFilter.replaceChildren(...opts);
  if (prevSub === "__none__" || subTags.includes(prevSub)) subFilter.value = prevSub;
  else subFilter.value = "";
}

async function loadNodes() {
  feedback(byId("portal-error"));
  try {
    state.nodes = await api("/nodes");
    const validIds = new Set(state.nodes.map(n => n.id));
    for (const id of [...state.selected]) {
      if (!validIds.has(id)) state.selected.delete(id);
    }
    refreshPortalFilters();
    renderTable();
  } catch (error) {
    feedback(byId("portal-error"), error.message);
  }
}

function updateSelectionUI() {
  const selectedRelay = state.nodes.filter(n => state.selected.has(n.id) && n.isRelay);
  byId("portal-selected-count").textContent = state.selected.size ? `已选 ${state.selected.size} 项` : "";
  byId("portal-clear-selection").hidden = !state.selected.size;
  byId("portal-batch-subtags").disabled = !state.selected.size;
  byId("portal-batch-rotate").disabled = !selectedRelay.length;
  const selectAll = byId("portal-select-all");
  const visible = state.filtered;
  const visibleSelected = visible.filter(n => state.selected.has(n.id)).length;
  selectAll.disabled = !visible.length;
  selectAll.checked = !!visible.length && visibleSelected === visible.length;
  selectAll.indeterminate = visibleSelected > 0 && visibleSelected < visible.length;
  for (const cb of byId("portal-rows").querySelectorAll("input[data-node-id]")) {
    cb.checked = state.selected.has(Number(cb.dataset.nodeId));
    cb.closest("tr").classList.toggle("selected", cb.checked);
  }
}

function renderTable() {
  const words = byId("portal-search").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const tag = byId("portal-tag-filter").value;
  const subTag = byId("portal-subtag-filter").value;
  state.filtered = state.nodes.filter(node => {
    if (tag && !(node.tags || []).includes(tag)) return false;
    const nodeSub = node.subTags || [];
    if (subTag === "__none__" && nodeSub.length > 0) return false;
    if (subTag && subTag !== "__none__" && !nodeSub.includes(subTag)) return false;
    if (!words.length) return true;
    const hay = [node.name, ...(node.tags || []), ...nodeSub,
      node.chain ? (node.chain.role === "relay" ? "链式代理 中间节点 链式入口" : "链式代理 落地节点 链式落地") : "",
      node.chain?.peerName || ""].join(" ").toLowerCase();
    return words.every(w => hay.includes(w));
  });
  byId("portal-count").textContent = `共 ${state.filtered.length} 个节点`;
  const frag = document.createDocumentFragment();
  for (let idx = 0; idx < state.filtered.length; idx++) {
    const node = state.filtered[idx];
    const row = element("tr");
    if (node.chain) {
      row.classList.add("chain-row", node.chain.role === "relay" ? "chain-row-relay" : "chain-row-exit");
      const prev = state.filtered[idx - 1];
      const next = state.filtered[idx + 1];
      if (node.chain.role === "relay" && next?.chain?.chainId === node.chain.chainId && next.chain.role === "exit") {
        row.classList.add("chain-pair-top");
      } else if (node.chain.role === "exit" && prev?.chain?.chainId === node.chain.chainId && prev.chain.role === "relay") {
        row.classList.add("chain-pair-bottom");
      }
    }
    const checkCell = element("td", "check-cell");
    const cb = element("input");
    cb.type = "checkbox";
    cb.dataset.nodeId = node.id;
    cb.checked = state.selected.has(node.id);
    cb.addEventListener("change", () => {
      if (cb.checked) state.selected.add(node.id);
      else state.selected.delete(node.id);
      updateSelectionUI();
    });
    checkCell.append(cb);

    const identity = element("td", "node-identity");
    const heading = element("div", "node-heading");
    heading.append(element("strong", "node-name", node.name));
    if (node.chain) {
      heading.append(pill(
        node.chain.role === "relay" ? "⛓ 链式 · 中间节点" : "⛓ 链式 · 落地节点",
        node.chain.role === "relay" ? "chain-relay-pill" : "chain-exit-pill",
      ));
    }
    identity.append(heading);
    if (node.chain) {
      if (!node.chain.paired) {
        identity.append(element("div", "chain-topology unpaired", `⏳ 链式代理待配对 · 等待${node.chain.role === "relay" ? "落地节点" : "中间节点"}接入`));
      } else {
        const topo = element("div", "chain-topology");
        if (node.chain.role === "relay") {
          topo.append(
            element("span", "", "客户端"),
            element("span", "chain-route-arrow", "➔"),
            element("span", "", "当前入口"),
            element("span", "chain-route-arrow", "➔"),
            element("span", "chain-route-peer", `落地：${node.chain.peerName}`),
          );
        } else {
          topo.append(
            element("span", "chain-route-peer", `入口：${node.chain.peerName}`),
            element("span", "chain-route-arrow", "➔"),
            element("span", "", "当前落地出口"),
          );
        }
        identity.append(topo);
      }
    }
    if (node.exitIp) {
      identity.append(element("span", "exit-ip-meta", `出口 IP: ${node.exitIp}`));
    }
    if (node.duplicateIpWith?.length) {
      row.classList.add("dup-ip-row");
      identity.append(element("span", "dup-ip-badge", `⚠ 撞 IP：当前 IP 与 ${node.duplicateIpWith.join("、")} 一致`));
    }

    const tagsCell = element("td", "node-tags");
    const list = element("div", "tag-list");
    for (const t of node.tags || []) list.append(pill(t));
    for (const st of node.subTags || []) list.append(pill(st, "sub-tag"));
    const addSubBtn = button((node.subTags || []).length ? "备注" : "+ 二级标签", "compact sub-tag-trigger", () => openSingleSubTagEditor(node));
    list.append(addSubBtn);
    tagsCell.append(list);

    const healthCell = element("td", "node-health");
    const statusMap = { online: ["在线", "supported"], offline: ["离线", "offline"], unsupported: ["无法检测"] };
    healthCell.append(pill(...(statusMap[node.health?.status] || ["待检查"])));
    if (Number.isFinite(node.health?.latencyMs) && node.health.latencyMs >= 0) {
      healthCell.append(element("span", "health-latency", `${node.health.latencyMs} ms`));
    }

    const actionsCell = element("td", "node-actions");
    const actionsList = element("div", "row-actions");
    actionsList.append(
      button("复制", "compact", () => copyText(node.uri, "节点链接已复制")),
      button("二维码", "compact", () => openQR(node)),
    );
    if (node.isRelay) {
      const rotateBtn = button("轮转", "compact outlined", async () => {
        rotateBtn.disabled = true;
        rotateBtn.textContent = "轮转中…";
        try {
          await api(`/nodes/${node.id}/rotate`, "POST", {});
          notify(`${node.name} IP 轮转成功`);
          await loadNodes();
        } catch (err) {
          notify(`${node.name} 轮转失败：${err.message}`);
        } finally {
          rotateBtn.disabled = false;
          rotateBtn.textContent = "轮转";
        }
      });
      actionsList.append(rotateBtn);
    }
    actionsCell.append(actionsList);
    row.append(checkCell, identity, tagsCell, healthCell, actionsCell);
    frag.append(row);
  }
  byId("portal-rows").replaceChildren(frag);
  const dupCount = state.nodes.filter(n => n.duplicateIpWith?.length).length;
  const dupAlert = byId("portal-dup-ip-alert");
  if (dupCount) {
    dupAlert.textContent = `⚠ 检测到 ${dupCount} 个节点存在撞 IP，请检查下方高亮行或点击「轮转」更换 IP。`;
    dupAlert.hidden = false;
  } else {
    dupAlert.hidden = true;
  }
  const checkBtn = byId("portal-check-ips");
  if (checkBtn && !checkBtn.dataset.busy) {
    checkBtn.disabled = !state.nodes.some(n => n.isRelay);
  }
  byId("portal-table-wrap").hidden = !state.filtered.length;
  byId("portal-empty").hidden = !!state.filtered.length;
  updateSelectionUI();
}

// QR modal with top-left type selector (WireGuard default)
const qrDialog = byId("portal-qr-dialog");
const qrType = byId("portal-qr-type");
const qrImg = byId("portal-qr-img");
const qrLoading = byId("portal-qr-loading");
const qrCaption = byId("portal-qr-caption");
const qrMeta = byId("portal-qr-meta");
const qrPrev = byId("portal-qr-prev");
const qrNext = byId("portal-qr-next");
const qrSave = byId("portal-qr-save");
const qrDownload = byId("portal-qr-download");
const qrCopy = byId("portal-qr-copy");
let qrList = [];
let qrIndex = 0;
let qrSeq = 0;
let qrPreferredType = "wireguard";
let qrCache = new Map();
let qrCurrent;

function formatExpiry(expires) {
  if (!expires) return "";
  if (expires < 0) return "无限期";
  return `${new Date(expires * 1000).toLocaleString("zh-CN", { hour12: false })} 到期`;
}

function applyQR(node, data) {
  qrCurrent = data;
  const avail = new Set(data.availableTypes || ["link"]);
  const wgOpt = qrType.querySelector('option[value="wireguard"]');
  if (wgOpt) wgOpt.disabled = !avail.has("wireguard");
  qrType.value = data.type;
  const isWG = data.type === "wireguard";
  const expText = isWG ? formatExpiry(data.expires) : "";
  qrMeta.textContent = expText;
  qrMeta.hidden = !expText;
  qrLoading.hidden = true;
  qrImg.src = data.qr;
  qrImg.hidden = false;
  qrDownload.hidden = !isWG;
  qrCopy.textContent = isWG ? "复制配置" : "复制链接";
  qrSave.disabled = qrCopy.disabled = qrDownload.disabled = false;
}

async function showQRAt(index, explicitType = "") {
  if (!qrList.length) return;
  qrIndex = Math.min(qrList.length - 1, Math.max(0, index));
  const node = qrList[qrIndex];
  const seq = ++qrSeq;
  qrPrev.disabled = qrIndex <= 0;
  qrNext.disabled = qrIndex >= qrList.length - 1;
  qrMeta.textContent = "";
  qrMeta.hidden = true;
  qrCaption.textContent = `${node.name} · ${qrIndex + 1} / ${qrList.length}`;
  feedback(byId("portal-qr-error"));

  const queryType = explicitType || (qrPreferredType === "link" ? "link" : "");
  const cacheKey = `${node.id}:${queryType || "default"}`;
  const cached = qrCache.get(cacheKey);
  if (cached) {
    applyQR(node, cached);
    return;
  }
  qrCurrent = undefined;
  qrImg.hidden = true;
  qrLoading.hidden = false;
  qrSave.disabled = qrCopy.disabled = qrDownload.disabled = true;
  try {
    const suffix = queryType ? `?type=${encodeURIComponent(queryType)}` : "";
    const data = await api(`/nodes/${node.id}/qrcode${suffix}`);
    qrCache.set(cacheKey, data);
    qrCache.set(`${node.id}:${data.type}`, data);
    if (!qrDialog.open || seq !== qrSeq) return;
    applyQR(node, data);
  } catch (err) {
    if (seq !== qrSeq) return;
    qrLoading.hidden = true;
    feedback(byId("portal-qr-error"), err.message);
  }
}

function openQR(node) {
  qrList = state.filtered.length ? [...state.filtered] : [node];
  const idx = qrList.findIndex(item => item.id === node.id);
  qrIndex = idx === -1 ? 0 : idx;
  if (idx === -1) qrList = [node];
  qrPreferredType = "wireguard";
  qrCache = new Map();
  qrDialog.showModal();
  showQRAt(qrIndex);
}

for (const close of document.querySelectorAll("[data-close]")) {
  close.addEventListener("click", () => close.closest("dialog").close());
}
qrType.addEventListener("change", () => {
  qrPreferredType = qrType.value;
  showQRAt(qrIndex, qrType.value);
});
qrPrev.addEventListener("click", () => showQRAt(qrIndex - 1));
qrNext.addEventListener("click", () => showQRAt(qrIndex + 1));
qrDialog.addEventListener("keydown", event => {
  if (!qrDialog.open) return;
  if (event.key === "ArrowLeft" && qrIndex > 0) { event.preventDefault(); showQRAt(qrIndex - 1); }
  else if (event.key === "ArrowRight" && qrIndex < qrList.length - 1) { event.preventDefault(); showQRAt(qrIndex + 1); }
});
qrDialog.addEventListener("close", () => {
  qrSeq++;
  qrCurrent = undefined;
  qrCache = new Map();
  qrImg.hidden = true;
  qrImg.removeAttribute("src");
  qrDownload.hidden = true;
  qrSave.disabled = qrCopy.disabled = qrDownload.disabled = true;
});
qrSave.addEventListener("click", () => {
  if (!qrCurrent) return;
  const safe = (qrCurrent.name || "node").replace(/[\\/:*?"<>|]/g, "_");
  triggerDownload(qrCurrent.qr, `${safe}${qrCurrent.type === "wireguard" ? "-wg" : ""}.png`);
});
qrDownload.addEventListener("click", () => {
  if (!qrCurrent || qrCurrent.type !== "wireguard") return;
  const safe = (qrCurrent.name || "node").replace(/[\\/:*?"<>|]/g, "_");
  const url = URL.createObjectURL(new Blob([qrCurrent.content], { type: "application/octet-stream" }));
  triggerDownload(url, `${safe}.conf`);
  setTimeout(() => URL.revokeObjectURL(url), 10000);
});
qrCopy.addEventListener("click", () => {
  if (!qrCurrent) return;
  copyText(qrCurrent.content, qrCurrent.type === "wireguard" ? "WireGuard 配置已复制" : "节点链接已复制");
});

byId("portal-login-form").addEventListener("submit", async event => {
  event.preventDefault();
  const input = byId("portal-password");
  const btn = event.currentTarget.querySelector("button[type=submit]");
  btn.disabled = true;
  feedback(byId("portal-login-error"));
  try {
    const info = await api("/login", "POST", { password: input.value });
    input.value = "";
    state.name = info.name;
    state.tags = info.tags || [];
    await showWorkspace();
  } catch (err) {
    feedback(byId("portal-login-error"), err.message);
    if (err.message.includes("已锁定")) {
      input.disabled = btn.disabled = true;
    } else {
      input.select();
    }
  } finally {
    if (!input.disabled) btn.disabled = false;
  }
});

byId("portal-logout").addEventListener("click", async () => {
  await api("/logout", "POST", {}).catch(() => {});
  state.nodes = [];
  state.selected.clear();
  showLogin();
});

byId("portal-refresh").addEventListener("click", loadNodes);
byId("portal-search").addEventListener("input", renderTable);
byId("portal-tag-filter").addEventListener("change", renderTable);
byId("portal-subtag-filter").addEventListener("change", renderTable);

// Secondary tag (remark) editor — single node & batch mode
const subTagDialog = byId("portal-subtag-dialog");
const subTagForm = byId("portal-subtag-form");
const subTagModeField = byId("portal-subtag-mode-field");
const subTagMode = byId("portal-subtag-mode");
const subTagInput = byId("portal-subtag-input");
const subTagHelp = byId("portal-subtag-help");
const subTagChipsWrap = byId("portal-subtag-chips-wrap");
const subTagChips = byId("portal-subtag-chips");
let editingSubTagNode = null;

function populateSubTagChips(existingOnTarget = []) {
  const all = [...new Set([...existingOnTarget, ...allPortalSubTags()])];
  subTagChips.replaceChildren(...all.map(tag => button(tag, "compact", () => {
    const cur = readSubTagInput(subTagInput.value);
    if (!cur.includes(tag)) cur.push(tag);
    subTagInput.value = cur.join("，");
  })));
  subTagChipsWrap.hidden = !all.length;
}

function syncSubTagModeUI() {
  if (editingSubTagNode) {
    byId("portal-subtag-list-wrap").hidden = false;
    byId("portal-subtag-rename-wrap").hidden = true;
    subTagHelp.textContent = "用逗号分隔，留空保存即可清空该节点的二级标签。仅在当前子管理页内有效。";
    return;
  }
  const mode = subTagMode.value;
  const isRename = mode === "rename";
  byId("portal-subtag-list-wrap").hidden = isRename;
  byId("portal-subtag-rename-wrap").hidden = !isRename;
  const helpMap = {
    add: "追加到所选节点的二级标签中（仅本页可见）。",
    remove: "从所选节点中移除填写的二级标签。",
    replace: "覆盖所选节点的全部二级标签（留空则清空）。",
  };
  subTagHelp.textContent = helpMap[mode] || "";
}

function openSingleSubTagEditor(node) {
  editingSubTagNode = node;
  subTagForm.reset();
  feedback(byId("portal-subtag-error"));
  byId("portal-subtag-title").textContent = "编辑二级标签";
  byId("portal-subtag-summary").textContent = `节点：${node.name}`;
  subTagModeField.hidden = true;
  subTagInput.value = (node.subTags || []).join("，");
  populateSubTagChips(node.subTags || []);
  syncSubTagModeUI();
  subTagDialog.showModal();
  subTagInput.focus();
}

byId("portal-batch-subtags").addEventListener("click", () => {
  const ids = [...state.selected];
  if (!ids.length) return;
  editingSubTagNode = null;
  subTagForm.reset();
  feedback(byId("portal-subtag-error"));
  byId("portal-subtag-title").textContent = "批量管理二级标签";
  byId("portal-subtag-summary").textContent = `已选 ${ids.length} 个节点（仅当前子管理页有效）`;
  subTagModeField.hidden = false;
  const selectedNodes = state.nodes.filter(n => state.selected.has(n.id));
  const existing = [...new Set(selectedNodes.flatMap(n => n.subTags || []))].sort((a, b) => a.localeCompare(b, "zh-CN"));
  byId("portal-subtag-from").replaceChildren(
    ...(existing.length ? existing.map(t => new Option(t, t)) : [new Option("所选节点暂无二级标签", "")]),
  );
  populateSubTagChips(existing);
  syncSubTagModeUI();
  subTagDialog.showModal();
  subTagInput.focus();
});

subTagMode.addEventListener("change", syncSubTagModeUI);
subTagForm.addEventListener("submit", async event => {
  event.preventDefault();
  const submitBtn = byId("portal-subtag-submit");
  submitBtn.disabled = true;
  feedback(byId("portal-subtag-error"));
  try {
    if (editingSubTagNode) {
      const tags = readSubTagInput(subTagInput.value);
      const res = await api(`/nodes/${editingSubTagNode.id}/sub-tags`, "PUT", { tags });
      editingSubTagNode.subTags = res.subTags || [];
      subTagDialog.close();
      refreshPortalFilters();
      renderTable();
      notify("二级标签已保存");
    } else {
      const nodeIds = [...state.selected];
      const mode = subTagMode.value;
      const tags = readSubTagInput(subTagInput.value);
      const from = byId("portal-subtag-from").value.trim();
      const to = byId("portal-subtag-to").value.trim();
      if ((mode === "add" || mode === "remove") && !tags.length) throw new Error("请填写至少一个二级标签");
      if (mode === "rename" && (!from || !to)) throw new Error("请选择原二级标签并填写新名称");
      const res = await api("/nodes/batch-sub-tags", "POST", { nodeIds, mode, tags, from, to });
      subTagDialog.close();
      await loadNodes();
      notify(`已更新 ${res.updated} 个节点的二级标签`);
    }
  } catch (err) {
    feedback(byId("portal-subtag-error"), err.message);
  } finally {
    submitBtn.disabled = false;
  }
});
byId("portal-select-all").addEventListener("change", event => {
  for (const n of state.filtered) {
    if (event.currentTarget.checked) state.selected.add(n.id);
    else state.selected.delete(n.id);
  }
  updateSelectionUI();
});
byId("portal-clear-selection").addEventListener("click", () => {
  state.selected.clear();
  updateSelectionUI();
});

byId("portal-batch-rotate").addEventListener("click", async () => {
  const nodeIds = state.nodes.filter(n => state.selected.has(n.id) && n.isRelay).map(n => n.id);
  if (!nodeIds.length) return;
  const btn = byId("portal-batch-rotate");
  btn.disabled = true;
  btn.textContent = `正在轮转 (${nodeIds.length})…`;
  try {
    const res = await api("/nodes/rotate", "POST", { nodeIds });
    notify(`批量轮转完成：成功 ${res.successCount}，失败 ${res.failedCount}`);
    await loadNodes();
  } catch (err) {
    notify(`批量轮转失败：${err.message}`);
  } finally {
    btn.textContent = "批量轮转 IP";
    updateSelectionUI();
  }
});
byId("portal-check-ips").addEventListener("click", async () => {
  const selectedRelay = state.nodes.filter(n => state.selected.has(n.id) && n.isRelay).map(n => n.id);
  const btn = byId("portal-check-ips");
  btn.dataset.busy = "1";
  btn.disabled = true;
  btn.textContent = selectedRelay.length ? `检测中 (${selectedRelay.length})…` : "检测中…";
  try {
    const res = await api("/nodes/check-exit-ips", "POST", selectedRelay.length ? { nodeIds: selectedRelay } : {});
    await loadNodes();
    const dupCount = state.nodes.filter(n => n.duplicateIpWith?.length).length;
    notify(`出口 IP 检测完成：成功 ${res.checked}，失败 ${res.failed}` + (dupCount ? `，发现 ${dupCount} 个撞 IP 节点` : "，未发现撞 IP"));
  } catch (err) {
    notify(`出口 IP 检测失败：${err.message}`);
  } finally {
    delete btn.dataset.busy;
    btn.textContent = "检测撞 IP";
    btn.disabled = !state.nodes.some(n => n.isRelay);
  }
});

(async function init() {
  try {
    const session = await api("/session");
    state.name = session.name;
    state.tags = session.tags || [];
    if (session.authenticated) await showWorkspace();
    else showLogin("", session.locked ? session.lockedUntil : 0);
  } catch (err) {
    byId("portal-boot").textContent = err.message || "页面不存在";
  }
})();
