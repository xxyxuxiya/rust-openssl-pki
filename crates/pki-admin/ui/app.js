const invoke = window.__TAURI__.core.invoke;

function appWindow() {
  return window.__TAURI__.window.getCurrentWindow();
}

const TABS = [
  { id: "overview", title: "概览" },
  { id: "issue", title: "签发证书" },
  { id: "templates", title: "模板" },
  { id: "cas", title: "CA 管理" },
  { id: "settings", title: "设置" },
];

const ALGS = [
  ["Rsa2048", "RSA-2048"],
  ["Rsa3072", "RSA-3072"],
  ["EcP256", "EC P-256"],
];

const KU_LIST = [
  "DigitalSignature",
  "NonRepudiation",
  "KeyEncipherment",
  "DataEncipherment",
  "KeyAgreement",
  "KeyCertSign",
  "CrlSign",
];

const EKU_LIST = [
  "ServerAuth",
  "ClientAuth",
  "CodeSigning",
  "EmailProtection",
  "TimeStamping",
  "OcspSigning",
];

const state = {
  tab: "overview",
  dark: true,
  detailsOpen: true,
  status: "就绪",
  selected: null,
  app: {
    version: "",
    ca: null,
    leafKeyAlgorithm: null,
    issued: [],
    dbError: null,
  },
  tplNames: [],
  tplForm: null,
  tplPreview: "",
  tplIssue: null,
  tplInputs: { dnValues: [], validity: "", san: "", oidValues: [] },
  ca: {
    alg: "Rsa2048",
    dn: "CN=Demo Root CA,O=Demo,C=CN",
    days: "3650",
    pathLen: "1",
  },
  leaf: {
    alg: "Rsa2048",
    dn: "CN=server.example.com,O=Demo,C=CN",
    days: "365",
    csr: "",
  },
  ku: {
    DigitalSignature: true,
    NonRepudiation: false,
    KeyEncipherment: true,
    DataEncipherment: false,
    KeyAgreement: false,
    KeyCertSign: false,
    CrlSign: false,
  },
  eku: {
    ServerAuth: true,
    ClientAuth: false,
    CodeSigning: false,
    EmailProtection: false,
    TimeStamping: false,
    OcspSigning: false,
  },
  sanDns: "server.example.com",
  sanIps: "",
  p12: { password: "", alias: "cert", dir: "export" },
};

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}

function splitCsv(text) {
  return String(text ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function setPath(target, path, value) {
  const parts = path.split(".");
  let cursor = target;
  for (let i = 0; i < parts.length - 1; i += 1) {
    cursor = cursor[parts[i]];
  }
  cursor[parts[parts.length - 1]] = value;
}

function errText(error) {
  if (typeof error === "string") return error;
  if (error && error.message) return error.message;
  return String(error);
}

function setStatus(message) {
  state.status = message;
  renderStatus();
}

function emptyTplForm() {
  return {
    name: "",
    fixedDn: "O=Demo,C=CN",
    variableDn: "CN",
    validityDays: "365",
    variableValidity: false,
    keyUsage: "DigitalSignature",
    eku: "ServerAuth",
    sanDns: "",
    variableSan: true,
    customOidsText: "",
  };
}

function tplToForm(tpl) {
  return {
    name: tpl.name,
    fixedDn: tpl.fixedDn,
    variableDn: (tpl.variableDn || []).join(","),
    validityDays: String(tpl.validityDays ?? 365),
    variableValidity: !!tpl.variableValidity,
    keyUsage: (tpl.keyUsage || []).join(","),
    eku: (tpl.eku || []).join(","),
    sanDns: (tpl.sanDns || []).join(","),
    variableSan: !!tpl.variableSan,
    customOidsText: (tpl.customOids || [])
      .map((oid) => `${oid.oid}|${oid.value}|${oid.critical ? 1 : 0}|${oid.variable ? 1 : 0}`)
      .join("\n"),
  };
}

function formToTpl(form) {
  const oids = [];
  for (const line of String(form.customOidsText ?? "").split(/\r?\n/)) {
    const parts = line.split("|").map((part) => part.trim());
    if (parts.length >= 2 && parts[0]) {
      const flag = (value) => value === "1" || String(value).toLowerCase() === "true";
      oids.push({
        oid: parts[0],
        value: parts[1] || "",
        critical: flag(parts[2]),
        variable: flag(parts[3]),
      });
    }
  }
  return {
    name: String(form.name ?? "").trim(),
    fixedDn: form.fixedDn,
    variableDn: splitCsv(form.variableDn),
    validityDays: parseInt(form.validityDays, 10) || 0,
    variableValidity: !!form.variableValidity,
    keyUsage: splitCsv(form.keyUsage),
    eku: splitCsv(form.eku),
    sanDns: splitCsv(form.sanDns),
    variableSan: !!form.variableSan,
    customOids: oids,
  };
}

async function refreshState() {
  try {
    state.app = await invoke("get_state");
    if (state.selected === "ca" && !state.app.ca) state.selected = null;
    if (
      state.selected &&
      state.selected.serial &&
      !state.app.issued.some((cert) => cert.serial === state.selected.serial)
    ) {
      state.selected = null;
    }
  } catch (error) {
    setStatus(`读取状态失败：${errText(error)}`);
  }
}

async function refreshTemplates() {
  try {
    state.tplNames = await invoke("db_list_templates");
  } catch (error) {
    state.tplNames = [];
    setStatus(`读取模板失败：${errText(error)}`);
  }
}

function applyTheme() {
  document.body.className = state.dark ? "dark" : "light";
  document.getElementById("theme-toggle").textContent = state.dark ? "☀ 浅色" : "🌙 深色";
  document.getElementById("details-toggle").textContent = state.detailsOpen
    ? "隐藏详情"
    : "显示详情";
}

function render() {
  applyTheme();
  renderTabs();
  renderSidebar();
  renderContent();
  renderDetails();
  renderStatus();
}

function renderTabs() {
  document.getElementById("tabbar").innerHTML = TABS.map(
    (tab) =>
      `<button class="${state.tab === tab.id ? "active" : ""}" data-action="tab:${tab.id}">${tab.title}</button>`
  ).join("");
}

function renderSidebar() {
  const ca = state.app.ca;
  const issued = state.app.issued || [];
  const caActive = state.selected === "ca";
  const selectedSerial = state.selected && state.selected.serial;
  const certItems = issued
    .map((cert) => {
      const active = cert.serial === selectedSerial;
      return `<button class="tree-item ${active ? "active" : ""}" data-action="select-issued" data-serial="${esc(cert.serial)}">📄 ${esc(cert.subject)}</button>`;
    })
    .join("");
  document.getElementById("sidebar").innerHTML = `
    <div class="section-title">对象</div>
    <button class="tree-item ${caActive ? "active" : ""}" data-action="select-ca">🔒 ${ca ? esc(ca.dn) : "(未创建)"}</button>
    <div class="section-title">证书（${issued.length}）</div>
    ${certItems || '<div class="muted" style="padding:4px 8px;">暂无证书</div>'}
  `;
}

function renderContent() {
  const renderers = {
    overview: renderOverview,
    issue: renderIssue,
    templates: renderTemplates,
    cas: renderCas,
    settings: renderSettings,
  };
  document.getElementById("content").innerHTML = (renderers[state.tab] || renderOverview)();
}

function renderOverview() {
  const ca = state.app.ca;
  const issued = state.app.issued || [];
  const dbText = state.app.dbError ? "未连接" : "已配置";
  const leafText = state.app.leafKeyAlgorithm ? `已生成（${state.app.leafKeyAlgorithm}）` : "未生成";
  return `
    <div class="page">
      <h1>概览</h1>
      <p class="muted">本工具在本地完成密钥生成、CSR、签发与 P12 导出，不调用 pki-api。</p>
      <div class="grid2">
        <div class="card"><div class="card-label">CA</div><div class="card-value">${ca ? esc(ca.dn) : "未创建"}</div></div>
        <div class="card"><div class="card-label">已签发证书</div><div class="card-value">${issued.length}</div></div>
        <div class="card"><div class="card-label">叶子私钥</div><div class="card-value">${leafText}</div></div>
        <div class="card"><div class="card-label">数据库</div><div class="card-value">${dbText}</div></div>
      </div>
    </div>
  `;
}

function renderTemplates() {
  const form = state.tplForm || emptyTplForm();
  const db = state.app.dbError;
  const chips = state.tplNames
    .map((name) => {
      const active = form.name === name;
      return `<button class="chip ${active ? "active" : ""}" data-action="template-load" data-name="${esc(name)}">${esc(name)}</button>`;
    })
    .join("");
  return `
    <h1>签发模板</h1>
    <div class="panel">
      <div class="row">
        <span class="muted">数据库：${db ? `未连接（${esc(db)}）` : "已配置"}</span>
        <button data-action="template-init-db">初始化模板表</button>
        <button data-action="template-refresh">刷新列表</button>
        <button data-action="new-template">＋ 新建模板</button>
      </div>
      <div class="chips">${chips || '<span class="muted">（暂无模板，点「＋ 新建模板」创建）</span>'}</div>
    </div>

    <div class="panel">
      <div class="inline-field"><span>模板名</span><input data-field="tplForm.name" value="${esc(form.name)}" /></div>
      <div class="inline-field"><span>固定 DN</span><input data-field="tplForm.fixedDn" value="${esc(form.fixedDn)}" /></div>
      <div class="inline-field"><span>变量 DN（逗号）</span><input data-field="tplForm.variableDn" value="${esc(form.variableDn)}" /></div>
      <div class="inline-field">
        <span>有效期(天)</span><input data-field="tplForm.validityDays" value="${esc(form.validityDays)}" style="max-width:90px;" />
        <label><input type="checkbox" data-field="tplForm.variableValidity" ${form.variableValidity ? "checked" : ""}/> 有效期外部输入</label>
      </div>
      <div class="inline-field"><span>KeyUsage（逗号）</span><input data-field="tplForm.keyUsage" value="${esc(form.keyUsage)}" /></div>
      <div class="inline-field"><span>EKU（逗号）</span><input data-field="tplForm.eku" value="${esc(form.eku)}" /></div>
      <div class="inline-field">
        <span>固定 SAN DNS（逗号）</span><input data-field="tplForm.sanDns" value="${esc(form.sanDns)}" />
        <label><input type="checkbox" data-field="tplForm.variableSan" ${form.variableSan ? "checked" : ""}/> SAN 允许外部输入</label>
      </div>
      <div class="field">
        <span>自定义 OID（每行 oid|value|critical|variable，后两项 1/0）</span>
        <textarea class="code" rows="4" data-field="tplForm.customOidsText">${esc(form.customOidsText)}</textarea>
      </div>
      <div class="row">
        <button class="primary" data-action="template-save">保存到数据库</button>
        <button data-action="template-delete">删除当前模板</button>
        <button data-action="template-preview">刷新 ASN.1 预览</button>
      </div>
    </div>

    <h2>ASN.1 结构预览</h2>
    <pre class="code">${esc(state.tplPreview || "（点击「刷新 ASN.1 预览」生成）")}</pre>
  `;
}

function renderCas() {
  const ca = state.app.ca;
  const algOptions = ALGS.map(
    ([value, label]) =>
      `<option value="${value}" ${state.ca.alg === value ? "selected" : ""}>${label}</option>`
  ).join("");
  return `
    <h1>CA 管理</h1>
    <div class="panel">
      <div class="inline-field"><span>算法</span><select data-field="ca.alg">${algOptions}</select></div>
      <div class="inline-field"><span>主体 DN</span><input data-field="ca.dn" value="${esc(state.ca.dn)}" /></div>
      <div class="inline-field">
        <span>有效期(天)</span><input data-field="ca.days" value="${esc(state.ca.days)}" style="max-width:100px;" />
        <span>路径长度</span><input data-field="ca.pathLen" value="${esc(state.ca.pathLen)}" style="max-width:70px;" />
        <button class="primary" data-action="create-ca">生成 / 重建 CA</button>
      </div>
    </div>
    ${
      ca
        ? `
      <h2>当前 CA</h2>
      <div class="panel">
        <div class="muted" style="margin-bottom:8px;">${esc(ca.dn)}</div>
        ${renderMetaTable(ca.meta)}
        <h2>证书 PEM</h2>
        <pre class="code">${esc(ca.certPem)}</pre>
      </div>
    `
        : '<div class="muted">尚未创建 CA。</div>'
    }
  `;
}

function renderIssue() {
  const issued = state.app.issued || [];
  const last = issued.length ? issued[issued.length - 1] : null;
  const keyText = state.app.leafKeyAlgorithm
    ? `已有 ${state.app.leafKeyAlgorithm} 私钥`
    : "尚无私钥";
  const algOptions = ALGS.map(
    ([value, label]) =>
      `<option value="${value}" ${state.leaf.alg === value ? "selected" : ""}>${label}</option>`
  ).join("");
  const templateChips = state.tplNames
    .map((name) => {
      const active = state.tplIssue && state.tplIssue.name === name;
      return `<button class="chip ${active ? "active" : ""}" data-action="tpl-select" data-name="${esc(name)}">${esc(name)}</button>`;
    })
    .join("");

  return `
    <h1>签发证书</h1>

    <div class="panel">
      <h2>按模板签发</h2>
      <div class="muted">先在下方生成密钥，再选择模板。</div>
      <div class="chips">${templateChips || '<span class="muted">（先在「模板」页刷新列表）</span>'}</div>
      ${renderTplIssueForm()}
    </div>

    <div class="panel">
      <h2>手动签发</h2>
      <div class="inline-field">
        <span>密钥算法</span><select data-field="leaf.alg">${algOptions}</select>
        <button data-action="generate-key">生成密钥</button>
        <span class="muted">${keyText}</span>
      </div>
      <div class="inline-field"><span>主体 DN</span><input data-field="leaf.dn" value="${esc(state.leaf.dn)}" /></div>
      <div class="row">
        <button data-action="generate-csr">生成 CSR</button>
        <span class="muted">（也可直接粘贴外部 CSR 到下方）</span>
      </div>
      <div class="field">
        <span>CSR (PEM)</span>
        <textarea class="code" rows="6" data-field="leaf.csr">${esc(state.leaf.csr)}</textarea>
      </div>

      <div class="divider"></div>
      <div class="muted">KeyUsage</div>
      <div class="checkbox-grid">
        ${KU_LIST.map(
          (kind) =>
            `<label><input type="checkbox" data-field="ku.${kind}" ${state.ku[kind] ? "checked" : ""}/> ${kind}</label>`
        ).join("")}
      </div>
      <div class="muted">ExtendedKeyUsage</div>
      <div class="checkbox-grid">
        ${EKU_LIST.map(
          (kind) =>
            `<label><input type="checkbox" data-field="eku.${kind}" ${state.eku[kind] ? "checked" : ""}/> ${kind}</label>`
        ).join("")}
      </div>
      <div class="inline-field"><span>SAN DNS（逗号）</span><input data-field="sanDns" value="${esc(state.sanDns)}" /></div>
      <div class="inline-field"><span>SAN IP（逗号）</span><input data-field="sanIps" value="${esc(state.sanIps)}" /></div>

      <div class="divider"></div>
      <div class="inline-field">
        <span>有效期(天)</span><input data-field="leaf.days" value="${esc(state.leaf.days)}" style="max-width:100px;" />
        <button class="primary" data-action="issue">签发证书</button>
      </div>

      <div class="divider"></div>
      <div class="muted">导出 P12（口令外部输入）</div>
      <div class="inline-field">
        <span>密码</span><input type="password" data-field="p12.password" value="${esc(state.p12.password)}" />
        <span>别名</span><input data-field="p12.alias" value="${esc(state.p12.alias)}" style="max-width:120px;" />
        <span>目录</span><input data-field="p12.dir" value="${esc(state.p12.dir)}" style="max-width:160px;" />
        <button data-action="export-p12">导出 P12</button>
      </div>
      ${last ? `<div class="muted">最近签发：${esc(last.subject)}（序列号 ${esc(last.serial)}）</div>` : ""}
    </div>
  `;
}

function renderTplIssueForm() {
  const tpl = state.tplIssue;
  if (!tpl) return '<div class="muted" style="margin-top:8px;">选择模板后填写变量。</div>';
  const varOids = (tpl.customOids || []).filter((oid) => oid.variable);
  const dnInputs = tpl.variableDn
    .map(
      (attr, index) => `
      <div class="inline-field">
        <span>${esc(attr)}</span>
        <input data-field="tplInputs.dnValues" data-index="${index}" value="${esc(state.tplInputs.dnValues[index] || "")}" />
      </div>`
    )
    .join("");
  const oidInputs = varOids
    .map(
      (oid, index) => `
      <div class="inline-field">
        <span>OID ${esc(oid.oid)}</span>
        <input data-field="tplInputs.oidValues" data-index="${index}" value="${esc(state.tplInputs.oidValues[index] || "")}" />
      </div>`
    )
    .join("");
  return `
    <div class="muted" style="margin:6px 0;">模板：${esc(tpl.name)}</div>
    ${
      tpl.variableValidity
        ? `<div class="inline-field"><span>有效期(天)</span><input data-field="tplInputs.validity" value="${esc(state.tplInputs.validity)}" style="max-width:100px;" /></div>`
        : ""
    }
    ${
      tpl.variableSan
        ? `<div class="inline-field"><span>SAN DNS</span><input data-field="tplInputs.san" value="${esc(state.tplInputs.san)}" /></div>`
        : ""
    }
    ${dnInputs}
    ${oidInputs}
    <div class="row">
      <button data-action="tpl-issue-csr">按模板生成 CSR</button>
      <button class="primary" data-action="tpl-issue-issue">按模板签发</button>
    </div>
  `;
}

function renderSettings() {
  const db = state.app.dbError;
  return `
    <h1>设置</h1>
    <div class="panel">
      <div class="row">
        <button data-action="toggle-theme">${state.dark ? "☀ 切换到浅色" : "🌙 切换到深色"}</button>
      </div>
      <div class="row">
        <span class="muted">数据库：${db ? `未连接（${esc(db)}）` : "已配置（模板表需初始化）"}</span>
        <button data-action="template-init-db">初始化模板表</button>
      </div>
      <div class="inline-field"><span>P12 导出目录</span><input data-field="p12.dir" value="${esc(state.p12.dir)}" /></div>
      <div class="divider"></div>
      <p class="muted">本工具为本地 PKI 管理端，不调用 pki-api；签发与 P12 导出均在本地完成。</p>
    </div>
  `;
}

function renderDetails() {
  const panel = document.getElementById("details");
  panel.classList.toggle("hidden", !state.detailsOpen);
  if (!state.detailsOpen) {
    panel.innerHTML = "";
    return;
  }
  let content = '<div class="muted">未选择任何对象</div>';
  if (state.selected === "ca" && state.app.ca) {
    content = `<div class="section-title">CA</div><div class="muted">${esc(state.app.ca.dn)}</div><div class="divider"></div>${renderMetaTable(state.app.ca.meta)}`;
  } else if (state.selected && state.selected.serial) {
    const cert = (state.app.issued || []).find((item) => item.serial === state.selected.serial);
    if (cert) {
      content = `<div class="section-title">证书</div><div class="muted">${esc(cert.subject)}</div><div class="divider"></div>${renderMetaTable(cert.meta)}`;
    }
  }
  panel.innerHTML = `<div class="section-title">详情</div>${content}`;
}

function renderMetaTable(meta) {
  if (!meta) return '<div class="muted">（无元数据）</div>';
  const rows = [
    ["主体", meta.subjectDn],
    ["颁发者", meta.issuerDn],
    ["序列号", meta.serialHex],
    ["CN", meta.subjectCn],
    ["O", meta.subjectO],
    ["C", meta.subjectC],
    ["公钥算法", meta.publicKeyAlgorithm],
    ["签名算法", meta.signatureAlgorithm],
    ["是否 CA", String(meta.isCa)],
    ["路径长度", meta.pathLen ?? ""],
    ["生效(unix)", meta.notBeforeUnix],
    ["失效(unix)", meta.notAfterUnix],
    ["指纹 SHA256", meta.fingerprintSha256],
  ];
  return `<table class="meta">${rows
    .map(([key, value]) => `<tr><th>${key}</th><td>${esc(value ?? "")}</td></tr>`)
    .join("")}</table>`;
}

function renderStatus() {
  document.getElementById("statusbar").innerHTML = `
    <span>CA：${state.app.ca ? "已就绪" : "未创建"}</span>
    <span>已签发 ${(state.app.issued || []).length}</span>
    <span class="grow">状态：${esc(state.status)}</span>
    <span>v${esc(state.app.version || "")}</span>
  `;
}

async function createCa() {
  const days = parseInt(state.ca.days, 10);
  const pathRaw = String(state.ca.pathLen ?? "").trim();
  const pathLen = pathRaw === "" ? null : parseInt(pathRaw, 10);
  await invoke("create_ca", {
    alg: state.ca.alg,
    dn: state.ca.dn,
    days: Number.isFinite(days) ? days : 3650,
    pathLen: Number.isFinite(pathLen) ? pathLen : null,
  });
  state.selected = "ca";
  await refreshState();
  setStatus(`已创建 CA：${state.ca.dn}`);
  render();
}

async function generateKey() {
  const label = await invoke("generate_key", { alg: state.leaf.alg });
  await refreshState();
  setStatus(`已生成 ${label} 私钥`);
  render();
}

async function generateCsr() {
  const csr = await invoke("generate_csr", { dn: state.leaf.dn });
  state.leaf.csr = csr;
  setStatus("已生成 CSR");
  render();
}

async function issueCert() {
  const days = parseInt(state.leaf.days, 10);
  const issued = await invoke("issue", {
    csrPem: state.leaf.csr,
    days: Number.isFinite(days) ? days : 365,
    options: {
      keyUsage: KU_LIST.filter((kind) => state.ku[kind]),
      eku: EKU_LIST.filter((kind) => state.eku[kind]),
      sanDns: splitCsv(state.sanDns),
      sanIps: splitCsv(state.sanIps),
    },
  });
  state.selected = { serial: issued.serial };
  await refreshState();
  setStatus(`已签发：${issued.subject}`);
  render();
}

async function exportP12() {
  const issued = state.app.issued || [];
  const serial =
    (state.selected && state.selected.serial) ||
    (issued.length ? issued[issued.length - 1].serial : "");
  if (!serial) {
    setStatus("没有可导出的证书");
    return;
  }
  const result = await invoke("export_p12", {
    serial,
    password: state.p12.password,
    alias: state.p12.alias || "cert",
    dir: state.p12.dir || "export",
  });
  setStatus(`已导出：${result.path}（${result.size} 字节）`);
}

async function initDb() {
  await invoke("db_ensure_table");
  await refreshState();
  setStatus("模板表已就绪");
  render();
}

async function saveTemplate() {
  const tpl = formToTpl(state.tplForm);
  if (!tpl.name) {
    setStatus("模板名不能为空");
    return;
  }
  await invoke("db_save_template", { tpl });
  await refreshTemplates();
  await refreshState();
  state.tplPreview = await invoke("template_preview", { tpl });
  setStatus(`已保存模板 ${tpl.name}`);
  render();
}

async function loadTemplate(name) {
  const tpl = await invoke("db_get_template", { name });
  state.tplForm = tplToForm(tpl);
  state.tplPreview = await invoke("template_preview", { tpl });
  setStatus(`已加载 ${name}`);
  render();
}

async function deleteTemplate() {
  const name = state.tplForm ? state.tplForm.name : "";
  if (!name) {
    setStatus("请先选择模板");
    return;
  }
  if (!window.confirm(`确定删除模板 ${name}？`)) return;
  await invoke("db_delete_template", { name });
  await refreshTemplates();
  state.tplForm = emptyTplForm();
  state.tplForm.name = `template-${(state.tplNames.length || 0) + 1}`;
  state.tplPreview = "";
  setStatus(`已删除 ${name}`);
  render();
}

async function previewTemplate() {
  state.tplPreview = await invoke("template_preview", {
    tpl: formToTpl(state.tplForm),
  });
  render();
}

async function selectIssueTemplate(name) {
  const tpl = await invoke("db_get_template", { name });
  state.tplIssue = tpl;
  state.tplInputs = {
    dnValues: Array(tpl.variableDn.length).fill(""),
    validity: String(tpl.validityDays ?? ""),
    san: "",
    oidValues: Array((tpl.customOids || []).filter((oid) => oid.variable).length).fill(""),
  };
  setStatus(`已加载模板 ${name}`);
  render();
}

async function applyTemplate(csrOnly) {
  if (!state.tplIssue) {
    setStatus("请先选择模板");
    return;
  }
  const tpl = state.tplIssue;
  const validity = parseInt(state.tplInputs.validity, 10);
  const result = await invoke("apply_template", {
    tpl,
    inputs: {
      dnValues: state.tplInputs.dnValues,
      validityDays:
        tpl.variableValidity && Number.isFinite(validity) ? validity : null,
      sanDns: tpl.variableSan ? splitCsv(state.tplInputs.san) : [],
      customOidValues: state.tplInputs.oidValues,
    },
    csrOnly,
  });
  state.leaf.csr = result.csrPem;
  if (result.issued) {
    state.selected = { serial: result.issued.serial };
    await refreshState();
    setStatus(`已按模板签发：${result.issued.subject}`);
  } else {
    setStatus("已按模板生成 CSR");
  }
  render();
}

const ACTIONS = {
  "new-template": () => {
    state.tab = "templates";
    state.tplForm = emptyTplForm();
    state.tplForm.name = `template-${(state.tplNames.length || 0) + 1}`;
    state.tplPreview = "";
    render();
  },
  "new-ca": () => {
    state.tab = "cas";
    render();
  },
  "new-issue": () => {
    state.tab = "issue";
    render();
  },
  "toggle-theme": () => {
    state.dark = !state.dark;
    try {
      localStorage.setItem("pki-admin-theme", state.dark ? "dark" : "light");
    } catch (_) {
      /* ignore */
    }
    render();
  },
  "toggle-details": () => {
    state.detailsOpen = !state.detailsOpen;
    render();
  },
  "window-min": () => appWindow().minimize(),
  "window-max": () => appWindow().toggleMaximize(),
  "window-close": () => appWindow().close(),
  "create-ca": createCa,
  "generate-key": generateKey,
  "generate-csr": generateCsr,
  issue: issueCert,
  "export-p12": exportP12,
  "template-init-db": initDb,
  "template-refresh": async () => {
    await refreshTemplates();
    setStatus(`共 ${state.tplNames.length} 个模板`);
    render();
  },
  "template-save": saveTemplate,
  "template-delete": deleteTemplate,
  "template-preview": previewTemplate,
  "tpl-issue-csr": () => applyTemplate(true),
  "tpl-issue-issue": () => applyTemplate(false),
};

function onFieldChange(event) {
  const element = event.target;
  const field = element.dataset.field;
  if (!field) return;
  const value = element.type === "checkbox" ? element.checked : element.value;
  const index = element.dataset.index;
  if (index !== undefined && field.startsWith("tplInputs.")) {
    const values =
      field === "tplInputs.dnValues"
        ? state.tplInputs.dnValues
        : state.tplInputs.oidValues;
    values[Number(index)] = value;
    return;
  }
  setPath(state, field, value);
}

document.addEventListener("click", async (event) => {
  const element = event.target.closest("[data-action]");
  if (!element) return;
  const action = element.dataset.action;
  try {
    if (action.startsWith("tab:")) {
      state.tab = action.slice(4);
      render();
      return;
    }
    if (action === "select-ca") {
      state.selected = "ca";
      state.tab = "cas";
      render();
      return;
    }
    if (action === "select-issued") {
      state.selected = { serial: element.dataset.serial };
      state.tab = "issue";
      render();
      return;
    }
    if (action === "template-load") {
      await loadTemplate(element.dataset.name);
      return;
    }
    if (action === "tpl-select") {
      await selectIssueTemplate(element.dataset.name);
      return;
    }
    const handler = ACTIONS[action];
    if (handler) await handler();
  } catch (error) {
    setStatus(`操作失败：${errText(error)}`);
  }
});

document.addEventListener("input", onFieldChange);
document.addEventListener("change", onFieldChange);

async function init() {
  try {
    const saved = localStorage.getItem("pki-admin-theme");
    if (saved) state.dark = saved !== "light";
  } catch (_) {
    /* ignore */
  }

  await refreshState();
  await refreshTemplates();

  try {
    const template = await invoke("template_default");
    state.tplForm = tplToForm(template);
  } catch (error) {
    state.tplForm = emptyTplForm();
    setStatus(`加载默认模板失败：${errText(error)}`);
  }
  state.tplForm.name = `template-${(state.tplNames.length || 0) + 1}`;
  render();
}

document.getElementById("toolbar")?.addEventListener("dblclick", (event) => {
  if (event.target.closest("button")) return;
  appWindow().toggleMaximize();
});

document.addEventListener("DOMContentLoaded", init);
