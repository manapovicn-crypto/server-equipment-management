const express = require("express");
const cors = require("cors");
const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const ROOT = __dirname;
const STORE_PATH = path.join(ROOT, "database", "store.json");
const PUBLIC_PATH = path.join(ROOT, "public");
const VALID_ROLES = new Set(["Read", "Modify", "Full Control"]);
const VALID_TTL_MINUTES = new Set([15, 60, 1440]);
app.use(cors());
app.use(express.json({ limit: "32kb" }));
app.use(express.static(PUBLIC_PATH));

let store;
let writeQueue = Promise.resolve();

function createId() {
  return crypto.randomUUID();
}

function addEvent(type, admin, folder, details, severity = "info") {
  const event = {
    id: createId(),
    time: new Date().toISOString(),
    type,
    admin,
    folder,
    details,
    severity
  };
  store.events.unshift(event);
  store.events = store.events.slice(0, 500);
  return event;
}

function persistStore() {
  const snapshot = JSON.stringify(store, null, 2);
  writeQueue = writeQueue.then(async () => {
    const temporaryPath = `${STORE_PATH}.tmp`;
    await fs.writeFile(temporaryPath, snapshot, "utf8");
    await fs.rename(temporaryPath, STORE_PATH);
  });
  return writeQueue;
}

function findFolder(id) {
  return store.folders.find((folder) => folder.id === id);
}

function getSummary() {
  return {
    folders: store.folders.length,
    principals: new Set(store.folders.flatMap((folder) =>
      folder.permissions.map((permission) => permission.principal)
    )).size,
    quarantined: store.folders.filter((folder) => folder.status === "quarantine").length,
    alerts: store.events.filter((event) => event.type === "DENY_ALERT").length,
    riskScore: Math.round(store.folders.reduce((score, folder) => score + calculateRiskScore(folder.permissions), 0) / Math.max(store.folders.length, 1))
  };
}

function calculateRiskScore(permissions) {
  return Math.min(100, permissions.reduce((score, permission) => {
    const roleRisk = permission.role === "Full Control" ? 35 : permission.role === "Modify" ? 20 : 5;
    const broadPrincipal = /all[_ ]employees|everyone|guest|everyone/i.test(permission.principal) ? 25 : 0;
    return score + roleRisk + broadPrincipal;
  }, 0));
}

function validatePermissionInput(body, allowedActions) {
  const { folderId, principal, role, action, ttlMinutes } = body || {};
  if (typeof folderId !== "string" || !findFolder(folderId)) {
    return { error: "Папка не найдена.", status: 404 };
  }
  if (typeof principal !== "string" || principal.trim().length < 3 || principal.trim().length > 80 || /[\u0000-\u001f\u007f]/.test(principal)) {
    return { error: "Укажите корректное имя пользователя или группы.", status: 400 };
  }
  if (!allowedActions.has(action)) {
    return { error: `Действие должно быть одним из: ${Array.from(allowedActions).join(", ")}.`, status: 400 };
  }
  if (action !== "revoke" && !VALID_ROLES.has(role)) {
    return { error: "Указан неподдерживаемый уровень доступа.", status: 400 };
  }
  if (ttlMinutes !== undefined && ttlMinutes !== null && !VALID_TTL_MINUTES.has(Number(ttlMinutes))) {
    return { error: "TTL должен составлять 15 минут, 1 час или 24 часа.", status: 400 };
  }
  return { folder: findFolder(folderId), principal: principal.trim(), role, action, ttlMinutes };
}

function getPermissionChange(input) {
  const { folder, principal, role, action, ttlMinutes } = input;
  const before = folder.permissions.find((permission) =>
    permission.principal.toLocaleLowerCase() === principal.toLocaleLowerCase()
  ) || null;
  if (action === "revoke" && !before) return { error: "Для этого субъекта нет записи ACL.", status: 404 };
  if (action === "modify" && !before) return { error: "Для изменения не найдена запись ACL.", status: 404 };
  const afterPermissions = folder.permissions.map((permission) => ({ ...permission }));
  const index = afterPermissions.findIndex((permission) =>
    permission.principal.toLocaleLowerCase() === principal.toLocaleLowerCase()
  );
  let operation = action;
  if (action === "grant") {
    const expiresAt = ttlMinutes ? new Date(Date.now() + Number(ttlMinutes) * 60_000).toISOString() : undefined;
    const next = { principal, role, type: before?.type || "group", ...(expiresAt ? { expiresAt } : {}) };
    if (index >= 0) {
      operation = "modify";
      if (ttlMinutes === undefined && before?.expiresAt) next.expiresAt = before.expiresAt;
      afterPermissions[index] = next;
    } else {
      afterPermissions.push(next);
    }
  } else if (action === "modify") {
    afterPermissions[index] = { ...afterPermissions[index], role };
    if (ttlMinutes !== undefined) {
      if (ttlMinutes) afterPermissions[index].expiresAt = new Date(Date.now() + Number(ttlMinutes) * 60_000).toISOString();
      else delete afterPermissions[index].expiresAt;
    }
    operation = "modify";
  } else {
    afterPermissions.splice(index, 1);
  }
  const diffType = operation === "grant" ? "+GRANT" : operation === "revoke" ? "-REVOKE" : "~MODIFY";
  return {
    before,
    after: action === "revoke" ? null : afterPermissions.find((permission) =>
      permission.principal.toLocaleLowerCase() === principal.toLocaleLowerCase()
    ),
    afterPermissions,
    operation,
    diffType,
    riskBefore: calculateRiskScore(folder.permissions),
    riskAfter: calculateRiskScore(afterPermissions)
  };
}

function createPreviewToken(folder, principal, role, operation, ttlMinutes) {
  const state = JSON.stringify({
    folderId: folder.id,
    permissions: folder.permissions,
    principal: principal.toLocaleLowerCase(),
    role: role || null,
    operation,
    ttlMinutes: ttlMinutes ?? null
  });
  return crypto.createHash("sha256").update(state).digest("hex");
}

function createSnapshot(label) {
  const snapshot = {
    id: createId(),
    createdAt: new Date().toISOString(),
    label: String(label || "Снимок ACL").slice(0, 100),
    folders: store.folders.map((folder) => ({
      id: folder.id,
      permissions: folder.permissions.map((permission) => ({ ...permission })),
      status: folder.status,
      ...(folder.quarantineReason ? { quarantineReason: folder.quarantineReason } : {})
    }))
  };
  store.snapshots.unshift(snapshot);
  store.snapshots = store.snapshots.slice(0, 20);
  return snapshot;
}

async function expirePermissions() {
  if (!store) return;
  const now = Date.now();
  let expired = 0;
  for (const folder of store.folders) {
    const remaining = [];
    for (const permission of folder.permissions) {
      if (permission.expiresAt && Date.parse(permission.expiresAt) <= now) {
        addEvent("TTL_EXPIRE", "Qorgau TTL Service", folder.name,
          `Временный доступ ${permission.principal} (${permission.role}) автоматически отозван`, "warning");
        expired += 1;
      } else {
        remaining.push(permission);
      }
    }
    folder.permissions = remaining;
  }
  if (expired) await persistStore();
}

function escapePowerShell(value) {
  return String(value).replace(/'/g, "''");
}

function escapeShell(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function generateScript(folder, format) {
  const permissions = folder.permissions;
  if (format === "windows") {
    const lines = [`# Qorgau ACL · ${folder.name} · preview only`, `$path = '${escapePowerShell(folder.path)}'`, "$acl = Get-Acl -LiteralPath $path"];
    for (const permission of permissions) {
      const account = escapePowerShell(permission.principal);
      const access = permission.role === "Full Control" ? "FullControl" : permission.role === "Modify" ? "Modify" : "ReadAndExecute";
      lines.push(`icacls $path /grant '${account}:(OI)(CI)${permission.role === "Full Control" ? "F" : permission.role === "Modify" ? "M" : "R"}' /T`);
      lines.push(`$rule = New-Object System.Security.AccessControl.FileSystemAccessRule('${account}', '${access}', 'ContainerInherit,ObjectInherit', 'None', 'Allow')`);
      lines.push("$acl.SetAccessRule($rule)");
    }
    lines.push("Set-Acl -LiteralPath $path -AclObject $acl");
    lines.push(`New-SmbShare -Name '${escapePowerShell(folder.name)}' -Path $path -ErrorAction SilentlyContinue`);
    for (const permission of permissions) {
      const access = permission.role === "Full Control" ? "Full" : permission.role === "Modify" ? "Change" : "Read";
      lines.push(`Grant-SmbShareAccess -Name '${escapePowerShell(folder.name)}' -AccountName '${escapePowerShell(permission.principal)}' -AccessRight ${access} -Force`);
    }
    return lines.join("\n");
  }
  if (format === "linux") {
    const lines = [`# POSIX ACL · ${folder.name} · preview only`];
    for (const permission of permissions) {
      const group = permission.principal.split("\\").pop().replace(/[^a-zA-Z0-9_.-]/g, "_");
      const access = permission.role === "Read" ? "r-x" : "rwx";
      lines.push(`sudo setfacl -R -m g:${group}:${access} ${escapeShell(folder.linuxPath)}`);
      lines.push(`sudo setfacl -R -m d:g:${group}:${access} ${escapeShell(folder.linuxPath)}`);
    }
    lines.push(`getfacl ${escapeShell(folder.linuxPath)}`);
    return lines.join("\n");
  }
  if (format === "smb") {
    const readers = permissions.filter((permission) => permission.role === "Read").map((permission) => permission.principal);
    const writers = permissions.filter((permission) => permission.role !== "Read").map((permission) => permission.principal);
    const allPrincipals = permissions.map((permission) => permission.principal);
    return [
      `[${folder.name}]`,
      `   path = ${folder.linuxPath}`,
      "   read only = yes",
      "   browseable = yes",
      ...(allPrincipals.length ? [`   valid users = ${allPrincipals.join(" ")}`] : []),
      ...(readers.length ? [`   read list = ${readers.join(" ")}`] : []),
      ...(writers.length ? [`   write list = ${writers.join(" ")}`] : [])
    ].join("\n");
  }
  if (format === "yaml") {
    return `resource: ${JSON.stringify(folder.path)}\nresourceId: ${JSON.stringify(folder.id)}\n${permissions.length ? "policy:\n" : "policy: []\n"}${permissions.map((permission) =>
      `  - principal: ${JSON.stringify(permission.principal)}\n    role: ${JSON.stringify(permission.role)}\n    effect: allow${permission.expiresAt ? `\n    expiresAt: ${JSON.stringify(permission.expiresAt)}` : ""}`
    ).join("\n")}`;
  }
  return JSON.stringify({
    resource: folder.path,
    resourceId: folder.id,
    policy: permissions.map((permission) => ({
      principal: permission.principal,
      role: permission.role,
      effect: "allow",
      scope: "recursive",
      ...(permission.expiresAt ? { expiresAt: permission.expiresAt } : {})
    }))
  }, null, 2);
}

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

app.get("/api/state", (req, res) => {
  res.json({
    server: store.server,
    folders: store.folders,
    events: store.events,
    snapshots: store.snapshots.map(({ id, createdAt, label }) => ({ id, createdAt, label })),
    summary: getSummary()
  });
});

app.get("/api/logs", (req, res) => {
  const after = Number(req.query.after) || 0;
  res.json({
    logs: store.events.slice(0, 40).map((event) => ({ ...event, timestamp: Date.parse(event.time) })),
    cursor: Date.now(),
    after
  });
});

app.get("/api/audit", (req, res) => {
  const type = String(req.query.type || "").trim().toUpperCase();
  const search = String(req.query.search || "").trim().toLocaleLowerCase();
  const page = Math.max(1, Math.min(10_000, Number.parseInt(req.query.page, 10) || 1));
  const limit = Math.max(1, Math.min(100, Number.parseInt(req.query.limit, 10) || 10));
  const filtered = store.events.filter((event) => {
    const matchesType = !type || type === "ALL" || event.type === type;
    const matchesSearch = !search ||
      `${event.admin} ${event.folder} ${event.details} ${event.type}`.toLocaleLowerCase().includes(search);
    return matchesType && matchesSearch;
  });
  res.json({ events: filtered.slice((page - 1) * limit, page * limit), total: filtered.length, page, limit });
});

app.post("/api/permissions/preview", (req, res) => {
  const input = validatePermissionInput(req.body, new Set(["grant", "revoke"]));
  if (input.error) return res.status(input.status).json({ error: input.error });
  if (input.folder.status === "quarantine") {
    return res.status(423).json({ error: "Папка находится в карантине. Изменение ACL запрещено." });
  }
  const change = getPermissionChange(input);
  if (change.error) return res.status(change.status).json({ error: change.error });
  res.json({
    folderId: input.folder.id,
    folder: input.folder.name,
    principal: input.principal,
    role: input.role || change.before?.role,
    ttlMinutes: input.ttlMinutes || null,
    previewToken: createPreviewToken(input.folder, input.principal, input.role, change.operation, input.ttlMinutes),
    ...change
  });
});

async function savePermissionChange(req, res, action) {
  const allowedActions = action === "modify" ? new Set(["modify"]) : new Set(["grant", "revoke"]);
  const input = validatePermissionInput({ ...req.body, action }, allowedActions);
  if (input.error) return res.status(input.status).json({ error: input.error });
  if (input.folder.status === "quarantine") {
    return res.status(423).json({ error: "Папка находится в карантине. Изменение ACL запрещено." });
  }
  const change = getPermissionChange(input);
  if (change.error) return res.status(change.status).json({ error: change.error });
  const previewToken = createPreviewToken(input.folder, input.principal, input.role, change.operation, input.ttlMinutes);
  if (typeof req.body?.previewToken !== "string" || req.body.previewToken !== previewToken) {
    return res.status(409).json({ error: "Состояние ACL изменилось или diff не подтверждён. Выполните предварительный просмотр повторно." });
  }
  createSnapshot(`До изменения ACL · ${input.folder.name}`);
  input.folder.permissions = change.afterPermissions;
  const eventType = change.operation === "grant" ? "GRANT" : change.operation === "revoke" ? "REVOKE" : "MODIFY";
  const event = addEvent(eventType, "A. Sәрсенова", input.folder.name,
    `${input.principal}: ${change.before?.role || "нет доступа"} → ${change.after?.role || "доступ отозван"}${change.after?.expiresAt ? ` · истекает ${change.after.expiresAt}` : ""}`);
  await persistStore();
  res.json({ folder: input.folder, summary: getSummary(), event, riskScore: calculateRiskScore(input.folder.permissions) });
}

app.post("/api/permissions", asyncRoute((req, res) => savePermissionChange(req, res, req.body?.action)));
app.put("/api/permissions", asyncRoute((req, res) => savePermissionChange(req, res, "modify")));

app.get("/api/snapshots", (req, res) => {
  res.json({ snapshots: store.snapshots.map(({ id, createdAt, label }) => ({ id, createdAt, label })) });
});

app.post("/api/snapshots", asyncRoute(async (req, res) => {
  const label = typeof req.body?.label === "string" ? req.body.label.trim() : "Снимок ACL";
  if (label.length > 100) return res.status(400).json({ error: "Название снимка не должно превышать 100 символов." });
  const snapshot = createSnapshot(label || "Снимок ACL");
  addEvent("SNAPSHOT", "A. Sәрсенова", "Все папки", `Создан снимок ACL «${snapshot.label}»`);
  await persistStore();
  res.status(201).json({ snapshot: { id: snapshot.id, createdAt: snapshot.createdAt, label: snapshot.label } });
}));

app.post("/api/snapshots/:id/restore", asyncRoute(async (req, res) => {
  const snapshot = store.snapshots.find((item) => item.id === req.params.id);
  if (!snapshot) return res.status(404).json({ error: "Снимок не найден." });
  createSnapshot("Перед откатом ACL");
  for (const saved of snapshot.folders) {
    const folder = findFolder(saved.id);
    if (!folder) continue;
    folder.permissions = saved.permissions.map((permission) => ({ ...permission }));
    folder.status = saved.status;
    if (saved.quarantineReason) folder.quarantineReason = saved.quarantineReason;
    else delete folder.quarantineReason;
  }
  const event = addEvent("ROLLBACK", "A. Sәрсенова", "Все папки", `ACL восстановлен из снимка «${snapshot.label}»`, "warning");
  await persistStore();
  res.json({ summary: getSummary(), event });
}));

app.get("/api/scripts", (req, res) => {
  const folder = findFolder(String(req.query.folderId || ""));
  if (!folder) return res.status(404).json({ error: "Папка не найдена." });
  const format = String(req.query.format || "windows").toLowerCase();
  if (!["windows", "linux", "smb", "json", "yaml"].includes(format)) {
    return res.status(400).json({ error: "Формат скрипта: windows, linux, smb, json или yaml." });
  }
  res.json({ format, folderId: folder.id, filename: `${folder.name.toLowerCase()}-acl.${format === "windows" ? "ps1" : format === "linux" ? "sh" : format === "smb" ? "conf" : format}`, script: generateScript(folder, format) });
});

app.post("/api/commands", asyncRoute(async (req, res) => {
  const command = String(req.body?.command || "").trim().toLowerCase();
  const responses = {
    help: "Қолжетімді командалар: help · status · scan-acl · whoami · diff · clear",
    whoami: "QORGAU\\A.Sarsenova · роль: Security Administrator · MFA: ACTIVE",
    status: `${store.server.name} · ONLINE · ${store.folders.length} ортақ бума · ${getSummary().quarantined} карантин`,
    clear: ""
  };

  if (command === "diff") {
    const snapshot = store.snapshots[0];
    if (!snapshot) return res.json({ command, output: "Снимков пока нет. Создайте снимок во вкладке «Права доступа»." });
    const differences = [];
    for (const folder of store.folders) {
      const saved = snapshot.folders.find((item) => item.id === folder.id);
      if (!saved) continue;
      const savedByName = new Map(saved.permissions.map((permission) => [permission.principal.toLocaleLowerCase(), permission]));
      const currentByName = new Map(folder.permissions.map((permission) => [permission.principal.toLocaleLowerCase(), permission]));
      for (const [key, permission] of currentByName) {
        const previous = savedByName.get(key);
        if (!previous) differences.push(`+GRANT ${folder.name}: ${permission.principal} · ${permission.role}`);
        else if (previous.role !== permission.role) differences.push(`~MODIFY ${folder.name}: ${permission.principal} · ${previous.role} → ${permission.role}`);
      }
      for (const [key, permission] of savedByName) {
        if (!currentByName.has(key)) differences.push(`-REVOKE ${folder.name}: ${permission.principal} · ${permission.role}`);
      }
    }
    return res.json({
      command,
      output: differences.length ? `Сравнение с «${snapshot.label}»:\n${differences.join("\n")}` : `ACL не изменился относительно снимка «${snapshot.label}».`
    });
  }

  if (command === "scan-acl") {
    const warnings = store.folders.filter((folder) =>
      folder.permissions.some((permission) => /all_employees/i.test(permission.principal))
    );
    const event = addEvent(
      "SCAN",
      "Qorgau Scanner",
      "Барлық бумалар",
      `ACL сканерлеуі аяқталды · ${store.folders.length} бума тексерілді · ${warnings.length} ескерту`,
      warnings.length ? "warning" : "success"
    );
    for (const folder of warnings) {
      addEvent("DENY", "Qorgau Scanner", folder.name, "Кең топқа берілген рұқсат тексеруді қажет етеді", "warning");
    }
    await persistStore();
    return res.json({
      command,
      output: `Сканерлеу аяқталды: ${store.folders.length} бума тексерілді, ${warnings.length} ескерту табылды.`,
      event
    });
  }
  if (!Object.prototype.hasOwnProperty.call(responses, command)) {
    return res.status(400).json({ error: `Белгісіз команда: ${command || "(бос)"}. Көмек үшін help жазыңыз.` });
  }
  res.json({ command, output: responses[command] });
}));

app.post("/api/attack", asyncRoute(async (req, res) => {
  const folder = findFolder("finance");
  if (!folder) return res.status(404).json({ error: "Finance папкасы табылмады." });
  if (folder.status === "quarantine") {
    return res.status(409).json({ error: "Finance бумасы карантинде тұр." });
  }
  createSnapshot("Перед симуляцией инцидента");
  folder.status = "quarantine";
  folder.quarantineReason = "Массалық файл өзгерту әрекеті · Guest_User";
  addEvent("WRITE_BURST", "Guest_User", folder.name, "Симуляция: 48 файлов записаны за 2 секунды · запись остановлена", "critical");
  addEvent("DENY_ALERT", "Guest_User", folder.name, "Жаппай файл өзгерту аномалиясы анықталды", "critical");
  const quarantineEvent = addEvent(
    "QUARANTINE",
    "Qorgau Zero-Trust",
    folder.name,
    "Read-Only Lock қосылды · Guest_User бұғатталды",
    "critical"
  );
  await persistStore();
  res.json({
    folder,
    summary: getSummary(),
    events: store.events.slice(0, 3),
    event: quarantineEvent
  });
}));

app.post("/api/quarantine/restore", asyncRoute(async (req, res) => {
  const folder = findFolder("finance");
  if (folder.status !== "quarantine") {
    return res.status(409).json({ error: "Finance бумасы карантинде емес." });
  }
  folder.status = "active";
  delete folder.quarantineReason;
  const event = addEvent("RESTORE", "A. Sәрсенова", folder.name, "Карантин алынды · қалыпты режим қалпына келді");
  await persistStore();
  res.json({ folder, summary: getSummary(), event });
}));

app.get("/api/report", (req, res) => {
  const format = String(req.query.format || "json").toLowerCase();
  const type = String(req.query.type || "").trim().toUpperCase();
  const search = String(req.query.search || "").trim().toLocaleLowerCase();
  const reportEvents = store.events.filter((event) => {
    const matchesType = !type || type === "ALL" || event.type === type;
    const matchesSearch = !search || `${event.admin} ${event.folder} ${event.details} ${event.type}`.toLocaleLowerCase().includes(search);
    return matchesType && matchesSearch;
  });
  const report = {
    title: "Qorgau · File Server Access Audit",
    generatedAt: new Date().toISOString(),
    server: store.server,
    summary: getSummary(),
    folders: store.folders,
    events: reportEvents,
    riskScore: getSummary().riskScore
  };
  if (format === "html") {
    const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
    })[character]);
    const rows = store.folders.map((folder) =>
      `<tr><td>${escapeHtml(folder.name)}</td><td>${escapeHtml(folder.path)}</td><td>${escapeHtml(folder.status)}</td><td>${folder.permissions.map((permission) => `${escapeHtml(permission.principal)} — ${escapeHtml(permission.role)}`).join("<br>")}</td></tr>`
    ).join("");
    const eventRows = reportEvents.map((event) =>
      `<tr><td>${escapeHtml(event.time)}</td><td>${escapeHtml(event.type)}</td><td>${escapeHtml(event.admin)}</td><td>${escapeHtml(event.folder)}</td><td>${escapeHtml(event.details)}</td></tr>`
    ).join("");
    const html = `<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Qorgau Audit Report</title><style>body{font:15px Arial,sans-serif;color:#17212a;margin:40px}h1,h2{color:#087f75}table{border-collapse:collapse;width:100%;margin:14px 0 28px}th,td{padding:9px;border:1px solid #dce5e4;text-align:left;vertical-align:top;font-size:12px}th{background:#eff6f4}footer{margin-top:28px;color:#60716e}@media print{body{margin:12mm}button{display:none}}</style><h1>Qorgau · Отчёт аудита</h1><p>${escapeHtml(store.server.name)} · ${escapeHtml(new Date().toLocaleString("ru-RU"))}</p><p>Risk score: ${report.riskScore}/100 · Событий: ${reportEvents.length}</p><h2>Состояние ACL</h2><table><thead><tr><th>Папка</th><th>Путь</th><th>Режим</th><th>Политики доступа</th></tr></thead><tbody>${rows}</tbody></table><h2>События аудита</h2><table><thead><tr><th>Время</th><th>Тип</th><th>Источник</th><th>Папка</th><th>Детали</th></tr></thead><tbody>${eventRows}</tbody></table><footer>Сформировано демонстрационным модулем Qorgau.</footer><script>window.print()</script></html>`;
    res.type("html").attachment("qorgau-access-report.html").send(html);
    return;
  }
  if (format !== "json") return res.status(400).json({ error: "Формат отчёта: json или html." });
  res.attachment("qorgau-access-report.json").json(report);
});

app.use("/api", (req, res) => res.status(404).json({ error: "API маршруты не найдены." }));
app.use((error, req, res, next) => {
  console.error(`[${new Date().toISOString()}] ${error.stack || error}`);
  if (res.headersSent) return next(error);
  const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
  res.status(status).json({ error: status === 400 ? "Некорректный JSON в запросе." : "Внутренняя ошибка сервера." });
});

async function start() {
  store = JSON.parse(await fs.readFile(STORE_PATH, "utf8"));
  if (!Array.isArray(store.snapshots)) store.snapshots = [];
  for (const folder of store.folders) {
    if (!Array.isArray(folder.permissions)) folder.permissions = [];
  }
  await expirePermissions();
  app.listen(PORT, () => {
    console.log(`Qorgau running at http://localhost:${PORT}`);
    console.log(`Loaded ${store.folders.length} folders and ${store.events.length} audit events.`);
  });
  setInterval(() => {
    expirePermissions().catch((error) => console.error("TTL expiration failed:", error));
  }, 1000).unref();
}

start().catch((error) => {
  console.error("Failed to start Qorgau:", error);
  process.exitCode = 1;
});
