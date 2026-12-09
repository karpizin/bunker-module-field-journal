// Exercise the real Console and Core with only fresh synthetic local state.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, mkdir, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const required = (name) => {
  assert.ok(process.env[name], `Set ${name}`);
  return resolve(process.env[name]);
};
const { chromium } = createRequire(import.meta.url)(required("FJ_PLAYWRIGHT"));
const python = required("FJ_PYTHON");
const mod = required("FJ_MODULE");
const core = required("FJ_CORE");
const consoleDir = required("FJ_CONSOLE");
const previous = process.env.FJ_PREVIOUS ? resolve(process.env.FJ_PREVIOUS) : null;
const scratch = await mkdtemp(join(tmpdir(), "field-journal-acceptance-"));
const children = [];
const proofHeader = "x-bunker-journal-session";
const password = randomBytes(20).toString("hex");
const bootstrap = randomBytes(32).toString("hex");
const rootKey = randomBytes(32).toString("hex");
const journalKey = createHmac("sha256", rootKey).update("bunker.module.jobs/v1:field-journal").digest("base64url");
const database = join(scratch, "journal.sqlite");

async function port() {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const result = server.address().port;
  await new Promise((done) => server.close(done));
  return result;
}

function start(label, program, args, cwd, env) {
  const child = spawn(program, args, { cwd, env: { PATH: process.env.PATH, HOME: scratch, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  const running = { child, label, log: "", ended: once(child, "close") };
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (data) => { running.log = (running.log + data).slice(-4500); });
  children.push(running);
  return running;
}

async function stop(process) {
  if (process.child.exitCode !== null || process.child.signalCode !== null) return;
  process.child.kill("SIGTERM");
  await Promise.race([process.ended, delay(3000, undefined, { ref: false })]);
  if (process.child.exitCode === null && process.child.signalCode === null) process.child.kill("SIGKILL");
  await process.ended;
}

async function waitFor(check, started, description) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (started.child.exitCode !== null) throw new Error(`${started.label}: ${started.log}`);
    try { if (await check()) return; } catch { /* Service may still be starting. */ }
    await delay(150);
  }
  throw new Error(`${description}: ${started.log}`);
}

const [journalPort, gatewayPort, consolePort] = await Promise.all([port(), port(), port()]);
assert.equal(new Set([journalPort, gatewayPort, consolePort]).size, 3);
const gateway = `http://127.0.0.1:${gatewayPort}`;
const consoleURL = `http://127.0.0.1:${consolePort}`;
const journalURL = `http://127.0.0.1:${journalPort}`;
const primary = `${consoleURL}/api/field-journal`;
const health = (url) => fetch(url, { signal: AbortSignal.timeout(500) }).then((response) => response.ok);
const startJournal = (db, source = mod) => start("journal", python, ["-B", "-m", "fieldjournal.app"], source, {
  FIELDJOURNAL_OBSERVATION_DB: db, FIELDJOURNAL_LISTEN_PORT: String(journalPort), BUNKER_MODULE_SIGNING_KEY: journalKey,
});

const modules = join(scratch, "modules");
const manifest = join(modules, "field-journal");
await mkdir(manifest, { recursive: true });
const disabledManifest = await readFile(join(mod, "module.yaml"), "utf8");
assert.match(disabledManifest, /^enabled: false$/m);
await writeFile(join(manifest, "module.yaml"), disabledManifest.replace(/^enabled: false$/m, "enabled: true"));
const gatewayProcess = start("gateway", core, [], scratch, {
  PORT: String(gatewayPort), BUNKER_BOOTSTRAP_TOKEN: bootstrap, BUNKER_AUTH_ALLOW_REGISTRATION: "true",
  BUNKER_MODULE_RUNTIME_ENABLED: "true", BUNKER_MODULES_DIR: modules, BUNKER_MODULE_HEALTH_INTERVAL_SECONDS: "1",
  BUNKER_MODULE_TOKEN_SECRET: rootKey, BUNKER_FIELD_JOURNAL_URL: journalURL,
  BUNKER_AUTH_DB_PATH: join(scratch, "auth.sqlite"), CHANNELS_DB_PATH: join(scratch, "channels.sqlite"),
  LLM_URL: "http://127.0.0.1:1", QDRANT_URL: "http://127.0.0.1:1", KIWIX_URL: "http://127.0.0.1:1",
});

async function coreJSON(path, method, body, token, expect = 200) {
  const headers = { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  const response = await fetch(`${gateway}/v1/${path}`, { method, headers, body: JSON.stringify(body) });
  const result = await response.json();
  assert.equal(response.status, expect, `${path}: ${JSON.stringify(result.error || {})}`);
  return result;
}

async function login(context, username) {
  const response = await context.request.post(`${consoleURL}/api/auth/login`, { data: { username, password } });
  assert.equal(response.status(), 200);
  const cookie = (await context.cookies()).find((cookie) => cookie.name === "bunker_session");
  assert.ok(cookie?.httpOnly && cookie.sameSite === "Strict");
  const session = await context.request.get(`${primary}/session`);
  assert.equal(session.status(), 200);
  const { proof, rights } = await session.json();
  assert.ok(proof && proof !== cookie.value);
  return { [proofHeader]: proof, rights };
}

async function call(context, headers, method, suffix = "", data, expect = 200) {
  const response = await context.request.fetch(`${primary}/observations${suffix}`, { method, headers, data });
  if (response.status() !== expect) assert.equal(response.status(), expect, `${method} ${suffix}: ${(await response.text()).slice(0, 450)}`);
  return response;
}

const pick = (headers) => ({ [proofHeader]: headers[proofHeader] });
let browser;
let previousPhotoSHA;
try {
  await waitFor(() => health(`${gateway}/v1/auth/bootstrap`), gatewayProcess, "initial Core");
  const alice = await coreJSON("auth/register", "POST", { username: "journal-alice", password, bootstrap_token: bootstrap }, null);
  const bob = await coreJSON("auth/register", "POST", { username: "journal-bob", password }, null);
  const grant = (scopes) => coreJSON("auth/module-scopes", "PUT", { user_id: bob.user.user_id, scopes }, alice.token);
  await grant(["field-journal.read"]);
  const png = execFileSync(python, ["-B", "-c", "from PIL import Image; import sys; Image.new('RGB',(16,8),'red').save(sys.stdout.buffer,'PNG')"]);
  const dataURL = `${gateway}/v1/modules/field-journal/observations`;
  const coreAuth = { Authorization: `Bearer ${alice.token}` };
  const waitForCore = () => waitFor(async () => (await fetch(dataURL, {
    headers: coreAuth, signal: AbortSignal.timeout(700),
  })).ok, gatewayProcess, "Core data plane");
  if (previous) {
    const old = startJournal(database, previous);
    await waitFor(() => health(`${journalURL}/health/ready`), old, "previous module startup");
    await waitForCore();
    const oldNote = await fetch(dataURL, { method: "POST", headers: { ...coreAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Before module upgrade", notes: "Legacy data" }) });
    assert.equal(oldNote.status, 201);
    const { result: { id } } = await oldNote.json();
    const photoURL = `${dataURL}/${id}/photos`;
    const oldPhoto = await fetch(photoURL, { method: "POST",
      headers: { ...coreAuth, "Content-Type": "application/octet-stream", "If-Match": '"1"' }, body: png });
    assert.equal(oldPhoto.status, 201);
    const { result: { photo } } = await oldPhoto.json();
    const jpeg = await fetch(`${photoURL}/${photo.id}`, { headers: coreAuth });
    assert.equal(jpeg.status, 200);
    previousPhotoSHA = createHash("sha256").update(Buffer.from(await jpeg.arrayBuffer())).digest("hex");
    await stop(old);
  }
  let journal = startJournal(database);
  await waitFor(() => health(`${journalURL}/health/ready`), journal, "module startup");
  await waitForCore();
  const web = start("console", process.execPath, [join(consoleDir, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(consolePort)], consoleDir, {
    BUNKER_GATEWAY_URL: gateway, NEXT_TELEMETRY_DISABLED: "1", NEXT_PUBLIC_BUNKER_FIELD_JOURNAL: "1",
  });
  await waitFor(() => health(`${consoleURL}/field-journal`), web, "Console startup");
  browser = await chromium.launch({ executablePath: required("FJ_BROWSER") });
  const outside = [];
  const pageErrors = [];
  async function context() {
    const result = await browser.newContext({ viewport: { width: 390, height: 844 }, locale: "en-US", acceptDownloads: true });
    result.setDefaultTimeout(8000);
    await result.route("**/*", (route) => {
      if (new URL(route.request().url()).origin === consoleURL) return route.continue();
      outside.push(new URL(route.request().url()).origin);
      return route.abort();
    });
    result.on("page", (page) => page.on("pageerror", (error) => pageErrors.push(error.message)));
    return result;
  }
  const a = await context(), b = await context();
  const aSession = await login(a, "journal-alice"), bSession = await login(b, "journal-bob");
  assert.deepEqual(bSession.rights, { read: true, edit: false, export: false });
  assert.equal((await a.request.get(`${primary}/session`)).headers()["cache-control"], "no-store, private");
  await call(b, pick(bSession), "GET", "/export", undefined, 403);
  await call(b, pick(bSession), "POST", "", { title: "Denied" }, 403);
  const page = await a.newPage();
  await page.goto(consoleURL);
  await page.getByRole("link", { name: /Field Journal|Полевой дневник/ }).click();
  await page.getByRole("heading", { name: /Field Journal|Полевой дневник/ }).waitFor();
  if (previous) await page.getByRole("heading", { name: "Before module upgrade" }).waitFor();
  await page.getByLabel(/^(Title|Заголовок)$/).fill("Alice private field note");
  await page.getByRole("button", { name: /Add note|Добавить запись/ }).click();
  const card = page.getByRole("article").filter({ hasText: "Alice private field note" });
  await card.getByRole("button", { name: /^(Photos|Фото)$/ }).click();
  await card.locator("input[type=file]").setInputFiles({ name: "sample.png", mimeType: "image/png", buffer: png });
  await card.getByRole("button", { name: /Attach photo|Добавить фото/ }).click();
  await card.getByRole("button", { name: /Open photo|Открыть фото/ }).click();
  await page.waitForFunction(() => [...document.images].some((image) => image.src.startsWith("blob:") && image.naturalWidth === 16));
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: /Download my ZIP|Скачать свой ZIP/ }).click();
  assert.equal((await download).suggestedFilename(), "field-journal.zip");
  await card.getByRole("button", { name: /^(Edit|Редактировать)$/ }).click();
  await page.getByLabel(/^(Note|Заметка)$/).fill("A durable follow-up");
  await page.getByRole("button", { name: /Save changes|Сохранить правки/ }).click();
  await card.getByText("A durable follow-up").waitFor();
  const { result: { items } } = await (await call(a, pick(aSession), "GET")).json();
  const aNote = items.find((item) => item.title === "Alice private field note");
  assert.equal(aNote.revision, 3);
  const { result: { items: [photo] } } = await (await call(a, pick(aSession), "GET", `/${aNote.id}/photos`)).json();
  const jpegPath = `/${aNote.id}/photos/${photo.id}`;
  const jpeg = await (await call(a, pick(aSession), "GET", jpegPath)).body();
  await call(b, pick(bSession), "GET", jpegPath, undefined, 404);
  if (previous) {
    const legacy = items.find((item) => item.title === "Before module upgrade");
    assert.equal(legacy.notes, "Legacy data");
    assert.equal(legacy.revision, 2);
    const path = `/${legacy.id}/photos`;
    const { result: { items: [legacyPhoto] } } = await (await call(a, pick(aSession), "GET", path)).json();
    const bytes = await (await call(a, pick(aSession), "GET", `${path}/${legacyPhoto.id}`)).body();
    assert.equal(createHash("sha256").update(bytes).digest("hex"), previousPhotoSHA);
  }
  await grant(["field-journal.read", "field-journal.edit", "field-journal.export.read"]);
  const bNote = await (await call(b, pick(bSession), "POST", "", { title: "Bob private field note" }, 201)).json();
  const kept = await (await call(b, pick(bSession), "GET")).json();
  assert.deepEqual(kept.result.items.map((item) => item.id), [bNote.result.id]);

  const staleTab = await a.newPage();
  await staleTab.goto(`${consoleURL}/field-journal`);
  await staleTab.getByRole("heading", { name: "Alice private field note" }).waitFor();
  await page.locator("header details summary").click();
  await page.getByRole("button", { name: /Sign out|Выйти/ }).click();
  await staleTab.getByRole("heading", { name: "Alice private field note" }).waitFor({ state: "hidden" });
  const switched = await login(a, "journal-bob");
  await call(a, pick(aSession), "GET", "", undefined, 401);
  await call(a, { ...pick(aSession), "If-Match": '"3"' }, "PUT", `/${aNote.id}`, { title: "Not saved", notes: "" }, 401);
  await staleTab.goto(`${consoleURL}/field-journal`);
  await staleTab.getByRole("heading", { name: "Bob private field note" }).waitFor();
  assert.equal(await staleTab.getByRole("heading", { name: "Alice private field note" }).count(), 0);
  assert.equal(await staleTab.locator('input[type="password"]').count(), 0);

  await stop(journal);
  journal = startJournal(database);
  await waitFor(() => health(`${journalURL}/health/ready`), journal, "restart");
  const afterRestart = await (await call(a, pick(switched), "GET")).json();
  assert.deepEqual(afterRestart, kept);
  const backupPath = join(scratch, "snapshot.sqlite");
  const restoredPath = join(scratch, "restored.sqlite");
  const report = (args) => JSON.parse(execFileSync(python, ["-B", "-m", "fieldjournal.backup", ...args], { cwd: mod, encoding: "utf8" }));
  const snapshot = report(["create", database, backupPath]);
  report(["restore", backupPath, restoredPath, "--sha256", snapshot.sha256]);
  await stop(journal);
  journal = startJournal(restoredPath);
  await waitFor(() => health(`${journalURL}/health/ready`), journal, "recovered module");
  const freshAlice = await login(b, "journal-alice");
  const restored = await (await call(b, pick(freshAlice), "GET")).json();
  assert.deepEqual(restored.result.items, items);
  assert.deepEqual(await (await call(b, pick(freshAlice), "GET", jpegPath)).body(), jpeg);
  assert.deepEqual(await (await call(a, pick(switched), "GET")).json(), kept);
  assert.deepEqual(outside, []);
  assert.deepEqual(pageErrors, []);
  process.stdout.write(JSON.stringify({ status: "passed", scratch, width: 390, external_browser_requests: 0,
    previous_data: !!previous, owners: 2, restarted: true, restored: true, snapshot_counts: snapshot.counts }) + "\n");
} catch (error) {
  console.error(error);
  for (const child of children) console.error(`${child.label}: ${child.log}`);
  process.exitCode = 1;
} finally {
  try { await browser?.close(); } finally { for (const child of children.reverse()) await stop(child); }
}
