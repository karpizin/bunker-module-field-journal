const byId = (id) => document.getElementById(id);
let session;

async function request(active, path, body) {
  const headers = { Authorization: `Bearer ${active.token}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const result = await fetch(path, {
    headers, method: body === undefined ? "GET" : "POST", cache: "no-store",
    credentials: "omit", redirect: "error", signal: active.abort.signal,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (session !== active) throw new DOMException("Session changed", "AbortError");
  if (!result.ok) {
    const message = {401: "Токен недействителен или просрочен.", 403: "Нет прав на это действие.", 400: "Проверьте длину и формат записи.", 413: "Превышен размер."};
    throw new Error(message[result.status] || "Операция недоступна.");
  }
  return result;
}

function closeJournal() {
  session?.abort.abort();
  session = undefined;
  byId("notes").replaceChildren();
  byId("note").reset();
  byId("access").reset();
  byId("workspace").hidden = true;
  byId("access").hidden = false;
  byId("status").textContent = "";
}

function run(action) {
  return async (event) => {
    event.preventDefault();
    try { await action(event); } catch (error) {
      if (error.name !== "AbortError") byId("status").textContent = error.message;
    }
  };
}

async function loadNotes(active, after) {
  const suffix = after ? `?after=${encodeURIComponent(after)}` : "";
  const { result } = await (await request(active, "/v1/observations" + suffix)).json();
  if (session !== active) throw new DOMException("Session changed", "AbortError");
  const rows = result.items.map(({ title, notes, updated_at }) => {
    const item = document.createElement("li");
    const heading = document.createElement("strong");
    const when = document.createElement("time");
    const text = document.createElement("p");
    heading.textContent = title;
    when.dateTime = updated_at;
    when.textContent = new Date(updated_at).toLocaleString("ru-RU");
    text.textContent = notes;
    item.append(heading, text, when);
    return item;
  });
  if (after) byId("notes").append(...rows);
  else byId("notes").replaceChildren(...rows);
  active.next = result.next;
  byId("more").hidden = !active.next;
  byId("status").textContent = rows.length > 0 ? "" : "Пока нет записей.";
}

byId("access").addEventListener("submit", run(async () => {
  const token = byId("token").value.trim();
  closeJournal();
  const active = { token, abort: new AbortController() };
  session = active;
  await loadNotes(active);
  byId("access").hidden = true;
  byId("workspace").hidden = false;
}));
byId("note").addEventListener("submit", run(async (event) => {
  const active = session;
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  try {
    await request(active, "/v1/observations", { title: byId("title").value, notes: byId("body").value });
    byId("note").reset();
    await loadNotes(active);
  } finally { button.disabled = false; }
}));
byId("export").addEventListener("click", run(async () => {
  const active = session;
  const archive = await (await request(active, "/v1/observations/export")).blob();
  if (session !== active) return;
  const link = document.createElement("a");
  link.href = URL.createObjectURL(archive);
  link.download = "field-journal.zip";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}));
byId("more").addEventListener("click", run(async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try { await loadNotes(session, session.next); } finally { button.disabled = false; }
}));
byId("close").addEventListener("click", closeJournal);
