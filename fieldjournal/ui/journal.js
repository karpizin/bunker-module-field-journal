const byId = (id) => document.getElementById(id);
let session;

async function request(active, path, { method = "GET", body, revision } = {}) {
  const headers = { Authorization: `Bearer ${active.token}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (revision !== undefined) headers["If-Match"] = `"${revision}"`;
  const result = await fetch(path, {
    headers, method, cache: "no-store",
    credentials: "omit", redirect: "error", signal: active.abort.signal,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (session !== active) throw new DOMException("Session changed", "AbortError");
  if (!result.ok) {
    const message = {
      400: "Проверьте длину и формат записи.",
      401: "Токен недействителен или просрочен.",
      403: "Нет прав на это действие.",
      404: "Запись больше недоступна. Откройте дневник заново, чтобы обновить список.",
      412: method === "DELETE"
        ? "Запись уже изменилась. Обновите список, открыв дневник заново, прежде чем удалить её."
        : "Запись уже изменилась. Ваши правки не сохранены. Скопируйте текст перед отменой правки или повторным открытием дневника.",
      413: "Превышен размер.",
    };
    throw new Error(message[result.status] || "Операция недоступна.");
  }
  return result;
}

function syncControls(active) {
  const busy = Boolean(active?.busy);
  byId("save-note").disabled = busy;
  byId("cancel-edit").disabled = busy;
  byId("more").disabled = busy || Boolean(active?.editing);
  for (const button of byId("notes").querySelectorAll("button")) {
    button.disabled = busy || Boolean(active?.editing);
  }
}

function resetEditor(active) {
  if (active) active.editing = null;
  byId("note").reset();
  byId("save-note").textContent = "Добавить запись";
  byId("cancel-edit").hidden = true;
  syncControls(active);
}

async function withBusy(active, action) {
  if (session !== active || active.busy) return;
  active.busy = true;
  syncControls(active);
  try { await action(); } finally {
    active.busy = false;
    if (session === active) syncControls(active);
  }
}

function closeJournal() {
  session?.abort.abort();
  session = undefined;
  byId("notes").replaceChildren();
  resetEditor();
  byId("more").hidden = true;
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
  const rows = result.items.map((entry) => {
    const { id, title, notes, revision, updated_at } = entry;
    const item = document.createElement("li");
    const heading = document.createElement("strong");
    const when = document.createElement("time");
    const text = document.createElement("p");
    heading.textContent = title;
    when.dateTime = updated_at;
    when.textContent = new Date(updated_at).toLocaleString("ru-RU");
    text.textContent = notes;
    const actions = document.createElement("div");
    actions.className = "actions entry-actions";
    const edit = document.createElement("button");
    edit.type = "button";
    edit.textContent = "Редактировать";
    edit.addEventListener("click", () => {
      if (session !== active || active.busy || active.editing) return;
      if ((byId("title").value || byId("body").value)
          && !window.confirm("Отменить черновик новой записи и перейти к редактированию?")) return;
      active.editing = { id, revision };
      byId("title").value = title;
      byId("body").value = notes;
      byId("save-note").textContent = "Сохранить правки";
      byId("cancel-edit").hidden = false;
      byId("status").textContent = "";
      syncControls(active);
      byId("title").focus();
    });
    const remove = document.createElement("button");
    remove.type = "button";
    remove.textContent = "Удалить";
    remove.addEventListener("click", run(async () => {
      if (session !== active || active.busy || active.editing) return;
      if (!window.confirm(`Удалить запись «${title}» вместе с её вложениями?`)) return;
      await withBusy(active, async () => {
        await request(active, `/v1/observations/${id}`, { method: "DELETE", revision });
        await loadNotes(active);
      });
    }));
    actions.append(edit, remove);
    item.append(heading, text, when, actions);
    return item;
  });
  if (after) byId("notes").append(...rows);
  else byId("notes").replaceChildren(...rows);
  active.next = result.next;
  byId("more").hidden = !active.next;
  syncControls(active);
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
byId("note").addEventListener("submit", run(async () => {
  const active = session;
  if (!active) return;
  await withBusy(active, async () => {
    const body = { title: byId("title").value, notes: byId("body").value };
    const edit = active.editing;
    if (edit) {
      await request(active, `/v1/observations/${edit.id}`, { method: "PUT", body, revision: edit.revision });
    } else {
      await request(active, "/v1/observations", { method: "POST", body });
    }
    resetEditor(active);
    await loadNotes(active);
  });
}));
byId("cancel-edit").addEventListener("click", run(async () => {
  const active = session;
  if (!active) return;
  await withBusy(active, async () => {
    resetEditor(active);
    await loadNotes(active);
  });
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
byId("more").addEventListener("click", run(async () => {
  const active = session;
  if (active?.next && !active.editing) {
    await withBusy(active, () => loadNotes(active, active.next));
  }
}));
byId("close").addEventListener("click", closeJournal);
