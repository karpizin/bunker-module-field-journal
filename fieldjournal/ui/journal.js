const byId = (id) => document.getElementById(id);
let session;
let previewUrl;

async function request(active, path, { method = "GET", body, revision } = {}) {
  const headers = { Authorization: `Bearer ${active.token}` };
  const binary = body instanceof Blob;
  if (body !== undefined) headers["Content-Type"] = binary ? "application/octet-stream" : "application/json";
  if (revision !== undefined) headers["If-Match"] = `"${revision}"`;
  const result = await fetch(path, {
    headers, method, cache: "no-store",
    credentials: "omit", redirect: "error", signal: active.abort.signal,
    body: binary || body === undefined ? body : JSON.stringify(body),
  });
  if (session !== active) throw new DOMException("Session changed", "AbortError");
  if (!result.ok) {
    const photo = path.includes("/photos");
    const message = {
      400: "Проверьте длину и формат записи.",
      401: "Токен недействителен или просрочен.",
      403: "Нет прав на это действие.",
      404: "Запись больше недоступна. Откройте дневник заново, чтобы обновить список.",
      412: photo
        ? "Запись уже изменилась. Откройте дневник заново перед изменением вложений."
        : method === "DELETE"
        ? "Запись уже изменилась. Обновите список, открыв дневник заново, прежде чем удалить её."
        : "Запись уже изменилась. Ваши правки не сохранены. Скопируйте текст перед отменой правки или повторным открытием дневника.",
      413: photo ? "Файл слишком большой или достигнут лимит вложений записи." : "Превышен размер.",
      422: "Не удалось обработать фото. Выберите обычный JPEG или PNG допустимого размера.",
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
  for (const control of byId("notes").querySelectorAll("button, input[type=file]")) {
    control.disabled = busy || Boolean(active?.editing);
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
  if (byId("photo-preview").open) byId("photo-preview").close();
  clearPhotoPreview();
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

function clearPhotoPreview() {
  byId("preview-image").removeAttribute("src");
  if (previewUrl) URL.revokeObjectURL(previewUrl);
  previewUrl = undefined;
}

function gallery(active, id, readRevision, updateRevision) {
  const path = `/v1/observations/${id}/photos`;
  const canOpen = () => session === active && !active.busy && !active.editing;
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.textContent = "Фото";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", `photos-${id}`);
  const panel = document.createElement("div");
  panel.id = `photos-${id}`;
  panel.className = "photo-panel";
  panel.hidden = true;
  const list = document.createElement("ul");
  list.setAttribute("aria-label", "Вложения записи");
  const empty = document.createElement("p");
  empty.textContent = "У записи пока нет фото.";
  const form = document.createElement("form");
  const label = document.createElement("label");
  label.textContent = "JPEG или PNG, до 8 МиБ";
  const file = document.createElement("input");
  file.type = "file";
  file.required = true;
  file.accept = "image/jpeg,image/png";
  label.append(file);
  const add = document.createElement("button");
  add.textContent = "Добавить фото";
  form.append(label, add);
  panel.append(empty, list, form);
  let photos = [];

  function render() {
    list.replaceChildren(...photos.map(({ id: photoId, width, height }, index) => {
      const item = document.createElement("li");
      const photoPath = `${path}/${photoId}`;
      const actions = document.createElement("div");
      actions.className = "actions entry-actions";
      const open = document.createElement("button");
      open.textContent = `Открыть фото ${index + 1}`;
      open.addEventListener("click", run(async () => {
        if (!canOpen()) return;
        await withBusy(active, async () => {
          const blob = await (await request(active, photoPath)).blob();
          if (session !== active) return;
          clearPhotoPreview();
          previewUrl = URL.createObjectURL(blob);
          byId("preview-image").src = previewUrl;
          byId("photo-preview").showModal();
        });
      }));
      const remove = document.createElement("button");
      remove.textContent = `Удалить фото ${index + 1}`;
      remove.addEventListener("click", run(async () => {
        if (!canOpen() || !window.confirm("Удалить это фото из записи?")) return;
        await withBusy(active, async () => {
          const { result } = await (await request(active, photoPath,
            { method: "DELETE", revision: readRevision() })).json();
          if (session !== active) return;
          updateRevision(result.revision);
          photos = photos.filter((photo) => photo.id !== photoId);
          render();
          byId("status").textContent = "Фото удалено.";
        });
        if (session === active) toggle.focus();
      }));
      actions.append(open, remove);
      item.append(`${width} × ${height}`, actions);
      return item;
    }));
    empty.hidden = Boolean(photos.length);
  }

  toggle.addEventListener("click", run(async () => {
    if (!canOpen()) return;
    if (!panel.hidden) {
      panel.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
      return;
    }
    await withBusy(active, async () => {
      const { result } = await (await request(active, path)).json();
      if (session !== active) return;
      photos = result.items;
      render();
      panel.hidden = false;
      toggle.setAttribute("aria-expanded", "true");
    });
  }));
  form.addEventListener("submit", run(async () => {
    if (!canOpen() || !file.files.length) return;
    const body = file.files[0];
    if (body.size > 8 * 1024 * 1024) throw new Error("Выберите фото размером до 8 МиБ.");
    await withBusy(active, async () => {
      const { result } = await (await request(active, path,
        { method: "POST", body, revision: readRevision() })).json();
      if (session !== active) return;
      updateRevision(result.revision);
      form.reset();
      photos.push(result.photo);
      render();
      byId("status").textContent = "Фото добавлено.";
    });
  }));
  return { toggle, panel };
}

async function loadNotes(active, after) {
  const suffix = after ? `?after=${encodeURIComponent(after)}` : "";
  const { result } = await (await request(active, "/v1/observations" + suffix)).json();
  if (session !== active) throw new DOMException("Session changed", "AbortError");
  const rows = result.items.map(({ id, title, notes, revision, updated_at }) => {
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
    const photos = gallery(active, id, () => revision, (current) => { revision = current; });
    actions.append(edit, remove, photos.toggle);
    item.append(heading, text, when, actions, photos.panel);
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
byId("photo-preview").addEventListener("close", clearPhotoPreview);
byId("close-preview").addEventListener("click", () => byId("photo-preview").close());
