// Client script of the Lathboard web front end: lists the shared notes.
async function loadShared() {
  const list = document.getElementById("shared");
  if (!list) {
    return;
  }
  const resp = await fetch("/api/shared", { credentials: "include" });
  const notes = await resp.json();
  for (const note of notes) {
    const item = document.createElement("li");
    item.innerHTML = "<b>" + note.title + "</b>: " + note.body;
    list.appendChild(item);
  }
}

loadShared();
