const STORE = "safe-vault",
  ITER = 600000;
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(),
  dec = new TextDecoder();
const b64 = (buf) => {
  let s = "";
  new Uint8Array(buf).forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s);
};
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
let key = null,
  salt = null,
  items = [],
  timer;

const say = (text) => ($("status").textContent = text);

async function deriveKey(password, s) {
  const base = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: s, iterations: ITER, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function save(next) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(JSON.stringify(next))
  );
  localStorage.setItem(
    STORE,
    JSON.stringify({ salt: b64(salt), iv: b64(iv), data: b64(data) })
  );
  items = next;
  refresh();
}

function refresh() {
  const saved = localStorage.getItem(STORE);
  $("cipher").textContent = saved || "Пока пусто";
  const open = !!key;
  $("auth").hidden = open;
  $("vault").hidden = !open;
  $("authTitle").textContent = saved
    ? "Откройте хранилище"
    : "Создайте хранилище";
  $("authBtn").textContent = saved ? "Открыть" : "Создать хранилище";
  $("repeatBox").hidden = !!saved;
  $("reset").hidden = !saved;
  render();
}

function button(text, action, cls = "alt") {
  const b = document.createElement("button");
  b.type = "button";
  b.className = cls;
  b.textContent = text;
  b.onclick = action;
  return b;
}

function render() {
  const q = $("search").value.toLowerCase();
  $("list").replaceChildren();
  const found = items.filter((i) =>
    (i.site + " " + i.login).toLowerCase().includes(q)
  );
  if (key && !found.length) {
    const li = document.createElement("li");
    li.textContent = items.length
      ? "Ничего не найдено"
      : "Записей пока нет. Добавьте первую выше.";
    $("list").append(li);
  }
  found.forEach((item) => {
    const li = document.createElement("li"),
      info = document.createElement("div"),
      actions = document.createElement("div");
    info.className = "info";
    actions.className = "row";
    const text = (hidden) =>
      `${item.site} | ${item.login} | ${hidden ? "••••••••" : item.pass}`;
    info.textContent = text(true);
    let hidden = true;
    actions.append(
      button("Показать / скрыть", () => {
        hidden = !hidden;
        info.textContent = text(hidden);
      }),
      button("Копировать", async () => {
        try {
          await navigator.clipboard.writeText(item.pass);
          say("Пароль скопирован");
        } catch {
          say("Не удалось скопировать. Покажите пароль и скопируйте вручную.");
        }
      }),
      button(
        "Удалить",
        () => {
          if (confirm(`Удалить запись «${item.site}»?`))
            save(items.filter((i) => i !== item));
        },
        "link danger"
      )
    );
    li.append(info, actions);
    $("list").append(li);
  });
}

function lock() {
  key = salt = null;
  items = [];
  clearTimeout(timer);
  $("addForm").reset();
  $("search").value = "";
  $("lenOut").textContent = 16;
  refresh();
  say("Хранилище заблокировано");
}

function idle() {
  clearTimeout(timer);
  if (key) timer = setTimeout(lock, 3 * 60 * 1000);
}
["click", "keydown", "input"].forEach((e) =>
  document.addEventListener(e, idle)
);

$("authForm").onsubmit = async (e) => {
  e.preventDefault();
  const password = $("master").value;
  const saved = localStorage.getItem(STORE);
  if (!saved && password.length < 10) return say("Нужно не меньше 10 символов");
  if (!saved && password !== $("repeat").value)
    return say("Пароли не совпадают");
  $("authBtn").disabled = true;
  say("Вычисляю ключ…");
  try {
    if (saved) {
      const v = JSON.parse(saved);
      salt = unb64(v.salt);
      const k = await deriveKey(password, salt);
      const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64(v.iv) },
        k,
        unb64(v.data)
      );
      items = JSON.parse(dec.decode(plain));
      key = k;
      refresh();
    } else {
      salt = crypto.getRandomValues(new Uint8Array(16));
      key = await deriveKey(password, salt);
      await save([]);
    }
    $("authForm").reset();
    idle();
    say("Хранилище открыто");
  } catch {
    key = null;
    say("Не удалось открыть: неверный пароль или повреждённые данные");
  }
  $("authBtn").disabled = false;
};

$("addForm").onsubmit = async (e) => {
  e.preventDefault();
  await save([
    ...items,
    { site: $("site").value, login: $("login").value, pass: $("pass").value },
  ]);
  $("addForm").reset();
  $("lenOut").textContent = 16;
  say("Запись сохранена");
};

function randomInt(n) {
  const limit = Math.floor(2 ** 32 / n) * n,
    a = new Uint32Array(1);
  do crypto.getRandomValues(a);
  while (a[0] >= limit);
  return a[0] % n;
}

$("gen").onclick = () => {
  const chars =
    "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_";
  $("pass").value = Array.from(
    { length: +$("len").value },
    () => chars[randomInt(chars.length)]
  ).join("");
};
$("len").oninput = () => ($("lenOut").textContent = $("len").value);
$("search").oninput = render;
$("lock").onclick = lock;
$("reset").onclick = () => {
  if (confirm("Удалить хранилище и все записи? Это нельзя отменить.")) {
    localStorage.removeItem(STORE);
    refresh();
    say("Хранилище удалено");
  }
};
refresh();
