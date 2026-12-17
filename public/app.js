const errorBox = document.getElementById("error");

function show(view) {
  document.querySelectorAll("[data-view]").forEach((el) => (el.hidden = el.dataset.view !== view));
  errorBox.textContent = "";
  const first = document.querySelector(`[data-view="${view}"] input`);
  if (first) first.focus();
}

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: { "content-type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

function formValues(form) {
  return Object.fromEntries(new FormData(form).entries());
}

function handleStep(data) {
  if (data.step === "enroll") {
    document.getElementById("secret").textContent = data.secret.match(/.{1,4}/g).join(" ");
    document.getElementById("otpauth").href = data.otpauth;
    show("enroll");
  } else if (data.step === "totp") {
    show("totp");
  } else {
    loadSession();
  }
}

async function loadSession() {
  try {
    const { email, events } = await api("GET", "/api/session");
    document.getElementById("userEmail").textContent = email;
    const list = document.getElementById("events");
    list.replaceChildren(
      ...events.map((e) => {
        const li = document.createElement("li");
        li.textContent = `${new Date(e.at).toLocaleString()} - ${e.event.replace(/_/g, " ")}`;
        return li;
      }),
    );
    show("home");
  } catch {
    show("signin");
  }
}

function bind(form, run) {
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      handleStep(await run(formValues(form)));
      form.reset();
    } catch (err) {
      errorBox.textContent = err.message;
    } finally {
      button.disabled = false;
    }
  });
}

bind(document.getElementById("signinForm"), (v) => api("POST", "/api/login", v));
bind(document.getElementById("registerForm"), (v) => api("POST", "/api/register", v));
document.querySelectorAll(".codeForm").forEach((form) => bind(form, (v) => api("POST", "/api/verify", v)));

document.querySelectorAll("[data-go]").forEach((b) => b.addEventListener("click", () => show(b.dataset.go)));

document.getElementById("logoutButton").addEventListener("click", async () => {
  await api("POST", "/api/logout");
  show("signin");
});

loadSession();
