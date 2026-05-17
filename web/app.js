const state = {
  token: localStorage.getItem("token") || "",
  user: JSON.parse(localStorage.getItem("user") || "null"),
};

const output = document.querySelector("#output");
const welcome = document.querySelector("#welcome");
const profileCard = document.querySelector("#profileCard");
const usersList = document.querySelector("#usersList");

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((item) => item.classList.remove("active"));
    tab.classList.add("active");
    const active = tab.dataset.tab;
    document.querySelector("#signupForm").classList.toggle("hidden", active !== "signup");
    document.querySelector("#loginForm").classList.toggle("hidden", active !== "login");
  });
});

document.querySelector("#signupForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  await request("/signup", { method: "POST", body: data, saveSession: true });
});

document.querySelector("#loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  await request("/login", { method: "POST", body: data, saveSession: true });
});

document.querySelector("#profileBtn").addEventListener("click", async () => {
  const data = await request("/profile", { auth: true });
  if (data && !data.error) renderProfile(data);
});

document.querySelector("#usersBtn").addEventListener("click", async () => {
  const data = await request("/users", { auth: true });
  if (Array.isArray(data)) renderUsers(data);
});

document.querySelector("#logoutBtn").addEventListener("click", () => {
  state.token = "";
  state.user = null;
  localStorage.removeItem("token");
  localStorage.removeItem("user");
  renderSession();
  renderUsers([]);
  print({ message: "Logged out" });
});

document.querySelector("#clearBtn").addEventListener("click", () => {
  print({ message: "Console cleared" });
});

async function request(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (options.auth) headers.Authorization = `Bearer ${state.token}`;

  try {
    const response = await fetch(path, {
      method: options.method || "GET",
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const data = await response.json();
    print({ status: response.status, endpoint: path, response: data });

    if (options.saveSession && response.ok) {
      state.token = data.token;
      state.user = data.user;
      localStorage.setItem("token", data.token);
      localStorage.setItem("user", JSON.stringify(data.user));
      renderSession();
      renderProfile(data.user);
    }

    return data;
  } catch (error) {
    print({ endpoint: path, error: error.message });
    return null;
  }
}

function renderSession() {
  if (!state.user) {
    welcome.textContent = "Not signed in";
    profileCard.innerHTML = `
      <span class="avatar">?</span>
      <div><strong>Profile will appear here</strong><small>Login, then fetch your protected profile.</small></div>
    `;
    return;
  }

  welcome.textContent = `${state.user.name} - ${state.user.role}`;
}

function renderProfile(user) {
  profileCard.innerHTML = `
    <span class="avatar">${escapeHTML(user.name.slice(0, 1).toUpperCase())}</span>
    <div>
      <strong>${escapeHTML(user.name)}</strong>
      <small>${escapeHTML(user.email)} - ${escapeHTML(user.role)}</small>
    </div>
  `;
}

function renderUsers(users) {
  if (!users.length) {
    usersList.innerHTML = "";
    return;
  }

  usersList.innerHTML = users.map((user) => `
    <div class="user-row">
      <div>
        <strong>${escapeHTML(user.name)}</strong>
        <small>${escapeHTML(user.email)}</small>
      </div>
      <span class="role ${user.role === "admin" ? "admin" : ""}">${escapeHTML(user.role)}</span>
    </div>
  `).join("");
}

function print(value) {
  output.textContent = JSON.stringify(value, null, 2);
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#039;",
  }[char]));
}

renderSession();
