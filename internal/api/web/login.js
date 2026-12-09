"use strict";

const form = document.querySelector("#login-form");
const errorBox = document.querySelector("#login-error");
const csrfToken = document.querySelector('meta[name="csrf-token"]').content;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  errorBox.textContent = "";
  const submit = form.querySelector("button[type=submit]");
  submit.disabled = true;
  try {
    const response = await fetch("/api/v1/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
      body: JSON.stringify({
        username: form.elements.username.value,
        password: form.elements.password.value
      })
    });
    if (response.ok) {
      window.location.assign("/");
      return;
    }
    const data = await response.json().catch(() => ({}));
    errorBox.textContent = response.status === 429
      ? "Too many attempts. Wait 15 minutes before trying again."
      : (data.error || "Invalid username or password.");
  } catch (_) {
    errorBox.textContent = "Unable to reach the local service. Try again.";
  } finally {
    submit.disabled = false;
  }
});
