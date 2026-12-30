// Minimal shell behavior: theme persistence and accessible mobile navigation.
const root = document.documentElement;
const themeKey = "kv-theme";

function currentTheme() {
  return root.getAttribute("data-theme") === "dark" ? "dark" : "light";
}

function syncThemeControls() {
  const dark = currentTheme() === "dark";
  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
    button.setAttribute("title", dark ? "Switch to light theme" : "Switch to dark theme");
    button.setAttribute("aria-pressed", dark ? "true" : "false");
  });
}

document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
  button.addEventListener("click", () => {
    const next = currentTheme() === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try {
      localStorage.setItem(themeKey, next);
    } catch (error) {
      // Storage can be unavailable; theme still applies to this page.
    }
    syncThemeControls();
  });
});
syncThemeControls();

const shell = document.querySelector("[data-app-shell]");
const navOpenButton = document.querySelector("[data-nav-toggle]");
const navCloseElements = document.querySelectorAll("[data-nav-close]");

function setNavOpen(open) {
  if (!shell) return;
  shell.setAttribute("data-nav-open", open ? "true" : "false");
  if (navOpenButton) navOpenButton.setAttribute("aria-expanded", open ? "true" : "false");
  if (open) {
    const firstLink = shell.querySelector("#app-sidebar a, #app-sidebar button");
    if (firstLink) firstLink.focus();
  } else if (navOpenButton) {
    navOpenButton.focus();
  }
}

if (shell && navOpenButton) {
  navOpenButton.addEventListener("click", () => {
    setNavOpen(shell.getAttribute("data-nav-open") !== "true");
  });
  navCloseElements.forEach((element) => {
    element.addEventListener("click", () => setNavOpen(false));
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && shell.getAttribute("data-nav-open") === "true") {
      setNavOpen(false);
    }
  });
}

const previewStatus = document.querySelector("[data-preview-status]");
document.querySelectorAll("[data-preview-action]").forEach((button) => {
  button.addEventListener("click", () => {
    if (previewStatus) {
      previewStatus.textContent = `Preview action: ${button.dataset.previewAction}`;
    }
  });
});
