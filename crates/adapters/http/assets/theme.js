(function () {
  var key = "kv-theme";
  var stored = null;
  try {
    stored = window.localStorage.getItem(key);
  } catch (error) {
    stored = null;
  }
  var prefersDark =
    window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  var theme =
    stored === "dark" || stored === "light"
      ? stored
      : prefersDark
        ? "dark"
        : "light";
  document.documentElement.setAttribute("data-theme", theme);
})();
