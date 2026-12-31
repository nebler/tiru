// ---------------------------------------------------------------- theme
const themeBtn = document.querySelector<HTMLButtonElement>("#theme");
const isDark = () =>
  document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === "dark"
    : matchMedia("(prefers-color-scheme: dark)").matches;

const syncThemeBtn = () => {
  if (themeBtn) themeBtn.setAttribute("aria-pressed", String(isDark()));
};
syncThemeBtn();

themeBtn?.addEventListener("click", () => {
  document.documentElement.dataset.theme = isDark() ? "light" : "dark";
  syncThemeBtn();
  try { localStorage.setItem("theme", document.documentElement.dataset.theme); } catch { /* private mode */ }
});
