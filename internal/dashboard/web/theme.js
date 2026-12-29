// Apply the preference before styles load, including on a dark first visit.
(() => {
  const key = "aegis.theme";
  const system = window.matchMedia("(prefers-color-scheme: dark)");
  let choice = "system";
  try {
    const saved = localStorage.getItem(key);
    if (saved === "light" || saved === "dark") choice = saved;
  } catch {
    // Browser storage may be disabled.
  }

  function apply() {
    document.documentElement.dataset.theme =
      choice === "system" ? (system.matches ? "dark" : "light") : choice;
  }
  apply();
  system.addEventListener("change", apply);
  document.addEventListener("DOMContentLoaded", () => {
    const picker = document.getElementById("theme");
    picker.value = choice;
    picker.addEventListener("change", () => {
      choice = picker.value;
      apply();
      try {
        localStorage.setItem(key, choice);
      } catch {
        // The selection still works for this tab.
      }
    });
  });
})();
