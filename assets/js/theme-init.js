(function () {
  "use strict";
  try {
    var saved = window.localStorage.getItem("railshield-theme");
    var theme = saved === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", theme);
  } catch (_err) {
    document.documentElement.setAttribute("data-theme", "light");
  }
})();
