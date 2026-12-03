const menuButton = document.querySelector(".menu-toggle");
const navigation = document.querySelector(".primary-nav");

if (menuButton && navigation) {
  menuButton.addEventListener("click", () => {
    const expanded = menuButton.getAttribute("aria-expanded") === "true";
    menuButton.setAttribute("aria-expanded", String(!expanded));
    navigation.classList.toggle("nav-open", !expanded);
  });
}

const historyFilters = document.querySelectorAll(".history-filter");
const historyRows = document.querySelectorAll(".history-row");
const filterEmpty = document.querySelector("#filter-empty");

historyFilters.forEach((filter) => {
  filter.addEventListener("click", () => {
    const selectedFilter = filter.dataset.filter;
    let visibleRows = 0;
    historyFilters.forEach((item) => item.classList.toggle("active", item === filter));
    historyRows.forEach((row) => {
      const visible = selectedFilter === "all" || row.dataset.verdict === selectedFilter;
      row.hidden = !visible;
      if (visible) visibleRows += 1;
    });
    if (filterEmpty) filterEmpty.hidden = visibleRows !== 0;
  });
});

const copyUrlButton = document.querySelector(".copy-url");
const copyFeedback = document.querySelector("#copy-feedback");

if (copyUrlButton && copyFeedback) {
  copyUrlButton.addEventListener("click", async () => {
    const value = copyUrlButton.dataset.copyText || "";
    try {
      await navigator.clipboard.writeText(value);
      copyFeedback.textContent = "Content copied.";
    } catch {
      const fallback = document.createElement("textarea");
      fallback.value = value;
      fallback.setAttribute("readonly", "");
      fallback.style.position = "fixed";
      fallback.style.opacity = "0";
      document.body.append(fallback);
      fallback.select();
      const copied = document.execCommand("copy");
      fallback.remove();
      copyFeedback.textContent = copied ? "Content copied." : "Could not copy the content.";
    }
  });
}
