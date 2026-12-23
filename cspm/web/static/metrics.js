"use strict";

for (const value of document.querySelectorAll('.metric [data-bs-toggle="tooltip"]')) {
  const hint = new bootstrap.Tooltip(value, { placement: "top" });
  value.addEventListener("keydown", (event) => {
    if (event.key === "Escape") hint.hide();
  });
}
