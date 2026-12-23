"use strict";

const connectionForm = document.querySelector("[data-check-connection]");
if (connectionForm) {
  connectionForm.addEventListener("submit", () => {
    const button = connectionForm.querySelector("button");
    button.disabled = true;
    button.textContent = "Verifying connection…";
  });
}

const scanForm = document.querySelector("#scan-form");
if (scanForm) {
  const modal = document.querySelector("#confirm-scan");
  const start = document.querySelector("#confirm-start");

  function restoreSettings() {
    let saved = JSON.parse(scanForm.dataset.settings);
    if (!saved) {
      try {
        saved = JSON.parse(localStorage.getItem(scanForm.dataset.settingsKey));
      } catch {
        return;
      }
    }
    if (!saved) return;
    for (const type of ["control", "region"]) {
      const choices = saved[type];
      if (!Array.isArray(choices)) continue;
      // Keep selected mode even if every previously enabled Region disappeared.
      scanForm.elements[type + "_mode"].value = "selected";
      scanForm.querySelectorAll('input[name="' + type + '"]').forEach((input) => {
        input.checked = choices.includes(input.value);
      });
    }
    const workers = scanForm.elements.workers;
    if ([...workers.options].some((option) => option.value === String(saved.workers))) {
      workers.value = String(saved.workers);
    }
  }

  // Browser Back can restore a submitted form with a consumed token.
  window.addEventListener("pageshow", (event) => {
    if (event.persisted && scanForm.dataset.submitted) window.location.reload();
  });

  function isAll(type) {
    return scanForm.querySelector('input[name="' + type + '_mode"]:checked').value === "all";
  }

  function updateSelection() {
    for (const type of ["control", "region"]) {
      const list = scanForm.querySelector('[data-scope-list="' + type + '"]');
      list.hidden = isAll(type);
      list.querySelectorAll("input").forEach((input) => { input.disabled = list.hidden; });
    }
  }

  function scopeCount(type) {
    return isAll(type) ? Number(modal.dataset[type + "Count"]) :
      scanForm.querySelectorAll('input[name="' + type + '"]:checked').length;
  }

  scanForm.addEventListener("change", updateSelection);
  modal.addEventListener("show.bs.modal", () => {
    const controls = scopeCount("control");
    const regions = scopeCount("region");
    const workers = Math.min(Number(document.querySelector("#workers").value), regions);
    const quantity = (count, label) => count + " " + label + (count === 1 ? "" : "s");
    start.disabled = controls < 1 || regions < 1;
    document.querySelector("#scope-summary").textContent = start.disabled
      ? "Select at least one CIS control and one AWS Region."
      : quantity(controls, "control") + " across " + quantity(regions, "Region")
        + " with up to " + quantity(workers, "active worker") + ".";
  });
  scanForm.addEventListener("submit", (event) => {
    if (scanForm.dataset.submitted || event.submitter !== start) {
      event.preventDefault();
      return;
    }
    scanForm.dataset.submitted = "1";
    start.textContent = "Submitting…";
  });
  restoreSettings();
  updateSelection();
}

const panel = document.querySelector("#scan-job");
if (panel) {
  if (panel.dataset.settingsKey) {
    try {
      localStorage.setItem(panel.dataset.settingsKey, panel.dataset.settings);
    } catch {
      // Flask still remembers the settings for the current session.
    }
  }
  const labels = {
    queued: "Queued",
    scanning: "Collecting AWS evidence",
    saving: "Saving to MySQL",
    committed: "Committed to MySQL",
    failed: "Scan failed",
  };
  async function updateJob() {
    try {
      const response = await fetch(panel.dataset.url, {cache: "no-store"});
      if (response.status === 404) {
        document.querySelector("#job-error").textContent = "This job is unavailable. Check Scan History for committed results.";
        return;
      }
      if (!response.ok) {
        throw new Error();
      }
      const job = await response.json();
      document.querySelector("#job-status").textContent = labels[job.status];
      document.querySelector("#job-progress").value = job.completed;
      document.querySelector("#job-count").textContent = job.completed + " of " + job.total
        + " controls · " + job.elapsed_seconds + "s elapsed";
      document.querySelector("#job-control").textContent = job.current_control
        ? "Last completed · " + job.current_control : "";
      document.querySelector("#job-error").textContent = job.error || "";
      if (job.scan_url && job.status === "committed") {
        const link = document.querySelector("#job-result");
        link.href = job.scan_url;
        link.hidden = false;
        document.querySelector("#job-outcomes").textContent = Object.entries(job.counts)
          .map(([status, count]) => status.replaceAll("_", " ") + " " + count).join(" · ");
      }
      if (job.status === "failed" || job.status === "committed") {
        return;
      }
    } catch {
      document.querySelector("#job-error").textContent = "Progress is temporarily unavailable. Reconnecting…";
    }
    window.setTimeout(updateJob, 1500);
  }
  updateJob();
}
