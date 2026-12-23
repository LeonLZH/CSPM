"use strict";

const chartPanel = document.querySelector("[data-charts]");

if (chartPanel && window.Chart) {
  const data = JSON.parse(chartPanel.dataset.charts);
  const outcomeColors = {
    PASS: "#00985f",
    FAIL: "#cb2030",
    ERROR: "#993057",
    NOT_APPLICABLE: "#86948c",
    MANUAL_REVIEW: "#e4a307",
  };
  const riskColors = {
    "Very Low": "#83cfac",
    Low: "#00985f",
    Moderate: "#e4a307",
    High: "#d95536",
    "Very High": "#be1526",
    "Pending Assessment": "#00969c",
  };
  Chart.defaults.color = "#58655e";
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.borderColor = "#e9efeb";
  const common = {
    responsive: true,
    maintainAspectRatio: false,
    animation: window.matchMedia("(prefers-reduced-motion: reduce)").matches
      ? false : { duration: 340, easing: "easeOutCubic" },
    plugins: { legend: { display: false } },
  };

  function draw(id, type, values, labels, colors, options) {
    new Chart(document.getElementById(id), {
      type,
      data: { labels: labels.map((label) => label.replaceAll("_", " ")), datasets: [{
        data: labels.map((label) => values[label]),
        backgroundColor: Array.isArray(colors) ? colors : labels.map((label) => colors[label]),
        borderWidth: type === "doughnut" ? 2 : 0,
        borderColor: "#ffffff",
        borderRadius: type === "bar" ? 16 : 0,
        borderSkipped: false,
        maxBarThickness: 22,
        minBarLength: 0,
      }] },
      options: { ...common, ...options },
    });
  }

  draw("cis-chart", "doughnut", data.cis, Object.keys(outcomeColors), outcomeColors, { cutout: "70%" });
  const serviceLabels = Object.keys(data.services).sort((a, b) => data.services[b] - data.services[a]);
  draw("services-chart", "bar", data.services, serviceLabels, serviceLabels.map(() => "#00969c"), {
    indexAxis: "y",
    scales: { x: { beginAtZero: true, ticks: { precision: 0 } }, y: { grid: { display: false } } },
  });
  draw("nist-chart", "bar", data.nist, Object.keys(riskColors), riskColors, {
    scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } },
  });
}
