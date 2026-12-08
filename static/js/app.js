document.addEventListener("DOMContentLoaded", () => {
  // Severity doughnut: colour by severity name, not by row order.
  const el = document.getElementById("severity-data"), cv = document.getElementById("severity");
  if (el && cv && window.Chart) {
    const colours = {Critical: "#f87171", High: "#f5a65b", Medium: "#43b8e8", Low: "#7ad9a0"};
    const rows = JSON.parse(el.textContent);
    new Chart(cv, {
      type: "doughnut",
      data: {labels: rows.map(x => x.severity),
             datasets: [{data: rows.map(x => x.count), backgroundColor: rows.map(x => colours[x.severity] || "#8aa0b8"), borderWidth: 0}]},
      options: {maintainAspectRatio: false, cutout: "70%",
                plugins: {legend: {position: "bottom", labels: {color: "#a8b7cb", usePointStyle: true}}}}
    });
  }
  // CSP forbids inline onclick, so wire the print button here.
  document.querySelectorAll("[data-print]").forEach(b => b.addEventListener("click", () => window.print()));
});
