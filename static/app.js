const form = document.querySelector("#scan-form");
const emailInput = document.querySelector("#email-input");
const scanButton = document.querySelector("#scan-button");
const formError = document.querySelector("#form-error");
const resultPanel = document.querySelector("#result-panel");
const historyList = document.querySelector("#history-list");
const charCount = document.querySelector("#char-count");

emailInput.addEventListener("input", () => {
  charCount.textContent = `${emailInput.value.length.toLocaleString()} / 20,000`;
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  formError.hidden = true;
  scanButton.disabled = true;
  scanButton.querySelector("span").textContent = "Analyzing...";
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailInput.value }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "The scan could not be completed.");
    renderResult(result);
    await loadHistory();
    resultPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (error) {
    formError.textContent = error.message || "Unable to reach the local scanner. Try again.";
    formError.hidden = false;
  } finally {
    scanButton.disabled = false;
    scanButton.querySelector("span").textContent = "Scan for threats";
  }
});

document.querySelector("#clear-result").addEventListener("click", () => {
  resultPanel.hidden = true;
});

function renderResult(result) {
  const score = Math.max(0, Math.min(100, Number(result.risk_score) || 0));
  const level = result.risk_level.toLowerCase();
  document.querySelector("#risk-score").textContent = score;
  document.querySelector("#risk-badge").textContent = `${result.risk_level.toUpperCase()} RISK`;
  document.querySelector("#risk-badge").className = `risk-badge ${level}`;
  document.querySelector("#verdict-title").textContent = result.verdict;
  document.querySelector("#verdict-copy").textContent =
    level === "low"
      ? "No strong warning signs were detected. Always verify unexpected requests through a trusted channel."
      : "Review the indicators below and verify the sender using a trusted contact method.";
  document.querySelector("#model-probability").textContent = `${result.model_probability}%`;
  document.querySelector("#model-meter-fill").style.width = `${result.model_probability}%`;
  document.querySelector("#score-ring").style.setProperty("--score-angle", `${score * 3.6}deg`);
  document.querySelector("#score-ring").style.setProperty(
    "--score-color",
    level === "high" ? "var(--red)" : level === "medium" ? "var(--orange)" : "var(--green)",
  );
  document.querySelector("#result-time").textContent = new Date(result.scanned_at).toLocaleString();
  renderList("#reason-list", result.reasons, (item) => {
    const li = document.createElement("li");
    li.textContent = item;
    return li;
  }, "No indicators available.");
  const urls = result.suspicious_urls || [];
  document.querySelector("#url-count").textContent = urls.length;
  renderList("#url-list", urls, (item) => {
    const row = document.createElement("div");
    row.className = `url-entry ${item.suspicious ? "suspicious" : ""}`;
    const url = document.createElement("code");
    url.textContent = item.url;
    const state = document.createElement("span");
    state.textContent = item.suspicious ? "REVIEW" : "NO URL SIGNAL";
    row.append(url, state);
    if (item.reasons?.length) {
      const why = document.createElement("small");
      why.textContent = item.reasons.join(" · ");
      why.style.flexBasis = "100%";
      why.style.color = "#8394a9";
      row.append(why);
    }
    return row;
  }, "No links found in this message.");
  resultPanel.hidden = false;
}

function renderList(selector, items, makeElement, emptyText) {
  const container = document.querySelector(selector);
  container.replaceChildren();
  if (!items?.length) {
    const empty = document.createElement("span");
    empty.className = "no-urls";
    empty.textContent = emptyText;
    container.append(empty);
    return;
  }
  for (const item of items) container.append(makeElement(item));
}

async function loadHistory() {
  const response = await fetch("/api/history");
  if (!response.ok) throw new Error("Could not load scan history.");
  const items = await response.json();
  document.querySelector("#history-count").textContent = `${items.length} scan${items.length === 1 ? "" : "s"}`;
  historyList.replaceChildren();
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "empty-history";
    empty.innerHTML = '<span class="empty-history-icon">↻</span><p>Your completed scans will appear here.</p>';
    historyList.append(empty);
    return;
  }
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "history-row";
    const preview = document.createElement("span");
    preview.className = "history-preview";
    preview.textContent = item.preview;
    const level = document.createElement("span");
    level.className = `history-level ${item.risk_level.toLowerCase()}`;
    level.textContent = item.risk_level.toUpperCase();
    const score = document.createElement("span");
    score.className = "history-score";
    score.textContent = item.risk_score;
    const date = document.createElement("time");
    date.className = "history-date";
    date.dateTime = item.scanned_at;
    date.textContent = new Date(item.scanned_at).toLocaleString([], {
      month: "short", day: "numeric", hour: "numeric", minute: "2-digit",
    });
    row.append(preview, level, score, date);
    historyList.append(row);
  }
}

loadHistory().catch((error) => {
  historyList.replaceChildren();
  const empty = document.createElement("div");
  empty.className = "empty-history";
  empty.textContent = error.message;
  historyList.append(empty);
});
