/* ShopTrust detection engine
   Transparent browser-only heuristics. No network scanning or external API calls.
   A score is an estimate from available evidence, not proof that a store is safe/fraudulent.
*/
"use strict";

const $ = (id) => document.getElementById(id);
const clamp = (n, min, max) => Math.min(max, Math.max(min, n));
const escapeHTML = (value) => String(value).replace(/[&<>"']/g, ch => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[ch]));

const WEIGHTS = {
  domain: 30,
  price: 25,
  reviews: 20,
  policyPayment: 15,
  reputation: 10
};

const BRAND_DOMAINS = {
  amazon: ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.ca", "amazon.com.au"],
  flipkart: ["flipkart.com"],
  myntra: ["myntra.com"],
  nike: ["nike.com"],
  adidas: ["adidas.com"],
  apple: ["apple.com"],
  samsung: ["samsung.com"],
  meesho: ["meesho.com"],
  ajio: ["ajio.com"],
  nykaa: ["nykaa.com"],
  paypal: ["paypal.com"],
  google: ["google.com", "google.co.in"]
};
const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "shorturl.at"];
const RISKY_TLDS = [".top", ".xyz", ".click", ".work", ".shop", ".buzz", ".rest"];

function addFinding(list, severity, title, detail, points) {
  list.push({ severity, title, detail, points });
}

function inspectURL(raw) {
  const findings = [];
  const positives = [];
  let parsed;

  try {
    const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    parsed = new URL(candidate);
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname.includes(".")) {
      throw new Error("Invalid website address");
    }
  } catch {
    return { valid: false, error: "Enter a valid website address, for example https://example.com." };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  let risk = 0;

  // URL syntax and transport observations. HTTPS is not treated as proof of legitimacy.
  if (parsed.username || parsed.password) {
    risk += 22;
    addFinding(findings, "high", "Credentials embedded in URL",
      "The address contains text before the hostname that resembles login credentials. Do not open it.", 22);
  }
  if (parsed.protocol === "http:") {
    risk += 8;
    addFinding(findings, "medium", "Unencrypted HTTP connection",
      "The URL uses HTTP. Data may not be encrypted in transit. This alone does not establish fraud.", 8);
  } else {
    positives.push({ title: "HTTPS connection", detail: "The URL uses HTTPS. This protects the connection but does not prove the seller is genuine." });
  }

  if (host.startsWith("xn--") || host.split(".").some(part => part.startsWith("xn--"))) {
    risk += 18;
    addFinding(findings, "high", "Internationalized / punycode hostname",
      "The hostname contains a punycode label. Inspect it carefully for lookalike characters.", 18);
  }
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  if (ipv4) {
    risk += 18;
    addFinding(findings, "high", "IP address used as website hostname",
      "The store uses a raw IP address instead of a normal domain. This is unusual for a consumer shop.", 18);
  }

  if (labels.length >= 5) {
    risk += 8;
    addFinding(findings, "medium", "Many subdomain levels",
      "The address contains several subdomain levels. Check the actual registered domain, reading from right to left.", 8);
  }
  if (host.length > 38) {
    risk += 5;
    addFinding(findings, "low", "Unusually long hostname",
      "A long hostname can be used to disguise the real domain. Verify the registered domain.", 5);
  }
  if ((host.match(/-/g) || []).length >= 3) {
    risk += 6;
    addFinding(findings, "low", "Multiple hyphens in hostname",
      "Several hyphens can make a domain harder to read. This is a weak signal, not proof.", 6);
  }
  if (RISKY_TLDS.some(tld => host.endsWith(tld))) {
    risk += 5;
    addFinding(findings, "low", "Less common domain extension",
      "This extension is sometimes used by disposable sites, but legitimate sites can use it too.", 5);
  }
  if (SHORTENERS.some(domain => host === domain || host.endsWith("." + domain))) {
    risk += 12;
    addFinding(findings, "medium", "URL shortener detected",
      "The short link hides its final destination. Expand it safely before entering personal or payment details.", 12);
  }

  // Brand impersonation heuristic: brand token appears in a non-exact hostname.
  const suspiciousBrandHits = Object.entries(BRAND_DOMAINS)
    .filter(([brand]) => host.includes(brand))
    .filter(([, allowedDomains]) =>
      !allowedDomains.some(domain => host === domain || host.endsWith(`.${domain}`))
    )
    .map(([brand]) => brand);
  if (suspiciousBrandHits.length) {
    risk += 18;
    addFinding(findings, "high", "Possible brand-name impersonation",
      `The hostname contains a known brand name (${suspiciousBrandHits.join(", ")}) but does not match the configured official-domain patterns. This can be a false alarm; confirm the exact domain using the brand's official app or website.`, 18);
  }

  // Strange query/fragment text is not independently scored: it may be normal tracking.
  return {
    valid: true, url: parsed, host, risk: clamp(risk, 0, 100),
    findings, positives
  };
}

function selected(id) {
  return Boolean($(id) && $(id).checked);
}

function scoreGroup(name, weight, riskPercent, reasons) {
  const normalized = clamp(riskPercent, 0, 100);
  return {
    name,
    weight,
    riskPercent: normalized,
    deduction: Math.round(weight * normalized / 100),
    reasons
  };
}

function buildAssessment(urlInfo) {
  const groups = [];
  const findings = [...urlInfo.findings];
  const positives = [...urlInfo.positives];

  // Domain group: URL heuristics + reported domain age.
  let domainRisk = urlInfo.risk;
  if (selected("recentDomain")) {
    domainRisk += 35;
    addFinding(findings, "medium", "Recently registered domain (reported)",
      "You selected that the domain is under 30 days old. This observation has not been independently verified.", 0);
  }
  domainRisk = clamp(domainRisk, 0, 100);
  groups.push(scoreGroup("Domain & URL signals", WEIGHTS.domain, domainRisk, findings.filter(f =>
    ["Credentials embedded in URL", "Unencrypted HTTP connection", "Internationalized / punycode hostname",
     "IP address used as website hostname", "Many subdomain levels", "Unusually long hostname",
     "Multiple hyphens in hostname", "Less common domain extension", "URL shortener detected",
     "Possible brand-name impersonation", "Recently registered domain (reported)"].includes(f.title)
  )));

  // Price/image group: only a user-reported observation in this MVP.
  const priceRisk = selected("fakeUrgency") ? 75 : 0;
  if (selected("fakeUrgency")) addFinding(findings, "high", "Extreme discount / urgency (reported)",
    "You observed a very large discount or pressure tactic. Compare prices with trusted retailers; this is not proof of fraud.", 0);
  else positives.push({ title: "No price/urgency warning selected", detail: "Price history and product-image reuse have not been checked automatically." });
  groups.push(scoreGroup("Price & image signals", WEIGHTS.price, priceRisk, []));

  // Review group.
  const reviewRisk = selected("reviewBurst") ? 75 : 0;
  if (selected("reviewBurst")) addFinding(findings, "medium", "Suspicious review burst (reported)",
    "You reported many generic reviews appearing close together. Review timing has not been independently retrieved.", 0);
  else positives.push({ title: "No review warning selected", detail: "The store's actual reviews have not been fetched or verified." });
  groups.push(scoreGroup("Review patterns", WEIGHTS.reviews, reviewRisk, []));

  // Policies and payments.
  let policyRisk = 0;
  if (selected("copiedPolicy")) {
    policyRisk += 55;
    addFinding(findings, "medium", "Copied / unrelated policy (reported)",
      "You reported refund or return wording that appears copied or refers to another business.", 0);
  }
  if (selected("unsafePayment")) {
    policyRisk += 65;
    addFinding(findings, "high", "Unprotected payment method (reported)",
      "You reported that only hard-to-reverse payment methods are offered. Prefer payment methods with dispute protection.", 0);
  }
  groups.push(scoreGroup("Policies & payment safety", WEIGHTS.policyPayment, policyRisk, []));

  // Seller identity / reputation.
  const reputationRisk = selected("missingIdentity") ? 90 : 0;
  if (selected("missingIdentity")) addFinding(findings, "high", "Seller identity missing (reported)",
    "You could not verify the business address or contact information. Check independent business records and support channels.", 0);
  else positives.push({ title: "No identity warning selected", detail: "Seller identity has not been independently authenticated." });
  groups.push(scoreGroup("Seller identity & reputation", WEIGHTS.reputation, reputationRisk, []));

  const totalDeduction = groups.reduce((sum, group) => sum + group.deduction, 0);
  const trustScore = clamp(100 - totalDeduction, 0, 100);
  const independentSignals = findings.length;
  const confidence = independentSignals >= 4 ? "More signals available" :
    independentSignals >= 2 ? "Limited evidence" : "Very limited evidence";

  let level, tagClass, advice;
  if (trustScore >= 75) {
    level = "LOWER CONCERN"; tagClass = "low";
    advice = "Few warning signals were found in the checks available. This does not mean the store is verified or guaranteed safe.";
  } else if (trustScore >= 45) {
    level = "CAUTION"; tagClass = "medium";
    advice = "Some warning signs were found. Verify the seller and payment protections independently before buying.";
  } else {
    level = "HIGH CONCERN"; tagClass = "high";
    advice = "Several warning signs were found. Do not pay until you can independently verify the seller.";
  }
  return { trustScore, level, tagClass, advice, groups, findings, positives, confidence };
}

function renderAssessment(host, assessment) {
  const findingMarkup = assessment.findings.length
    ? assessment.findings.map(f => `<div class="result-reason ${f.severity === "high" ? "bad-reason" : "bad-reason"}"><b>${escapeHTML(f.title)}</b><br>${escapeHTML(f.detail)}</div>`).join("")
    : `<div class="result-reason good-reason">No URL warning patterns or reported warning observations were selected. The seller has not been verified.</div>`;

  const groupMarkup = assessment.groups.map(group => `
    <div class="score-breakdown">
      <div><span>${escapeHTML(group.name)}</span><b>−${group.deduction} / ${group.weight}</b></div>
      <div class="bar"><i style="width:${group.riskPercent}%"></i></div>
    </div>`).join("");

  $("scannerResult").innerHTML = `
    <div class="result-content">
      <div class="result-top"><h3>ShopTrust assessment</h3><span class="tag ${assessment.tagClass}">${assessment.level}</span></div>
      <div class="big-score">${assessment.trustScore}<span style="font-size:15px;color:#86a394"> / 100</span></div>
      <div class="score-caption">ILLUSTRATIVE TRUST SCORE · ${escapeHTML(host)}</div>
      <p class="result-description">${escapeHTML(assessment.advice)}</p>
      <div class="confidence-note"><b>Evidence level:</b> ${escapeHTML(assessment.confidence)}. The result is based on URL patterns and the observations you selected.</div>
      <h4 class="result-subtitle">Why this score?</h4>
      ${groupMarkup}
      <h4 class="result-subtitle">Warnings and observations</h4>
      ${findingMarkup}
      <p class="source-note">This is a transparent rule-based prototype. It does not contact the website, verify domain age, inspect its content, query scam databases or validate payments. A low-concern result is not a safety guarantee.</p>
    </div>`;
}

function initScanner() {
  const form = $("scannerForm");
  if (!form || !$("scannerResult")) return;
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const raw = $("siteUrl").value.trim();
    if (!raw) {
      $("scannerResult").innerHTML = `<div class="result-content"><span class="tag high">MISSING URL</span><h3>Enter a website address</h3><p class="result-description">Example: https://example.com</p></div>`;
      return;
    }
    const urlInfo = inspectURL(raw);
    if (!urlInfo.valid) {
      $("scannerResult").innerHTML = `<div class="result-content"><span class="tag high">INVALID INPUT</span><h3>Could not read this address</h3><p class="result-description">${escapeHTML(urlInfo.error)}</p></div>`;
      return;
    }
    renderAssessment(urlInfo.host, buildAssessment(urlInfo));
  });
}

// Review wording helper. It reports clues, never declares a review fake.
function initReviewTool() {
  if (!$("reviewButton")) return;
  $("reviewButton").addEventListener("click", () => {
    const text = $("reviewText").value.trim();
    const output = $("reviewOutput");
    if (!text) { output.textContent = "Enter a review sample first."; return; }

    const lower = text.toLowerCase();
    const patterns = ["must buy", "best product", "amazing quality", "five stars", "a+++", "highly recommend", "life changing"];
    const hits = patterns.filter(phrase => lower.includes(phrase));
    const exclamations = (text.match(/!/g) || []).length;
    const repeatedPunctuation = /([!?.,])\1{2,}/.test(text);
    const words = text.split(/\s+/).filter(Boolean);
    const uniqueRatio = new Set(words.map(w => w.toLowerCase())).size / Math.max(words.length, 1);
    const clues = [];
    if (hits.length) clues.push(`generic promotional phrases: ${hits.join(", ")}`);
    if (exclamations >= 3 || repeatedPunctuation) clues.push("excessive/repeated punctuation");
    if (words.length < 7) clues.push("very short review with little product detail");
    if (words.length > 12 && uniqueRatio < 0.55) clues.push("high word repetition");

    output.textContent = clues.length
      ? `Possible wording clues: ${clues.join("; ")}. This is not proof that the reviewer is fake. Check review history, dates and verified-purchase information.`
      : "No simple wording patterns were detected. This does not prove the review is genuine; inspect the reviewer's history and context.";
  });
}

// Discount calculator
function initPriceTool() {
  if (!$("priceButton")) return;
  $("priceButton").addEventListener("click", () => {
    const original = Number($("originalPrice").value);
    const selling = Number($("sellingPrice").value);
    const output = $("priceOutput");
    if (!Number.isFinite(original) || !Number.isFinite(selling) || original <= 0 || selling < 0) {
      output.textContent = "Enter a reference price above zero and a valid selling price.";
      return;
    }
    if (selling > original) {
      output.textContent = "Selling price is higher than the reference price. Check your values.";
      return;
    }
    const discount = ((original - selling) / original) * 100;
    const caution = discount >= 70
      ? "Very large discount: verify the seller and compare with trusted retailers."
      : discount >= 40
        ? "Large discount: compare prices and check seller details."
        : "Compare with other trusted sellers before purchasing.";
    output.textContent = `Discount: ${discount.toFixed(1)}%. ${caution} Discount percentage alone cannot determine fraud.`;
  });
}

// Mobile navigation
function initNavigation() {
  if ($("menuToggle") && $("mainNav")) {
    $("menuToggle").addEventListener("click", () => $("mainNav").classList.toggle("open"));
    document.querySelectorAll("#mainNav a").forEach(link =>
      link.addEventListener("click", () => $("mainNav").classList.remove("open"))
    );
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initNavigation();
  initScanner();
  initReviewTool();
  initPriceTool();
});
