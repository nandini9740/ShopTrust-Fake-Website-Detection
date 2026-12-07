# ShopTrust — Lambda Lions

## What it does
ShopTrust is an explainable student prototype for identifying warning signs that may be associated with fraudulent online storefronts.

## Run
1. Extract the project folder.
2. Open it in Visual Studio Code.
3. Open `index.html` in a browser, or use VS Code Live Server.
4. No package installation or API key is required.

## Files
- `index.html` — all project sections and interface
- `style.css` — dark-green responsive styling
- `script.js` — URL heuristics, weighted scoring, review wording demo and discount calculator

## Detection logic
The prototype creates a trust score out of 100. It starts at 100 and subtracts weighted deductions across five groups:
- Domain & URL signals: 30 points
- Price & image signals: 25 points
- Review patterns: 20 points
- Policies & payment safety: 15 points
- Seller identity & reputation: 10 points

URL heuristics look for things such as punycode hostnames, raw IP addresses, credential text in URLs, suspicious brand-name placement, URL shorteners, many subdomain levels and certain uncommon domain extensions. These are clues, not proof.

## Important limitations
This is a browser-only demo. It does not visit the entered website or retrieve live WHOIS/domain age, certificate details, business registration, review history, image matches, payment methods or threat-intelligence feeds. Some signals are manually selected by the user. It is not a trained AI model and it cannot reliably declare a store fraudulent or safe.

A high trust score means only that fewer warning signals were present in the limited checks performed. Always verify the seller independently and use payment methods with buyer protection.

## Team
Lambda Lions — Nandini Priya G, Roopa Bajantri, Kavana Y B, M V Saisanjana
