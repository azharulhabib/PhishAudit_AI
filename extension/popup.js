document.addEventListener("DOMContentLoaded", () => {

    const statusCard      = document.getElementById("statusCard");
    const statusIndicator = document.getElementById("statusIndicator");
    const statusLabel     = document.getElementById("statusLabel");
    const statusScore     = document.getElementById("statusScore");
    const urlText         = document.getElementById("urlText");
    const scoreSection    = document.getElementById("scoreSection");
    const scoreBar        = document.getElementById("scoreBar");
    const scoreValue      = document.getElementById("scoreValue");
    const timestamp       = document.getElementById("timestamp");
    const btnTrust        = document.getElementById("btnTrust");
    const btnReport       = document.getElementById("btnReport");
    const themeToggle     = document.getElementById("themeToggle");
    const modelOptions    = document.querySelectorAll(".model-option");
    const modelUsed       = document.getElementById("modelUsed");

    const MODEL_LABELS = { rf: "Random Forest", cnn_lstm: "CNN-LSTM" };

    function renderModelChoice(model) {
        modelOptions.forEach((btn) => {
            btn.setAttribute("aria-checked", String(btn.dataset.model === model));
        });
    }

    const sunSvg = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="5"></circle>
            <line x1="12" y1="1" x2="12" y2="3"></line>
            <line x1="12" y1="21" x2="12" y2="23"></line>
            <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line>
            <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line>
            <line x1="1" y1="12" x2="3" y2="12"></line>
            <line x1="21" y1="12" x2="23" y2="12"></line>
            <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line>
            <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>
        </svg>
    `;

    const moonSvg = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>
        </svg>
    `;

    function applyTheme(theme) {
        document.documentElement.setAttribute("data-theme", theme);
        if (themeToggle) {
            themeToggle.innerHTML = theme === "dark" ? sunSvg : moonSvg;
            themeToggle.title = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
        }
    }

    // Load initial theme preference
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get("theme", (res) => {
            const currentTheme = res.theme || "light";
            applyTheme(currentTheme);
        });
    } else {
        const currentTheme = localStorage.getItem("phishAudit_theme") || "light";
        applyTheme(currentTheme);
    }

    // Toggle theme handler
    if (themeToggle) {
        themeToggle.addEventListener("click", () => {
            const currentTheme = document.documentElement.getAttribute("data-theme") || "light";
            const newTheme = currentTheme === "light" ? "dark" : "light";
            applyTheme(newTheme);

            if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
                chrome.storage.local.set({ theme: newTheme });
            } else {
                localStorage.setItem("phishAudit_theme", newTheme);
            }
        });
    }

    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get("model", (res) => {
            renderModelChoice(res.model === "rf" || res.model === "cnn_lstm" ? res.model : "rf");
        });
        modelOptions.forEach((btn) => {
            btn.addEventListener("click", () => {
                const model = btn.dataset.model;
                renderModelChoice(model);
                chrome.storage.local.set({ model });
            });
        });
    }

    // Audit result loading
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get("lastAudit", (result) => {
            const audit = result.lastAudit;

            if (!audit) {
                statusLabel.textContent = "No audit data yet.";
                statusScore.textContent = "Visit a website to begin.";
                return;
            }

            urlText.textContent = audit.url || "—";

            if (audit.timestamp) {
                const date = new Date(audit.timestamp);
                timestamp.textContent = `Last audited: ${date.toLocaleTimeString()}`;
            }

            if (audit.model && MODEL_LABELS[audit.model] && !audit.userTrusted) {
                modelUsed.textContent = `Model: ${MODEL_LABELS[audit.model]}`;
            }

            if (audit.status === "Safe" && audit.userTrusted) {
                statusCard.classList.add("safe");
                statusLabel.textContent = "Trusted by you";
                statusScore.textContent = "You trusted this domain. It was not checked by the model.";
                btnTrust.textContent = "Remove trust";
            } else if (audit.status === "Safe") {
                statusCard.classList.add("safe");
                statusLabel.textContent = "Safe";
                statusScore.textContent = "No threats detected.";
            } else if (audit.status === "Phishing") {
                statusCard.classList.add("phishing");
                statusLabel.textContent = "Phishing Detected";
                statusScore.textContent = "Do not enter credentials on this site.";
            } else {
                statusCard.classList.add("unknown");
                statusLabel.textContent = "Unknown";
                if (audit.error && audit.error.includes("timed out")) {
                    statusScore.textContent = "The audit timed out. Do not assume this site is safe.";
                } else {
                    statusScore.textContent = audit.error
                        ? "No verdict available. Do not assume this site is safe."
                        : "Backend unavailable.";
                }
            }

            if (audit.score !== null && audit.score !== undefined) {
                scoreSection.style.display = "flex";
                const pct = Math.round(audit.score * 100);
                scoreBar.style.width = `${pct}%`;
                scoreValue.textContent = `${pct}%`;

                if (pct >= 70) {
                    scoreBar.classList.add("danger");
                } else if (pct >= 40) {
                    scoreBar.classList.add("warning");
                }
            }
        });

        btnTrust.addEventListener("click", () => {
            chrome.storage.local.get("lastAudit", (result) => {
                if (!result.lastAudit) return;

                if (result.lastAudit.userTrusted) {
                    try {
                        const host = new URL(result.lastAudit.url).hostname.toLowerCase();

                        chrome.storage.local.get("trustedDomains", (data) => {
                            const list = Array.isArray(data.trustedDomains) ? data.trustedDomains : [];
                            const remaining = list.filter(
                                (d) => !(typeof d === "string" && d.toLowerCase() === host)
                            );
                            if (remaining.length === list.length) return;

                            chrome.storage.local.set({ trustedDomains: remaining }, () => {
                                chrome.storage.local.remove("lastAudit", () => {
                                    statusCard.classList.remove("safe");
                                    statusLabel.textContent = "Trust removed";
                                    statusScore.textContent = "This site will be audited on your next visit.";
                                    btnTrust.textContent = "Trust Domain";
                                    btnTrust.disabled = true;
                                });
                            });
                        });
                    } catch (e) {
                        console.error("Invalid URL:", e);
                    }
                    return;
                }

                if (result.lastAudit.status === "Phishing") {
                    const proceed = window.confirm(
                        "This site was flagged as phishing. Trusting it means it will not be checked again until you remove trust. Continue?"
                    );
                    if (!proceed) return;
                }

                try {
                    const url = new URL(result.lastAudit.url);
                    const domain = url.hostname;

                    chrome.storage.local.get("trustedDomains", (data) => {
                        const trusted = data.trustedDomains || [];
                        if (!trusted.includes(domain)) {
                            trusted.push(domain);
                            chrome.storage.local.set(
                                { trustedDomains: trusted },
                                () => {
                                    btnTrust.textContent = "Trusted";
                                    btnTrust.disabled = true;
                                }
                            );
                        }
                    });
                } catch (e) {
                    console.error("Invalid URL:", e);
                }
            });
        });

        btnReport.addEventListener("click", () => {
            chrome.storage.local.get("lastAudit", (result) => {
                if (!result.lastAudit) return;

                chrome.storage.local.get("falsePositives", (data) => {
                    const reports = data.falsePositives || [];
                    reports.push({
                        url: result.lastAudit.url,
                        reportedAt: new Date().toISOString()
                    });
                    chrome.storage.local.set(
                        { falsePositives: reports },
                        () => {
                            btnReport.textContent = "Reported";
                            btnReport.disabled = true;
                        }
                    );
                });
            });
        });
    }
});