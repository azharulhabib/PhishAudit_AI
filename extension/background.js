chrome.webNavigation.onCommitted.addListener(async (details) => {
    if (details.frameId === 0) {
        const targetUrl = details.url;
        if (
            targetUrl.startsWith("chrome://") ||
            targetUrl.startsWith("chrome-extension://") ||
            targetUrl.startsWith("about:")
        ) {
            return;
        }

        let hostname = null;
        try {
            hostname = new URL(targetUrl).hostname.toLowerCase();
        } catch (e) {
            hostname = null;
        }

        if (hostname) {
            const stored = await chrome.storage.local.get("trustedDomains");
            const trusted = Array.isArray(stored.trustedDomains) ? stored.trustedDomains : [];
            if (trusted.some((d) => typeof d === "string" && d.toLowerCase() === hostname)) {
                chrome.storage.local.set({
                    lastAudit: {
                        url: targetUrl,
                        status: "Safe",
                        score: null,
                        recommendation: "user_trusted",
                        userTrusted: true,
                        timestamp: new Date().toISOString()
                    }
                });
                chrome.action.setBadgeText({ text: "", tabId: details.tabId });
                chrome.action.setBadgeBackgroundColor({
                    color: "#38a169",
                    tabId: details.tabId
                });
                console.log("[PhishAudit] User-trusted domain, backend skipped:", hostname);
                return;
            }
        }

        const modelStored = await chrome.storage.local.get("model");
        const chosenModel = modelStored.model === "rf" || modelStored.model === "cnn_lstm" ? modelStored.model : null;
        const requestBody = chosenModel ? { url: targetUrl, model: chosenModel } : { url: targetUrl };

        console.log("[PhishAudit] Auditing URL:", targetUrl);

        const controller = new AbortController();
        let timedOut = false;
        const timeoutId = setTimeout(() => {
            timedOut = true;
            controller.abort();
        }, 8000);

        fetch("http://localhost:8000/audit", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(requestBody),
            signal: controller.signal
        })
        .then(response => {
            if (!response.ok) {
                // Non-OK HTTP response: no verdict. Treat as Unknown.
                return {
                    url: targetUrl,
                    status: "Unknown",
                    score: null,
                    recommendation: "unavailable",
                    error: `Audit failed (HTTP ${response.status}).`
                };
            }
            return response.json();
        })
        .then(data => {
            console.log("[PhishAudit] Audit result:", data);

            // Fail closed: only an explicit Safe or Phishing verdict is
            // shown as such. Anything else (Unknown, missing, unexpected)
            // gets a grey "?" badge and never a safe/green state.
            if (data.status !== "Safe" && data.status !== "Phishing") {
                chrome.storage.local.set({
                    lastAudit: {
                        url: data.url || targetUrl,
                        status: "Unknown",
                        score: null,
                        recommendation: "unavailable",
                        error: data.error || "No verdict available.",
                        model: data.model || chosenModel,
                        timestamp: new Date().toISOString()
                    }
                });
                chrome.action.setBadgeText({ text: "?", tabId: details.tabId });
                chrome.action.setBadgeBackgroundColor({
                    color: "#718096",
                    tabId: details.tabId
                });
                console.warn("[PhishAudit] No verdict (Unknown):", data.error);
                return;
            }

            chrome.storage.local.set({
                lastAudit: {
                    url: data.url,
                    status: data.status,
                    score: data.score,
                    recommendation: data.recommendation,
                    model: data.model || chosenModel,
                    timestamp: new Date().toISOString()
                }
            });

            const badgeText = data.status === "Phishing" ? "!" : "";
            const badgeColor = data.status === "Phishing" ? "#e53e3e" : "#38a169";

            chrome.action.setBadgeText({
                text: badgeText,
                tabId: details.tabId
            });
            chrome.action.setBadgeBackgroundColor({
                color: badgeColor,
                tabId: details.tabId
            });
            if (data.status === "Phishing") {
                chrome.notifications.create({
                    type: "basic",
                    iconUrl: chrome.runtime.getURL("icons/icon48.png"),
                    title: "PhishAudit Warning",
                    message: `Suspicious URL detected.\nRisk Score: ${(data.score * 100).toFixed(0)}%`
                });
                console.warn("[PhishAudit] Phishing detected:", targetUrl);
            } else {
                console.log("[PhishAudit] Safe:", targetUrl);
            }
        })
        .catch(() => {
            console.warn(timedOut ? "[PhishAudit] Audit timed out." : "[PhishAudit] Backend unavailable.");

            chrome.storage.local.set({
                lastAudit: {
                    url: targetUrl,
                    status: "Unknown",
                    score: null,
                    recommendation: "unavailable",
                    error: timedOut ? "Audit timed out." : "Backend unavailable.",
                    model: chosenModel,
                    timestamp: new Date().toISOString()
                }
            });
            chrome.action.setBadgeText({ text: "?", tabId: details.tabId });
            chrome.action.setBadgeBackgroundColor({
                color: "#718096",
                tabId: details.tabId
            });
        })
        .finally(() => clearTimeout(timeoutId));
    }
});