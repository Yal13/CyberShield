
// ======================================================
// CYBERSHIELD - COMPLETE SECURITY DASHBOARD JAVASCRIPT
// SQLITE INCIDENT MANAGEMENT EDITION
// ======================================================

console.log("CyberShield Dashboard Loaded");

let currentAlerts = [];
let dashboardData = null;
let analyticsData = null;

// Incidents are now loaded from SQLite through Flask.
let incidentRecords = [];

// ======================================================
// COMMON HELPERS
// ======================================================

function updateText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);
}

// ======================================================
// BACKEND CONNECTION
// ======================================================

async function checkBackend() {
    try {
        const response = await fetch("/api/health");

        if (!response.ok) {
            throw new Error("Backend connection failed");
        }

        const data = await response.json();

        updateText("systemStatus", "Healthy");

        console.log("Backend Status:", data.status);

    } catch (error) {
        updateText("systemStatus", "Offline");
        console.error("Backend Error:", error);
    }
}

// ======================================================
// DASHBOARD DATA
// ======================================================

async function loadDashboard() {
    try {
        const response = await fetch("/api/alerts");

        if (!response.ok) {
            throw new Error("Unable to fetch alerts");
        }

        const data = await response.json();

        dashboardData = data;
        currentAlerts = data.alerts || [];

        updateText("totalEvents", data.total_events ?? 0);
        updateText("threatsDetected", data.threats_detected ?? 0);
        updateText("failedLogins", data.failed_logins ?? 0);

        const protection = document.getElementById("protectionStatus");

        if (protection) {
            protection.textContent = data.threats_detected > 0
                ? "Threat Detected"
                : "System Protected";
        }

        filterAndDisplayAlerts();

        drawEventChart(
            data.total_events || 0,
            data.failed_logins || 0
        );

        updateReportOverview();

        console.log("Dashboard Updated:", data);

    } catch (error) {
        console.error("Dashboard Loading Error:", error);
    }
}

// ======================================================
// SECURITY ALERTS
// ======================================================

function filterAndDisplayAlerts() {
    const container = document.getElementById("alertsContainer");

    if (!container) return;

    const searchInput = document.getElementById("alertSearch");
    const severitySelect = document.getElementById("severityFilter");

    const searchTerm = searchInput
        ? searchInput.value.toLowerCase().trim()
        : "";

    const selectedOption = severitySelect?.selectedOptions?.[0];

    const rawSeverity = (
        selectedOption?.textContent ||
        severitySelect?.value ||
        "all"
    ).toLowerCase().trim();

    const selectedSeverity = rawSeverity.includes("all")
        ? "all"
        : rawSeverity;

    const filteredAlerts = currentAlerts.filter(alert => {
        const ip = String(alert.ip_address || "").toLowerCase();
        const threat = String(alert.threat || "").toLowerCase();
        const severity = String(alert.severity || "").toLowerCase();
        const details = String(alert.details || "").toLowerCase();

        const matchesSearch =
            ip.includes(searchTerm) ||
            threat.includes(searchTerm) ||
            details.includes(searchTerm);

        const matchesSeverity =
            selectedSeverity === "all" ||
            severity === selectedSeverity;

        return matchesSearch && matchesSeverity;
    });

    if (filteredAlerts.length === 0) {
        container.innerHTML =
            '<p class="empty-message">No matching security alerts found.</p>';
        return;
    }

    container.innerHTML = filteredAlerts.map(alert => {
        const severity = String(alert.severity || "Unknown");

        return `
            <div class="alert-item">
                <h3>⚠️ ${escapeHTML(alert.threat)}</h3>

                <p>
                    <strong>IP Address:</strong>
                    ${escapeHTML(alert.ip_address)}
                </p>

                <p>
                    <strong>Details:</strong>
                    ${escapeHTML(alert.details || "No additional details")}
                </p>

                <p>
                    <strong>Severity:</strong>
                    <span class="severity-${escapeHTML(severity.toLowerCase())}">
                        ${escapeHTML(severity)}
                    </span>
                </p>

                <p>
                    <strong>Timestamp:</strong>
                    ${escapeHTML(alert.timestamp || "Unavailable")}
                </p>
            </div>
        `;
    }).join("");

    console.log("Alerts displayed:", filteredAlerts.length);
}

document.getElementById("alertSearch")?.addEventListener(
    "input",
    filterAndDisplayAlerts
);

document.getElementById("severityFilter")?.addEventListener(
    "change",
    filterAndDisplayAlerts
);

// ======================================================
// LOGIN ACTIVITY CHART
// ======================================================

function drawEventChart(totalEvents, failedLogins) {
    const canvas = document.getElementById("eventChart");

    if (!canvas) return;

    const ctx = canvas.getContext("2d");

    const width = canvas.clientWidth;
    const height = canvas.clientHeight;

    if (!width || !height) return;

    const successfulLogins = Math.max(
        0,
        totalEvents - failedLogins
    );

    const pixelRatio = window.devicePixelRatio || 1;

    canvas.width = width * pixelRatio;
    canvas.height = height * pixelRatio;

    ctx.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const values = [failedLogins, successfulLogins];

    const labels = [
        "Failed Logins",
        "Successful Logins"
    ];

    const colors = ["#ff5478", "#35e69a"];

    const maxValue = Math.max(...values, 1);

    const chartTop = 30;
    const chartBottom = height - 50;
    const chartHeight = chartBottom - chartTop;

    const barWidth = Math.min(75, width / 5);

    const positions = [
        width * 0.28 - barWidth / 2,
        width * 0.68 - barWidth / 2
    ];

    ctx.beginPath();
    ctx.strokeStyle = "rgba(150,180,220,0.2)";
    ctx.moveTo(20, chartBottom);
    ctx.lineTo(width - 20, chartBottom);
    ctx.stroke();

    values.forEach((value, index) => {
        const barHeight = (value / maxValue) * chartHeight;

        const x = positions[index];
        const y = chartBottom - barHeight;

        ctx.fillStyle = colors[index];
        ctx.shadowColor = colors[index];
        ctx.shadowBlur = 14;

        ctx.fillRect(x, y, barWidth, barHeight);

        ctx.shadowBlur = 0;

        ctx.fillStyle = "#ffffff";
        ctx.font = "bold 14px Arial";
        ctx.textAlign = "center";

        ctx.fillText(value, x + barWidth / 2, y - 10);

        ctx.fillStyle = "#aab8d4";
        ctx.font = "11px Arial";

        ctx.fillText(
            labels[index],
            x + barWidth / 2,
            chartBottom + 22
        );
    });
}

// ======================================================
// ADVANCED THREAT ANALYTICS
// ======================================================

async function loadAdvancedAnalytics() {
    try {
        const response = await fetch("/api/analytics");

        if (!response.ok) {
            throw new Error("Analytics API request failed");
        }

        const data = await response.json();

        analyticsData = data;

        console.log("Advanced Analytics:", data);

        drawSeverityChart(data.severity_distribution || {});

        displaySeveritySummary(
            data.severity_distribution || {}
        );

        displayIPStatistics(data.ip_statistics || []);

        updateSuspiciousHostStatus(data.ip_statistics || []);

    } catch (error) {
        console.error("Advanced Analytics Error:", error);

        updateText(
            "severitySummary",
            "Unable to load severity analysis."
        );

        updateText(
            "ipStatsContainer",
            "Unable to load IP statistics."
        );
    }
}

// ======================================================
// SEVERITY DISTRIBUTION CHART
// ======================================================

function drawSeverityChart(distribution) {
    const canvas = document.getElementById("severityChart");

    if (!canvas) return;

    const ctx = canvas.getContext("2d");

    const width = canvas.clientWidth;
    const height = canvas.clientHeight;

    if (!width || !height) return;

    const pixelRatio = window.devicePixelRatio || 1;

    canvas.width = width * pixelRatio;
    canvas.height = height * pixelRatio;

    ctx.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const labels = ["Critical", "High", "Medium", "Low"];

    const values = [
        Number(distribution.Critical || 0),
        Number(distribution.High || 0),
        Number(distribution.Medium || 0),
        Number(distribution.Low || 0)
    ];

    const colors = [
        "#d946ef",
        "#ff5478",
        "#ffbd59",
        "#35e69a"
    ];

    const maxValue = Math.max(...values, 1);

    const chartTop = 30;
    const chartBottom = height - 45;
    const chartHeight = chartBottom - chartTop;

    const barWidth = Math.min(42, width / 8);

    const positions = [
        width * 0.14 - barWidth / 2,
        width * 0.38 - barWidth / 2,
        width * 0.62 - barWidth / 2,
        width * 0.86 - barWidth / 2
    ];

    ctx.beginPath();
    ctx.strokeStyle = "rgba(150,180,220,0.2)";
    ctx.moveTo(15, chartBottom);
    ctx.lineTo(width - 15, chartBottom);
    ctx.stroke();

    values.forEach((value, index) => {
        const barHeight = value > 0
            ? (value / maxValue) * chartHeight
            : 0;

        const x = positions[index];
        const y = chartBottom - barHeight;

        if (value > 0) {
            ctx.fillStyle = colors[index];
            ctx.shadowColor = colors[index];
            ctx.shadowBlur = 14;

            ctx.fillRect(x, y, barWidth, barHeight);

            ctx.shadowBlur = 0;
        }

        ctx.fillStyle = "#ffffff";
        ctx.font = "bold 13px Arial";
        ctx.textAlign = "center";

        ctx.fillText(
            value,
            x + barWidth / 2,
            value > 0 ? y - 10 : chartBottom - 10
        );

        ctx.fillStyle = colors[index];
        ctx.font = "10px Arial";

        ctx.fillText(
            labels[index],
            x + barWidth / 2,
            height - 12
        );
    });
}

// ======================================================
// SEVERITY SUMMARY
// ======================================================

function displaySeveritySummary(distribution) {
    const container = document.getElementById("severitySummary");

    if (!container) return;

    const critical = Number(distribution.Critical || 0);
    const high = Number(distribution.High || 0);
    const medium = Number(distribution.Medium || 0);
    const low = Number(distribution.Low || 0);

    container.innerHTML = `
        <div class="severity-summary-card">
            <span style="color:#d946ef;">CRITICAL</span>
            <strong style="color:#d946ef;">${critical}</strong>
        </div>

        <div class="severity-summary-card">
            <span style="color:#ff5478;">HIGH</span>
            <strong style="color:#ff5478;">${high}</strong>
        </div>

        <div class="severity-summary-card">
            <span style="color:#ffbd59;">MEDIUM</span>
            <strong style="color:#ffbd59;">${medium}</strong>
        </div>

        <div class="severity-summary-card">
            <span style="color:#35e69a;">LOW</span>
            <strong style="color:#35e69a;">${low}</strong>
        </div>
    `;
}

// ======================================================
// SUSPICIOUS IP STATISTICS
// ======================================================

function displayIPStatistics(ipStatistics) {
    const container = document.getElementById("ipStatsContainer");

    if (!container) return;

    if (ipStatistics.length === 0) {
        container.innerHTML =
            '<p class="empty-message">No IP activity available.</p>';
        return;
    }

    container.innerHTML = ipStatistics.map(item => {
        const suspicious = item.suspicious === true;

        return `
            <div class="ip-stat-card">

                <div class="ip-stat-header">

                    <strong>${escapeHTML(item.ip_address)}</strong>

                    <span class="${suspicious ? "ip-warning" : "ip-normal"}">
                        ${suspicious ? "⚠ SUSPICIOUS" : "✓ NORMAL"}
                    </span>

                </div>

                <div class="ip-stat-details">
                    <span>Total: ${Number(item.total_events)}</span>
                    <span>Failed: ${Number(item.failed_logins)}</span>
                    <span>Success: ${Number(item.successful_logins)}</span>
                </div>

            </div>
        `;
    }).join("");
}

// ======================================================
// DYNAMIC SUSPICIOUS HOST STATUS
// ======================================================

function updateSuspiciousHostStatus(ipStatistics) {
    const node = document.getElementById("suspiciousHostNode");

    if (!node) return;

    const status = node.querySelector(".node-status");

    if (!status) return;

    const host = ipStatistics.find(
        item => item.ip_address === "192.168.1.10"
    );

    const isSuspicious = host?.suspicious === true;

    if (isSuspicious) {
        status.textContent = "SUSPICIOUS";
        status.className = "node-status warning";
        node.classList.add("threat-node");

    } else {
        status.textContent = host ? "NO THREAT" : "NO DATA";
        status.className = "node-status online";
        node.classList.remove("threat-node");
    }
}

// ======================================================
// NETWORK DEVICE INTERACTION
// ======================================================

const deviceDetails = {
    gateway:
        "Gateway | 192.168.1.1 | Entry point of the simulated internal network.",

    firewall:
        "Firewall | Security layer | Represents the network traffic filtering component.",

    server:
        "Server | 192.168.1.100 | Represents the application server.",

    ids:
        "IDS Monitor | Intrusion Detection System | Represents security event inspection.",

    workstation:
        "Workstation | 192.168.1.20 | Represents an internal client device."
};

document.querySelectorAll(
    ".network-topology .network-node"
).forEach(node => {

    node.addEventListener("click", () => {

        const device = node.dataset.device;

        if (device === "suspicious-host") {

            const host = analyticsData?.ip_statistics?.find(
                item => item.ip_address === "192.168.1.10"
            );

            if (host) {
                updateText(
                    "deviceInfo",
                    `Suspicious Host | 192.168.1.10 | Failed logins: ${host.failed_logins} | Total events: ${host.total_events} | Status: ${host.suspicious ? "SUSPICIOUS" : "NO THREAT"}`
                );

            } else {
                updateText(
                    "deviceInfo",
                    "Suspicious Host | 192.168.1.10 | No activity data available."
                );
            }

            return;
        }

        updateText(
            "deviceInfo",
            deviceDetails[device] || "Device information unavailable."
        );
    });
});

// ======================================================
// SIDEBAR NAVIGATION
// ======================================================

const navLinks = document.querySelectorAll(".nav-link");

const pageSections = document.querySelectorAll(
    "#dashboard, #alerts, #event-history, #monitor, #analytics, #assistant, #reports, #user-management, #audit-log"
);

navLinks.forEach(link => {

    link.addEventListener("click", function(event) {

        const targetId = this.getAttribute("href");

        const targetSection = document.querySelector(targetId);

        if (targetSection) {

            event.preventDefault();

            targetSection.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });

            history.replaceState(null, "", targetId);

            navLinks.forEach(item => {
                item.classList.remove("active");
            });

            this.classList.add("active");
        }
    });
});

if ("IntersectionObserver" in window) {

    const sectionObserver = new IntersectionObserver(entries => {

        entries.forEach(entry => {

            if (entry.isIntersecting) {

                const currentId = "#" + entry.target.id;

                navLinks.forEach(link => {

                    link.classList.toggle(
                        "active",
                        link.getAttribute("href") === currentId
                    );

                });
            }
        });

    }, {
        rootMargin: "-20% 0px -65% 0px"
    });

    pageSections.forEach(section => {
        sectionObserver.observe(section);
    });
}

// ======================================================
// REPORTS & INCIDENT MANAGEMENT - SQLITE
// ======================================================

// Fetch incident records directly from SQLite.

async function getIncidentRecords() {
    try {
        const response = await fetch("/api/incidents");

        if (!response.ok) {
            throw new Error("Unable to fetch incidents from SQLite");
        }

        const data = await response.json();

        // Support either a direct array or a wrapped API response.
        if (Array.isArray(data)) {
            return data;
        }

        if (Array.isArray(data.incidents)) {
            return data.incidents;
        }

        if (Array.isArray(data.records)) {
            return data.records;
        }

        return [];

    } catch (error) {
        console.error("SQLite incident fetch failed:", error);
        return null;
    }
}

// Refresh the local display cache from the database.

async function loadIncidentManagement() {
    const records = await getIncidentRecords();

    if (records === null) {
        return;
    }

    incidentRecords = records;

    const container = document.getElementById("incidentsContainer");

    // Do not replace a textarea while the user is typing.
    if (
        container &&
        container.contains(document.activeElement)
    ) {
        return;
    }

    renderIncidentManagement();
}

// ======================================================
// INCIDENT IDENTIFICATION
// ======================================================

function getIncidentKey(incident) {
    return String(incident.threat_id || "");
}

function getIncidentTimestamp(incident) {
    return (
        incident.threat_timestamp ||
        incident.timestamp ||
        incident.created_at ||
        "Unavailable"
    );
}

// ======================================================
// REPORT OVERVIEW STATISTICS
// ======================================================

function updateReportOverview() {

    const totalEvents = dashboardData?.total_events ?? 0;
    const threats = currentAlerts.length;
    const failedLogins = dashboardData?.failed_logins ?? 0;

    const critical = currentAlerts.filter(
        alert => String(alert.severity).toLowerCase() === "critical"
    ).length;

    updateText("reportTotalEvents", totalEvents);
    updateText("reportThreats", threats);
    updateText("reportCritical", critical);
    updateText("reportFailedLogins", failedLogins);
}

// ======================================================
// INCIDENT REGISTER - DATABASE RECORDS
// ======================================================

function renderIncidentManagement() {

    const container = document.getElementById("incidentsContainer");
    const summary = document.getElementById("incidentSummary");

    if (!container || !summary) return;

    if (incidentRecords.length === 0) {

        container.innerHTML =
            '<p class="empty-message">No security incidents found in the database.</p>';

        summary.textContent = "No incidents stored.";

        return;
    }

    const openCount = incidentRecords.filter(
        item => item.status === "Open"
    ).length;

    const investigatingCount = incidentRecords.filter(
        item => item.status === "Investigating"
    ).length;

    const resolvedCount = incidentRecords.filter(
        item => item.status === "Resolved"
    ).length;

    summary.innerHTML = `
        <span>Open: <strong>${openCount}</strong></span>
        <span>Investigating: <strong>${investigatingCount}</strong></span>
        <span>Resolved: <strong>${resolvedCount}</strong></span>
    `;

    container.innerHTML = incidentRecords.map((item, index) => {

        const key = getIncidentKey(item);

        const status = item.status || "Open";

        const severity = String(item.severity || "Unknown");

        const statusClass = status.toLowerCase();

        return `
            <div class="incident-card">

                <h3>
                    INCIDENT #${index + 1} –
                    ${escapeHTML(item.threat || "Unknown Threat")}
                </h3>

                <p>
                    <strong>IP Address:</strong>
                    ${escapeHTML(item.ip_address || "Unknown")}
                </p>

                <p>
                    <strong>Severity:</strong>
                    ${escapeHTML(severity)}
                </p>

                <p>
                    <strong>Details:</strong>
                    ${escapeHTML(item.details || "No details available")}
                </p>

                <p>
                    <strong>Timestamp:</strong>
                    ${escapeHTML(getIncidentTimestamp(item))}
                </p>

                <p>
                    <strong>Current Status:</strong>

                    <span class="incident-status ${escapeHTML(statusClass)}">
                        ${escapeHTML(status)}
                    </span>
                </p>

                <div class="incident-controls">

                    <select
                        class="incident-status-select"
                        data-threat-id="${escapeHTML(key)}"
                        aria-label="Update incident status"
                    >

                        <option value="Open"
                            ${status === "Open" ? "selected" : ""}>
                            Open
                        </option>

                        <option value="Investigating"
                            ${status === "Investigating" ? "selected" : ""}>
                            Investigating
                        </option>

                        <option value="Resolved"
                            ${status === "Resolved" ? "selected" : ""}>
                            Resolved
                        </option>

                    </select>

                    <textarea
                        class="incident-notes"
                        data-threat-id="${escapeHTML(key)}"
                        maxlength="5000"
                        placeholder="Add investigation notes..."
                        aria-label="Investigation notes"
                    >${escapeHTML(item.notes || "")}</textarea>

                </div>

            </div>
        `;

    }).join("");
}

// ======================================================
// UPDATE INCIDENT IN SQLITE
// ======================================================

async function saveIncidentToDatabase(threatId, status, notes) {

    if (!threatId) {
        alert("Incident ID is missing.");
        return false;
    }

    try {
        const response = await fetch(
            `/api/incidents/${encodeURIComponent(threatId)}`,
            {
                method: "PUT",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    status: status,
                    notes: notes
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.message || "Unable to save incident to SQLite"
            );
        }

        console.log("Incident saved to SQLite:", threatId);

        return true;

    } catch (error) {
        console.error("Incident database update failed:", error);

        alert("Unable to save incident. Please check the Flask server.");

        return false;
    }
}

// ======================================================
// INCIDENT STATUS AND NOTES EVENTS
// ======================================================

document.getElementById("incidentsContainer")?.addEventListener(
    "change",
    async event => {

        const target = event.target;

        const isStatus = target.matches(".incident-status-select");
        const isNotes = target.matches(".incident-notes");

        if (!isStatus && !isNotes) {
            return;
        }

        const threatId = target.dataset.threatId;

        if (!threatId) {
            alert("Incident database ID not found.");
            return;
        }

        const incident = incidentRecords.find(
            item => String(item.threat_id) === String(threatId)
        );

        if (!incident) {
            alert("Incident record not found.");
            return;
        }

        const card = target.closest(".incident-card");

        const statusSelect = card?.querySelector(
            ".incident-status-select"
        );

        const notesArea = card?.querySelector(
            ".incident-notes"
        );

        const status = statusSelect?.value || incident.status || "Open";

        const notes = notesArea?.value ?? incident.notes ?? "";

        const saved = await saveIncidentToDatabase(
            threatId,
            status,
            notes
        );

        if (saved) {

            incident.status = status;
            incident.notes = notes;

            renderIncidentManagement();

            console.log("Incident updated successfully:", threatId);
        }
    }
);

// ======================================================
// GENERATE SECURITY REPORT
// ======================================================

function generateSecurityReport() {

    const preview = document.getElementById("reportPreview");

    const generatedAt = document.getElementById("reportGeneratedAt");

    if (!preview || !generatedAt) return;

    const totalEvents = dashboardData?.total_events ?? 0;

    const failedLogins = dashboardData?.failed_logins ?? 0;

    const successfulLogins = dashboardData?.successful_logins ?? 0;

    const threats = currentAlerts.length;

    const severityCounts = {
        Critical: 0,
        High: 0,
        Medium: 0,
        Low: 0
    };

    currentAlerts.forEach(alert => {

        const severity = String(alert.severity || "");

        if (
            Object.prototype.hasOwnProperty.call(
                severityCounts,
                severity
            )
        ) {
            severityCounts[severity]++;
        }
    });

    const now = new Date().toLocaleString();

    preview.innerHTML = `
        <h3>✦ CyberShield Security Report</h3>

        <p><strong>Generated:</strong> ${escapeHTML(now)}</p>

        <p>
            <strong>Data source:</strong>
            Simulated security event logs
        </p>

        <hr>

        <p><strong>Total Security Events:</strong> ${totalEvents}</p>

        <p><strong>Total Detected Threats:</strong> ${threats}</p>

        <p><strong>Failed Logins:</strong> ${failedLogins}</p>

        <p><strong>Successful Logins:</strong> ${successfulLogins}</p>

        <hr>

        <p><strong>Critical Incidents:</strong> ${severityCounts.Critical}</p>

        <p><strong>High Severity:</strong> ${severityCounts.High}</p>

        <p><strong>Medium Severity:</strong> ${severityCounts.Medium}</p>

        <p><strong>Low Severity:</strong> ${severityCounts.Low}</p>

        <hr>

        <p><strong>Incidents stored in SQLite:</strong> ${incidentRecords.length}</p>

        <p>
            Report generated successfully from the currently
            loaded security events and incident records.
        </p>
    `;

    generatedAt.textContent = "Last generated: " + now;

    console.log("CyberShield security report generated.");
}

// ======================================================
// EXPORT SECURITY REPORT AS CSV - SQLITE DATA
// ======================================================

function exportSecurityReport() {

    if (incidentRecords.length === 0) {

        alert("No database incidents available to export.");

        return;
    }

    function csvCell(value) {

        let text = String(value ?? "");

        // Protect against spreadsheet formula injection.
        if (/^[=+\-@]/.test(text)) {
            text = "'" + text;
        }

        return '"' + text.replace(/"/g, '""') + '"';
    }

    const headers = [
        "Threat ID",
        "IP Address",
        "Threat",
        "Severity",
        "Details",
        "Timestamp",
        "Incident Status",
        "Investigation Notes"
    ];

    const rows = incidentRecords.map(incident => {

        return [
            incident.threat_id,
            incident.ip_address,
            incident.threat,
            incident.severity,
            incident.details,
            getIncidentTimestamp(incident),
            incident.status || "Open",
            incident.notes || ""
        ];
    });

    const csvContent = [
        headers.map(csvCell).join(","),
        ...rows.map(row => row.map(csvCell).join(","))
    ].join("\r\n");

    const blob = new Blob(
        ["\uFEFF" + csvContent],
        { type: "text/csv;charset=utf-8;" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;

    link.download = "CyberShield_Security_Report.csv";

    document.body.appendChild(link);

    link.click();

    link.remove();

    URL.revokeObjectURL(url);

    console.log("SQLite security report exported.");
}

// ======================================================
// REPORT BUTTON EVENTS
// ======================================================

document.getElementById("generateReportBtn")?.addEventListener(
    "click",
    generateSecurityReport
);

document.getElementById("exportReportBtn")?.addEventListener(
    "click",
    exportSecurityReport
);

// ======================================================
// RESPONSIVE CHART REFRESH
// ======================================================

window.addEventListener("resize", () => {

    if (dashboardData) {

        drawEventChart(
            dashboardData.total_events || 0,
            dashboardData.failed_logins || 0
        );
    }

    if (analyticsData) {

        drawSeverityChart(
            analyticsData.severity_distribution || {}
        );
    }
});

// ======================================================
// INITIALIZE REPORT MODULE
// ======================================================

async function initializeReportModule() {

    updateReportOverview();

    await loadIncidentManagement();
}

// ======================================================
// INITIALIZE CYBERSHIELD
// ======================================================

async function initializeCyberShield() {

    console.log("Initializing CyberShield...");

    await checkBackend();

    await loadDashboard();

    await loadAdvancedAnalytics();

    await initializeReportModule();

    console.log("CyberShield Initialization Complete");
}

initializeCyberShield();

// ======================================================
// AUTOMATIC DASHBOARD REFRESH
// ======================================================

setInterval(async () => {

    await checkBackend();

    await loadDashboard();

    await loadAdvancedAnalytics();

    await loadIncidentManagement();

}, 5000);

console.log("CyberShield Security Modules Activated");

// ======================================================
// CYBERSHIELD - SECURITY EVENT HISTORY
// SQLite Database Integration
// ======================================================

let securityEventRecords = [];

function eventEscapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function normalizeSecurityEvent(record) {
    let original = {};

    if (typeof record.event_json === "string") {
        try {
            original = JSON.parse(record.event_json);
        } catch {
            original = {};
        }
    } else if (
        record.event_json &&
        typeof record.event_json === "object"
    ) {
        original = record.event_json;
    }

    return {
        ip: record.ip_address || original.ip_address || "Unknown",

        type:
            record.event_type ||
            original.event_type ||
            original.action ||
            "Security Event",

        status:
            record.status ||
            original.status ||
            "Unknown",

        timestamp:
            record.event_timestamp ||
            original.timestamp ||
            record.created_at ||
            "Not available"
    };
}

function renderSecurityEventHistory() {
    const tbody = document.getElementById("eventHistoryBody");
    const count = document.getElementById("eventHistoryCount");

    if (!tbody || !count) return;

    const search = (
        document.getElementById("eventSearch")?.value || ""
    ).toLowerCase();

    const filter =
        document.getElementById("eventStatusFilter")?.value || "all";

    const filtered = securityEventRecords.filter(event => {
        const matchesSearch =
            event.ip.toLowerCase().includes(search) ||
            event.type.toLowerCase().includes(search);

        const matchesStatus =
            filter === "all" ||
            event.status.toLowerCase() === filter;

        return matchesSearch && matchesStatus;
    });

    count.textContent =
        `${filtered.length} / ${securityEventRecords.length}`;

    if (filtered.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="4" class="event-empty">
                    No matching security events found.
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = filtered.map(event => {
        const status = event.status.toLowerCase();

        const statusClass =
            status === "failed" ? "failed" :
            status === "success" ? "success" : "other";

        return `
            <tr>
                <td>${eventEscapeHTML(event.ip)}</td>
                <td>${eventEscapeHTML(event.type)}</td>
                <td>
                    <span class="event-status ${statusClass}">
                        ${eventEscapeHTML(event.status)}
                    </span>
                </td>
                <td>${eventEscapeHTML(event.timestamp)}</td>
            </tr>
        `;
    }).join("");
}

async function loadSecurityEventHistory() {
    const tbody = document.getElementById("eventHistoryBody");

    if (!tbody) return;

    try {
        const response = await fetch("/api/events");

        if (!response.ok) {
            throw new Error(`Server returned ${response.status}`);
        }

        const result = await response.json();

        if (result.status === "error") {
            throw new Error(result.message || "Unable to load events");
        }

        const records = Array.isArray(result)
            ? result
            : result.events || result.records || [];

        if (!Array.isArray(records)) {
            throw new Error("Invalid event data received");
        }

        securityEventRecords = records.map(normalizeSecurityEvent);

        renderSecurityEventHistory();

    } catch (error) {
        console.error("Event History Error:", error);

        tbody.innerHTML = `
            <tr>
                <td colspan="4" class="event-empty">
                    Unable to load security events.
                    Check the backend connection.
                </td>
            </tr>
        `;

        document.getElementById("eventHistoryCount").textContent =
            "Unavailable";
    }
}

// Search and filtering
document.getElementById("eventSearch")
    ?.addEventListener("input", renderSecurityEventHistory);

document.getElementById("eventStatusFilter")
    ?.addEventListener("change", renderSecurityEventHistory);

document.getElementById("refreshEventsBtn")
    ?.addEventListener("click", loadSecurityEventHistory);

// Initial load
loadSecurityEventHistory();

// Automatic refresh every 10 seconds
setInterval(loadSecurityEventHistory, 10000);

console.log("CyberShield Security Event History Loaded");
// ======================================================
// CYBERSHIELD - PDF REPORT DOWNLOAD
// ======================================================

document.addEventListener("DOMContentLoaded", function () {

    const downloadPdfBtn = document.getElementById("downloadPdfBtn");

    if (!downloadPdfBtn) return;

    downloadPdfBtn.addEventListener("click", async function () {

        const originalText = downloadPdfBtn.textContent;

        downloadPdfBtn.disabled = true;
        downloadPdfBtn.textContent = "Generating PDF...";

        try {

            const response = await fetch("/api/reports/pdf");

            if (!response.ok) {
                throw new Error("PDF generation failed");
            }

            const blob = await response.blob();

            const downloadUrl = URL.createObjectURL(blob);
            const link = document.createElement("a");

            link.href = downloadUrl;
            link.download = "CyberShield_Security_Report.pdf";

            document.body.appendChild(link);
            link.click();
            link.remove();

            URL.revokeObjectURL(downloadUrl);

            downloadPdfBtn.textContent = "✓ PDF Downloaded";

        } catch (error) {

            console.error("PDF Download Error:", error);

            downloadPdfBtn.textContent = "Download Failed";

            alert("Unable to generate PDF. Please check the backend.");

        } finally {

            downloadPdfBtn.disabled = false;

            setTimeout(() => {
                downloadPdfBtn.textContent = originalText;
            }, 2500);

        }

    });

});

// ======================================================
// CYBERSHIELD - SECURITY ASSISTANT INTEGRATION
// ======================================================

async function loadSecurityAssistant() {

    const assistantSection = document.getElementById("assistant");

    if (!assistantSection) {
        console.warn("Assistant section not found.");
        return;
    }

    let container = document.getElementById("securityRecommendations");

    if (!container) {

        container = document.createElement("div");

        container.id = "securityRecommendations";
        container.className = "security-recommendations";

        assistantSection.appendChild(container);
    }

    container.innerHTML = `
        <h3>🛡️ CyberShield Security Assistant</h3>
        <p>Analyzing security threats...</p>
    `;

    try {

        const response = await fetch("/api/security-assistant");

        if (!response.ok) {
            throw new Error("Security Assistant API unavailable");
        }

        const data = await response.json();

        if (data.status !== "success") {
            throw new Error(data.message || "Analysis failed");
        }

        if (!data.recommendations.length) {

            container.innerHTML = `
                <h3>🛡️ CyberShield Security Assistant</h3>
                <p>✓ No threats detected in the current sample logs.</p>
            `;

            return;
        }

        container.innerHTML = `
            <h3>🛡️ CyberShield Security Assistant</h3>

            <p>
                Threats analyzed:
                <strong>${Number(data.total_threats_analyzed)}</strong>
            </p>

            <p>
                Analysis:
                ${escapeHTML(data.analysis_type)}
            </p>

            ${data.recommendations.map(item => `

                <div class="assistant-threat-card">

                    <h4>⚠️ ${escapeHTML(item.threat)}</h4>

                    <p>
                        <strong>IP Address:</strong>
                        ${escapeHTML(item.ip_address)}
                    </p>

                    <p>
                        <strong>Risk Level:</strong>
                        <span class="severity-${escapeHTML(
                            String(item.risk_level).toLowerCase()
                        )}">
                            ${escapeHTML(item.risk_level)}
                        </span>
                    </p>

                    <p>
                        <strong>Explanation:</strong>
                        ${escapeHTML(item.explanation)}
                    </p>

                    <h5>Recommended Security Actions</h5>

                    <ul>
                        ${item.recommended_actions.map(action => `
                            <li>${escapeHTML(action)}</li>
                        `).join("")}
                    </ul>

                </div>

            `).join("")}
        `;

        console.log("Security Assistant Loaded:", data);

    } catch (error) {

        console.error("Security Assistant Error:", error);

        container.innerHTML = `
            <h3>🛡️ CyberShield Security Assistant</h3>
            <p>Unable to load recommendations. Please check the backend.</p>
        `;
    }
}

// Load recommendations when the Assistant section is opened.
document.querySelectorAll('.nav-link[href="#assistant"]').forEach(link => {

    link.addEventListener("click", () => {
        loadSecurityAssistant();
    });

});

// Initial assistant load.
loadSecurityAssistant();

/* ======================================================
   CYBERSHIELD - LOGIN AND SESSION MANAGEMENT
====================================================== */

async function checkAuthentication() {

    const loginScreen = document.getElementById("loginScreen");
    const dashboardApp = document.getElementById("dashboardApp");

    try {

        const response = await fetch("/api/auth/status", {
            credentials: "same-origin"
        });

        const data = await response.json();

        if (data.authenticated) {

            loginScreen.style.display = "none";
            dashboardApp.style.display = "";

            const user = data.user;

            document.getElementById("currentUser").textContent =
                user.name;

            document.getElementById("currentRole").textContent =
                user.role;
            currentLoggedInUser = user;

            configureRoleAccess(user);
        } else {

            loginScreen.style.display = "flex";
            dashboardApp.style.display = "none";
        }

    } catch (error) {

        console.error("Authentication check failed:", error);

        loginScreen.style.display = "flex";
        dashboardApp.style.display = "none";
    }
}


// ======================================================
// LOGIN FORM SUBMISSION
// ======================================================

const loginForm = document.getElementById("loginForm");

if (loginForm) {

    loginForm.addEventListener("submit", async function(event) {

        event.preventDefault();

        const email = document.getElementById("loginEmail").value.trim();
        const password = document.getElementById("loginPassword").value;

        const loginButton = document.getElementById("loginButton");
        const loginError = document.getElementById("loginError");

        loginError.textContent = "";
        loginButton.disabled = true;
        loginButton.textContent = "Authenticating...";

        try {

            const response = await fetch("/api/login", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                credentials: "same-origin",

                body: JSON.stringify({
                    email: email,
                    password: password
                })

            });

            const data = await response.json();

            if (!response.ok || data.status !== "success") {
                throw new Error(data.message || "Login failed.");
            }

            loginButton.textContent = "Login Successful!";

            // Reload to initialize all dashboard features
            // after the authenticated session is established.
            window.location.replace("/");

        } catch (error) {

            loginError.textContent = error.message;

            loginButton.disabled = false;
            loginButton.textContent = "Sign In Securely";
        }

    });
}


// ======================================================
// LOGOUT
// ======================================================

const logoutButton = document.getElementById("logoutButton");

if (logoutButton) {

    logoutButton.addEventListener("click", async function() {

        logoutButton.disabled = true;

        try {

            await fetch("/api/logout", {
                method: "POST",
                credentials: "same-origin"
            });

            window.location.replace("/");

        } catch (error) {

            console.error("Logout failed:", error);
            logoutButton.disabled = false;
        }

    });
}


// ======================================================
// INITIAL AUTHENTICATION CHECK
// ======================================================

checkAuthentication();

// ======================================================
// CYBERSHIELD - ADMIN USER MANAGEMENT
// ======================================================

let currentLoggedInUser = null;

// ------------------------------------------------------
// LOAD REGISTERED USERS
// ------------------------------------------------------

async function loadAdminUsers() {

    const tbody = document.getElementById("usersTableBody");

    if (!tbody) return;

    tbody.innerHTML = `
        <tr>
            <td colspan="5">Loading users...</td>
        </tr>
    `;

    try {

        const response = await fetch("/api/users", {
            credentials: "same-origin"
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Unable to load users.");
        }

        const users = data.users || [];

        updateText("totalUsers", users.length);

        updateText(
            "adminCount",
            users.filter(user => user.role === "Admin").length
        );

        updateText(
            "analystCount",
            users.filter(user => user.role === "Security Analyst").length
        );

        updateText(
            "viewerCount",
            users.filter(user => user.role === "Viewer").length
        );

        if (users.length === 0) {

            tbody.innerHTML = `
                <tr>
                    <td colspan="5">No registered users found.</td>
                </tr>
            `;

            return;
        }

        tbody.innerHTML = users.map(user => `
            <tr>
                <td>${escapeHTML(user.id)}</td>
                <td>${escapeHTML(user.name)}</td>
                <td>${escapeHTML(user.email)}</td>
                <td>
                    <span class="incident-status">
                        ${escapeHTML(user.role)}
                    </span>
                </td>
                <td>${escapeHTML(user.created_at || "Unavailable")}</td>
            </tr>
        `).join("");

        console.log("Admin users loaded:", users.length);

    } catch (error) {

        console.error("User Loading Error:", error);

        tbody.innerHTML = `
            <tr>
                <td colspan="5">
                    Unable to load users. Please refresh.
                </td>
            </tr>
        `;
    }
}


// ------------------------------------------------------
// CREATE NEW USER
// ------------------------------------------------------

const createUserForm = document.getElementById("createUserForm");

if (createUserForm) {

    createUserForm.addEventListener("submit", async function(event) {

        event.preventDefault();

        const button = document.getElementById("createUserButton");
        const message = document.getElementById("userFormMessage");

        const name = document.getElementById("newUserName").value.trim();
        const email = document.getElementById("newUserEmail").value.trim();
        const password = document.getElementById("newUserPassword").value;
        const role = document.getElementById("newUserRole").value;

        message.textContent = "";

        if (password.length < 8) {
            message.textContent = "Password must contain at least 8 characters.";
            message.style.color = "#ff5478";
            return;
        }

        button.disabled = true;
        button.textContent = "Creating User...";

        try {

            const response = await fetch("/api/users", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                credentials: "same-origin",

                body: JSON.stringify({
                    name,
                    email,
                    password,
                    role
                })

            });

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || "User creation failed.");
            }

            message.textContent = data.message || "User created successfully!";
            message.style.color = "#35e69a";

            createUserForm.reset();

            await loadAdminUsers();

            console.log("New user created:", email);

        } catch (error) {

            message.textContent = error.message;
            message.style.color = "#ff5478";

            console.error("Create User Error:", error);

        } finally {

            button.disabled = false;
            button.textContent = "+ Create User";

        }

    });

}


// ------------------------------------------------------
// REFRESH USER LIST
// ------------------------------------------------------

document.getElementById("refreshUsersBtn")
    ?.addEventListener("click", loadAdminUsers);


// ------------------------------------------------------
// ROLE-BASED DASHBOARD VISIBILITY
// ------------------------------------------------------

function configureRoleAccess(user) {

    if (!user) return;

    const isAdmin = user.role === "Admin";

    const adminNav = document.getElementById("adminNavLink");

    const adminSection = document.getElementById("user-management");

    if (adminNav) {
        adminNav.style.display = isAdmin ? "block" : "none";
    }

    if (adminSection) {
        adminSection.style.display = isAdmin ? "block" : "none";
    }

    if (isAdmin) {
        loadAdminUsers();
        loadAuditLogs();
    }
    const auditLink = document.getElementById("auditLogNavLink");
    const auditSection = document.getElementById("audit-log");

    if (auditLink) {
        auditLink.style.display = isAdmin ? "" : "none";
    }

    if (auditSection) {
        auditSection.style.display = isAdmin ? "block" : "none";
    }
        // LIVE NETWORK MONITOR ROLE ACCESS

    const startMonitorBtn = document.getElementById("startPacketMonitor");
    const stopMonitorBtn = document.getElementById("stopPacketMonitor");

    const canControlMonitor =
        user.role === "Admin" ||
        user.role === "Security Analyst";

    if (startMonitorBtn) {
        startMonitorBtn.style.display =
            canControlMonitor ? "" : "none";
    }

    if (stopMonitorBtn) {
        stopMonitorBtn.style.display =
            canControlMonitor ? "" : "none";
    }
    console.log("Current role:", user.role);
}


// ------------------------------------------------------
// ADMIN MODULE INITIALIZATION
// ------------------------------------------------------

console.log("CyberShield Admin User Management Loaded");
// ======================================================
// CYBERSHIELD - AUDIT LOG MANAGEMENT
// ======================================================

async function loadAuditLogs() {
    const tableBody = document.getElementById("auditLogsTableBody");

    if (!tableBody) return;

    tableBody.innerHTML = `
        <tr>
            <td colspan="7">Loading audit logs...</td>
        </tr>
    `;

    try {
        const response = await fetch("/api/audit-logs", {
            credentials: "same-origin"
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Unable to load audit logs");
        }

        if (!data.logs || data.logs.length === 0) {
            tableBody.innerHTML = `
                <tr>
                    <td colspan="7">No audit records found.</td>
                </tr>
            `;
            return;
        }

        tableBody.innerHTML = data.logs.map(log => `
            <tr>
                <td>${escapeHTML(String(log.id ?? ""))}</td>
                <td>${escapeHTML(log.user_name || "System")}</td>
                <td>${escapeHTML(log.user_role || "System")}</td>
                <td>${escapeHTML(log.action || "")}</td>
                <td>${escapeHTML(log.details || "")}</td>
                <td>${escapeHTML(log.ip_address || "Unknown")}</td>
                <td>${escapeHTML(log.created_at || "")}</td>
            </tr>
        `).join("");

    } catch (error) {
        console.error("Audit Log Error:", error);

        tableBody.innerHTML = `
            <tr>
                <td colspan="7">Unable to load audit logs. Please refresh.</td>
            </tr>
        `;
    }
}

// Refresh button
document.getElementById("refreshAuditBtn")?.addEventListener("click", loadAuditLogs);

// Load when Audit Log navigation is clicked
document.getElementById("auditLogNavLink")?.addEventListener("click", loadAuditLogs);

// Initial load for Admin users
if (typeof currentLoggedInUser !== "undefined" &&
    currentLoggedInUser?.role === "Admin") {
    loadAuditLogs();
}

console.log("CyberShield Audit Log Module Loaded");

// ======================================================
// CYBERSHIELD - LIVE NETWORK PACKET MONITOR
// ======================================================

(function () {

    const startBtn = document.getElementById("startPacketMonitor");
    const stopBtn = document.getElementById("stopPacketMonitor");
    const refreshBtn = document.getElementById("refreshPacketMonitor");

    const statusLabel = document.getElementById("packetMonitorStatus");
    const messageLabel = document.getElementById("packetMonitorMessage");

    const totalPackets = document.getElementById("liveTotalPackets");
    const totalBytes = document.getElementById("liveTotalBytes");

    const tcpPackets = document.getElementById("liveTcpPackets");
    const udpPackets = document.getElementById("liveUdpPackets");
    const icmpPackets = document.getElementById("liveIcmpPackets");

    const protocolStats = document.getElementById("liveProtocolStats");
    const sourceStats = document.getElementById("liveSourceStats");
    const portStats = document.getElementById("livePortStats");

    const packetTable = document.getElementById("livePacketTableBody");

    if (!startBtn || !stopBtn || !refreshBtn) {
        console.warn("Live Network Monitor HTML elements not found.");
        return;
    }

    let monitorTimer = null;
    let requestInProgress = false;

    function formatBytes(bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) {
            return (bytes / 1024).toFixed(2) + " KB";
        }
        return (bytes / (1024 * 1024)).toFixed(2) + " MB";
    }

    function showMessage(message) {
        messageLabel.textContent = message;
    }

    function renderStatistics(status) {

        const protocols = status.protocols || {};
        const sources = status.top_sources || {};
        const ports = status.top_ports || {};

        totalPackets.textContent =
            Number(status.total_packets || 0).toLocaleString();

        totalBytes.textContent =
            formatBytes(Number(status.total_bytes || 0));

        tcpPackets.textContent = protocols.TCP || 0;
        udpPackets.textContent = protocols.UDP || 0;
        icmpPackets.textContent = protocols.ICMP || 0;

        protocolStats.replaceChildren();

        const protocolEntries = Object.entries(protocols);

        if (protocolEntries.length === 0) {
            protocolStats.textContent = "No protocol data available.";
        } else {
            protocolEntries.forEach(([name, count]) => {
                const item = document.createElement("p");
                item.textContent = name + ": " + count + " packets";
                protocolStats.appendChild(item);
            });
        }

        sourceStats.replaceChildren();

        const sourceEntries = Object.entries(sources);

        if (sourceEntries.length === 0) {
            sourceStats.textContent = "No source data available.";
        } else {
            sourceEntries.forEach(([ip, count]) => {
                const item = document.createElement("p");
                item.textContent = ip + " — " + count + " packets";
                sourceStats.appendChild(item);
            });
        }

        portStats.replaceChildren();

        const portEntries = Object.entries(ports);

        if (portEntries.length === 0) {
            portStats.textContent = "No port data available.";
        } else {
            portEntries.forEach(([port, count]) => {
                const item = document.createElement("p");
                item.textContent = "Port " + port + " — " + count + " packets";
                portStats.appendChild(item);
            });
        }

        updateMonitorControls(Boolean(status.running));
    }

    function updateMonitorControls(running) {

        statusLabel.textContent = running
            ? "● MONITORING"
            : "● STOPPED";

        statusLabel.style.color = running ? "#00dc96" : "#ff647c";

        startBtn.disabled = running || requestInProgress;
        stopBtn.disabled = !running || requestInProgress;
    }

    async function loadPacketEvents() {

        try {
            const response = await fetch(
                "/api/network-monitor/events?limit=100"
            );

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || "Unable to load packet events.");
            }

            packetTable.replaceChildren();

            if (!data.events || data.events.length === 0) {
                const row = document.createElement("tr");
                const cell = document.createElement("td");

                cell.colSpan = 7;
                cell.className = "empty-packets";
                cell.textContent = "No packets captured yet.";

                row.appendChild(cell);
                packetTable.appendChild(row);
                return;
            }

            data.events.forEach(event => {

                const row = document.createElement("tr");

                const timestamp = event.timestamp
                    ? new Date(event.timestamp).toLocaleTimeString()
                    : "Unknown";

                const values = [
                    timestamp,
                    event.source_ip || "-",
                    event.destination_ip || "-",
                    event.protocol || "-",
                    event.source_port ?? "-",
                    event.destination_port ?? "-",
                    (event.packet_size ?? 0) + " B"
                ];

                values.forEach(value => {
                    const cell = document.createElement("td");
                    cell.textContent = String(value);
                    row.appendChild(cell);
                });

                packetTable.appendChild(row);
            });

        } catch (error) {
            console.error("Packet events error:", error);
            showMessage(error.message);
        }
    }

    async function refreshPacketMonitor() {

        try {

            const response = await fetch(
                "/api/network-monitor/status"
            );

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || "Unable to get monitor status.");
            }

            renderStatistics(data.status);

            await loadPacketEvents();

        } catch (error) {

            console.error("Network monitor error:", error);
            showMessage(error.message);

        }
    }

    async function startMonitoring() {

        if (requestInProgress) return;

        requestInProgress = true;
        updateMonitorControls(false);
        showMessage("Starting live packet monitoring...");

        try {

            const response = await fetch(
                "/api/network-monitor/start",
                { method: "POST" }
            );

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || "Unable to start monitoring.");
            }

            renderStatistics(data.status);
            showMessage(data.message);

            await refreshPacketMonitor();

        } catch (error) {

            showMessage(error.message);
            console.error("Start monitoring error:", error);

        } finally {

            requestInProgress = false;
            await refreshPacketMonitor();

        }
    }

    async function stopMonitoring() {

        if (requestInProgress) return;

        requestInProgress = true;
        updateMonitorControls(true);
        showMessage("Stopping live packet monitoring...");

        try {

            const response = await fetch(
                "/api/network-monitor/stop",
                { method: "POST" }
            );

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || "Unable to stop monitoring.");
            }

            renderStatistics(data.status);
            showMessage(data.message);

            await loadPacketEvents();

        } catch (error) {

            showMessage(error.message);
            console.error("Stop monitoring error:", error);

        } finally {

            requestInProgress = false;
            await refreshPacketMonitor();

        }
    }

    startBtn.addEventListener("click", startMonitoring);
    stopBtn.addEventListener("click", stopMonitoring);
    refreshBtn.addEventListener("click", refreshPacketMonitor);

    // Refresh status and packet events every 2 seconds.
    function startRefreshTimer() {
        if (monitorTimer) return;

        monitorTimer = setInterval(
            refreshPacketMonitor,
            2000
        );
    }

    // Initial status check.
    refreshPacketMonitor();
    startRefreshTimer();

    console.log("CyberShield Live Network Monitor initialized.");

})();
