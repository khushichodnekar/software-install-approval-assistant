
const form = document.getElementById("requestForm");
const resultDiv = document.getElementById("result");
const submitBtn = document.getElementById("submitBtn");


// Escape user input before displaying it
function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, function (char) {
        const entities = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        };

        return entities[char];
    });
}


// Submit installation request
form.addEventListener("submit", async function (event) {

    event.preventDefault();

    const data = {
        requester: document.getElementById("requester").value,
        department: document.getElementById("department").value,
        software: document.getElementById("software").value,
        version: document.getElementById("version").value,
        source: document.getElementById("source").value,
        justification: document.getElementById("justification").value
    };

    submitBtn.disabled = true;
    submitBtn.textContent = "Assessing...";

    try {

        const response = await fetch("/api/assess", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(data)
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Assessment failed.");
        }

        displayResult(result);

        form.reset();

        await loadRequests();

    } catch (error) {

        resultDiv.innerHTML = `
            <div class="error-message">
                ${escapeHTML(error.message)}
            </div>
        `;

    } finally {

        submitBtn.disabled = false;
        submitBtn.textContent = "Assess Installation Request";

    }
});


// Display assessment result
function displayResult(result) {

    const decisionClass = result.decision.replace(" ", "-");

    const reasons = result.reasons.map(reason =>
        `<li>${escapeHTML(reason)}</li>`
    ).join("");

    const external = result.external_check || {};

    resultDiv.innerHTML = `

        <div class="result-box">

            <h3>Security Assessment Complete</h3>

            <span class="decision ${escapeHTML(decisionClass)}">
                ${escapeHTML(result.decision)}
            </span>

            <p>Risk Score</p>

            <div class="risk-score">
                ${Number(result.risk_score)}
                <small>/100</small>
            </div>

            <h4>Assessment Findings</h4>

            <ul>
                ${reasons}
            </ul>

            <div class="external-check">

                <h4>External Verification</h4>

                <p>
                    Status:
                    <strong>
                        ${escapeHTML(external.status || "Unknown")}
                    </strong>
                </p>

                <p>
                    ${escapeHTML(external.message || "No external evidence")}
                </p>

                ${
                    external.latest_version
                    ? `<p>Current catalogue version:
                        ${escapeHTML(external.latest_version)}</p>`
                    : ""
                }

                ${
                    external.homepage
                    ? `<p>Homepage:
                        ${escapeHTML(external.homepage)}</p>`
                    : ""
                }

            </div>

            <p class="disclaimer">
                Package catalogue verification does not guarantee
                software safety or absence of vulnerabilities.
            </p>

        </div>
    `;
}


// Load dashboard requests
async function loadRequests() {

    const table = document.getElementById("requestTable");

    try {

        const response = await fetch("/api/requests");

        if (!response.ok) {
            throw new Error("Unable to load requests.");
        }

        const requests = await response.json();

        document.getElementById("totalCount").textContent =
            requests.length;

        document.getElementById("approvedCount").textContent =
            requests.filter(r => r.decision === "APPROVE").length;

        document.getElementById("rejectedCount").textContent =
            requests.filter(r => r.decision === "REJECT").length;

        document.getElementById("reviewCount").textContent =
            requests.filter(r => r.decision === "MANUAL REVIEW").length;


        if (requests.length === 0) {

            table.innerHTML = `
                <tr>
                    <td colspan="7">No requests submitted yet.</td>
                </tr>
            `;

            return;
        }


        table.innerHTML = requests.map(item => {

            const decisionClass = item.decision.replace(" ", "-");

            return `
                <tr>

                    <td>${Number(item.id)}</td>

                    <td>${escapeHTML(item.requester)}</td>

                    <td>${escapeHTML(item.software)}</td>

                    <td>${escapeHTML(item.department)}</td>

                    <td>${Number(item.risk_score)}/100</td>

                    <td>
                        <span class="decision ${escapeHTML(decisionClass)}">
                            ${escapeHTML(item.decision)}
                        </span>
                    </td>

                    <td>
                        ${escapeHTML(
                            new Date(item.created_at).toLocaleString()
                        )}
                    </td>

                </tr>
            `;

        }).join("");

    } catch (error) {

        table.innerHTML = `
            <tr>
                <td colspan="7">${escapeHTML(error.message)}</td>
            </tr>
        `;

    }
}


// Load dashboard on page opening
document.addEventListener("DOMContentLoaded", loadRequests);
