
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

import requests
from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATABASE = BASE_DIR / "requests.db"


#load config
def load_json(filename):
    file_path = DATA_DIR / filename

    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


policy = load_json("policy.json")
software_catalogue = load_json("software_database.json")


#inilitaze database
def init_db():
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                requester TEXT NOT NULL,
                department TEXT NOT NULL,
                software TEXT NOT NULL,
                version TEXT NOT NULL,
                source TEXT NOT NULL,
                justification TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                decision TEXT NOT NULL,
                reasons TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


#external package verifyy

def check_external_data(software, version, source):

    catalogue = software_catalogue.get("software", {})
    software_info = catalogue.get(software)

    if not software_info:
        return {
            "status": "unverified",
            "message": "Software is not present in our reference catalogue."
        }

    if source.strip().lower() not in [
        "homebrew",
        "homebrew cask",
        "brew"
    ]:
        return {
            "status": "not_checked",
            "message": (
                "Homebrew verification was not applicable. "
                "The supplied source requires separate verification."
            )
        }

    package_name = software_info.get("package_name")
    package_type = software_info.get("package_type")

    if not package_name or package_type not in ["cask", "formula"]:
        return {
            "status": "unverified",
            "message": "No verified Homebrew package mapping exists."
        }

    endpoint = (
        f"https://formulae.brew.sh/api/"
        f"{package_type}/{package_name}.json"
    )

    try:
        response = requests.get(endpoint, timeout=8)
        response.raise_for_status()

        metadata = response.json()

        latest_version = str(metadata.get("version", "unknown"))
        homepage = metadata.get("homepage", "Not provided")

        if metadata.get("disabled") or metadata.get("deprecated"):
            return {
                "status": "restricted",
                "message": (
                    "Homebrew marks this package as disabled "
                    "or deprecated."
                )
            }

        requested = version.strip().lower()

        if requested not in ["latest", "latest version"]:
            if requested != latest_version.lower():
                return {
                    "status": "version_mismatch",
                    "latest_version": latest_version,
                    "homepage": homepage,
                    "message": (
                        f"Requested version {version} differs from "
                        f"the current Homebrew version {latest_version}."
                    )
                }

        return {
            "status": "verified",
            "latest_version": latest_version,
            "homepage": homepage,
            "message": (
                "Package found in the Homebrew catalogue. "
                f"Current catalogue version: {latest_version}."
            )
        }

    except requests.RequestException:
        return {
            "status": "unavailable",
            "message": (
                "Could not reach Homebrew for live verification. "
                "Manual review is required."
            )
        }

    except (ValueError, TypeError):
        return {
            "status": "unavailable",
            "message": "Homebrew returned an unexpected response."
        }


#security risk assessmentt

def assess_request(data):

    requester = str(data.get("requester", "")).strip()
    department = str(data.get("department", "")).strip()
    software = str(data.get("software", "")).strip().lower()
    version = str(data.get("version", "")).strip()
    source = str(data.get("source", "")).strip()
    justification = str(data.get("justification", "")).strip()

    if not all([
        requester,
        department,
        software,
        version,
        source,
        justification
    ]):
        return {"error": "All fields are required."}, 400

    if len(justification) > 500:
        return {
            "error": "Justification must be 500 characters or fewer."
        }, 400

    if len(requester) > 100 or len(department) > 100:
        return {"error": "Requester or department is too long."}, 400

    if len(software) > 100 or len(version) > 50 or len(source) > 300:
        return {"error": "One or more fields exceed the allowed length."}, 400

    score = 0
    reasons = []

    rules = policy.get("rules", {})
    catalogue = software_catalogue.get("software", {})

    software_info = catalogue.get(software)

    # External verification
    external_check = check_external_data(
        software,
        version,
        source
    )

    reasons.append(
        "External verification: " + external_check["message"]
    )

    if external_check["status"] in [
        "unverified",
        "unavailable",
        "not_checked",
        "version_mismatch",
        "restricted"
    ]:
        score += 25

    # Unknown software
    if not software_info:
        score += 40
        reasons.append(
            "Software is not present in the reference catalogue."
        )

    # Package source
    normalized_source = source.lower()

    if normalized_source in rules.get(
        "blocked_package_managers", []
    ):
        score += 40
        reasons.append("The package source is blocked.")

    elif normalized_source not in rules.get(
        "approved_package_managers", []
    ):
        score += 20
        reasons.append(
            "Package source requires additional verification."
        )

    # Explicitly blocked applications
    blocked = software in rules.get("blocked_software", [])

    if blocked:
        score = 100
        reasons.append(
            "Software is explicitly restricted by organisational policy."
        )

    # Manual-review applications
    if software in rules.get("manual_review_software", []):
        score += 30
        reasons.append(
            "This application requires additional security review."
        )

    # Chrome old-version scenario
    if software == "google chrome" and version == "114":
        score += 60
        reasons.append(
            "Chrome version 114 is an old requested version. "
            "A current supported version should be verified."
        )

    # Notepad++ suspicious source scenario
    if software == "notepad++":
        score += 30
        reasons.append(
            "The supplied Notepad++ download source requires verification."
        )

    # Wireshark department-specific checks
    if software == "wireshark":

        if department.lower() == "finance":
            score += 25
            reasons.append(
                "Packet capture in Finance requires additional "
                "security approval and data-handling controls."
            )

        elif department.lower() == "network engineering":
            reasons.append(
                "Network troubleshooting is a relevant business use. "
                "Packet capture permissions must still be controlled."
            )

        else:
            score += 20
            reasons.append(
                "The department's requirement for packet capture "
                "needs verification."
            )

    # Docker privileges
    if software == "docker desktop":
        score += 15
        reasons.append(
            "Docker Desktop may require elevated privileges "
            "and access to local resources."
        )

    # Remote access
    if software == "anydesk":
        reasons.append(
            "Remote access software can expose the organisation "
            "to unauthorized remote connections."
        )

    # Business justification
    if len(justification) < 15:
        score += 15
        reasons.append("Business justification is too brief.")

    score = min(score, 100)

    # Decision logic
    if blocked:
        decision = "REJECT"

    elif score >= 75:
        decision = "REJECT"

    elif score >= 25:
        decision = "MANUAL REVIEW"

    else:
        decision = "APPROVE"

    # Fail-safe approval rule
    # A successful Homebrew lookup alone is not proof of safety.
    if decision == "APPROVE":
        decision = "MANUAL REVIEW"
        reasons.append(
            "Automatic approval withheld because comprehensive "
            "vulnerability and installer-integrity checks are not implemented."
        )

    if not reasons:
        reasons.append("No additional policy concerns identified.")

    return {
        "risk_score": score,
        "decision": decision,
        "reasons": reasons,
        "external_check": external_check
    }, 200


#save request
def save_request(data, result):

    with sqlite3.connect(DATABASE) as conn:

        conn.execute("""
            INSERT INTO requests (
                requester,
                department,
                software,
                version,
                source,
                justification,
                risk_score,
                decision,
                reasons,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["requester"].strip(),
            data["department"].strip(),
            data["software"].strip(),
            data["version"].strip(),
            data["source"].strip(),
            data["justification"].strip(),
            result["risk_score"],
            result["decision"],
            json.dumps(result["reasons"]),
            datetime.now(timezone.utc).isoformat()
        ))


#routes

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/assess", methods=["POST"])
def assess():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request data."}), 400

    result, status_code = assess_request(data)

    if status_code != 200:
        return jsonify(result), status_code

    save_request(data, result)

    return jsonify(result), 200


@app.route("/api/requests", methods=["GET"])
def get_requests():

    with sqlite3.connect(DATABASE) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM requests ORDER BY id DESC
        """).fetchall()

    results = []

    for row in rows:
        item = dict(row)
        item["reasons"] = json.loads(item["reasons"])
        results.append(item)

    return jsonify(results)


#start app

if __name__ == "__main__":

    init_db()

    app.run(debug=True)
