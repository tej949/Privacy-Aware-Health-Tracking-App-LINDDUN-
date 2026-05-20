// ---------------- PRIVACY SCORE ----------------

let privacyScore = 72;

function increasePrivacyScore() {

    privacyScore = 92;

    const scoreElement = document.getElementById("privacy-score");

    if (scoreElement) {

        scoreElement.innerHTML = privacyScore + "%";
    }
}

// ---------------- THREAT ALERTS ----------------

function showThreatAlert(threatName) {

    alert(
        "Privacy Threat Detected: " + threatName
    );
}

// ---------------- GDPR CONSENT ----------------

function checkConsent() {

    const consent = document.getElementById("consent");

    if (!consent.checked) {

        alert("You must accept privacy policy!");

        return false;
    }

    return true;
}

// ---------------- SIMULATE DATA LEAK ----------------

function simulateLeak() {

    const leakBox = document.getElementById("leak-box");

    if (leakBox) {

        leakBox.innerHTML = `
        <h3 style="color:red;">
            WARNING: Health Data Exposed!
        </h3>

        <p>
            Email + Heart Rate + Sleep Data Leaked
        </p>
        `;
    }
}

// ---------------- APPLY MITIGATION ----------------

function applyMitigation() {

    const mitigationBox = document.getElementById("mitigation-box");

    if (mitigationBox) {

        mitigationBox.innerHTML = `
        <h3 style="color:green;">
            Privacy Protection Enabled
        </h3>

        <ul>
            <li>Encryption Enabled</li>
            <li>Pseudonymization Applied</li>
            <li>Consent Tracking Enabled</li>
            <li>Secure Authentication Enabled</li>
        </ul>
        `;
    }

    increasePrivacyScore();
}

// ---------------- CHART DEMO ----------------

window.onload = function () {

    const chartCanvas = document.getElementById("healthChart");

    if (chartCanvas) {

        new Chart(chartCanvas, {

            type: 'bar',

            data: {

                labels: [
                    'Heart Rate',
                    'Steps',
                    'Calories',
                    'Sleep'
                ],

                datasets: [{

                    label: 'Health Metrics',

                    data: [78, 6000, 1800, 7],

                    borderWidth: 1
                }]
            }
        });
    }
};