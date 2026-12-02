# 🛡️ CyberShield – AI-Powered Security Operations & Threat Detection System

A cybersecurity monitoring and incident management application built using Python, Flask, SQLite, HTML, CSS, and JavaScript.

CyberShield provides a centralized security dashboard to analyze simulated security events, identify suspicious activities, visualize threats, and manage security incidents.

## 🚀 Project Overview

CyberShield is designed as a Security Operations Center (SOC)-style dashboard that helps users monitor security events and manage detected threats through a centralized interface.

The system uses rule-based threat detection to identify suspicious login patterns, brute-force attempts, port scanning activity, and possible privilege escalation.

## ✨ Key Features

- **Security Dashboard:** Displays security statistics and system status.
- **Threat Detection:** Detects brute-force attacks, port scanning, suspicious logins, and privilege escalation patterns.
- **Network Monitoring:** Interactive network topology visualization.
- **Threat Analytics:** Visualizes security event and threat distributions.
- **IP Analysis:** Analyzes IP addresses and suspicious activity.
- **AI Security Assistant:** Provides security-related assistance through an integrated interface.
- **Incident Management:** Tracks incidents and supports status updates and investigation notes.
- **Event History:** Stores and displays security event records.
- **User Management:** Supports Admin, Security Analyst, and Viewer roles.
- **Role-Based Access Control:** Restricts access to authorized operations.
- **Audit Logging:** Records important user activities.
- **Security Testing:** Includes automated threat detector tests.
- **PDF Reports:** Generates downloadable security reports.

## 🛠️ Technologies Used

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| Database | SQLite |
| Visualization | JavaScript Canvas and charts |
| Authentication | Flask sessions and password hashing |
| Testing | Python unittest |
| Version Control | Git and GitHub |

## 🏗️ Project Structure

```text
CyberShield/
│
├── backend/
│   ├── app.py
│   ├── database.py
│   ├── detector.py
│   ├── intelligence.py
│   ├── ip_analyzer.py
│   ├── create_admin.py
│   └── test_detector.py
│
├── database/
│   └── cybershield.db
│
├── frontend/
│   └── index.html
│
├── logs/
│   └── sample_logs.json
│
├── reports/
│
├── static/
│   ├── images/
│   ├── globe.js
│   ├── script.js
│   └── style.css
│
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Yal13/CyberShield.git
```

### 2. Navigate to the Project

```bash
cd CyberShield
```

### 3. Create a Virtual Environment

```bash
python -m venv .venv
```

### 4. Activate the Virtual Environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

Install the Python packages required by the application:

```bash
pip install flask reportlab
```

If additional dependencies are required by your environment, install them before running the application.

### 6. Create the Administrator Account

```bash
python backend/create_admin.py
```

Enter the administrator name, email, and password when prompted.

### 7. Run the Application

```bash
python backend/app.py
```

### 8. Open the Dashboard

Visit:

```text
http://127.0.0.1:5001/
```

## 🔐 Security Features

- Password hashing instead of storing plaintext passwords.
- Session-based authentication.
- Role-based access restrictions.
- Input validation for user creation.
- Parameterized database queries.
- HTTP security response headers.
- Audit logging for important activities.
- Unauthorized API access protection.

## 🧪 Testing

Run the threat detection unit tests from the project root:

```bash
python -m unittest backend.test_detector -v
```

The tests cover:

- Brute-force detection.
- Port-scanning detection.
- Suspicious login detection.
- Privilege-escalation detection.

Additional API security checks were performed for authentication, input validation, access control, and session handling.

## 📊 Threat Detection Capabilities

| Threat Type | Detection Logic |
|---|---|
| Brute Force | Multiple failed login attempts |
| Port Scanning | Multiple destination ports from one IP |
| Suspicious Login | Successful login following repeated failures |
| Privilege Escalation | Suspicious administrative privilege activity |

**Note:** The current project uses rule-based detection and simulated sample security logs. It is a local prototype and does not claim to perform live enterprise network monitoring or autonomous AI threat detection.

## 🎯 Project Objectives

- Develop a centralized cybersecurity monitoring dashboard.
- Identify suspicious activity from security event logs.
- Improve incident tracking and investigation workflows.
- Implement authentication and role-based authorization.
- Maintain audit records of important user activities.
- Generate structured security reports.

## 🔮 Future Enhancements

- Real-time network traffic monitoring.
- Integration with external threat intelligence feeds.
- Machine learning-based anomaly detection.
- Email and SMS security alerts.
- Cloud deployment.
- Advanced incident response automation.

## 👩‍💻 Author

**Yalini N**

Cybersecurity Internship Project

## 📜 License

This project is available for educational and learning purposes. A formal open-source license can be added separately.
## 📸 Project Screenshots

### 1. Security Dashboard
![CyberShield Dashboard](screenshots/dashboard.png)

### 2. Network Monitoring
![Network Monitor](screenshots/network-monitor.png)

### 3. Threat Analytics
![Threat Analytics](screenshots/threat-analytics.png)

### 4. Reports and Incident Management
![Reports and Incidents](screenshots/reports-incidents.png)

### 5. User Management
![User Management](screenshots/user-management.png)

### 6. Security Audit Log
![Audit Log](screenshots/audit-log.png)