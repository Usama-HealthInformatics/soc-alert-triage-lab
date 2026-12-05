\# SOC Alert Triage Lab



\## Overview



A hands-on Security Operations Center (SOC) alert triage project built with Python. This lab analyzes simulated Windows authentication events, detects suspicious login activity, and generates an investigation report with severity-based alerts.



\## Project Objectives



\- Analyze simulated Windows security events.

\- Detect repeated failed login attempts.

\- Identify successful logins following repeated failures.

\- Detect special privilege assignments.

\- Classify alerts by severity.

\- Generate an investigation report for SOC analyst review.

\- Validate detection logic using automated unit tests.



\## Technologies Used



\- Python 3.14

\- CSV log analysis

\- Python unittest

\- PowerShell

\- Windows 11



\## Detection Rules



| Event | Detection condition | Severity |

|---|---|---|

| Repeated failed logins | 5 or more failures within 10 minutes for the same account and source IP | HIGH |

| Successful login after repeated failures | Successful login following 5 or more failures within 10 minutes | CRITICAL |

| Special privileges assigned | Windows event ID 4672 | MEDIUM |



\## Project Structure



```text

soc-alert-triage-lab/

├── data/

│   └── windows\_auth\_events.csv

├── reports/

│   ├── incident\_case\_001.md

│   └── soc\_alert\_report.txt

├── screenshots/

│   ├── 01-analyzer-results.png

│   ├── 02-soc-alert-report.png

│   └── 03-unit-tests.png

├── src/

│   └── analyze\_logs.py

├── tests/

│   └── test\_analyzer.py

└── README.md

```



\## Lab Results



The analyzer processed 11 simulated Windows authentication events and generated 3 alerts.



| Severity | Alerts |

|---|---:|

| CRITICAL | 1 |

| HIGH | 1 |

| MEDIUM | 1 |

| LOW | 0 |



\### Key Investigation Finding



The simulated account `bob` experienced five failed login attempts from `203.0.113.25` within 10 minutes, followed by a successful login.



The analyzer generated:

\- HIGH — Repeated Failed Logins

\- CRITICAL — Successful Login After Repeated Failures



A separate MEDIUM alert identified a special privilege assignment for the simulated `admin` account.



\## Testing



The project includes five automated unit tests covering:



1\. Repeated failed login detection.

2\. Successful login after repeated failures.

3\. Special privilege assignment detection.

4\. Failed logins below the detection threshold.

5\. Failed logins outside the 10-minute detection window.



Run the tests:



```powershell

py -3.14 -m unittest discover -s tests -v

```



\*\*Test result:\*\* 5 tests passed.



\## Run the Analyzer



From the project root directory:



```powershell

py -3.14 .\\src\\analyze\_logs.py

```



The generated report is saved to:



```text

reports/soc\_alert\_report.txt

```


## Screenshots

### 1. Analyzer Results

![Analyzer Results](screenshots/01-analyzer-results.png)

### 2. SOC Alert Report

![SOC Alert Report](screenshots/02-soc-alert-report.png)

### 3. Unit Tests

![Unit Tests](screenshots/03-unit-tests.png)

## Security and Data Disclaimer


This project uses fictional, simulated authentication events and documentation-only IP addresses. It does not collect or analyze real user credentials or production security logs.



Automated alerts indicate suspicious patterns, not confirmed malicious activity. Human analyst validation is required before escalation.



\## Author



\*\*Muhammad Usama Bin Umar\*\*



Cybersecurity Professional | SOC L1 Analyst | SIEM \& SOAR Operations | Threat Intelligence



GitHub: https://github.com/Usama-HealthInformatics



LinkedIn: https://linkedin.com/in/muhammad-umar-6ab8aa3b6

