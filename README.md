# APK Security Analyzer

A Python-based Android APK security analyzer that examines an APK's permissions, identifies potentially dangerous permissions, categorizes security risks, and generates an overall risk assessment.

## Features

* Extracts basic APK information

  * Package name
  * Application name
  * Version name and version code
  * Minimum SDK version
  * Target SDK version
* Extracts all permissions requested by the APK
* Detects potentially dangerous permissions
* Categorizes permissions into:

  * Privacy
  * Communication
  * Storage
  * Sensors
  * Phone
* Calculates an overall security risk level:

  * LOW
  * MEDIUM
  * HIGH
  * CRITICAL
* Provides explanations, potential impact, and recommendations
* Includes APK validation and error handling
* Uses an alternative manifest-based permission extraction method when normal extraction fails

## Tech Stack

* Python 3.10+
* Androguard 3.5.5

## Project Structure

```text
permission-analyzer/
│
├── analyzer.py       # Main APK security analyzer
├── sample.apk        # Sample APK used for testing (local only)
├── .gitignore        # Files excluded from Git tracking
└── README.md         # Project documentation
```

> **Note:** `sample.apk` is not included in the GitHub repository because the file is larger than GitHub's 100 MB file limit. It can be kept locally for testing.

## Installation

Clone the repository:

```bash
git clone https://github.com/deeptigupta-12/permission-analyzer.git
cd permission-analyzer
```

Install the required dependency:

```bash
pip install androguard==3.5.5
```

## Usage

### Analyze the sample APK

If `sample.apk` is present in the project directory:

```bash
python analyzer.py
```

### Analyze another APK

You can also provide an APK path directly:

```bash
python analyzer.py path/to/application.apk
```

On Windows, for example:

```bash
python analyzer.py "C:\path\to\application.apk"
```

## How It Works

The analyzer follows these main steps:

```text
APK File
   │
   ▼
Validate APK Path
   │
   ▼
Load APK using Androguard
   │
   ▼
Extract Application Information
   │
   ▼
Extract Requested Permissions
   │
   ▼
Identify Dangerous Permissions
   │
   ▼
Categorize Security Risks
   │
   ▼
Calculate Risk Level
   │
   ▼
Generate Security Assessment
```

## Risk Assessment

The risk level is determined based on the number of dangerous permissions detected.

| Dangerous Permissions | Risk Level |
| --------------------: | ---------- |
|                     0 | LOW        |
|                   1–3 | MEDIUM     |
|                   4–6 | HIGH       |
|                    7+ | CRITICAL   |

The risk level is intended as a **permission-based security indicator** and does not by itself prove that an application is malicious.

## Example Output

The analyzer provides information similar to:

```text
======================================================================
                         APK INFORMATION
======================================================================
Package Name:    example.package
App Name:        Example App
Version:         1.0 (Code: 1)
Min SDK:         23
Target SDK:      35
======================================================================

📋 PERMISSIONS ANALYSIS
----------------------------------------------------------------------
Total Permissions: 8
Dangerous Permissions: 3

🔐 Dangerous Permissions Detected:
  ⚠️ android.permission.CAMERA
      → Access camera
  ⚠️ android.permission.RECORD_AUDIO
      → Record microphone audio
  ⚠️ android.permission.ACCESS_FINE_LOCATION
      → Precise GPS location

🎯 RISK ASSESSMENT
======================================================================
Risk Level: MEDIUM 🟡
```

## Limitations

* The risk score is based primarily on requested permissions.
* A dangerous permission does not necessarily mean that an application is malicious.
* The analyzer does not perform complete malware or behavioral analysis.
* Some APKs may have resource or parsing issues depending on their structure.
* The sample APK is kept locally and is not stored in this repository due to its file size.

## Future Improvements

Possible future enhancements include:

* Static code analysis
* Detection of suspicious API calls
* Identification of hardcoded secrets
* Detection of insecure network configurations
* Exporting reports to JSON or PDF
* Graphical user interface
* Integration with malware databases and threat intelligence services

## Author

**Deepti Gupta**

GitHub: https://github.com/deeptigupta-12
