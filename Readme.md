# 🛡️ ThreatLens

> A serverless network threat detection system built on AWS that detects suspicious network activity from uploaded logs and displays detected threats on a web dashboard.

---

# 📖 Project Overview

ThreatLens is a serverless cloud security project developed using AWS services. It processes uploaded network traffic logs, detects suspicious activities using rule-based logic, stores detected threats in Amazon DynamoDB, and displays them on a responsive dashboard hosted on Amazon S3.

The project also sends real-time email notifications whenever a threat is detected using Amazon SNS.

Synthetic network traffic logs are used to simulate attack scenarios for testing and demonstration purposes.

---

# ✨ Features

- Detects suspicious activity from uploaded network logs
- Serverless architecture using AWS
- Stores detected threats in Amazon DynamoDB
- Sends email alerts using Amazon SNS
- Dashboard hosted on Amazon S3
- Displays detected threat level
- Displays detected threat logs
- REST API using Amazon API Gateway
- Fully event-driven workflow

---

# 🏗️ Project Structure

```text
ThreatLens/
│
├── dashboard/
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   └── config.js
│
├── lambda-functions/
│   ├── lambda-detection.py
│   └── lambda-read-api.py
│
├── data/
│   ├── logs_batch_clean.json
│   └── logs_batch_with_attack.json
│
├── screenshots/
│
├── project-setup.md
├── LICENSE
└── README.md
```

---

# ☁️ AWS Workflow

```
Network Logs
      │
      ▼
Amazon S3
      │
      ▼
AWS Lambda (Detection)
      │
 ┌────┴─────┐
 ▼          ▼
DynamoDB    SNS
 │           │
 │           └──► Email Alert
 ▼
API Gateway
 │
 ▼
S3 Hosted Dashboard
```

---

# 🛠️ Technology Stack

## Amazon S3

- Hosts the static dashboard
- Stores sample network traffic logs
- Triggers the detection Lambda function when a new log file is uploaded

---

## AWS Lambda

### lambda-detection.py

- Reads uploaded network logs
- Detects suspicious activities using rule-based logic
- Stores detected threats in DynamoDB
- Sends notifications through SNS

### lambda-read-api.py

- Reads threat records from DynamoDB
- Returns threat data through API Gateway for the dashboard

---

## Amazon DynamoDB

Used to store detected threat information such as:

- Source IP
- Event type
- Threat level
- Timestamp
- User ID

---

## Amazon API Gateway

Provides an HTTP GET API that retrieves threat data from DynamoDB through Lambda and sends it to the dashboard.

---

## Amazon SNS

Automatically sends email notifications whenever a threat is detected.

---

## IAM

IAM roles are used to securely grant Lambda permission to:

- Read objects from Amazon S3
- Read and write data in DynamoDB
- Publish messages to Amazon SNS
- Write logs to CloudWatch

---

## HTML

Used to build the dashboard interface.

---

## CSS

Used to create a responsive and modern dashboard design.

---

## JavaScript

Fetches threat data from API Gateway and updates the dashboard automatically.

---

# ⚙️ Project Workflow

1. Upload network traffic log files to Amazon S3.
2. Amazon S3 triggers the detection Lambda function.
3. Lambda analyzes the uploaded logs using rule-based detection.
4. Detected threats are stored in Amazon DynamoDB.
5. Amazon SNS sends an email notification if a threat is detected.
6. API Gateway calls the Read API Lambda function.
7. The Read API retrieves threat data from DynamoDB.
8. The dashboard fetches data from API Gateway and displays:
   - Threat level
   - Detected threat logs

---

# 📸 Screenshots

Project screenshots are available in the **screenshots/** folder.

---

# 📄 Documentation

Project setup instructions are available in:

- `project-setup.md`


---

# 👨‍💻 Author

**Soham Chattar**

Cloud | AWS | Python | JavaScript