Automated Threat Intelligence Detection System

Overview
This project implements an automated cybersecurity system that integrates threat intelligence feeds, analyzes system logs, detects malicious activity, and generates alerts through an interactive dashboard.
The system simulates a real-world Security Information and Event Management (SIEM) solution by combining multiple threat sources with behavior-based detection.

Problem Statement
Traditional cybersecurity systems rely on manual threat detection, which leads to delayed responses and increased vulnerability to cyber attacks. Organizations require automated solutions capable of integrating real-time threat intelligence and detecting threats efficiently.

Solution
This system provides an automated pipeline that:
- Collects threat intelligence from multiple sources
- Stores threat indicators in a structured database
- Scans log files for malicious activity
- Detects both known threats and suspicious behavior
- Generates alerts and displays results on a dashboard

Key Features
- Multi-source threat intelligence integration (local dataset and open-source feeds)
- MySQL database for persistent storage
- Real-time log analysis and detection engine
- Behavior-based detection (failed login attempts, suspicious keywords)
- Duplicate alert prevention
- Interactive dashboard using Streamlit
- Organized and clean user interface

 System Architecture
Threat Sources (Local + EmergingThreats)
        ↓
Feed Collection
        ↓
MySQL Database
        ↓
Log Scanner
        ↓
Detection Engine (Signature + Behavior)
        ↓
Alert System
        ↓
Dashboard UI

Technologies Used
- Python 3
- Streamlit
- MySQL
- mysql-connector-python
- Requests
- Pandas


Database Schema
Threats Table
- id: Primary key
- type: Indicator type (IP/Domain)
- value: Threat value
- source_name: Source of threat feed
- added: Timestamp of insertion

Alerts Table
- id: Primary key
- message: Log entry
- matched_value: Detected threat
- created_at: Timestamp of detection

Installation and Setup
Step 1: Clone Repository
git clone <your-repo-link>  
cd Threat-Detection-System  
Step 2: Install Dependencies
pip install -r requirements.txt  
Step 3: Setup MySQL Database
Run the following in MySQL:
CREATE DATABASE threatintel;
USE threatintel;
CREATE TABLE threats (
  id INT AUTO_INCREMENT PRIMARY KEY,
  type VARCHAR(50),
  value VARCHAR(255) UNIQUE,
  source_name VARCHAR(255),
  added TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  message TEXT,
  matched_value TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

Step 4: Configure Database
Update credentials in app.py:
host="localhost"  
user="root"  
password="your_password"  
database="threatintel"  

Step 5: Run Application
streamlit run app.py  

 Usage

1. Launch the application  
2. Upload a log file (.txt)  
3. System scans logs against threat database  
4. Alerts are generated automatically  
5. Results displayed in dashboard  


Detection Capabilities

Signature-Based Detection
- Matches log entries with known malicious IPs/domains  

Behavior-Based Detection
- Detects repeated failed login attempts (brute force)  
- Identifies suspicious keywords such as:
  - failed  
  - error  
  - unauthorized  
  - attack  

Output
- Total logs scanned  
- Number of detected threats  
- Alert table with:
  - Log entry  
  - Threat detected  
  - Timestamp  


Before vs After Integration
Before
- Manual detection  
- Delayed response  
- Higher risk  

After
- Automated detection  
- Real-time alerts  
- Reduced risk  

Limitations
- Detection depends on available threat intelligence feeds  
- Cannot detect zero-day attacks completely  
- Requires periodic feed updates  

Future Enhancements
- Integration with additional threat intelligence APIs  a
- Real-time log streaming  
- Machine learning-based anomaly detection  
- Graphical visualization of threat trends  
- Automated scheduling for feed updates  

Conclusion
This project demonstrates a scalable and automated approach to cybersecurity threat detection. By combining threat intelligence feeds with behavior-based analysis, the system provides an effective solution for identifying and responding to potential threats in real time.
