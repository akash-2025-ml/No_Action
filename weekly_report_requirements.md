# Weekly Email Security Report - Requirements Document

## 1. Executive Summary
This document outlines the data points and metrics required for generating comprehensive weekly email security reports. The report aims to provide insights into email threats, classification accuracy, and system performance.

## 2. Core Data Points for Weekly Report

### 2.1 Email Classification Metrics

#### Total Email Volume
- **Total emails processed**: Count of all emails analyzed during the week
- **Daily breakdown**: Email count per day
- **Peak hours**: Busiest time periods for email traffic

#### Classification Distribution
- **Malicious emails detected**: X out of Y total emails (X/Y)
  - Percentage: (X/Y) × 100%
  - Subcategories:
    - Phishing attempts: X₁/Y
    - Malware attachments: X₂/Y
    - Scam emails: X₃/Y
    - Ransomware: X₄/Y
    - Business Email Compromise (BEC): X₅/Y
    
- **Spam emails detected**: X out of Y total emails (X/Y)
  - Percentage: (X/Y) × 100%
  
- **Warning emails**: X out of Y total emails (X/Y)
  - Percentage: (X/Y) × 100%
  - Subcategories:
    - Security alerts
    - System warnings
    - Maintenance notifications
    
- **No action required emails**: X out of Y total emails (X/Y)
  - Percentage: (X/Y) × 100%

### 2.2 Accuracy Metrics

#### Classification Accuracy
- **True Positives (TP)**: Correctly identified malicious emails
  - Formula: TP_malicious / Total_malicious_detected
  
- **False Positives (FP)**: Legitimate emails incorrectly flagged as malicious
  - Formula: FP_malicious / Total_flagged_as_malicious
  
- **True Negatives (TN)**: Correctly identified legitimate emails
  - Formula: TN_legitimate / Total_legitimate_detected
  
- **False Negatives (FN)**: Malicious emails missed by the system
  - Formula: FN_malicious / Total_emails_processed

#### Performance Indicators
- **Overall Accuracy**: (TP + TN) / Total_emails × 100%
- **Precision**: TP / (TP + FP) × 100%
- **Recall (Sensitivity)**: TP / (TP + FN) × 100%
- **F1 Score**: 2 × (Precision × Recall) / (Precision + Recall)

### 2.3 Threat Intelligence Data Points

#### Attack Trends
- **Most common attack vectors**:
  - Phishing domains used (top 10)
  - Common subject line patterns
  - Sender domain analysis
  
- **Geographic distribution**:
  - Source countries of malicious emails
  - Target departments/users most affected

#### Response Metrics
- **Detection time**: Average time to identify threats
- **Response time**: Average time to quarantine/block threats
- **User report accuracy**: User-reported threats that were confirmed

### 2.4 System Performance Metrics

#### Processing Statistics
- **Emails scanned per hour**: Average and peak
- **Processing time per email**: Average in milliseconds
- **System uptime**: Percentage for the week
- **Queue backlog**: Maximum queue size during peak hours

#### Resource Utilization
- **CPU usage**: Average and peak percentages
- **Memory usage**: Average and peak
- **Storage consumption**: Growth rate of email logs

## 3. Comparative Analysis Requirements

### 3.1 Week-over-Week Comparison
- **Threat volume change**: 
  - This week: X malicious emails
  - Last week: Y malicious emails
  - Change: ((X-Y)/Y) × 100%

### 3.2 Historical Trending (4-week rolling)
- Malicious email trend line
- False positive rate trend
- New threat types emerged

## 4. Reporting Format Requirements

### 4.1 Report Structure
1. **Executive Dashboard** (1 page)
   - Key metrics summary
   - Week-over-week comparison
   - Critical incidents

2. **Detailed Analysis** (3-5 pages)
   - Classification breakdown with accuracy
   - Threat analysis
   - Performance metrics

3. **Appendices**
   - Raw data tables
   - Incident details
   - Configuration changes

### 4.2 Visualization Requirements
- **Pie charts**: Email classification distribution
- **Bar graphs**: Daily email volume, accuracy metrics
- **Line graphs**: Trending data over 4 weeks
- **Heat maps**: Hourly email traffic patterns
- **Tables**: Top threats, domains, and senders

## 5. Data Collection Requirements

### 5.1 Real-time Data Points
- Email metadata (sender, recipient, subject, timestamp)
- Classification result and confidence score
- Processing time and system state

### 5.2 Aggregation Intervals
- **Real-time**: Threat detection alerts
- **Hourly**: Volume and performance metrics
- **Daily**: Accuracy calculations and summaries
- **Weekly**: Full report generation

## 6. Automated Calculations

### 6.1 Required Formulas
```
Malicious_Rate = (Total_Malicious / Total_Emails) × 100
Accuracy = (Correct_Classifications / Total_Classifications) × 100
False_Positive_Rate = (False_Positives / Total_Positives) × 100
Detection_Efficiency = (Detected_Threats / Actual_Threats) × 100
```

### 6.2 Threshold Alerts
- Malicious email rate > 35%: High threat alert
- False positive rate > 5%: Accuracy review needed
- Processing time > 1000ms: Performance investigation
- Queue backlog > 1000: Capacity alert

## 7. Data Quality Requirements

### 7.1 Validation Rules
- All percentages must sum to 100%
- Timestamps must be within reporting period
- Classification confidence scores between 0-100%
- No duplicate email IDs in calculations

### 7.2 Error Handling
- Missing classifications: Flag and exclude from accuracy metrics
- Incomplete data: Note in report with impact assessment
- System downtime: Calculate adjusted metrics with notation

## 8. Report Distribution

### 8.1 Stakeholders
- Security Operations Center (SOC)
- IT Management
- Executive Leadership
- Compliance Team

### 8.2 Delivery Schedule
- **Weekly Report**: Every Monday by 9:00 AM
- **Critical Alerts**: Real-time via email/SMS
- **Monthly Summary**: First business day of month

## 9. Implementation Notes

### 9.1 Data Sources
- Email gateway logs
- Security appliance APIs
- User feedback portal
- System monitoring tools

### 9.2 Automation Requirements
- Scheduled data collection scripts
- Automated calculation engine
- Report generation templates
- Distribution automation

## 10. Success Metrics

### 10.1 Report Effectiveness
- Stakeholder engagement rate
- Action items generated from reports
- Threat prevention improvement
- False positive reduction over time

### 10.2 Continuous Improvement
- Monthly review of metrics relevance
- Quarterly threshold adjustments
- Annual comprehensive review
- Stakeholder feedback incorporation