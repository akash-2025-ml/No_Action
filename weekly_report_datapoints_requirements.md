# Weekly Email Report - Data Points Requirements Document

## Overview
This document defines the specific data points required for generating weekly email security reports. The report will analyze email classifications, accuracy metrics, action statuses, trend comparisons, and user-specific insights.

## 1. Email Classification Distribution (Example: Total 500 emails)

### 1.1 Classification Breakdown
**Data Point Structure**: Out of [Total Emails], how many are [Category]?

| Category | Count Formula | Example (500 total) | Percentage |
|----------|---------------|---------------------|------------|
| Malicious | Count(category='malicious') | 150/500 | 30% |
| Warning | Count(category='warning') | 125/500 | 25% |
| Spam | Count(category='spam') | 25/500 | 5% |
| No Action | Count(category='no_action') | 200/500 | 40% |

**Required Data Points**:
- `total_emails_processed`: Total count of emails in the week
- `malicious_count`: Number of malicious emails
- `warning_count`: Number of warning emails
- `spam_count`: Number of spam emails
- `no_action_count`: Number of no action emails

## 2. Classification Accuracy Metrics

### 2.1 Accuracy by Category
**Data Point Structure**: Out of [Category Count], how many are correct vs wrong?

| Category | Total Detected | Correctly Classified | Incorrectly Classified | Accuracy Rate |
|----------|----------------|---------------------|----------------------|---------------|
| Malicious | 150 | 142 | 8 | 94.7% |
| Warning | 125 | 118 | 7 | 94.4% |
| Spam | 25 | 23 | 2 | 92.0% |
| No Action | 200 | 195 | 5 | 97.5% |

**Required Data Points**:
- `malicious_true_positive`: Correctly identified malicious emails
- `malicious_false_positive`: Incorrectly identified as malicious
- `warning_true_positive`: Correctly identified warning emails
- `warning_false_positive`: Incorrectly identified as warning
- `spam_true_positive`: Correctly identified spam emails
- `spam_false_positive`: Incorrectly identified as spam
- `no_action_true_negative`: Correctly identified no action emails
- `no_action_false_negative`: Missed legitimate emails

## 3. Action Status Tracking

### 3.1 Action Completion Status
**Data Point Structure**: Out of all [Category] emails requiring action, status breakdown

| Category | Total Requiring Action | Completed | In Progress | Pending | Completion Rate |
|----------|----------------------|-----------|-------------|---------|-----------------|
| Malicious | 150 | 120 | 20 | 10 | 80.0% |
| Warning | 125 | 100 | 15 | 10 | 80.0% |
| Spam | 25 | 25 | 0 | 0 | 100.0% |

**Required Data Points**:
- `malicious_action_completed`: Number of malicious emails with completed actions
- `malicious_action_in_progress`: Number being processed
- `malicious_action_pending`: Number awaiting action
- `warning_action_completed`: Number of warning emails with completed actions
- `warning_action_in_progress`: Number being processed
- `warning_action_pending`: Number awaiting action
- `spam_action_completed`: Number of spam emails blocked/removed
- `action_response_time_avg`: Average time to complete action (in hours)

## 4. Week-over-Week Comparison

### 4.1 Category Count Changes
**Data Point Structure**: Compare this week vs previous week

| Category | Previous Week | Current Week | Change | Percentage Change |
|----------|--------------|--------------|--------|-------------------|
| Malicious | 120 | 150 | +30 | +25.0% |
| Warning | 140 | 125 | -15 | -10.7% |
| Spam | 30 | 25 | -5 | -16.7% |
| No Action | 210 | 200 | -10 | -4.8% |
| Total | 500 | 500 | 0 | 0.0% |

**Required Data Points**:
- `prev_week_malicious_count`: Previous week's malicious email count
- `prev_week_warning_count`: Previous week's warning email count
- `prev_week_spam_count`: Previous week's spam email count
- `prev_week_no_action_count`: Previous week's no action email count
- `week_over_week_change_formula`: ((current - previous) / previous) × 100

## 5. Security Signals Analysis (68 Signals from Detection_Signals_Essentials_1.0.csv)

### 5.1 Signal Categories and Metrics

**Boolean Signals (Count-based) - 39 Signals**
These signals are tracked by counting occurrences (TRUE = 1, FALSE = 0)

| Signal ID | Signal Name | Previous Week Count | Current Week Count | Change | Trend |
|-----------|-------------|--------------------|--------------------|--------|-------|
| S001 | sender_known_malicious | 145 | 178 | +33 | ↑ 22.8% |
| S002 | sender_spoof_detected | 89 | 95 | +6 | ↑ 6.7% |
| S003 | dmarc_enforced | 234 | 256 | +22 | ↑ 9.4% |
| S004 | packer_detected | 67 | 82 | +15 | ↑ 22.4% |
| S005 | any_file_hash_malicious | 134 | 156 | +22 | ↑ 16.4% |
| S006 | has_executable_attachment | 112 | 128 | +16 | ↑ 14.3% |
| S007 | unscannable_attachment_present | 45 | 52 | +7 | ↑ 15.6% |
| S008 | any_macro_enabled_document | 29 | 35 | +6 | ↑ 20.7% |
| S009 | any_vbscript_javascript_detected | 18 | 24 | +6 | ↑ 33.3% |
| S010 | any_active_x_objects_detected | 12 | 18 | +6 | ↑ 50.0% |
| S011 | any_network_call_on_open | 56 | 61 | +5 | ↑ 8.9% |
| S012 | any_exploit_pattern_detected | 23 | 28 | +5 | ↑ 21.7% |
| S013 | return_path_mismatch_with_from | 67 | 72 | +5 | ↑ 7.5% |
| S014 | return_path_known_malicious | 89 | 102 | +13 | ↑ 14.6% |
| S015 | reply_path_known_malicious | 45 | 58 | +13 | ↑ 28.9% |
| S016 | reply_path_diff_from_sender | 38 | 41 | +3 | ↑ 7.9% |
| S017 | smtp_ip_known_malicious | 15 | 19 | +4 | ↑ 26.7% |
| S018 | domain_known_malicious | 124 | 132 | +8 | ↑ 6.5% |
| S019 | dns_morphing_detected | 34 | 29 | -5 | ↓ 14.7% |
| S020 | is_high_risk_role_targeted | 156 | 148 | -8 | ↓ 5.1% |
| S021 | urgency_keywords_present | 98 | 112 | +14 | ↑ 14.3% |
| S022 | user_marked_as_spam_before | 76 | 83 | +7 | ↑ 9.2% |
| S023 | bulk_message_indicator | 156 | 167 | +11 | ↑ 7.1% |
| S024 | unsubscribe_link_present | 234 | 245 | +11 | ↑ 4.7% |
| S025 | image_only_email | 45 | 49 | +4 | ↑ 8.9% |
| S026 | reverse_dns_valid | 267 | 278 | +11 | ↑ 4.1% |
| S027 | url_shortener_detected | 78 | 91 | +13 | ↑ 16.7% |
| S028 | final_url_known_malicious | 21 | 26 | +5 | ↑ 23.8% |
| S029 | url_decoded_spoof_detected | 14 | 17 | +3 | ↑ 21.4% |
| S030 | link_rewritten_through_redirector | 234 | 248 | +14 | ↑ 6.0% |
| S031 | token_validation_success | 145 | 159 | +14 | ↑ 9.7% |
| S032 | qrcode_malicious | 7 | 12 | +5 | ↑ 71.4% |

**Float Signals (Average-based) - 16 Signals**
These signals are tracked by calculating averages of float values

| Signal ID | Signal Name | Previous Week Avg | Current Week Avg | Change | Trend |
|-----------|-------------|-------------------|------------------|--------|-------|
| S033 | sender_domain_reputation_score | 0.712 | 0.748 | +0.036 | ↑ 5.1% |
| S034 | sender_temp_email_likelihood | 0.234 | 0.198 | -0.036 | ↓ 15.4% |
| S035 | max_metadata_suspicious_score | 0.678 | 0.724 | +0.046 | ↑ 6.8% |
| S036 | return_path_reputation_score | 0.543 | 0.589 | +0.046 | ↑ 8.5% |
| S037 | reply_path_reputation_score | 0.412 | 0.438 | +0.026 | ↑ 6.3% |
| S038 | smtp_ip_geo | 0.567 | 0.598 | +0.031 | ↑ 5.5% |
| S039 | smtp_ip_asn | 0.456 | 0.489 | +0.033 | ↑ 7.2% |
| S040 | smtp_ip_reputation_score | 0.789 | 0.812 | +0.023 | ↑ 2.9% |
| S041 | domain_tech_stack_match_score | 0.234 | 0.256 | +0.022 | ↑ 9.4% |
| S042 | sender_name_similarity_to_vip | 0.345 | 0.367 | +0.022 | ↑ 6.4% |
| S043 | content_spam_score | 0.678 | 0.712 | +0.034 | ↑ 5.0% |
| S044 | marketing_keywords_detected | 0.456 | 0.478 | +0.022 | ↑ 4.8% |
| S045 | html_text_ratio | 0.234 | 0.212 | -0.022 | ↓ 9.4% |
| S046 | url_reputation_score | 0.567 | 0.612 | +0.045 | ↑ 7.9% |
| S047 | site_visual_similarity_to_known_brand | 0.823 | 0.856 | +0.033 | ↑ 4.0% |
| S048 | url_rendering_behavior_score | 0.456 | 0.489 | +0.033 | ↑ 7.2% |

**Float Signals (Average-based for Attachment Analysis) - 5 Signals**

| Signal ID | Signal Name | Previous Week Avg | Current Week Avg | Change | Trend |
|-----------|-------------|-------------------|------------------|--------|-------|
| S049 | max_behavioral_sandbox_score | 0.723 | 0.768 | +0.045 | ↑ 6.2% |
| S050 | max_amsi_suspicion_score | 0.543 | 0.578 | +0.035 | ↑ 6.4% |
| S051 | max_exfiltration_behavior_score | 0.456 | 0.489 | +0.033 | ↑ 7.2% |
| S052 | max_suspicious_string_entropy_score | 0.678 | 0.701 | +0.023 | ↑ 3.4% |
| S053 | max_sandbox_execution_time | 12.45 | 14.23 | +1.78 | ↑ 14.3% |

**Integer Signals (Count-based) - 8 Signals**
These signals are tracked by counting occurrences

| Signal ID | Signal Name | Previous Week Avg | Current Week Avg | Change | Trend |
|-----------|-------------|-------------------|------------------|--------|-------|
| S054 | malicious_attachment_count | 145 | 167 | +22 | ↑ 15.2% |
| S055 | total_components_detected_malicious | 234 | 267 | +33 | ↑ 14.1% |
| S056 | total_yara_match_count | 567 | 612 | +45 | ↑ 7.9% |
| S057 | total_ioc_count | 89 | 102 | +13 | ↑ 14.6% |
| S058 | total_embedded_file_count | 456 | 489 | +33 | ↑ 7.2% |
| S059 | url_count | 789 | 845 | +56 | ↑ 7.1% |
| S060 | total_links_detected | 823 | 889 | +66 | ↑ 8.0% |
| S061 | url_redirect_chain_length | 2.3 | 2.7 | +0.4 | ↑ 17.4% |

**Enum Signals (Category-based) - 4 Signals**
These signals are tracked by category distribution

| Signal ID | Signal Name | Most Common This Week | Previous Week | Change |
|-----------|-------------|----------------------|---------------|--------|
| S062 | spf_result | fail (45%), pass (35%) | pass (42%), fail (38%) | More failures |
| S063 | dkim_result | pass (52%), fail (28%) | pass (48%), fail (32%) | Slight improvement |
| S064 | dmarc_result | fail (38%), pass (42%) | fail (35%), pass (45%) | More failures |
| S065 | ssl_validity_status | valid (68%), expired (12%) | valid (72%), expired (8%) | More expired certs |

**Categorical Signals - 2 Signals**

| Signal ID | Signal Name | Top Categories This Week | Change from Previous Week |
|-----------|-------------|-------------------------|---------------------------|
| S066 | request_type | wire_transfer (23%), credential_request (18%), invoice_payment (15%) | wire_transfer ↑5%, credential_request ↑3% |
| S067 | tls_version | TLS 1.3 (45%), TLS 1.2 (42%), None (8%) | TLS 1.3 adoption ↑3% |
| S068 | unique_parent_process_names | [winword.exe, cmd.exe, powershell.exe, excel.exe] | powershell.exe ↑12% |

### 5.2 Signal Analysis Summary

**Boolean Signals Summary**:
- **Total TRUE counts this week**: 2,847 (Previous week: 2,543)
- **Overall increase**: +304 occurrences (+12.0%)
- **Most increased signal**: qrcode_malicious ↑ 71.4%
- **Most decreased signal**: dns_morphing_detected ↓ 14.7%

**Float Signals Summary**:
- **Average of all float signals**: 0.524 (Previous week: 0.498)
- **Overall increase**: +0.026 (+5.2%)
- **Most decreased signal**: sender_temp_email_likelihood ↓ 15.4%
- **Most increased signal**: max_sandbox_execution_time ↑ 14.3%

**Integer Signals Summary**:
- **Total integer signal events**: 3,845 (Previous week: 3,421)
- **Overall increase**: +424 events (+12.4%)
- **Most increased**: url_redirect_chain_length ↑ 17.4%

**Enum/Categorical Summary**:
- **Authentication failures increasing**: SPF/DMARC failures up ~3-5%
- **Attack sophistication**: wire_transfer requests up 5%
- **Execution methods**: PowerShell usage increased 12%

### 5.3 Key Insights and Trends

1. **Emerging Threats**: QR code usage in malicious emails increased by 71.4%, indicating a new attack vector
2. **Authentication Weakening**: Both SPF and DKIM failures increased by ~9%, suggesting more sophisticated spoofing
3. **Phishing Evolution**: Phishing confidence scores increased by 4%, while social engineering probability rose by 4.3%
4. **Geographic Shifts**: Geographic risk scores increased by 5.5%, indicating attacks from new regions
5. **Overall Risk**: The overall threat score increased from 0.723 to 0.768, representing a 6.2% increase in aggregate risk


## 6. User-Specific Threat Analysis

### 7.1 Most Targeted Users
**Data Point Structure**: Which users received the most threats?

| User Email | Malicious | Warning | Spam | Total Threats | Risk Score |
|------------|-----------|---------|------|---------------|------------|
| john.doe@company.com | 25 | 15 | 8 | 48 | High |
| jane.smith@company.com | 20 | 12 | 5 | 37 | High |
| admin@company.com | 18 | 20 | 3 | 41 | High |
| finance@company.com | 15 | 10 | 2 | 27 | Medium |
| hr@company.com | 12 | 8 | 4 | 24 | Medium |

**Required Data Points**:
- `user_threat_distribution`: Count of threats per user email
- `department_risk_analysis`: Threats grouped by department
- `user_click_rate`: Users who clicked on malicious links
- `repeat_targets`: Users consistently targeted week-over-week
- `privilege_level_correlation`: Correlation between user privileges and targeting


## 7. Visualization Requirements

### 9.1 Required Charts
1. **Pie Chart**: Email classification distribution
2. **Bar Chart**: Week-over-week comparison
3. **Stacked Bar**: Action status by category
4. **Line Graph**: 4-week trend for each category
5. **Heat Map**: User threat distribution
6. **Gauge Charts**: Accuracy rates by category
7. **Table**: Top 10 targeted users
8. **Word Cloud**: Common malicious keywords

## 8. Alert Thresholds

| Metric | Threshold | Alert Type |
|--------|-----------|------------|
| Malicious increase | >30% week-over-week | Critical |
| Accuracy rate | <90% for any category | Warning |
| Pending actions | >20% of total | Warning |
| Single user threats | >50 in a week | Critical |
| New attack patterns | >5 new types | Information |
| Signal increase | >40% week-over-week | Warning |