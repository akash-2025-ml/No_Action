# Data Points Required for Weekly Email Security Report

## 1. Email Classification Distribution Data Points

- `total_emails_processed`
- `malicious_count`
- `warning_count`
- `spam_count`
- `no_action_count`

## 2. Classification Accuracy Metrics Data Points

- `malicious_true_positive`
- `malicious_false_positive`
- `warning_true_positive`
- `warning_false_positive`
- `spam_true_positive`
- `spam_false_positive`
- `no_action_true_negative`
- `no_action_false_negative`

## 3. Action Status Tracking Data Points

- `malicious_action_completed`
- `malicious_action_in_progress`
- `malicious_action_pending`
- `warning_action_completed`
- `warning_action_in_progress`
- `warning_action_pending`
- `spam_action_completed`
- `action_response_time_avg`

## 4. Week-over-Week Comparison Data Points

- `prev_week_malicious_count`
- `prev_week_warning_count`
- `prev_week_spam_count`
- `prev_week_no_action_count`

## 5. Security Signals Analysis Data Points (68 Signals)

### Boolean Signals (39 signals - count TRUE occurrences)
- `sender_known_malicious`
- `sender_spoof_detected`
- `dmarc_enforced`
- `packer_detected`
- `any_file_hash_malicious`
- `has_executable_attachment`
- `unscannable_attachment_present`
- `any_macro_enabled_document`
- `any_vbscript_javascript_detected`
- `any_active_x_objects_detected`
- `any_network_call_on_open`
- `any_exploit_pattern_detected`
- `return_path_mismatch_with_from`
- `return_path_known_malicious`
- `reply_path_known_malicious`
- `reply_path_diff_from_sender`
- `smtp_ip_known_malicious`
- `domain_known_malicious`
- `dns_morphing_detected`
- `is_high_risk_role_targeted`
- `urgency_keywords_present`
- `user_marked_as_spam_before`
- `bulk_message_indicator`
- `unsubscribe_link_present`
- `image_only_email`
- `reverse_dns_valid`
- `url_shortener_detected`
- `final_url_known_malicious`
- `url_decoded_spoof_detected`
- `link_rewritten_through_redirector`
- `token_validation_success`
- `qrcode_malicious`

### Float Signals (21 signals - calculate averages)
- `sender_domain_reputation_score`
- `sender_temp_email_likelihood`
- `max_metadata_suspicious_score`
- `return_path_reputation_score`
- `reply_path_reputation_score`
- `smtp_ip_geo`
- `smtp_ip_asn`
- `smtp_ip_reputation_score`
- `domain_tech_stack_match_score`
- `sender_name_similarity_to_vip`
- `content_spam_score`
- `marketing_keywords_detected`
- `html_text_ratio`
- `url_reputation_score`
- `site_visual_similarity_to_known_brand`
- `url_rendering_behavior_score`
- `max_behavioral_sandbox_score`
- `max_amsi_suspicion_score`
- `max_exfiltration_behavior_score`
- `max_suspicious_string_entropy_score`
- `max_sandbox_execution_time`

### Integer Signals (8 signals - count values)
- `malicious_attachment_count`
- `total_components_detected_malicious`
- `total_yara_match_count`
- `total_ioc_count`
- `total_embedded_file_count`
- `url_count`
- `total_links_detected`
- `url_redirect_chain_length`

### Enum Signals (4 signals - track category distribution)
- `spf_result`
- `dkim_result`
- `dmarc_result`
- `ssl_validity_status`

### Categorical Signals (3 signals - analyze categories)
- `request_type`
- `tls_version`
- `unique_parent_process_names`

### Additional Signal Metrics Required
- `prev_week_[signal_name]` for each signal (for comparison)
- `signal_trend_percentage` for each signal

## 6. User-Specific Threat Analysis Data Points

- `user_threat_distribution`
- `department_risk_analysis`
- `user_click_rate`
- `repeat_targets`
- `privilege_level_correlation`

## 7. Visualization Data Points

No additional data points required - uses data from sections 1-6

## 8. Alert Threshold Data Points

No additional data points required - uses calculated metrics from sections 1-6

## Summary of Total Data Points Required

- **Classification & Accuracy**: 13 data points
- **Action Tracking**: 8 data points
- **Week-over-Week**: 4 data points
- **Security Signals**: 68 current + 68 previous week = 136 data points
- **User Analysis**: 5 data points
- **Total**: 166 core data points

## Data Collection Frequency

- **Real-time**: Threat detection signals
- **Hourly**: Volume and performance metrics
- **Daily**: Accuracy calculations
- **Weekly**: Full report compilation