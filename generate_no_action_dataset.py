#!/usr/bin/env python3
"""
Generate 100 unique email security signal records classified as "No Action"
This script creates a dataset with 68 detection signals following specific rules
for legitimate, safe emails that require no action.
"""

import pandas as pd
import random
import numpy as np
from datetime import datetime

# Set random seed for reproducibility
random.seed(42)
np.random.seed(42)

def generate_detection_signals(num_records, border_case=False):
    """Generate detection signal records for No Action classification"""
    
    records = []
    
    for i in range(num_records):
        record = {}
        
        # Boolean signals - mostly 0 (False) for No Action
        record['sender_known_malicious'] = 0
        record['sender_spoof_detected'] = 0
        record['dmarc_enforced'] = 1  # Always 1 as specified
        record['packer_detected'] = 0
        record['any_file_hash_malicious'] = 0
        record['has_executable_attachment'] = 0
        record['unscannable_attachment_present'] = 0
        record['any_macro_enabled_document'] = 0
        record['any_vbscript_javascript_detected'] = 0
        record['any_active_x_objects_detected'] = 0
        record['any_network_call_on_open'] = 0
        record['any_exploit_pattern_detected'] = 0
        record['return_path_mismatch_with_from'] = 0
        record['return_path_known_malicious'] = 0
        record['reply_path_known_malicious'] = 0
        record['reply_path_diff_from_sender'] = 0 if not border_case else random.choice([0, 0, 0, 1])
        record['smtp_ip_known_malicious'] = 0
        record['domain_known_malicious'] = 0
        record['dns_morphing_detected'] = 0
        record['is_high_risk_role_targeted'] = 0
        record['urgency_keywords_present'] = 0 if not border_case else random.choice([0, 0, 0, 1])
        record['user_marked_as_spam_before'] = 0
        record['bulk_message_indicator'] = 0
        record['unsubscribe_link_present'] = random.choice([0, 0, 1])  # Can be present in legitimate emails
        record['image_only_email'] = 0
        record['reverse_dns_valid'] = 1
        record['url_shortener_detected'] = 0
        record['final_url_known_malicious'] = 0
        record['url_decoded_spoof_detected'] = 0
        record['link_rewritten_through_redirector'] = random.choice([0, 1])  # Security tools may rewrite
        record['token_validation_success'] = 1 if record['link_rewritten_through_redirector'] else 0
        
        # Float scores - high values for reputation, low for suspicion
        record['sender_domain_reputation_score'] = round(random.uniform(0.8, 1.0), 3)
        record['sender_temp_email_likelihood'] = round(random.uniform(0.0, 0.2), 3)
        record['max_metadata_suspicious_score'] = round(random.uniform(0.0, 0.3), 3)
        
        if border_case:
            # Border cases: slightly worse scores but still No Action
            record['sender_domain_reputation_score'] = round(random.uniform(0.7, 0.85), 3)
            record['sender_temp_email_likelihood'] = round(random.uniform(0.15, 0.25), 3)
            record['max_metadata_suspicious_score'] = round(random.uniform(0.25, 0.35), 3)
        
        record['max_behavioral_sandbox_score'] = round(random.uniform(0.0, 0.2), 3)
        record['max_amsi_suspicion_score'] = round(random.uniform(0.0, 0.2), 3)
        record['max_exfiltration_behavior_score'] = round(random.uniform(0.0, 0.1), 3)
        record['max_suspicious_string_entropy_score'] = random.choice([0, 0, 0, 1])  # Low int values
        record['max_sandbox_execution_time'] = round(random.uniform(0.0, 2.0), 2)
        
        # SMTP IP scores - high values for legitimate
        record['smtp_ip_geo'] = round(random.uniform(0.8, 1.0), 3)
        record['smtp_ip_asn'] = round(random.uniform(0.8, 1.0), 3)
        record['smtp_ip_reputation_score'] = round(random.uniform(0.8, 1.0), 3)
        
        record['return_path_reputation_score'] = round(random.uniform(0.8, 1.0), 3)
        record['reply_path_reputation_score'] = round(random.uniform(0.8, 1.0), 3)
        record['domain_tech_stack_match_score'] = round(random.uniform(0.8, 1.0), 3)
        record['sender_name_similarity_to_vip'] = round(random.uniform(0.0, 0.2), 3)
        record['content_spam_score'] = round(random.uniform(0.0, 0.2), 3)
        record['marketing_keywords_detected'] = round(random.uniform(0.0, 0.3), 3)
        record['html_text_ratio'] = round(random.uniform(0.7, 1.0), 3)
        record['url_reputation_score'] = round(random.uniform(0.8, 1.0), 3)
        record['site_visual_similarity_to_known_brand'] = round(random.uniform(0.0, 0.2), 3)
        record['url_rendering_behavior_score'] = round(random.uniform(0.0, 0.2), 3)
        
        # Integer counts - mostly low or zero
        record['malicious_attachment_count'] = 0
        record['total_components_detected_malicious'] = 0
        record['total_yara_match_count'] = 0
        record['total_ioc_count'] = 0
        record['total_embedded_file_count'] = random.choice([0, 0, 0, 0, 1])  # Mostly 0, sometimes 1
        record['url_count'] = random.randint(0, 3)
        record['total_links_detected'] = random.randint(0, 3)
        record['url_redirect_chain_length'] = random.choice([0, 0, 0, 1])
        
        # Categorical values - expanded with more legitimate request types
        # Note: These are safe because other signals (reputation, authentication) are good
        # Safe request types for No Action emails:
        # - none: No specific request (newsletters, updates, notifications)
        # - meeting_request: Legitimate calendar invites
        # - document_download: Legitimate document sharing from trusted sources
        # - invoice_verification: Legitimate invoice notifications from known vendors
        # - link_click: Safe links like "View in browser", unsubscribe links
        
        if i < 50:  # Normal No Action records
            # Distribution weighted towards 'none' for typical safe emails
            safe_request_types = [
                'none', 'none', 'none', 'none', 'none', 'none',  # 60% none
                'meeting_request', 'meeting_request',             # 20% meeting requests
                'document_download',                              # 10% document downloads
                'link_click'                                      # 10% safe links
            ]
        else:  # Border cases - include more diverse legitimate requests
            safe_request_types = [
                'none', 'none', 'none', 'none',                  # 40% none
                'meeting_request', 'meeting_request',             # 20% meeting requests
                'document_download',                              # 10% document downloads
                'invoice_verification', 'invoice_verification',   # 20% invoice verification
                'link_click'                                      # 10% safe links
            ]
            
            # For some border cases, add legitimate but less common requests
            if i >= 75:  # Last 25 records - more edge cases
                safe_request_types.extend([
                    'bank_detail_update',    # Legitimate HR/payroll update
                    'executive_request'      # Legitimate executive communication
                ])
        
        record['request_type'] = random.choice(safe_request_types)
        
        # Process names - legitimate applications
        legitimate_processes = ['NULL', 'outlook.exe', 'chrome.exe', 'firefox.exe', 'NULL']
        record['unique_parent_process_names'] = random.choice(legitimate_processes)
        
        # SPF, DKIM, DMARC - always pass for No Action
        record['spf_result'] = 'pass'
        record['dkim_result'] = 'pass'
        record['dmarc_result'] = 'pass'
        
        # TLS version - modern versions
        record['tls_version'] = random.choice(['TLS 1.3', 'TLS 1.2', 'TLS 1.3'])
        
        # SSL validity - mostly valid
        record['ssl_validity_status'] = random.choice(['valid', 'valid', 'valid', 'no_ssl'])
        
        # Analysis of QR code (0 = no QR code, 1 = safe QR code)
        # For No Action emails, mostly no QR codes (0), occasionally safe QR codes (1)
        record['Analysis of the qrcode if present'] = random.choice([0, 0, 0, 0, 0, 0, 0, 1, 1, 1])  # 70% no QR, 30% safe QR
        
        # Classification
        record['Classification'] = 'No Action'
        
        records.append(record)
    
    return records

def main():
    """Main function to generate the dataset"""
    
    print("Generating No Action email security dataset...")
    
    # Generate 50 normal No Action records
    normal_records = generate_detection_signals(50, border_case=False)
    
    # Generate 50 border case No Action records
    border_case_records = generate_detection_signals(50, border_case=True)
    
    # Combine all records
    all_records = normal_records + border_case_records
    
    # Shuffle the records
    random.shuffle(all_records)
    
    # Create DataFrame
    df = pd.DataFrame(all_records)
    
    # Ensure we have exactly 69 columns (68 signals + 1 classification)
    print(f"Number of columns: {len(df.columns)}")
    print(f"Number of records: {len(df)}")
    
    # Save to CSV
    output_file = "No_Action-vn1.csv"
    df.to_csv(output_file, index=False)
    
    print(f"Dataset saved to {output_file}")
    print("\nColumn list:")
    for i, col in enumerate(df.columns, 1):
        print(f"{i}. {col}")
    
    print("\nFirst few records:")
    print(df.head())
    
    print("\nDataset statistics:")
    print(f"- Total records: {len(df)}")
    print(f"- Normal No Action records: 50")
    print(f"- Border case No Action records: 50")
    print(f"- All classifications: {df['Classification'].value_counts().to_dict()}")

if __name__ == "__main__":
    main()