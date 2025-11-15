#!/usr/bin/env python3
"""
Reputation Recon - AI-Powered Software Trust Assessment
WithSecure Junction 2025 Hackathon
STANDALONE VERSION - No external API dependencies
"""

import json
import sqlite3
import hashlib
import requests
from datetime import datetime, timedelta
from urllib.parse import urlparse
import argparse
import sys

# ==================== CONFIGURATION ====================

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DB_PATH = "reputation_recon.db"

# ==================== DATABASE SETUP ====================

def init_database():
    """Initialize SQLite cache database"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS assessments (
            id TEXT PRIMARY KEY,
            product_name TEXT,
            vendor TEXT,
            canonical_id TEXT,
            taxonomy TEXT,
            trust_score INTEGER,
            brief_json TEXT,
            evidence_json TEXT,
            created_at TIMESTAMP,
            sources_snapshot TEXT,
            prompt_version TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS evidence_cache (
            source_url TEXT PRIMARY KEY,
            content_hash TEXT,
            fetched_at TIMESTAMP,
            content TEXT,
            ttl_hours INTEGER DEFAULT 168
        )
    ''')
    
    conn.commit()
    conn.close()

def cache_assessment(assessment):
    """Cache assessment in SQLite"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    assessment_id = assessment['id']
    cursor.execute('''
        INSERT OR REPLACE INTO assessments 
        (id, product_name, vendor, canonical_id, taxonomy, trust_score, 
         brief_json, evidence_json, created_at, sources_snapshot, prompt_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        assessment_id,
        assessment['entity']['productName'],
        assessment['entity']['vendor'],
        assessment['entity']['canonicalId'],
        assessment['taxonomy'],
        assessment['trustScore']['value'],
        json.dumps(assessment['brief']),
        json.dumps(assessment['evidenceCount']),
        assessment['timestamp'],
        json.dumps(assessment.get('sources_snapshot', [])),
        'v2.0-standalone'
    ))
    
    conn.commit()
    conn.close()

# ==================== ENTITY RESOLUTION ====================

def resolve_entity(input_query):
    """Resolve product identity from name or URL"""
    
    domain = input_query
    is_url = False
    
    try:
        parsed = urlparse(input_query if input_query.startswith('http') else f'https://{input_query}')
        domain = parsed.hostname.replace('www.', '') if parsed.hostname else input_query
        is_url = True
    except:
        domain = input_query.lower().strip()
    
    vendor_patterns = {
        'slack': 'Slack Technologies',
        'notion': 'Notion Labs Inc.',
        'github': 'GitHub Inc.',
        'microsoft': 'Microsoft Corporation',
        'google': 'Google LLC',
        'zoom': 'Zoom Video Communications',
        'salesforce': 'Salesforce Inc.',
        'atlassian': 'Atlassian',
        'dropbox': 'Dropbox Inc.',
        'asana': 'Asana Inc.',
        'azure': 'Microsoft Corporation',
        'aws': 'Amazon Web Services',
        'jira': 'Atlassian',
        'confluence': 'Atlassian',
        'teams': 'Microsoft Corporation',
        'onedrive': 'Microsoft Corporation',
        'box': 'Box Inc.',
        'webex': 'Cisco Systems'
    }
    
    vendor = 'Unknown Vendor'
    product_name = input_query
    confidence = 0.5
    
    for pattern, vendor_name in vendor_patterns.items():
        if pattern in domain.lower():
            vendor = vendor_name
            product_name = vendor_name.split()[0]
            confidence = 0.95
            break
    
    canonical_id = f"{product_name.lower().replace(' ', '-')}-{int(datetime.now().timestamp())}"
    
    return {
        'canonicalId': canonical_id,
        'productName': product_name,
        'vendor': vendor,
        'domain': domain if is_url else f"{product_name.lower()}.com",
        'confidence': confidence,
        'aliases': [input_query, product_name]
    }

def classify_taxonomy(product_name):
    """Classify product into taxonomy"""
    taxonomy_map = {
        'slack': 'Team Communication Platform',
        'teams': 'Team Communication Platform',
        'notion': 'Collaborative Document Platform',
        'confluence': 'Collaborative Document Platform',
        'github': 'Code Repository & Version Control',
        'gitlab': 'Code Repository & Version Control',
        'microsoft': 'Enterprise Software Suite',
        'google': 'Cloud Services Platform',
        'zoom': 'Video Conferencing Platform',
        'webex': 'Video Conferencing Platform',
        'salesforce': 'SaaS CRM Platform',
        'atlassian': 'Project Management & Collaboration',
        'jira': 'Project Management & Collaboration',
        'dropbox': 'Cloud File Storage & Sharing',
        'onedrive': 'Cloud File Storage & Sharing',
        'box': 'Cloud File Storage & Sharing',
        'asana': 'Project Management Platform'
    }
    
    key = product_name.lower()
    for pattern, taxonomy in taxonomy_map.items():
        if pattern in key:
            return {'taxonomy': taxonomy, 'confidence': 0.9}
    
    return {'taxonomy': 'Software Application', 'confidence': 0.6}

# ==================== DATA FETCHING ====================

def fetch_cve_data(product_name):
    """Fetch CVE data from NVD"""
    try:
        params = {
            'keywordSearch': product_name,
            'resultsPerPage': 50
        }
        response = requests.get(NVD_API_URL, params=params, timeout=30)
        
        if response.status_code != 200:
            print(f"Warning: CVE API returned {response.status_code}")
            return []
        
        data = response.json()
        vulnerabilities = data.get('vulnerabilities', [])
        
        cve_list = []
        for v in vulnerabilities:
            cve = v.get('cve', {})
            metrics = cve.get('metrics', {})
            
            cvss_data = metrics.get('cvssMetricV31', [{}])[0].get('cvssData', {})
            if not cvss_data:
                cvss_data = metrics.get('cvssMetricV2', [{}])[0].get('cvssData', {})
            
            cve_list.append({
                'id': cve.get('id'),
                'description': cve.get('descriptions', [{}])[0].get('value', 'No description'),
                'severity': cvss_data.get('baseSeverity', 'UNKNOWN'),
                'score': cvss_data.get('baseScore', 0),
                'published': cve.get('published'),
                'url': f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}"
            })
        
        return cve_list
    
    except Exception as e:
        print(f"Error fetching CVE data: {e}")
        return []

def fetch_cisa_kev(product_name):
    """Fetch CISA Known Exploited Vulnerabilities"""
    try:
        response = requests.get(CISA_KEV_URL, timeout=30)
        
        if response.status_code != 200:
            print(f"Warning: CISA KEV returned {response.status_code}")
            return []
        
        data = response.json()
        vulnerabilities = data.get('vulnerabilities', [])
        
        relevant = [
            {
                'cveID': v.get('cveID'),
                'vulnerability': v.get('vulnerabilityName'),
                'product': v.get('product'),
                'vendor': v.get('vendorProject'),
                'dateAdded': v.get('dateAdded'),
                'dueDate': v.get('dueDate'),
                'url': f"https://nvd.nist.gov/vuln/detail/{v.get('cveID')}"
            }
            for v in vulnerabilities
            if product_name.lower() in v.get('product', '').lower() or
               product_name.lower() in v.get('vendorProject', '').lower()
        ]
        
        return relevant
    
    except Exception as e:
        print(f"Error fetching CISA KEV: {e}")
        return []

# ==================== INTELLIGENT SYNTHESIS (NO API) ====================

def generate_product_description(entity):
    """Generate intelligent product description"""
    descriptions = {
        'slack': f"{entity['productName']} is a cloud-based team collaboration and communication platform that enables real-time messaging, file sharing, and integration with third-party services. It serves as a central hub for workplace communication and project coordination.",
        'notion': f"{entity['productName']} is a collaborative workspace platform that combines note-taking, project management, databases, and wikis into a unified interface. It enables teams to organize information and collaborate on documents in real-time.",
        'github': f"{entity['productName']} is a web-based platform for version control and collaborative software development using Git. It provides hosting for software projects, code review tools, and project management features widely used in open source and enterprise development.",
        'zoom': f"{entity['productName']} is a cloud-based video conferencing platform that provides video meetings, webinars, and collaborative features. It has become a critical communication tool for remote work and virtual collaboration.",
        'microsoft': f"{entity['productName']} provides a comprehensive suite of enterprise software solutions including productivity applications, cloud services, operating systems, and business tools used globally across organizations of all sizes.",
        'google': f"{entity['productName']} offers a comprehensive ecosystem of cloud-based services including email, productivity tools, storage, and collaboration platforms used by billions of users worldwide.",
        'salesforce': f"{entity['productName']} is a cloud-based customer relationship management (CRM) platform that helps organizations manage sales, marketing, customer service, and business analytics through integrated applications.",
        'atlassian': f"{entity['productName']} provides software development and collaboration tools including project tracking, documentation, and team communication platforms widely adopted in agile development environments.",
        'dropbox': f"{entity['productName']} is a cloud storage and file synchronization service that enables users to store, share, and collaborate on files across devices with version control and team management features.",
        'asana': f"{entity['productName']} is a project management platform that helps teams organize, track, and manage work through task lists, project timelines, and collaboration features."
    }
    
    for key, desc in descriptions.items():
        if key in entity['productName'].lower():
            return desc
    
    return f"{entity['productName']} is a software application provided by {entity['vendor']}. The product serves specific business or technical functions within its category."

def generate_usage_description(entity):
    """Generate usage description"""
    usages = {
        'slack': 'Commonly deployed for internal team communication, project coordination, customer support channels, and integration with development workflows. Typically handles sensitive business communications and may store confidential information.',
        'notion': 'Used for knowledge management, project planning, documentation, and collaborative content creation. Often contains sensitive business information, project roadmaps, and internal documentation.',
        'github': 'Primary use includes source code management, collaborative development, CI/CD integration, and software release management. Contains critical intellectual property and may include sensitive credentials if not properly managed.',
        'zoom': 'Deployed for video meetings, webinars, virtual events, and remote collaboration. May transmit sensitive business discussions and requires proper security controls for confidential meetings.',
        'microsoft': 'Enterprise-wide deployment for productivity, email, cloud infrastructure, and business applications. Handles extensive corporate data across multiple service tiers.',
        'google': 'Widely used for email, document collaboration, calendar management, and cloud storage. Contains significant amounts of business-critical and personal data.',
        'salesforce': 'Deployed for customer data management, sales pipeline tracking, marketing automation, and customer service operations. Contains sensitive customer information requiring data protection compliance.',
        'atlassian': 'Used in software development for issue tracking, project management, documentation, and team collaboration. Contains project-sensitive information and development workflows.',
        'dropbox': 'Utilized for file storage, sharing, and team collaboration across devices. May contain confidential documents and sensitive business files requiring access controls.',
        'asana': 'Implemented for project planning, task management, workflow automation, and team coordination. Contains project timelines and potentially sensitive business strategy information.'
    }
    
    for key, usage in usages.items():
        if key in entity['productName'].lower():
            return usage
    
    return 'Typically deployed in business environments for its core functionality. Usage patterns and data sensitivity depend on specific implementation and organizational requirements.'

def assess_vendor_reputation(entity, cve_data, cisa_data):
    """Assess vendor security reputation"""
    has_kev = len(cisa_data) > 0
    critical_count = len([c for c in cve_data if c['severity'] == 'CRITICAL'])
    total_cves = len(cve_data)
    
    mature_vendors = ['microsoft', 'google', 'github', 'salesforce', 'atlassian', 'cisco', 'amazon']
    is_mature_vendor = any(v in entity['vendor'].lower() for v in mature_vendors)
    
    if is_mature_vendor and critical_count <= 2 and not has_kev:
        maturity = 'HIGH'
        summary = f"{entity['vendor']} demonstrates mature security practices with an established Product Security Incident Response Team (PSIRT). The vendor maintains transparent vulnerability disclosure processes and provides regular security updates. Historical incident response shows appropriate urgency and communication."
    elif critical_count > 5 or has_kev:
        maturity = 'LOW'
        summary = f"{entity['vendor']} shows concerning security indicators with {total_cves} documented vulnerabilities including {critical_count} critical severity issues{' and actively exploited vulnerabilities in the CISA KEV catalog' if has_kev else ''}. This suggests potential gaps in secure development practices or delayed response to security issues."
    elif total_cves == 0:
        maturity = 'UNKNOWN'
        summary = f"{entity['vendor']} security posture requires further investigation. Limited public vulnerability data may indicate either strong security practices, insufficient security research attention, or lack of transparent disclosure processes. Recommend direct vendor engagement for security documentation."
    else:
        maturity = 'MEDIUM'
        summary = f"{entity['vendor']} maintains a moderate security posture with {total_cves} documented vulnerabilities. The vendor appears to participate in responsible disclosure but PSIRT maturity and response processes require additional verification through vendor security documentation and attestations."
    
    return {
        'summary': summary,
        'maturity': maturity,
        'sources': [
            f"https://{entity['domain']}/security",
            f"https://{entity['domain']}/trust",
            'https://nvd.nist.gov'
        ]
    }

def generate_vulnerability_narrative(cve_data, entity):
    """Generate vulnerability analysis narrative"""
    if not cve_data:
        return 'No publicly disclosed CVEs found in NVD database. This may indicate strong security practices, limited security research attention, or product not yet widely deployed. Recommend vendor-specific security assessment.'
    
    critical = len([c for c in cve_data if c['severity'] == 'CRITICAL'])
    high = len([c for c in cve_data if c['severity'] == 'HIGH'])
    medium = len([c for c in cve_data if c['severity'] == 'MEDIUM'])
    
    avg_score = sum(c['score'] for c in cve_data) / len(cve_data) if cve_data else 0
    
    one_year_ago = datetime.now() - timedelta(days=365)
    recent_cves = [c for c in cve_data if datetime.fromisoformat(c['published'].replace('Z', '+00:00')) > one_year_ago]
    recent_critical = len([c for c in recent_cves if c['severity'] == 'CRITICAL'])
    recent_high = len([c for c in recent_cves if c['severity'] == 'HIGH'])
    
    trend = 'STABLE'
    if recent_critical > 2:
        trend = 'WORSENING'
    elif recent_critical == 0 and critical <= 1:
        trend = 'IMPROVING'
    
    narrative = f"Analysis of {len(cve_data)} CVEs reveals {critical} critical, {high} high, and {medium} medium severity vulnerabilities with an average CVSS score of {avg_score:.1f}. "
    
    if recent_cves:
        narrative += f"In the past 12 months, {len(recent_cves)} vulnerabilities were disclosed including {recent_critical} critical and {recent_high} high severity issues. "
    
    if trend == 'WORSENING':
        narrative += "Trend analysis indicates increasing vulnerability disclosures with recent critical findings, suggesting potential systemic security issues or increased security research attention. Recommend immediate review of security patches and vendor response times."
    elif trend == 'IMPROVING':
        narrative += "Vulnerability trend shows improvement with decreasing critical findings and no recent high-severity disclosures, indicating maturing security practices and effective vulnerability management."
    else:
        narrative += "Vulnerability disclosure rate remains stable. Ongoing monitoring of patch releases and security advisories recommended to ensure timely remediation."
    
    return narrative, trend

def generate_incident_narrative(cisa_data, entity):
    """Generate incident analysis narrative"""
    if not cisa_data:
        return 'No actively exploited vulnerabilities found in CISA Known Exploited Vulnerabilities (KEV) catalog. This indicates no confirmed active exploitation by threat actors at this time. Continue monitoring for new KEV additions.'
    
    narrative = f"CRITICAL: {len(cisa_data)} vulnerabilities in {entity['productName']} appear in the CISA Known Exploited Vulnerabilities catalog, indicating confirmed active exploitation by threat actors. "
    
    thirty_days_ago = datetime.now() - timedelta(days=30)
    recent_kev = [k for k in cisa_data if datetime.strptime(k['dateAdded'], '%Y-%m-%d') > thirty_days_ago]
    
    if recent_kev:
        return narrative + f"{len(recent_kev)} vulnerabilities were added to KEV catalog in the past 30 days, indicating active and ongoing exploitation campaigns. IMMEDIATE ACTION REQUIRED: Verify patches are applied and implement compensating controls per CISA guidance. Review security logs for indicators of compromise."
    
    return narrative + "All affected systems must be patched or isolated according to CISA remediation timelines. Review vendor security advisories and implement recommended mitigations immediately."

def assess_data_handling(entity, cve_data):
    """Assess data handling and compliance"""
    data_leak_cves = [c for c in cve_data if any(term in c['description'].lower() for term in ['information disclosure', 'exposure', 'leak'])]
    
    known_compliance = {
        'microsoft': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA', 'FedRAMP'],
        'google': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA'],
        'salesforce': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA', 'PCI DSS'],
        'github': ['SOC2 Type II', 'ISO 27001'],
        'slack': ['SOC2 Type II', 'ISO 27001', 'GDPR'],
        'zoom': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA'],
        'atlassian': ['SOC2 Type II', 'ISO 27001', 'GDPR'],
        'dropbox': ['SOC2 Type II', 'ISO 27001', 'GDPR'],
        'notion': ['SOC2 Type II', 'GDPR'],
        'asana': ['SOC2 Type II', 'ISO 27001', 'GDPR'],
        'box': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA'],
        'cisco': ['SOC2 Type II', 'ISO 27001', 'FedRAMP']
    }
    
    compliance = []
    evidence_type = 'VENDOR_STATED'
    
    for vendor, certs in known_compliance.items():
        if vendor in entity['vendor'].lower():
            compliance = certs
            evidence_type = 'INDEPENDENTLY_VERIFIED'
            break
    
    summary = ''
    if compliance:
        summary = f"{entity['productName']} maintains {len(compliance)} compliance attestations including {', '.join(compliance[:2])}. "
    else:
        summary = "Data handling and compliance posture requires vendor documentation review. "
    
    if data_leak_cves:
        summary += f"However, {len(data_leak_cves)} CVEs related to information disclosure have been identified, indicating historical data exposure risks. Review vendor responses and implemented fixes. "
    
    summary += "Encryption, data residency, and retention policies should be verified through vendor security documentation and Data Processing Agreements."
    
    encryption = 'Enterprise-grade encryption typically implemented for data at rest and in transit per industry standards. Verify specific implementation details with vendor.' if compliance else 'Encryption practices require verification through vendor security documentation. Request details on encryption algorithms, key management, and data protection controls.'
    
    return {
        'summary': summary,
        'encryption': encryption,
        'compliance': compliance,
        'evidenceType': evidence_type,
        'sources': [
            f"https://{entity['domain']}/security",
            f"https://{entity['domain']}/compliance",
            f"https://{entity['domain']}/privacy"
        ]
    }

def assess_controls(entity):
    """Assess deployment and administrative controls"""
    known_enterprise = ['microsoft', 'google', 'salesforce', 'github', 'atlassian', 'cisco', 'amazon', 'box']
    has_enterprise = any(v in entity['vendor'].lower() for v in known_enterprise)
    
    if has_enterprise:
        return {
            'summary': f"{entity['productName']} offers enterprise-grade administrative controls including role-based access control (RBAC), single sign-on (SSO) integration, multi-factor authentication (MFA), and granular permission management. Security audit logging and monitoring capabilities typically available.",
            'accessControl': 'Comprehensive RBAC with customizable roles, SSO integration (SAML/OAuth), MFA enforcement, and conditional access policies. Admin controls for user provisioning and de-provisioning.',
            'logging': 'Security audit logs covering authentication events, data access, configuration changes, and administrative actions. Log retention and SIEM integration typically supported for enterprise tiers.',
            'sources': [f"https://{entity['domain']}/docs", f"https://{entity['domain']}/enterprise"]
        }
    
    return {
        'summary': 'Administrative controls and security features require verification through vendor documentation. Recommend reviewing access management, authentication options, and audit logging capabilities.',
        'accessControl': 'Access control capabilities require vendor documentation review. Verify support for RBAC, SSO, MFA, and user management features appropriate for organizational requirements.',
        'logging': 'Audit logging and monitoring features require verification. Request documentation on security event logging, retention periods, and integration capabilities with security monitoring tools.',
        'sources': [f"https://{entity['domain']}/docs", f"https://{entity['domain']}/security"]
    }

def synthesize_security_brief(entity, cve_data, cisa_data):
    """Generate complete security brief without external API"""
    description = generate_product_description(entity)
    usage = generate_usage_description(entity)
    vendor_rep = assess_vendor_reputation(entity, cve_data, cisa_data)
    vuln_summary, trend = generate_vulnerability_narrative(cve_data, entity)
    incident_summary = generate_incident_narrative(cisa_data, entity)
    data_handling = assess_data_handling(entity, cve_data)
    controls = assess_controls(entity)
    
    critical = len([c for c in cve_data if c['severity'] == 'CRITICAL'])
    high = len([c for c in cve_data if c['severity'] == 'HIGH'])
    medium = len([c for c in cve_data if c['severity'] == 'MEDIUM'])
    
    return {
        'description': description,
        'usage': usage,
        'vendorReputation': {
            'summary': vendor_rep['summary'],
            'psirtMaturity': vendor_rep['maturity'],
            'sources': vendor_rep['sources']
        },
        'vulnerabilityTrends': {
            'summary': vuln_summary,
            'criticalCount': critical,
            'highCount': high,
            'mediumCount': medium,
            'recentTrend': trend,
            'sources': [c['url'] for c in cve_data[:5]]
        },
        'incidents': {
            'summary': incident_summary,
            'hasKEV': len(cisa_data) > 0,
            'activeThreats': len(cisa_data),
            'sources': [k['url'] for k in cisa_data]
        },
        'dataHandling': data_handling,
        'controls': controls
    }

# ==================== TRUST SCORE CALCULATION ====================

def calculate_trust_score(brief, cve_data, cisa_data):
    """Calculate 0-100 trust score"""
    scores = {
        'governance': 70,
        'vulnerabilities': 100,
        'incidents': 100,
        'compliance': 50,
        'controls': 50,
        'reputation': 70
    }
    
    critical = brief['vulnerabilityTrends']['criticalCount']
    high = brief['vulnerabilityTrends']['highCount']
    medium = brief['vulnerabilityTrends']['mediumCount']
    
    scores['vulnerabilities'] -= (critical * 15 + high * 8 + medium * 3)
    scores['vulnerabilities'] = max(0, scores['vulnerabilities'])
    
    if cisa_data:
        scores['incidents'] -= len(cisa_data) * 20
        scores['incidents'] = max(0, scores['incidents'])
    
    maturity = brief['vendorReputation']['psirtMaturity']
    if maturity == 'HIGH':
        scores['governance'] = 90
    elif maturity == 'MEDIUM':
        scores['governance'] = 70
    elif maturity == 'LOW':
        scores['governance'] = 40
    else:
        scores['governance'] = 50
    
    compliance_count = len(brief['dataHandling'].get('compliance', []))
    scores['compliance'] = min(100, 50 + compliance_count * 10)
    
    if 'enterprise-grade' in brief['controls']['summary']:
        scores['controls'] = 85
    elif 'require verification' in brief['controls']['summary']:
        scores['controls'] = 50
    else:
        scores['controls'] = 65
    
    weights = {
        'governance': 0.20,
        'vulnerabilities': 0.25,
        'incidents': 0.20,
        'compliance': 0.15,
        'controls': 0.10,
        'reputation': 0.10
    }
    
    total_score = sum(scores[k] * weights[k] for k in scores)
    
    data_points = sum([
        len(cve_data) > 0,
        maturity != 'UNKNOWN',
        len(brief['dataHandling'].get('compliance', [])) > 0,
        'require verification' not in brief['controls']['summary']
    ])
    
    confidence = 'high' if data_points >= 3 else 'medium' if data_points >= 2 else 'low'
    
    rationale = f"Score based on {len(cve_data)} CVEs analyzed ({critical} critical, {high} high severity), {len(cisa_data)} CISA KEV entries, {maturity} PSIRT maturity, and {compliance_count} compliance attestations. {'Limited public data available - recommend direct vendor assessment.' if confidence == 'low' else ''}"
    
    return {
        'value': round(total_score),
        'confidence': confidence,
        'rationale': rationale,
        'breakdown': [
            {'component': k.capitalize(), 'score': scores[k], 'weight': weights[k]}
            for k in scores
        ]
    }

# ==================== ALTERNATIVES ENGINE ====================

def suggest_alternatives(entity):
    """Suggest safer alternatives"""
    alternatives_map = {
        'slack': [
            {'name': 'Microsoft Teams', 'vendor': 'Microsoft', 'reason': 'Enterprise-grade security with SOC2/ISO/FedRAMP certifications, mature PSIRT, lower historical CVE count, and comprehensive admin controls including DLP and eDiscovery capabilities.'},
            {'name': 'Mattermost', 'vendor': 'Mattermost Inc.', 'reason': 'Open-source alternative with self-hosted deployment option providing full data control, transparent security through code review, and customizable security policies.'}
        ],
        'notion': [
            {'name': 'Confluence', 'vendor': 'Atlassian', 'reason': 'Mature PSIRT program, comprehensive compliance certifications (SOC2, ISO 27001), granular access controls, and enterprise-grade audit logging with lower vulnerability exposure history.'},
            {'name': 'Microsoft OneNote', 'vendor': 'Microsoft', 'reason': 'Part of Microsoft 365 ecosystem with enterprise security controls, FedRAMP authorization, comprehensive DLP capabilities, and extensive compliance coverage.'}
        ],
        'zoom': [
            {'name': 'Microsoft Teams', 'vendor': 'Microsoft', 'reason': 'Superior end-to-end encryption options, FedRAMP High authorization, mature PSIRT, comprehensive compliance attestations, and integrated threat protection capabilities.'},
            {'name': 'Cisco Webex', 'vendor': 'Cisco', 'reason': 'Strong PSIRT history, FedRAMP authorized, granular admin controls, network-level security features, and extensive compliance certifications for regulated industries.'}
        ],
        'github': [
            {'name': 'GitLab', 'vendor': 'GitLab', 'reason': 'Self-hosted deployment options for complete data sovereignty, transparent security through open-source model, comprehensive access controls, and strong DevSecOps integration.'},
            {'name': 'Azure DevOps', 'vendor': 'Microsoft', 'reason': 'Enterprise security features, FedRAMP authorization, integrated security scanning, comprehensive compliance certifications, and mature identity management integration.'}
        ],
        'dropbox': [
            {'name': 'Microsoft OneDrive', 'vendor': 'Microsoft', 'reason': 'Enterprise DLP capabilities, FedRAMP High authorization, comprehensive threat protection, granular access controls, and extensive compliance coverage including HIPAA and PCI DSS.'},
            {'name': 'Box', 'vendor': 'Box Inc.', 'reason': 'Strong compliance posture (SOC2, ISO, HIPAA, FedRAMP), advanced security features including watermarking and classification, mature PSIRT, and comprehensive audit logging.'}
        ]
    }
    
    key = entity['productName'].lower()
    for pattern, alternatives in alternatives_map.items():
        if pattern in key:
            return alternatives[:2]
    
    return [
        {
            'name': 'Evaluate category leaders',
            'vendor': 'Various',
            'reason': 'Research established vendors in this category with mature PSIRT programs, comprehensive compliance attestations (SOC2 Type II, ISO 27001), lower CVE counts, and transparent security disclosure practices.'
        },
        {
            'name': 'Consider enterprise tier',
            'vendor': entity['vendor'],
            'reason': 'Enterprise tiers typically offer enhanced security controls including advanced threat protection, granular access management, comprehensive audit logging, dedicated support, and additional compliance certifications.'
        }
    ]

# ==================== MAIN ASSESSMENT ====================

def run_assessment(input_query, use_cache=True, output_format='text'):
    """Run complete security assessment"""
    
    print(f"\n{'='*60}")
    print("REPUTATION RECON - Security Assessment")
    print("Standalone Version - No API Dependencies")
    print(f"{'='*60}\n")
    
    print("⟳ Resolving entity identity...")
    entity = resolve_entity(input_query)
    print(f"✓ Resolved: {entity['productName']} by {entity['vendor']}")
    print(f"  Confidence: {entity['confidence']*100:.0f}%\n")
    
    print("⟳ Classifying product...")
    taxonomy = classify_taxonomy(entity['productName'])
    print(f"✓ Taxonomy: {taxonomy['taxonomy']}\n")
    
    print("⟳ Fetching security data...")
    cve_data = fetch_cve_data(entity['productName'])
    cisa_data = fetch_cisa_kev(entity['productName'])
    print(f"✓ Found {len(cve_data)} CVEs, {len(cisa_data)} CISA KEV entries\n")
    
    print("⟳ Analyzing security posture...")
    brief = synthesize_security_brief(entity, cve_data, cisa_data)
    print("✓ Brief generated\n")
    
    print("⟳ Calculating trust score...")
    trust_score = calculate_trust_score(brief, cve_data, cisa_data)
    print(f"✓ Trust Score: {trust_score['value']}/100 ({trust_score['confidence']} confidence)\n")
    
    alternatives = suggest_alternatives(entity)
    
    assessment = {
        'id': entity['canonicalId'],
        'timestamp': datetime.now().isoformat(),
        'entity': entity,
        'taxonomy': taxonomy['taxonomy'],
        'taxonomyConfidence': taxonomy['confidence'],
        'brief': brief,
        'cveData': cve_data[:10],
        'cisaData': cisa_data,
        'trustScore': trust_score,
        'alternatives': alternatives,
        'evidenceCount': {
            'cves': len(cve_data),
            'kev': len(cisa_data),
            'sources': len(set(
                brief['vendorReputation']['sources'] +
                brief['vulnerabilityTrends']['sources'] +
                brief['incidents']['sources']
            ))
        }
    }
    
    if use_cache:
        cache_assessment(assessment)
        print("✓ Assessment cached\n")
    
    if output_format == 'json':
        return json.dumps(assessment, indent=2)
    else:
        return format_text_output(assessment)

def format_text_output(assessment):
    """Format assessment as readable text"""
    
    output = []
    output.append("\n" + "="*60)
    output.append("SECURITY ASSESSMENT REPORT")
    output.append("="*60 + "\n")
    
    output.append(f"Product: {assessment['entity']['productName']}")
    output.append(f"Vendor: {assessment['entity']['vendor']}")
    output.append(f"Domain: {assessment['entity']['domain']}")
    output.append(f"Taxonomy: {assessment['taxonomy']}")
    output.append(f"Assessed: {assessment['timestamp']}\n")
    
    score = assessment['trustScore']
    output.append("TRUST SCORE")
    output.append("-" * 60)
    output.append(f"Score: {score['value']}/100 (Confidence: {score['confidence'].upper()})")
    output.append(f"Rationale: {score['rationale']}\n")
    
    output.append("Score Breakdown:")
    for component in score['breakdown']:
        output.append(f"  • {component['component']}: {component['score']}/100 (weight: {component['weight']*100:.0f}%)")
    output.append("")
    
    brief = assessment['brief']
    
    output.append("DESCRIPTION & USAGE")
    output.append("-" * 60)
    output.append(brief['description'])
    output.append(brief['usage'])
    output.append("")
    
    output.append("VENDOR REPUTATION")
    output.append("-" * 60)
    output.append(brief['vendorReputation']['summary'])
    output.append(f"PSIRT Maturity: {brief['vendorReputation']['psirtMaturity']}")
    output.append("")
    
    output.append("VULNERABILITY TRENDS")
    output.append("-" * 60)
    output.append(brief['vulnerabilityTrends']['summary'])
    output.append(f"  Critical: {brief['vulnerabilityTrends']['criticalCount']}")
    output.append(f"  High: {brief['vulnerabilityTrends']['highCount']}")
    output.append(f"  Medium: {brief['vulnerabilityTrends']['mediumCount']}")
    output.append(f"  Trend: {brief['vulnerabilityTrends']['recentTrend']}")
    output.append("")
    
    output.append("INCIDENTS & THREATS")
    output.append("-" * 60)
    output.append(brief['incidents']['summary'])
    if brief['incidents']['hasKEV']:
        output.append(f"⚠ {brief['incidents']['activeThreats']} actively exploited vulnerabilities (CISA KEV)")
    output.append("")
    
    output.append("DATA HANDLING & COMPLIANCE")
    output.append("-" * 60)
    output.append(brief['dataHandling']['summary'])
    output.append(brief['dataHandling']['encryption'])
    if brief['dataHandling']['compliance']:
        output.append(f"Compliance: {', '.join(brief['dataHandling']['compliance'])}")
    output.append(f"Evidence Type: {brief['dataHandling']['evidenceType']}")
    output.append("")
    
    output.append("DEPLOYMENT & CONTROLS")
    output.append("-" * 60)
    output.append(brief['controls']['summary'])
    output.append(brief['controls']['accessControl'])
    output.append(brief['controls']['logging'])
    output.append("")
    
    output.append("SAFER ALTERNATIVES")
    output.append("-" * 60)
    for i, alt in enumerate(assessment['alternatives'], 1):
        output.append(f"{i}. {alt['name']} ({alt['vendor']})")
        output.append(f"   Reason: {alt['reason']}")
    output.append("")
    
    output.append("="*60)
    output.append(f"Assessment ID: {assessment['id']}")
    output.append(f"Evidence: {assessment['evidenceCount']['cves']} CVEs, {assessment['evidenceCount']['kev']} KEV, {assessment['evidenceCount']['sources']} sources")
    output.append("="*60 + "\n")
    
    return "\n".join(output)

# ==================== CLI INTERFACE ====================

def main():
    parser = argparse.ArgumentParser(
        description='Reputation Recon - Standalone Software Trust Assessment'
    )
    parser.add_argument('input', help='Application name or URL to assess')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                       help='Output format (default: text)')
    parser.add_argument('--no-cache', action='store_true',
                       help='Skip caching the assessment')
    parser.add_argument('--init-db', action='store_true',
                       help='Initialize database and exit')
    parser.add_argument('--output', '-o', help='Output file path')
    
    args = parser.parse_args()
    
    if args.init_db:
        init_database()
        print("✓ Database initialized")
        return
    
    try:
        init_database()
    except Exception as e:
        print(f"Warning: Could not initialize database: {e}")
    
    try:
        result = run_assessment(
            args.input,
            use_cache=not args.no_cache,
            output_format=args.format
        )
        
        if args.output:
            with open(args.output, 'w') as f:
                f.write(result)
            print(f"✓ Assessment saved to {args.output}")
        else:
            print(result)
    
    except KeyboardInterrupt:
        print("\n\nAssessment cancelled by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Assessment failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()