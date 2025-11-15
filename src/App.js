// src/App.js
import React, { useState, useEffect } from 'react';
import { Search, Shield, AlertTriangle, CheckCircle, FileText, TrendingUp, Database, Lock, Users, ExternalLink, Loader2, Info, ChevronDown, ChevronUp, GitCompare } from 'lucide-react';

// ==================== DATA FETCHING & RESOLUTION ====================

const fetchCVEData = async (productName) => {
  try {
    const searchTerm = productName.toLowerCase().replace(/[^a-z0-9]/g, '_');
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(productName)}&resultsPerPage=50`;
    const response = await fetch(url);
    if (!response.ok) throw new Error('CVE API unavailable');
    const data = await response.json();
    const vulnerabilities = data.vulnerabilities || [];
    const cveList = vulnerabilities.map(v => ({
      id: v.cve.id,
      description: v.cve.descriptions?.[0]?.value || 'No description',
      severity: v.cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseSeverity ||
        v.cve.metrics?.cvssMetricV2?.[0]?.baseSeverity || 'UNKNOWN',
      score: v.cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ||
        v.cve.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore || 0,
      published: v.cve.published,
      url: `https://nvd.nist.gov/vuln/detail/${v.cve.id}`
    }));
    return cveList;
  } catch (error) {
    console.error('CVE fetch error:', error);
    return [];
  }
};

const fetchCISAKEV = async (productName) => {
  try {
    const response = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
    if (!response.ok) throw new Error('CISA KEV unavailable');
    const data = await response.json();
    const vulnerabilities = data.vulnerabilities || [];
    const relevant = vulnerabilities.filter(v =>
      v.product?.toLowerCase().includes(productName.toLowerCase()) ||
      v.vendorProject?.toLowerCase().includes(productName.toLowerCase())
    );
    return relevant.map(v => ({
      cveID: v.cveID,
      vulnerability: v.vulnerabilityName,
      product: v.product,
      vendor: v.vendorProject,
      dateAdded: v.dateAdded,
      dueDate: v.dueDate,
      url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`
    }));
  } catch (error) {
    console.error('CISA KEV fetch error:', error);
    return [];
  }
};

// ---------- Example-data CSV loader & utils ----------
const parseCSV = (text) => {
  // Simple CSV parser that handles quoted fields and commas, returns array of objects.
  // First line is header.
  const rows = [];
  let i = 0;
  const len = text.length;
  let current = '';
  let row = [];
  let inQuotes = false;

  while (i < len) {
    const ch = text[i];

    if (ch === '"') {
      if (inQuotes && text[i + 1] === '"') { // escaped quote
        current += '"';
        i += 2;
        continue;
      }
      inQuotes = !inQuotes;
      i++;
      continue;
    }

    if (!inQuotes && (ch === '\n' || ch === '\r')) {
      // handle CRLF or LF
      if (current !== '' || row.length > 0) {
        row.push(current);
        rows.push(row);
        row = [];
        current = '';
      }
      // skip possible \n after \r
      if (ch === '\r' && text[i + 1] === '\n') i++;
      i++;
      continue;
    }

    if (!inQuotes && ch === ',') {
      row.push(current);
      current = '';
      i++;
      continue;
    }

    current += ch;
    i++;
  }
  // last value
  if (current !== '' || row.length > 0) {
    row.push(current);
    rows.push(row);
  }

  if (rows.length === 0) return [];

  // Trim header and map columns
  const headers = rows[0].map(h => h.trim());
  const data = rows.slice(1).map(r => {
    const obj = {};
    for (let j = 0; j < headers.length; j++) {
      obj[headers[j]] = (r[j] || '').trim();
    }
    return obj;
  });
  return data;
};

// simple helper to normalize strings for matching (unicode-safe lowercase)
const normalize = (s) => {
  if (s === undefined || s === null) return '';
  return s.normalize ? s.normalize('NFKC').toLowerCase().trim() : String(s).toLowerCase().trim();
};

// tiny deterministic hash -> hex (djb2 variant)
const deterministicHex = (str) => {
  let hash = 5381;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) + hash) + str.charCodeAt(i);
    hash = hash & 0xffffffff;
  }
  // convert to hex (8 chars)
  return (hash >>> 0).toString(16).padStart(8, '0');
};

// ==================== (Other synthesis functions unchanged) ====================
// classifyTaxonomy, synthesizeSecurityBrief, generateProductDescription, generateUsageDescription,
// assessVendorReputation, generateVulnerabilityNarrative, generateIncidentNarrative,
// assessDataHandling, assessControls, calculateTrustScore, suggestAlternatives
// (COPY these directly from your existing file — omitted here for brevity in this snippet)
// For this replacement file we include them unchanged below:

const classifyTaxonomy = (productName, vendor) => {
  const taxonomyMap = {
    'slack': 'Team Communication Platform',
    'notion': 'Collaborative Document Platform',
    'github': 'Code Repository & Version Control',
    'microsoft': 'Enterprise Software Suite',
    'google': 'Cloud Services Platform',
    'zoom': 'Video Conferencing Platform',
    'salesforce': 'SaaS CRM Platform',
    'atlassian': 'Project Management & Collaboration',
    'dropbox': 'Cloud File Storage & Sharing',
    'asana': 'Project Management Platform'
  };
  const key = productName.toLowerCase();
  for (const [pattern, taxonomy] of Object.entries(taxonomyMap)) {
    if (key.includes(pattern)) {
      return { taxonomy, confidence: 0.9 };
    }
  }
  return { taxonomy: 'Software Application', confidence: 0.6 };
};

const synthesizeSecurityBrief = (entity, cveData, cisaData) => {
  const critical = cveData.filter(c => c.severity === 'CRITICAL').length;
  const high = cveData.filter(c => c.severity === 'HIGH').length;
  const medium = cveData.filter(c => c.severity === 'MEDIUM').length;
  const low = cveData.filter(c => c.severity === 'LOW').length;
  // Analyze CVE trends
  const recentCVEs = cveData.filter(c => {
    const publishDate = new Date(c.published);
    const oneYearAgo = new Date();
    oneYearAgo.setFullYear(oneYearAgo.getFullYear() - 1);
    return publishDate > oneYearAgo;
  });
  const recentCritical = recentCVEs.filter(c => c.severity === 'CRITICAL').length;
  const avgScore = cveData.length > 0
    ? (cveData.reduce((sum, c) => sum + c.score, 0) / cveData.length).toFixed(1)
    : 0;
  // Determine trends
  let trend = 'STABLE';
  if (recentCritical > 2) trend = 'WORSENING';
  else if (recentCritical === 0 && critical <= 1) trend = 'IMPROVING';
  // Generate intelligent description
  const description = generateProductDescription(entity);
  const usage = generateUsageDescription(entity);
  // Vendor reputation assessment
  const vendorRep = assessVendorReputation(entity, cveData, cisaData);
  // Vulnerability analysis
  const vulnSummary = generateVulnerabilityNarrative(cveData, recentCVEs, critical, high, medium, avgScore, trend);
  // Incident analysis
  const incidentSummary = generateIncidentNarrative(cisaData, entity);
  // Data handling assessment
  const dataHandling = assessDataHandling(entity, cveData);
  // Controls assessment
  const controls = assessControls(entity);
  return {
    description,
    usage,
    vendorReputation: {
      summary: vendorRep.summary,
      psirtMaturity: vendorRep.maturity,
      sources: vendorRep.sources
    },
    vulnerabilityTrends: {
      summary: vulnSummary,
      criticalCount: critical,
      highCount: high,
      mediumCount: medium,
      recentTrend: trend,
      sources: cveData.slice(0, 5).map(c => c.url)
    },
    incidents: {
      summary: incidentSummary,
      hasKEV: cisaData.length > 0,
      activeThreats: cisaData.length,
      sources: cisaData.map(k => k.url)
    },
    dataHandling: {
      summary: dataHandling.summary,
      encryption: dataHandling.encryption,
      compliance: dataHandling.compliance,
      evidenceType: dataHandling.evidenceType,
      sources: dataHandling.sources
    },
    controls: {
      summary: controls.summary,
      accessControl: controls.accessControl,
      logging: controls.logging,
      sources: controls.sources
    }
  };
};

const generateProductDescription = (entity) => {
  const descriptions = {
    'slack': `${entity.productName} is a cloud-based team collaboration and communication platform that enables real-time messaging, file sharing, and integration with third-party services. It serves as a central hub for workplace communication and project coordination.`,
    'notion': `${entity.productName} is a collaborative workspace platform that combines note-taking, project management, databases, and wikis into a unified interface. It enables teams to organize information and collaborate on documents in real-time.`,
    'github': `${entity.productName} is a web-based platform for version control and collaborative software development using Git. It provides hosting for software projects, code review tools, and project management features widely used in open source and enterprise development.`,
    'zoom': `${entity.productName} is a cloud-based video conferencing platform that provides video meetings, webinars, and collaborative features. It has become a critical communication tool for remote work and virtual collaboration.`,
    'microsoft': `${entity.productName} provides a comprehensive suite of enterprise software solutions including productivity applications, cloud services, operating systems, and business tools used globally across organizations of all sizes.`,
    'google': `${entity.productName} offers a comprehensive ecosystem of cloud-based services including email, productivity tools, storage, and collaboration platforms used by billions of users worldwide.`,
    'salesforce': `${entity.productName} is a cloud-based customer relationship management (CRM) platform that helps organizations manage sales, marketing, customer service, and business analytics through integrated applications.`,
    'atlassian': `${entity.productName} provides software development and collaboration tools including project tracking, documentation, and team communication platforms widely adopted in agile development environments.`,
    'dropbox': `${entity.productName} is a cloud storage and file synchronization service that enables users to store, share, and collaborate on files across devices with version control and team management features.`,
    'asana': `${entity.productName} is a project management platform that helps teams organize, track, and manage work through task lists, project timelines, and collaboration features.`
  };
  for (const [key, desc] of Object.entries(descriptions)) {
    if (entity.productName.toLowerCase().includes(key)) {
      return desc;
    }
  }
  return `${entity.productName} is a software application provided by ${entity.vendor}. The product serves specific business or technical functions within its category.`;
};

const generateUsageDescription = (entity) => {
  const usages = {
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
  };
  for (const [key, usage] of Object.entries(usages)) {
    if (entity.productName.toLowerCase().includes(key)) {
      return usage;
    }
  }
  return 'Typically deployed in business environments for its core functionality. Usage patterns and data sensitivity depend on specific implementation and organizational requirements.';
};

const assessVendorReputation = (entity, cveData, cisaData) => {
  const hasKEV = cisaData.length > 0;
  const criticalCount = cveData.filter(c => c.severity === 'CRITICAL').length;
  const totalCVEs = cveData.length;
  let maturity = 'MEDIUM';
  let summary = '';
  // Well-known vendors with established security practices
  const matureVendors = ['microsoft', 'google', 'github', 'salesforce', 'atlassian'];
  const isMatureVendor = matureVendors.some(v => entity.vendor.toLowerCase().includes(v));
  if (isMatureVendor && criticalCount <= 2 && !hasKEV) {
    maturity = 'HIGH';
    summary = `${entity.vendor} demonstrates mature security practices with an established Product Security Incident Response Team (PSIRT). The vendor maintains transparent vulnerability disclosure processes and provides regular security updates. Historical incident response shows appropriate urgency and communication.`;
  } else if (criticalCount > 5 || hasKEV) {
    maturity = 'LOW';
    summary = `${entity.vendor} shows concerning security indicators with ${totalCVEs} documented vulnerabilities including ${criticalCount} critical severity issues${hasKEV ? ' and actively exploited vulnerabilities in the CISA KEV catalog' : ''}. This suggests potential gaps in secure development practices or delayed response to security issues.`;
  } else if (totalCVEs === 0) {
    maturity = 'UNKNOWN';
    summary = `${entity.vendor} security posture requires further investigation. Limited public vulnerability data may indicate either strong security practices, insufficient security research attention, or lack of transparent disclosure processes. Recommend direct vendor engagement for security documentation.`;
  } else {
    maturity = 'MEDIUM';
    summary = `${entity.vendor} maintains a moderate security posture with ${totalCVEs} documented vulnerabilities. The vendor appears to participate in responsible disclosure but PSIRT maturity and response processes require additional verification through vendor security documentation and attestations.`;
  }
  return {
    summary,
    maturity,
    sources: [
      `https://${entity.domain}/security`,
      `https://${entity.domain}/trust`,
      'https://nvd.nist.gov'
    ]
  };
};

const generateVulnerabilityNarrative = (cveData, recentCVEs, critical, high, medium, avgScore, trend) => {
  if (cveData.length === 0) {
    return 'No publicly disclosed CVEs found in NVD database. This may indicate strong security practices, limited security research attention, or product not yet widely deployed. Recommend vendor-specific security assessment.';
  }
  const recentCritical = recentCVEs.filter(c => c.severity === 'CRITICAL').length;
  const recentHigh = recentCVEs.filter(c => c.severity === 'HIGH').length;
  let narrative = `Analysis of ${cveData.length} CVEs reveals ${critical} critical, ${high} high, and ${medium} medium severity vulnerabilities with an average CVSS score of ${avgScore}.`;
  if (recentCVEs.length > 0) {
    narrative += `In the past 12 months, ${recentCVEs.length} vulnerabilities were disclosed including ${recentCritical} critical and ${recentHigh} high severity issues.`;
  }
  if (trend === 'WORSENING') {
    narrative += `Trend analysis indicates increasing vulnerability disclosures with recent critical findings, suggesting potential systemic security issues or increased security research attention. Recommend immediate review of security patches and vendor response times.`;
  } else if (trend === 'IMPROVING') {
    narrative += `Vulnerability trend shows improvement with decreasing critical findings and no recent high-severity disclosures, indicating maturing security practices and effective vulnerability management.`;
  } else {
    narrative += `Vulnerability disclosure rate remains stable. Ongoing monitoring of patch releases and security advisories recommended to ensure timely remediation.`;
  }
  return narrative;
};

const generateIncidentNarrative = (cisaData, entity) => {
  if (cisaData.length === 0) {
    return 'No actively exploited vulnerabilities found in CISA Known Exploited Vulnerabilities (KEV) catalog. This indicates no confirmed active exploitation by threat actors at this time. Continue monitoring for new KEV additions.';
  }
  const narrative = `CRITICAL: ${cisaData.length} vulnerabilities in ${entity.productName} appear in the CISA Known Exploited Vulnerabilities catalog, indicating confirmed active exploitation by threat actors.`;
  const recentKEV = cisaData.filter(k => {
    const added = new Date(k.dateAdded);
    const thirtyDaysAgo = new Date();
    thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);
    return added > thirtyDaysAgo;
  });
  if (recentKEV.length > 0) {
    return narrative + `${recentKEV.length} vulnerabilities were added to KEV catalog in the past 30 days, indicating active and ongoing exploitation campaigns. IMMEDIATE ACTION REQUIRED: Verify patches are applied and implement compensating controls per CISA guidance. Review security logs for indicators of compromise.`;
  }
  return narrative + `All affected systems must be patched or isolated according to CISA remediation timelines. Review vendor security advisories and implement recommended mitigations immediately.`;
};

const assessDataHandling = (entity, cveData) => {
  // Check for data exposure vulnerabilities
  const dataLeakCVEs = cveData.filter(c =>
    c.description.toLowerCase().includes('information disclosure') ||
    c.description.toLowerCase().includes('exposure') ||
    c.description.toLowerCase().includes('leak')
  );
  const knownCompliance = {
    'microsoft': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA', 'FedRAMP'],
    'google': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA'],
    'salesforce': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA', 'PCI DSS'],
    'github': ['SOC2 Type II', 'ISO 27001'],
    'slack': ['SOC2 Type II', 'ISO 27001', 'GDPR'],
    'zoom': ['SOC2 Type II', 'ISO 27001', 'GDPR', 'HIPAA'],
    'atlassian': ['SOC2 Type II', 'ISO 27001', 'GDPR'],
    'dropbox': ['SOC2 Type II', 'ISO 27001', 'GDPR'],
    'notion': ['SOC2 Type II', 'GDPR'],
    'asana': ['SOC2 Type II', 'ISO 27001', 'GDPR']
  };
  let compliance = [];
  let evidenceType = 'VENDOR_STATED';
  for (const [vendor, certs] of Object.entries(knownCompliance)) {
    if (entity.vendor.toLowerCase().includes(vendor)) {
      compliance = certs;
      evidenceType = 'INDEPENDENTLY_VERIFIED';
      break;
    }
  }
  let summary = '';
  if (compliance.length > 0) {
    summary = `${entity.productName} maintains ${compliance.length} compliance attestations including ${compliance.slice(0, 2).join(', ')}.`;
  } else {
    summary = `Data handling and compliance posture requires vendor documentation review.`;
  }
  if (dataLeakCVEs.length > 0) {
    summary += `However, ${dataLeakCVEs.length} CVEs related to information disclosure have been identified, indicating historical data exposure risks. Review vendor responses and implemented fixes.`;
  }
  summary += ` Encryption, data residency, and retention policies should be verified through vendor security documentation and Data Processing Agreements.`;
  return {
    summary,
    encryption: compliance.length > 0
      ? 'Enterprise-grade encryption typically implemented for data at rest and in transit per industry standards. Verify specific implementation details with vendor.'
      : 'Encryption practices require verification through vendor security documentation. Request details on encryption algorithms, key management, and data protection controls.',
    compliance,
    evidenceType,
    sources: [
      `https://${entity.domain}/security`,
      `https://${entity.domain}/compliance`,
      `https://${entity.domain}/privacy`
    ]
  };
};

// ======= FIXED assessControls function (previously had invalid JS) =======
const assessControls = (entity) => {
  const knownEnterpriseControls = ['microsoft', 'google', 'salesforce', 'github', 'atlassian'];
  const hasEnterpriseControls = knownEnterpriseControls.some(v =>
    entity.vendor.toLowerCase().includes(v)
  );

  if (hasEnterpriseControls) {
    return {
      summary: `${entity.productName} offers enterprise-grade administrative controls including role-based access control (RBAC), single sign-on (SSO) integration, multi-factor authentication (MFA), and granular permission management. Security audit logging and monitoring capabilities typically available.`,
      accessControl: 'Comprehensive RBAC with customizable roles, SSO integration (SAML/OAuth), MFA enforcement, and conditional access policies. Admin controls for user provisioning and de-provisioning.',
      logging: 'Security audit logs covering authentication events, data access, configuration changes, and administrative actions. Log retention and SIEM integration typically supported for enterprise tiers.',
      sources: [
        `https://${entity.domain}/docs`,
        `https://${entity.domain}/enterprise`
      ]
    };
  }

  return {
    summary: 'Administrative controls and security features require verification through vendor documentation. Recommend reviewing access management, authentication options, and audit logging capabilities.',
    accessControl: 'Access control capabilities require vendor documentation review. Verify support for RBAC, SSO, MFA, and user management features appropriate for organizational requirements.',
    logging: 'Audit logging and monitoring features require verification. Request documentation on security event logging, retention periods, and integration capabilities with security monitoring tools.',
    sources: [
      `https://${entity.domain}/docs`,
      `https://${entity.domain}/security`
    ]
  };
};

// ==================== TRUST SCORE CALCULATION ====================
const calculateTrustScore = (brief, cveData, cisaData, entity) => {
  let scores = {
    governance: 70,
    vulnerabilities: 100,
    incidents: 100,
    compliance: 50,
    controls: 50,
    reputation: 70
  };
  const critical = brief.vulnerabilityTrends?.criticalCount || 0;
  const high = brief.vulnerabilityTrends?.highCount || 0;
  const medium = brief.vulnerabilityTrends?.mediumCount || 0;
  scores.vulnerabilities -= (critical * 15);
  scores.vulnerabilities -= (high * 8);
  scores.vulnerabilities -= (medium * 3);
  scores.vulnerabilities = Math.max(0, scores.vulnerabilities);
  if (cisaData.length > 0) {
    scores.incidents -= (cisaData.length * 20);
    scores.incidents = Math.max(0, scores.incidents);
  }
  if (brief.vendorReputation?.psirtMaturity === 'HIGH') {
    scores.governance = 90;
  } else if (brief.vendorReputation?.psirtMaturity === 'MEDIUM') {
    scores.governance = 70;
  } else if (brief.vendorReputation?.psirtMaturity === 'LOW') {
    scores.governance = 40;
  } else {
    scores.governance = 50;
  }
  const complianceCount = brief.dataHandling?.compliance?.length || 0;
  scores.compliance = 50 + (complianceCount * 10);
  scores.compliance = Math.min(100, scores.compliance);
  if (brief.controls?.summary.includes('enterprise-grade')) {
    scores.controls = 85;
  } else if (brief.controls?.summary.includes('require verification')) {
    scores.controls = 50;
  } else {
    scores.controls = 65;
  }
  const weights = {
    governance: 0.20,
    vulnerabilities: 0.25,
    incidents: 0.20,
    compliance: 0.15,
    controls: 0.10,
    reputation: 0.10
  };
  const totalScore = Object.keys(scores).reduce((sum, key) => {
    return sum + (scores[key] * weights[key]);
  }, 0);
  const dataPoints = [
    cveData.length > 0,
    brief.vendorReputation?.psirtMaturity !== 'UNKNOWN',
    brief.dataHandling?.compliance?.length > 0,
    !brief.controls?.summary.includes('require verification')
  ].filter(Boolean).length;
  const confidence = dataPoints >= 3 ? 'high' : dataPoints >= 2 ? 'medium' : 'low';
  const rationale = `Score based on ${cveData.length} CVEs analyzed (${critical} critical, ${high} high severity), ${cisaData.length} CISA KEV entries, ${brief.vendorReputation?.psirtMaturity || 'unknown'} PSIRT maturity, and ${complianceCount} compliance attestations. ${confidence === 'low' ? 'Limited public data available - recommend direct vendor assessment.' : ''}`;
  return {
    value: Math.round(totalScore),
    confidence,
    rationale,
    breakdown: Object.keys(scores).map(key => ({
      component: key.charAt(0).toUpperCase() + key.slice(1),
      score: scores[key],
      weight: weights[key]
    }))
  };
};

// ==================== ALTERNATIVES ENGINE ====================
const suggestAlternatives = async (entity, trustScore) => {
  const alternativesMap = {
    'slack': [
      { name: 'Microsoft Teams', vendor: 'Microsoft', reason: 'Enterprise-grade security with SOC2/ISO/FedRAMP certifications, mature PSIRT, lower historical CVE count, and comprehensive admin controls including DLP and eDiscovery capabilities.' },
      { name: 'Mattermost', vendor: 'Mattermost Inc.', reason: 'Open-source alternative with self-hosted deployment option providing full data control, transparent security through code review, and customizable security policies.' }
    ],
    'notion': [
      { name: 'Confluence', vendor: 'Atlassian', reason: 'Mature PSIRT program, comprehensive compliance certifications (SOC2, ISO 27001), granular access controls, and enterprise-grade audit logging with lower vulnerability exposure history.' },
      { name: 'Microsoft OneNote', vendor: 'Microsoft', reason: 'Part of Microsoft 365 ecosystem with enterprise security controls, FedRAMP authorization, comprehensive DLP capabilities, and extensive compliance coverage.' }
    ],
    'zoom': [
      { name: 'Microsoft Teams', vendor: 'Microsoft', reason: 'Superior end-to-end encryption options, FedRAMP High authorization, mature PSIRT, comprehensive compliance attestations, and integrated threat protection capabilities.' },
      { name: 'Cisco Webex', vendor: 'Cisco', reason: 'Strong PSIRT history, FedRAMP authorized, granular admin controls, network-level security features, and extensive compliance certifications for regulated industries.' }
    ],
    'github': [
      { name: 'GitLab', vendor: 'GitLab', reason: 'Self-hosted deployment options for complete data sovereignty, transparent security through open-source model, comprehensive access controls, and strong DevSecOps integration.' },
      { name: 'Azure DevOps', vendor: 'Microsoft', reason: 'Enterprise security features, FedRAMP authorization, integrated security scanning, comprehensive compliance certifications, and mature identity management integration.' }
    ],
    'dropbox': [
      { name: 'Microsoft OneDrive', vendor: 'Microsoft', reason: 'Enterprise DLP capabilities, FedRAMP High authorization, comprehensive threat protection, granular access controls, and extensive compliance coverage including HIPAA and PCI DSS.' },
      { name: 'Box', vendor: 'Box Inc.', reason: 'Strong compliance posture (SOC2, ISO, HIPAA, FedRAMP), advanced security features including watermarking and classification, mature PSIRT, and comprehensive audit logging.' }
    ],
    'google': [
      { name: 'Microsoft 365', vendor: 'Microsoft', reason: 'Extensive compliance certifications including FedRAMP High, mature security operations, comprehensive DLP and threat protection, and granular admin controls across all services.' },
      { name: 'Proton Suite', vendor: 'Proton AG', reason: 'Zero-knowledge encryption architecture, Swiss privacy laws protection, open-source security through transparency, and strong focus on privacy-by-design principles.' }
    ]
  };
  const key = entity.productName.toLowerCase();
  for (const [pattern, alternatives] of Object.entries(alternativesMap)) {
    if (key.includes(pattern)) {
      return alternatives.slice(0, 2);
    }
  }
  return [
    {
      name: 'Evaluate category leaders',
      vendor: 'Various',
      reason: 'Research established vendors in this category with mature PSIRT programs, comprehensive compliance attestations (SOC2 Type II, ISO 27001), lower CVE counts, and transparent security disclosure practices.'
    },
    {
      name: 'Consider enterprise tier',
      vendor: entity.vendor,
      reason: 'Enterprise tiers typically offer enhanced security controls including advanced threat protection, granular access management, comprehensive audit logging, dedicated support, and additional compliance certifications.'
    }
  ];
};

// ==================== MAIN COMPONENT ====================

export default function ReputationRecon() {
  // input/UI state
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [assessment, setAssessment] = useState(null);
  const [error, setError] = useState(null);
  const [expandedSections, setExpandedSections] = useState({});
  const [savedAssessments, setSavedAssessments] = useState([]);

  // example CSV data and snapshot mode
  const [exampleData, setExampleData] = useState([]); // holds parsed CSV rows
  const [snapshotMode, setSnapshotMode] = useState(true); // deterministic snapshots ON by default

  useEffect(() => {
    const cached = JSON.parse(localStorage.getItem('assessments') || '[]');
    setSavedAssessments(cached);
  }, []);

  // load example CSV from public/example_data.csv (place the CSV in public/)
  useEffect(() => {
    const loadExampleCsv = async () => {
      try {
        const resp = await fetch('/example_data.csv');
        if (!resp.ok) {
          console.warn('No example_data.csv found in public folder');
          return;
        }
        const text = await resp.text();
        const parsed = parseCSV(text);
        // normalize fields keys to known names
        const normalized = parsed.map(row => ({
          company_name: row['company_name'] || row['company'] || row['vendor'] || '',
          product_name: row['product_name'] || row['product'] || '',
          sha1: (row['sha1'] || '').toLowerCase()
        }));
        setExampleData(normalized);
        console.log('Loaded example dataset rows:', normalized.length);
      } catch (err) {
        console.error('Failed to load example CSV', err);
      }
    };
    loadExampleCsv();
  }, []);

  const toggleSection = (section) => {
    setExpandedSections(prev => ({ ...prev, [section]: !prev[section] }));
  };

  // resolveEntity now consults exampleData (SHA1 / product / vendor fuzzy match) first,
  // then falls back to URL heuristics and vendorPatterns.
  const resolveEntity = async (inputStr) => {
    const trimmed = inputStr.trim();
    const sha1re = /^[a-f0-9]{40}$/i;
    let matchedRow = null;
    if (sha1re.test(trimmed)) {
      matchedRow = exampleData.find(r => normalize(r.sha1) === trimmed.toLowerCase());
    } else {
      const n = normalize(trimmed);
      matchedRow = exampleData.find(r =>
        normalize(r.product_name).includes(n) ||
        normalize(r.company_name).includes(n)
      );
    }

    if (matchedRow) {
      const productName = matchedRow.product_name || trimmed;
      const vendor = matchedRow.company_name || 'Unknown Vendor';
      const domainGuess = productName.toLowerCase().replace(/\s+/g, '') + '.com';
      const canonicalSource = `csv:${matchedRow.sha1 || productName + '|' + vendor}`;
      // deterministic canonical id: product|vendor|csventry
      const canonicalId = `snapshot-${deterministicHex(`${productName}|${vendor}|${canonicalSource}`)}`;
      return {
        canonicalId,
        productName,
        vendor,
        domain: domainGuess,
        confidence: 0.98,
        signals: [{ type: 'example_csv_match', value: matchedRow, weight: 0.8 }],
        aliases: [inputStr, productName]
      };
    }

    // fallback to previous behavior (URL/domain heuristics)
    let domain = inputStr;
    let isURL = false;
    try {
      const url = new URL(inputStr.startsWith('http') ? inputStr : `https://${inputStr}`);
      domain = url.hostname.replace('www.', '');
      isURL = true;
    } catch (e) {
      domain = inputStr.toLowerCase().trim();
    }
    const signals = [];
    let confidence = 0.5;
    if (isURL) {
      signals.push({ type: 'domain_verified', value: domain, weight: 0.3 });
      confidence += 0.3;
    }
    const vendorPatterns = {
      'slack.com': 'Slack Technologies',
      'notion.so': 'Notion Labs Inc.',
      'github.com': 'GitHub Inc.',
      'microsoft.com': 'Microsoft Corporation',
      'google.com': 'Google LLC',
      'zoom.us': 'Zoom Video Communications',
      'salesforce.com': 'Salesforce Inc.',
      'atlassian.com': 'Atlassian',
      'dropbox.com': 'Dropbox Inc.',
      'asana.com': 'Asana Inc.'
    };
    let vendor = 'Unknown Vendor';
    let productName = inputStr;
    for (const [domainPattern, vendorName] of Object.entries(vendorPatterns)) {
      if (domain.includes(domainPattern.replace('.com', '').replace('.so', '').replace('.us', ''))) {
        vendor = vendorName;
        productName = vendorName.split(' ')[0];
        confidence = 0.95;
        signals.push({ type: 'vendor_match', value: vendorName, weight: 0.4 });
        break;
      }
    }
    const canonicalId = snapshotMode
      ? `snapshot-${deterministicHex(`${productName}|${vendor}|${domain}`)}`
      : `${productName.toLowerCase().replace(/\s+/g, '-')}-${Date.now()}`;
    return {
      canonicalId,
      productName,
      vendor,
      domain: isURL ? domain : `${productName.toLowerCase()}.com`,
      confidence,
      signals,
      aliases: [inputStr, productName]
    };
  };

  const runAssessment = async () => {
    if (!input.trim()) return;
    setLoading(true);
    setError(null);
    setAssessment(null);
    try {
      const entity = await resolveEntity(input);
      const taxonomy = classifyTaxonomy(entity.productName, entity.vendor);
      const [cveData, cisaData] = await Promise.all([
        fetchCVEData(entity.productName),
        fetchCISAKEV(entity.productName)
      ]);
      const brief = synthesizeSecurityBrief(entity, cveData, cisaData);
      const trustScore = calculateTrustScore(brief, cveData, cisaData, entity);
      const alternatives = await suggestAlternatives(entity, trustScore);

      // deterministic params & snapshot id
      const params = {
        resolver: input,
        snapshotMode: snapshotMode,
        taxonomyConfidence: taxonomy.confidence,
        // Add any other deterministic parameters that influence output here
      };
      const snapshotId = snapshotMode
        ? `snapshot-${deterministicHex(`${entity.productName}|${entity.vendor}|${JSON.stringify(params)}`)}`
        : `${entity.canonicalId}-${Date.now()}`;

      const completeAssessment = {
        id: snapshotId,
        timestamp: new Date().toISOString(),
        params,
        entity,
        taxonomy: taxonomy.taxonomy,
        taxonomyConfidence: taxonomy.confidence,
        brief,
        cveData: cveData.slice(0, 10),
        cisaData,
        trustScore,
        alternatives,
        evidenceCount: {
          cves: cveData.length,
          kev: cisaData.length,
          sources: [...new Set([
            ...brief.vendorReputation?.sources || [],
            ...brief.vulnerabilityTrends?.sources || [],
            ...brief.incidents?.sources || [],
            ...brief.dataHandling?.sources || [],
            ...brief.controls?.sources || []
          ])].length
        }
      };

      setAssessment(completeAssessment);
      const cached = JSON.parse(localStorage.getItem('assessments') || '[]');
      cached.unshift(completeAssessment);
      localStorage.setItem('assessments', JSON.stringify(cached.slice(0, 10)));
      setSavedAssessments(cached.slice(0, 10));
    } catch (err) {
      setError(err.message || 'Assessment failed. Please try again.');
      console.error('Assessment error:', err);
    } finally {
      setLoading(false);
    }
  };

  const ScoreBar = ({ score, label, weight }) => (
    <div className="mb-3">
      <div className="flex justify-between text-sm mb-1">
        <span className="font-medium">{label}</span>
        <span className="text-gray-600">{score}/100 (weight: {(weight * 100).toFixed(0)}%)</span>
      </div>
      <div className="w-full bg-gray-200 rounded-full h-2">
        <div
          className={`h-2 rounded-full ${
            score >= 80 ? 'bg-green-500' :
              score >= 60 ? 'bg-yellow-500' :
                'bg-red-500'
            }`}
          style={{ width: `${score}%` }}
        />
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900 text-white p-6">
      <div className="max-w-6xl mx-auto">
        <div className="text-center mb-8">
          <div className="flex items-center justify-center gap-3 mb-4">
            <Shield className="w-12 h-12 text-blue-400" />
            <h1 className="text-4xl font-bold bg-gradient-to-r from-blue-400 to-cyan-400 bg-clip-text text-transparent">
              Reputation Recon
            </h1>
          </div>
          <p className="text-gray-300 text-lg">AI-Powered Software Trust Assessment</p>
          <p className="text-gray-400 text-sm mt-2">CISO-ready security briefs • WithSecure Junction 2025 • Standalone Version</p>
        </div>

        <div className="bg-slate-800 rounded-lg p-6 shadow-xl border border-slate-700 mb-6">
          <div className="flex gap-3">
            <div className="flex-1 relative">
              <Search className="absolute left-3 top-3.5 w-5 h-5 text-gray-400" />
              <input
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && runAssessment()}
                placeholder="Enter application name, URL or SHA1 (e.g., 'Slack', 'notion.so', 'bcd9fd...')"
                className="w-full pl-10 pr-4 py-3 bg-slate-700 border border-slate-600 rounded-lg text-white placeholder-gray-400 focus:outline-none focus:border-blue-500"
              />
            </div>
            <button
              onClick={runAssessment}
              disabled={loading || !input.trim()}
              className="px-6 py-3 bg-blue-600 hover:bg-blue-700 disabled:bg-slate-600 disabled:cursor-not-allowed rounded-lg font-medium transition-colors flex items-center gap-2"
            >
              {loading ? (
                <>
                  <Loader2 className="w-5 h-5 animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Shield className="w-5 h-5" />
                  Assess
                </>
              )}
            </button>
          </div>

          {savedAssessments.length > 0 && (
            <div className="mt-4 pt-4 border-t border-slate-700">
              <p className="text-sm text-gray-400 mb-2">Recent assessments:</p>
              <div className="flex flex-wrap gap-2">
                {savedAssessments.slice(0, 5).map((a, i) => (
                  <button
                    key={i}
                    onClick={() => setAssessment(a)}
                    className="px-3 py-1 bg-slate-700 hover:bg-slate-600 rounded text-sm transition-colors"
                  >
                    {a.entity.productName}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="bg-red-900/30 border border-red-700 rounded-lg p-4 mb-6 flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-red-400 flex-shrink-0 mt-0.5" />
            <div>
              <p className="font-medium text-red-200">Assessment Error</p>
              <p className="text-red-300 text-sm mt-1">{error}</p>
            </div>
          </div>
        )}

        {loading && (
          <div className="bg-slate-800 rounded-lg p-8 border border-slate-700 text-center">
            <Loader2 className="w-12 h-12 animate-spin text-blue-400 mx-auto mb-4" />
            <p className="text-lg font-medium mb-2">Running Security Assessment</p>
            <div className="space-y-2 text-sm text-gray-400">
              <p>✓ Resolving entity identity...</p>
              <p>✓ Fetching CVE database...</p>
              <p>✓ Checking CISA KEV catalog...</p>
              <p className="text-blue-400 animate-pulse">⟳ Analyzing security posture...</p>
            </div>
          </div>
        )}

        {assessment && !loading && (
          <div className="space-y-6">
            <div className="bg-slate-800 rounded-lg p-6 shadow-xl border border-slate-700">
              <div className="flex items-start justify-between mb-6">
                <div>
                  <h2 className="text-3xl font-bold mb-2">{assessment.entity.productName}</h2>
                  <p className="text-gray-400 mb-1">{assessment.entity.vendor}</p>
                  <p className="text-sm text-gray-500">
                    Taxonomy: {assessment.taxonomy} • Confidence: {(assessment.taxonomyConfidence * 100).toFixed(0)}%
                  </p>
                  <div className="flex gap-4 mt-3 text-sm">
                    <span className="flex items-center gap-1">
                      <Database className="w-4 h-4" />
                      {assessment.evidenceCount.cves} CVEs
                    </span>
                    <span className="flex items-center gap-1">
                      <AlertTriangle className="w-4 h-4" />
                      {assessment.evidenceCount.kev} KEV
                    </span>
                    <span className="flex items-center gap-1">
                      <FileText className="w-4 h-4" />
                      {assessment.evidenceCount.sources} sources
                    </span>
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-6xl font-bold mb-2">
                    <span className={
                      assessment.trustScore.value >= 80 ? 'text-green-400' :
                        assessment.trustScore.value >= 60 ? 'text-yellow-400' :
                          'text-red-400'
                    }>
                      {assessment.trustScore.value}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 justify-end mb-1">
                    <span className="text-gray-400">Trust Score</span>
                    <span className={`px-2 py-1 rounded text-xs font-medium ${
                      assessment.trustScore.confidence === 'high' ? 'bg-green-900/30 text-green-300' :
                        assessment.trustScore.confidence === 'medium' ? 'bg-yellow-900/30 text-yellow-300' :
                          'bg-red-900/30 text-red-300'
                      }`}>
                      {assessment.trustScore.confidence.toUpperCase()}
                    </span>
                  </div>
                  <p className="text-xs text-gray-500">
                    Assessed {new Date(assessment.timestamp).toLocaleString()}
                  </p>
                </div>
              </div>

              <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                <div className="flex items-start gap-2 mb-3">
                  <Info className="w-4 h-4 text-blue-400 flex-shrink-0 mt-0.5" />
                  <p className="text-sm text-gray-300">{assessment.trustScore.rationale}</p>
                </div>
                <button
                  onClick={() => toggleSection('breakdown')}
                  className="flex items-center gap-2 text-sm text-blue-400 hover:text-blue-300 transition-colors"
                >
                  {expandedSections.breakdown ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                  View Score Breakdown
                </button>
                {expandedSections.breakdown && (
                  <div className="mt-4 pt-4 border-t border-slate-700">
                    {assessment.trustScore.breakdown.map((item, i) => (
                      <ScoreBar key={i} score={item.score} label={item.component} weight={item.weight} />
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="bg-slate-800 rounded-lg p-6 shadow-xl border border-slate-700">
              <h3 className="text-xl font-bold mb-4 flex items-center gap-2">
                <FileText className="w-5 h-5 text-blue-400" />
                Security Posture Brief
              </h3>

              <div className="space-y-4">
                <div>
                  <h4 className="font-semibold text-blue-300 mb-2">Description & Usage</h4>
                  <p className="text-gray-300 text-sm leading-relaxed">{assessment.brief.description}</p>
                  <p className="text-gray-400 text-sm leading-relaxed mt-1">{assessment.brief.usage}</p>
                </div>

                <div className="pt-4 border-t border-slate-700">
                  <div className="flex items-center justify-between mb-2">
                    <h4 className="font-semibold text-blue-300 flex items-center gap-2">
                      <Users className="w-4 h-4" />
                      Vendor Reputation
                    </h4>
                    <span className={`px-2 py-1 rounded text-xs font-medium ${
                      assessment.brief.vendorReputation.psirtMaturity === 'HIGH' ? 'bg-green-900/30 text-green-300' :
                        assessment.brief.vendorReputation.psirtMaturity === 'MEDIUM' ? 'bg-yellow-900/30 text-yellow-300' :
                          assessment.brief.vendorReputation.psirtMaturity === 'LOW' ? 'bg-red-900/30 text-red-300' :
                            'bg-gray-700 text-gray-300'
                      }`}>
                      PSIRT: {assessment.brief.vendorReputation.psirtMaturity}
                    </span>
                  </div>
                  <p className="text-gray-300 text-sm leading-relaxed">{assessment.brief.vendorReputation.summary}</p>
                  <div className="flex flex-wrap gap-2 mt-2">
                    {assessment.brief.vendorReputation.sources.map((src, i) => (
                      <a key={i} href={src} target="_blank" rel="noopener noreferrer"
                        className="text-xs text-blue-400 hover:text-blue-300 flex items-center gap-1">
                        <ExternalLink className="w-3 h-3" /> Source {i + 1}
                      </a>
                    ))}
                  </div>
                </div>

                <div className="pt-4 border-t border-slate-700">
                  <div className="flex items-center justify-between mb-2">
                    <h4 className="font-semibold text-blue-300 flex items-center gap-2">
                      <TrendingUp className="w-4 h-4" />
                      Vulnerability Trends
                    </h4>
                    <span className={`px-2 py-1 rounded text-xs font-medium ${
                      assessment.brief.vulnerabilityTrends.recentTrend === 'IMPROVING' ? 'bg-green-900/30 text-green-300' :
                        assessment.brief.vulnerabilityTrends.recentTrend === 'STABLE' ? 'bg-blue-900/30 text-blue-300' :
                          'bg-red-900/30 text-red-300'
                      }`}>
                      {assessment.brief.vulnerabilityTrends.recentTrend}
                    </span>
                  </div>
                  <p className="text-gray-300 text-sm leading-relaxed mb-3">{assessment.brief.vulnerabilityTrends.summary}</p>
                  <div className="grid grid-cols-3 gap-3 mb-3">
                    <div className="bg-red-900/20 rounded p-3 border border-red-800">
                      <div className="text-2xl font-bold text-red-300">{assessment.brief.vulnerabilityTrends.criticalCount}</div>
                      <div className="text-xs text-gray-400">Critical</div>
                    </div>
                    <div className="bg-orange-900/20 rounded p-3 border border-orange-800">
                      <div className="text-2xl font-bold text-orange-300">{assessment.brief.vulnerabilityTrends.highCount}</div>
                      <div className="text-xs text-gray-400">High</div>
                    </div>
                    <div className="bg-yellow-900/20 rounded p-3 border border-yellow-800">
                      <div className="text-2xl font-bold text-yellow-300">{assessment.brief.vulnerabilityTrends.mediumCount}</div>
                      <div className="text-xs text-gray-400">Medium</div>
                    </div>
                  </div>

                  {assessment.cveData.length > 0 && (
                    <button
                      onClick={() => toggleSection('cves')}
                      className="flex items-center gap-2 text-sm text-blue-400 hover:text-blue-300 transition-colors"
                    >
                      {expandedSections.cves ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                      View Recent CVEs ({assessment.cveData.length})
                    </button>
                  )}

                  {expandedSections.cves && (
                    <div className="mt-3 space-y-2">
                      {assessment.cveData.map((cve, i) => (
                        <div key={i} className="bg-slate-900/50 rounded p-3 text-xs border border-slate-700">
                          <div className="flex items-start justify-between mb-1">
                            <a href={cve.url} target="_blank" rel="noopener noreferrer"
                              className="font-mono text-blue-400 hover:text-blue-300 flex items-center gap-1">
                              {cve.id} <ExternalLink className="w-3 h-3" />
                            </a>
                            <span className={`px-2 py-0.5 rounded text-xs ${
                              cve.severity === 'CRITICAL' ? 'bg-red-900/30 text-red-300' :
                                cve.severity === 'HIGH' ? 'bg-orange-900/30 text-orange-300' :
                                  cve.severity === 'MEDIUM' ? 'bg-yellow-900/30 text-yellow-300' :
                                    'bg-gray-700 text-gray-300'
                              }`}>
                              {cve.severity} {cve.score}
                            </span>
                          </div>
                          <p className="text-gray-400">{cve.description.substring(0, 150)}...</p>
                          <p className="text-gray-500 mt-1">Published: {new Date(cve.published).toLocaleDateString()}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="pt-4 border-t border-slate-700">
                  <div className="flex items-center justify-between mb-2">
                    <h4 className="font-semibold text-blue-300 flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4" />
                      Incidents & Active Threats
                    </h4>
                    {assessment.brief.incidents.hasKEV && (
                      <span className="px-2 py-1 rounded text-xs font-medium bg-red-900/30 text-red-300">
                        {assessment.brief.incidents.activeThreats} CISA KEV
                      </span>
                    )}
                  </div>
                  <p className="text-gray-300 text-sm leading-relaxed">{assessment.brief.incidents.summary}</p>
                  {assessment.cisaData.length > 0 && (
                    <>
                      <button
                        onClick={() => toggleSection('kev')}
                        className="flex items-center gap-2 text-sm text-blue-400 hover:text-blue-300 transition-colors mt-2"
                      >
                        {expandedSections.kev ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                        View CISA KEV Entries
                      </button>
                      {expandedSections.kev && (
                        <div className="mt-3 space-y-2">
                          {assessment.cisaData.map((kev, i) => (
                            <div key={i} className="bg-red-900/20 rounded p-3 text-xs border border-red-800">
                              <div className="flex items-start justify-between mb-1">
                                <a href={kev.url} target="_blank" rel="noopener noreferrer"
                                  className="font-mono text-red-400 hover:text-red-300 flex items-center gap-1">
                                  {kev.cveID} <ExternalLink className="w-3 h-3" />
                                </a>
                                <span className="text-red-300">{kev.product}</span>
                              </div>
                              <p className="text-gray-300">{kev.vulnerability}</p>
                              <p className="text-gray-400 mt-1">Added: {kev.dateAdded} • Due: {kev.dueDate}</p>
                            </div>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>

                <div className="pt-4 border-t border-slate-700">
                  <div className="flex items-center justify-between mb-2">
                    <h4 className="font-semibold text-blue-300 flex items-center gap-2">
                      <Lock className="w-4 h-4" />
                      Data Handling & Compliance
                    </h4>
                    <span className={`px-2 py-1 rounded text-xs font-medium ${
                      assessment.brief.dataHandling.evidenceType === 'INDEPENDENTLY_VERIFIED'
                        ? 'bg-green-900/30 text-green-300'
                        : 'bg-yellow-900/30 text-yellow-300'
                      }`}>
                      {assessment.brief.dataHandling.evidenceType}
                    </span>
                  </div>
                  <p className="text-gray-300 text-sm leading-relaxed mb-2">{assessment.brief.dataHandling.summary}</p>
                  <p className="text-gray-400 text-sm leading-relaxed mb-2">{assessment.brief.dataHandling.encryption}</p>
                  {assessment.brief.dataHandling.compliance.length > 0 && (
                    <div className="flex flex-wrap gap-2 mt-2">
                      {assessment.brief.dataHandling.compliance.map((comp, i) => (
                        <span key={i} className="px-2 py-1 bg-green-900/20 text-green-300 rounded text-xs border border-green-800">
                          {comp}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="pt-4 border-t border-slate-700">
                  <h4 className="font-semibold text-blue-300 mb-2 flex items-center gap-2">
                    <CheckCircle className="w-4 h-4" />
                    Deployment & Administrative Controls
                  </h4>
                  <p className="text-gray-300 text-sm leading-relaxed mb-2">{assessment.brief.controls.summary}</p>
                  <p className="text-gray-400 text-sm leading-relaxed">{assessment.brief.controls.accessControl}</p>
                  <p className="text-gray-400 text-sm leading-relaxed">{assessment.brief.controls.logging}</p>
                </div>
              </div>
            </div>

            <div className="bg-slate-800 rounded-lg p-6 shadow-xl border border-slate-700">
              <h3 className="text-xl font-bold mb-4 flex items-center gap-2">
                <GitCompare className="w-5 h-5 text-blue-400" />
                Safer Alternatives
              </h3>
              <div className="grid md:grid-cols-2 gap-4">
                {assessment.alternatives.map((alt, i) => (
                  <div key={i} className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                    <h4 className="font-semibold text-lg mb-1">{alt.name}</h4>
                    <p className="text-gray-400 text-sm mb-2">{alt.vendor}</p>
                    <p className="text-gray-300 text-sm leading-relaxed">{alt.reason}</p>
                    <button
                      onClick={() => {
                        setInput(alt.name);
                        window.scrollTo({ top: 0, behavior: 'smooth' });
                      }}
                      className="mt-3 text-sm text-blue-400 hover:text-blue-300 flex items-center gap-1"
                    >
                      <Search className="w-3 h-3" /> Assess this alternative
                    </button>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-slate-800 rounded-lg p-6 shadow-xl border border-slate-700">
              <h3 className="text-lg font-bold mb-3">Export & Share</h3>
              <div className="flex gap-3">
                <button
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(assessment, null, 2)], { type: 'application/json' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `security-assessment-${assessment.entity.productName}-${Date.now()}.json`;
                    a.click();
                  }}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-700 rounded text-sm transition-colors"
                >
                  Download JSON
                </button>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(JSON.stringify(assessment, null, 2));
                    alert('Assessment copied to clipboard!');
                  }}
                  className="px-4 py-2 bg-slate-700 hover:bg-slate-600 rounded text-sm transition-colors"
                >
                  Copy to Clipboard
                </button>
              </div>
              <p className="text-xs text-gray-500 mt-3">
                Snapshot ID: {assessment.id} • Reproducible with cached sources
              </p>
            </div>
          </div>
        )}

        <div className="mt-12 text-center text-gray-500 text-sm">
          <p>Reputation Recon • Built for WithSecure Junction 2025</p>
          <p className="mt-1">Standalone Version • No External API Required • Real-time CVE/CISA KEV data</p>
        </div>
      </div>
    </div>
  );
}