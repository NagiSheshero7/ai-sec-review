"""Tool schemas for structured LLM output — security review + threat modeling."""

SECURITY_REVIEW_TOOL = {
    "name": "report_findings",
    "description": "Report all security vulnerabilities found during code review. Call this ONCE with ALL findings.",
    "input_schema": {
        "type": "object",
        "properties": {
            "summary": {
                "type": "object",
                "description": "Overall review summary",
                "properties": {
                    "total_findings": {"type": "integer"},
                    "critical": {"type": "integer"},
                    "high": {"type": "integer"},
                    "medium": {"type": "integer"},
                    "low": {"type": "integer"},
                    "info": {"type": "integer"},
                    "risk_assessment": {
                        "type": "string",
                        "description": "One-paragraph overall risk assessment of the codebase reviewed"
                    }
                },
                "required": ["total_findings", "critical", "high", "medium", "low", "risk_assessment"]
            },
            "findings": {
                "type": "array",
                "description": "List of all security findings. Empty array if no issues found.",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {
                            "type": "string",
                            "description": "Short, descriptive title (max 80 chars)"
                        },
                        "severity": {
                            "type": "string",
                            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                            "description": "CVSS-aligned severity rating"
                        },
                        "cwe_id": {
                            "type": "string",
                            "description": "CWE ID if applicable, e.g. CWE-89 for SQL injection"
                        },
                        "vuln_class": {
                            "type": "string",
                            "description": "Vulnerability class: SQLi, XSS, IDOR, SSRF, Auth_Bypass, etc."
                        },
                        "location": {
                            "type": "string",
                            "description": "File path, line number, or function name where the issue exists"
                        },
                        "description": {
                            "type": "string",
                            "description": "Technical description of the vulnerability (2-4 sentences)"
                        },
                        "impact": {
                            "type": "string",
                            "description": "What an attacker could achieve by exploiting this"
                        },
                        "remediation": {
                            "type": "string",
                            "description": "Specific, actionable fix with code example if helpful"
                        },
                        "code_snippet": {
                            "type": "string",
                            "description": "The vulnerable code snippet (max 10 lines)"
                        }
                    },
                    "required": ["title", "severity", "description", "remediation"]
                }
            }
        },
        "required": ["summary", "findings"]
    }
}


THREAT_MODEL_TOOL = {
    "name": "report_threat_model",
    "description": "Report the STRIDE threat model for the described system. Call ONCE with all threats.",
    "input_schema": {
        "type": "object",
        "properties": {
            "data_flow_summary": {
                "type": "string",
                "description": "Text description of the system's data flow diagram and architecture"
            },
            "trust_boundaries": {
                "type": "array",
                "description": "Trust boundaries identified in the system",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "between": {"type": "string", "description": "What components/trust levels does this boundary separate?"},
                        "risk_level": {"type": "string", "enum": ["HIGH", "MEDIUM", "LOW"]}
                    },
                    "required": ["name", "between"]
                }
            },
            "threats": {
                "type": "array",
                "description": "All identified threats",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "T-001, T-002, etc."},
                        "stride_category": {
                            "type": "string",
                            "enum": ["SPOOFING", "TAMPERING", "REPUDIATION",
                                     "INFORMATION_DISCLOSURE", "DENIAL_OF_SERVICE",
                                     "ELEVATION_OF_PRIVILEGE"]
                        },
                        "threat": {"type": "string", "description": "Short threat name"},
                        "description": {
                            "type": "string",
                            "description": "Attacker does X via Y to achieve Z format"
                        },
                        "likelihood": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH"]},
                        "impact": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH"]},
                        "mitigation": {
                            "type": "string",
                            "description": "Concrete mitigation recommendation"
                        }
                    },
                    "required": ["id", "stride_category", "threat", "description", "mitigation"]
                }
            },
            "overall_risk": {
                "type": "string",
                "description": "Overall risk rating and summary for the system"
            }
        },
        "required": ["data_flow_summary", "trust_boundaries", "threats", "overall_risk"]
    }
}
