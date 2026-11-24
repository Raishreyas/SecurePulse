"""Unit tests for OSV-Scanner output parser (Phase 6C)."""
import pytest

from app.schemas.finding import FindingSeverity
from app.scanners.osv_parser import (
    parse_osv_output,
    normalize_osv_severity,
    canonicalize_osv_vulnerability_id,
    parse_cvss_vector_to_score,
    OSVParserError,
)


def test_normalize_osv_severity():
    # String variants
    assert normalize_osv_severity("CRITICAL") == FindingSeverity.CRITICAL
    assert normalize_osv_severity("critical") == FindingSeverity.CRITICAL
    assert normalize_osv_severity("HIGH") == FindingSeverity.HIGH
    assert normalize_osv_severity("high") == FindingSeverity.HIGH
    assert normalize_osv_severity("MODERATE") == FindingSeverity.MEDIUM
    assert normalize_osv_severity("moderate") == FindingSeverity.MEDIUM
    assert normalize_osv_severity("MEDIUM") == FindingSeverity.MEDIUM
    assert normalize_osv_severity("LOW") == FindingSeverity.LOW
    assert normalize_osv_severity("low") == FindingSeverity.LOW
    assert normalize_osv_severity("UNKNOWN") == FindingSeverity.UNKNOWN
    assert normalize_osv_severity("") == FindingSeverity.UNKNOWN
    assert normalize_osv_severity(None) == FindingSeverity.UNKNOWN

    # CVSS numeric scores
    assert normalize_osv_severity(cvss_score=9.8) == FindingSeverity.CRITICAL
    assert normalize_osv_severity(cvss_score=8.1) == FindingSeverity.HIGH
    assert normalize_osv_severity(cvss_score=5.5) == FindingSeverity.MEDIUM
    assert normalize_osv_severity(cvss_score=3.1) == FindingSeverity.LOW
    assert normalize_osv_severity(cvss_score=0.0) == FindingSeverity.UNKNOWN


def test_parse_osv_output_valid():
    raw_payload = {
        "results": [
            {
                "source": {
                    "path": "/tmp/workspace/package-lock.json",
                    "type": "lockfile",
                },
                "packages": [
                    {
                        "package": {
                            "name": "lodash",
                            "version": "4.17.15",
                            "ecosystem": "npm",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-p6mc-m468-83gw",
                                "summary": "Prototype Pollution in lodash",
                                "details": "A prototype pollution vulnerability allows attackers to modify object prototypes.",
                                "aliases": ["CVE-2020-8203"],
                                "database_specific": {
                                    "severity": "HIGH",
                                    "cwe_ids": ["CWE-1321"],
                                },
                                "references": [
                                    {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8203"},
                                    {"type": "WEB", "url": "https://github.com/lodash/lodash/issues/4759"},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    findings = parse_osv_output(raw_payload, workspace_root="/tmp/workspace")
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner_name == "osv-scanner"
    assert f.rule_id == "CVE-2020-8203"
    assert f.file_path == "package-lock.json"
    assert f.severity == FindingSeverity.HIGH
    assert f.confidence == "high"
    assert "lodash@4.17.15" in f.code_snippet
    assert f.cwe == ["CWE-1321"]
    assert len(f.references) == 2
    assert "https://nvd.nist.gov/vuln/detail/CVE-2020-8203" in f.references
    assert f.start_line is None
    assert f.end_line is None


def test_parse_osv_output_cvss_fallback():
    raw_payload = {
        "results": [
            {
                "source": {"path": "yarn.lock"},
                "packages": [
                    {
                        "package": {"name": "axios", "version": "0.21.0"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-cph5-m8f7-6c5x",
                                "summary": "SSRF in axios",
                                "severity": [
                                    {"type": "CVSS_V3", "score": "7.5"}
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.HIGH
    assert findings[0].file_path == "yarn.lock"


def test_parse_osv_output_rejects_paths_outside_workspace():
    raw_payload = {
        "results": [
            {
                "source": {"path": "/etc/passwd"},
                "packages": [
                    {
                        "package": {"name": "foo", "version": "1.0.0"},
                        "vulnerabilities": [{"id": "CVE-2023-1111"}],
                    }
                ],
            }
        ]
    }

    findings = parse_osv_output(raw_payload, workspace_root="/tmp/workspace")
    assert len(findings) == 0


def test_parse_osv_output_malformed_top_level():
    with pytest.raises(OSVParserError, match="must be a JSON dictionary"):
        parse_osv_output(["not", "a", "dict"])

    with pytest.raises(OSVParserError, match="missing required 'results'"):
        parse_osv_output({"no_results": []})

    with pytest.raises(OSVParserError, match="'results' must be a list"):
        parse_osv_output({"results": "invalid_string"})


def test_parse_osv_output_results_null_is_clean():
    """Valid OSV payload with results: null parses safely to an empty list of findings."""
    assert parse_osv_output({"results": None}) == []


def test_parse_osv_output_skips_invalid_entries_safely():
    raw_payload = {
        "results": [
            "invalid_item_not_dict",
            {
                "source": {"path": "package-lock.json"},
                "packages": [
                    "invalid_package_entry",
                    {
                        "package": {"name": "bar"},
                        "vulnerabilities": [
                            {"id": ""},  # empty id skipped
                            "invalid_vuln_entry",
                            {"id": "VALID-ID-123"},
                        ],
                    },
                ],
            },
        ]
    }

    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].rule_id == "VALID-ID-123"


# ==============================================================================
# Vulnerability ID Canonicalization & Alias Tests
# ==============================================================================

def test_canonicalize_osv_vulnerability_id():
    """Verify deterministic canonical vulnerability ID selection across aliases."""
    # 1. PYSEC with GHSA alias and GHSA with PYSEC alias produce identical canonical ID
    pysec_id = "PYSEC-2026-1872"
    ghsa_id = "GHSA-9hjg-9r4m-mvj7"
    assert canonicalize_osv_vulnerability_id(pysec_id, [ghsa_id]) == "GHSA-9HJG-9R4M-MVJ7"
    assert canonicalize_osv_vulnerability_id(ghsa_id, [pysec_id]) == "GHSA-9HJG-9R4M-MVJ7"

    # 2. CVE alias takes priority over GHSA and primary ID
    cve_id = "cve-2023-12345"
    assert canonicalize_osv_vulnerability_id(pysec_id, [ghsa_id, cve_id]) == "CVE-2023-12345"
    assert canonicalize_osv_vulnerability_id(ghsa_id, [cve_id]) == "CVE-2023-12345"
    assert canonicalize_osv_vulnerability_id("CVE-2023-12345", [ghsa_id]) == "CVE-2023-12345"

    # 3. Alias list ordering does not change the canonical ID
    assert canonicalize_osv_vulnerability_id(
        "CUSTOM-1", ["CVE-2023-0002", "CVE-2023-0001"]
    ) == "CVE-2023-0001"
    assert canonicalize_osv_vulnerability_id(
        "CUSTOM-1", ["CVE-2023-0001", "CVE-2023-0002"]
    ) == "CVE-2023-0001"

    # 4. Missing or malformed aliases safely fall back to the primary ID
    assert canonicalize_osv_vulnerability_id("RUSTSEC-2021-0001", None) == "RUSTSEC-2021-0001"
    assert canonicalize_osv_vulnerability_id("RUSTSEC-2021-0001", []) == "RUSTSEC-2021-0001"
    assert canonicalize_osv_vulnerability_id("RUSTSEC-2021-0001", [None, "", 123]) == "RUSTSEC-2021-0001"
    assert canonicalize_osv_vulnerability_id("RUSTSEC-2021-0001", "not-a-list") == "RUSTSEC-2021-0001"

    # 5. Unrelated vulnerabilities remain distinct
    assert canonicalize_osv_vulnerability_id("GHSA-1111-1111-1111", None) != canonicalize_osv_vulnerability_id(
        "GHSA-2222-2222-2222", None
    )


def test_canonicalize_osv_vulnerability_id_ecosystem_casing():
    """Verify that lowercase ecosystem identifiers (PYSEC, RUSTSEC, GO) are canonicalized to uppercase."""
    assert canonicalize_osv_vulnerability_id("pysec-2021-123") == "PYSEC-2021-123"
    assert canonicalize_osv_vulnerability_id("rustsec-2020-0001") == "RUSTSEC-2020-0001"
    assert canonicalize_osv_vulnerability_id("go-2022-0456") == "GO-2022-0456"



def test_parse_osv_output_preserves_records_with_shared_canonical_rule_id():
    """
    Verify mutual alias records for the same package produce separate FindingCreate
    records with the identical canonical rule_id, ready for downstream deduplication.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {
                            "name": "urllib3",
                            "version": "1.26.4",
                            "ecosystem": "PyPI",
                        },
                        "vulnerabilities": [
                            {
                                "id": "PYSEC-2026-1872",
                                "summary": "Urllib3 vulnerability",
                                "aliases": ["GHSA-9hjg-9r4m-mvj7", "CVE-2021-33503"],
                                "database_specific": {"severity": "HIGH"},
                            },
                            {
                                "id": "GHSA-9hjg-9r4m-mvj7",
                                "summary": "Urllib3 vulnerability (GHSA)",
                                "aliases": ["CVE-2021-33503", "PYSEC-2026-1872"],
                                "database_specific": {"severity": "HIGH"},
                            },
                        ],
                    }
                ],
            }
        ]
    }

    findings = parse_osv_output(raw_payload)
    # Both raw records are preserved
    assert len(findings) == 2
    # Both receive the same canonical CVE rule_id
    assert findings[0].rule_id == "CVE-2021-33503"
    assert findings[1].rule_id == "CVE-2021-33503"
    assert findings[0].file_path == findings[1].file_path == "requirements.txt"
    assert findings[0].code_snippet == findings[1].code_snippet == "Dependency: urllib3@1.26.4 (PyPI)"


# ==============================================================================
# CVSS Vector Severity Parsing & Validation Tests (Phase 9)
# ==============================================================================

def test_parse_cvss_vector_to_score_standards():
    """Verify CVSS vector base score calculation against independently verified FIRST.org/NVD scores."""
    # 1. Known CVSS v3.1 Critical vector (e.g. CVE-2021-44228 Log4Shell base metrics)
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8

    # 2. Known CVSS v3.1 High vector
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5

    # 3. Known CVSS v3.0 Medium vector (requests CVE-2018-18074)
    assert parse_cvss_vector_to_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N") == 6.5

    # 4. Known CVSS v3.1 Scope Changed Medium vector (requests CVE-2023-32681)
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N") == 6.1

    # 5. Known CVSS v3.1 Low vector
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == 1.8

    # 6. CVSS v3.1 Zero Impact (None)
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_parse_cvss_vector_to_score_edge_cases():
    """Verify malformed, incomplete, and unsupported vectors safely return None."""
    # Unsupported CVSS v4.0
    assert parse_cvss_vector_to_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None

    # Unsupported CVSS v2.0
    assert parse_cvss_vector_to_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:N/A:N") is None

    # Missing required base metrics (incomplete)
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:N/AC:L/PR:N") is None

    # Malformed metric value
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:INVALID/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is None

    # Malformed part missing colon
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:N/NOT_VALID/PR:N/UI:N/S:U/C:H/I:H/A:H") is None

    # Duplicate metric key
    assert parse_cvss_vector_to_score("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is None

    # Empty, None, non-string
    assert parse_cvss_vector_to_score("") is None
    assert parse_cvss_vector_to_score("   ") is None
    assert parse_cvss_vector_to_score(None) is None
    assert parse_cvss_vector_to_score(12345) is None


def test_normalize_osv_severity_cvss_vectors():
    """Verify normalize_osv_severity directly handles CVSS vector strings."""
    assert normalize_osv_severity(cvss_score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == FindingSeverity.CRITICAL
    assert normalize_osv_severity(cvss_score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == FindingSeverity.HIGH
    assert normalize_osv_severity(cvss_score="CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N") == FindingSeverity.MEDIUM
    assert normalize_osv_severity(cvss_score="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == FindingSeverity.LOW
    assert normalize_osv_severity(cvss_score="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == FindingSeverity.UNKNOWN
    assert normalize_osv_severity(cvss_score="malformed-vector-string") == FindingSeverity.UNKNOWN


def test_parse_osv_output_cvss_v31_critical():
    """Verify parse_osv_output extracts CRITICAL severity from a CVSS v3.1 vector string."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "log4j", "version": "2.14.1", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2021-44228",
                                "summary": "RCE in log4j",
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.CRITICAL
    assert findings[0].rule_id == "CVE-2021-44228"


def test_parse_osv_output_cvss_v31_high():
    """Verify parse_osv_output extracts HIGH severity from a CVSS v3.1 vector string."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "django", "version": "3.2.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2021-33203",
                                "summary": "Potential DoS in Django",
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.HIGH


def test_parse_osv_output_cvss_v30_medium():
    """Verify parse_osv_output extracts MEDIUM severity from a CVSS v3.0 vector string (CVE-2018-18074)."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2018-18074",
                                "summary": "Credentials exposed in HTTP redirect",
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.MEDIUM


def test_parse_osv_output_numeric_score_compatibility():
    """Verify numeric float and string scores continue to parse properly."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "package-lock.json"},
                "packages": [
                    {
                        "package": {"name": "express", "version": "4.17.1"},
                        "vulnerabilities": [
                            {
                                "id": "VULN-FLOAT-1",
                                "severity": [{"type": "CVSS_V3", "score": 8.8}],
                            },
                            {
                                "id": "VULN-STR-2",
                                "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 2
    assert findings[0].severity == FindingSeverity.HIGH
    assert findings[1].severity == FindingSeverity.HIGH


def test_parse_osv_output_database_specific_precedence():
    """Verify database_specific.severity takes precedence over CVSS vector score."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "urllib3", "version": "1.24.1"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-PRE-1",
                                "database_specific": {"severity": "LOW"},
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    # Even though CVSS vector is 9.8 (Critical), database_specific says LOW
    assert findings[0].severity == FindingSeverity.LOW


def test_parse_osv_output_unsupported_cvss_v4_returns_unknown():
    """Verify unsupported CVSS v4.0 vectors safely resolve to UNKNOWN."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "future-pkg", "version": "1.0.0"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-V4-1",
                                "severity": [
                                    {
                                        "type": "CVSS_V4",
                                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.UNKNOWN


def test_parse_osv_output_malformed_vector_returns_unknown():
    """Verify malformed vector string safely resolves to UNKNOWN."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "test-pkg", "version": "1.0.0"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-MALFORMED-1",
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.1/AV:INVALID/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.UNKNOWN


def test_parse_osv_output_missing_or_incomplete_vector_returns_unknown():
    """Verify incomplete vector missing base metrics safely resolves to UNKNOWN."""
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "test-pkg", "version": "1.0.0"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-INCOMPLETE-1",
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.1/AV:N/AC:L/PR:N",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.UNKNOWN


# ==============================================================================
# Sibling Advisory Severity Propagation Tests (Phase 9.4)
# ==============================================================================

def test_sibling_severity_propagation_ghsa_critical_pysec_unknown():
    """
    1. GHSA CRITICAL + PYSEC CVSS v4 UNKNOWN with same canonical ID and package:
       Both findings must become CRITICAL.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "certifi", "version": "2024.07.04", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-6q48-6c7w-9gw2",
                                "summary": "Certifi root CA revocation (GHSA)",
                                "database_specific": {"severity": "CRITICAL"},
                            },
                            {
                                "id": "PYSEC-2024-9999",
                                "summary": "Certifi root CA revocation (PYSEC)",
                                "aliases": ["GHSA-6q48-6c7w-9gw2"],
                                "severity": [
                                    {
                                        "type": "CVSS_V4",
                                        "score": "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                                    }
                                ],
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 2
    assert findings[0].rule_id == "GHSA-6Q48-6C7W-9GW2"
    assert findings[1].rule_id == "GHSA-6Q48-6C7W-9GW2"
    assert findings[0].severity == FindingSeverity.CRITICAL
    assert findings[1].severity == FindingSeverity.CRITICAL


def test_sibling_severity_propagation_ghsa_high_pysec_unknown():
    """
    2. GHSA HIGH + PYSEC UNKNOWN:
       Both findings must become HIGH.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "urllib3", "version": "1.24.1", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-39hf-2752-rcu8",
                                "aliases": ["CVE-2021-33503"],
                                "database_specific": {"severity": "HIGH"},
                            },
                            {
                                "id": "PYSEC-2021-99",
                                "aliases": ["CVE-2021-33503"],
                                "severity": [
                                    {
                                        "type": "CVSS_V4",
                                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                                    }
                                ],
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 2
    assert findings[0].rule_id == "CVE-2021-33503"
    assert findings[1].rule_id == "CVE-2021-33503"
    assert findings[0].severity == FindingSeverity.HIGH
    assert findings[1].severity == FindingSeverity.HIGH


def test_sibling_severity_propagation_highest_severity_applied():
    """
    3. Multiple sibling records with different known severities:
       UNKNOWN sibling must inherit the highest known severity (CRITICAL).
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "package-lock.json"},
                "packages": [
                    {
                        "package": {"name": "complex-lib", "version": "1.0.0", "ecosystem": "npm"},
                        "vulnerabilities": [
                            {
                                "id": "ADV-1",
                                "aliases": ["CVE-2024-5000"],
                                "database_specific": {"severity": "MEDIUM"},
                            },
                            {
                                "id": "ADV-2",
                                "aliases": ["CVE-2024-5000"],
                                "database_specific": {"severity": "CRITICAL"},
                            },
                            {
                                "id": "ADV-3",
                                "aliases": ["CVE-2024-5000"],
                                "severity": [
                                    {
                                        "type": "CVSS_V4",
                                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                    }
                                ],
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 3
    # ADV-1 retains its MEDIUM severity
    assert findings[0].severity == FindingSeverity.MEDIUM
    # ADV-2 has CRITICAL severity
    assert findings[1].severity == FindingSeverity.CRITICAL
    # ADV-3 (was UNKNOWN) inherits the highest known sibling severity: CRITICAL
    assert findings[2].severity == FindingSeverity.CRITICAL


def test_sibling_severity_does_not_propagate_across_package_boundaries():
    """
    4. Same canonical vulnerability ID in different package entries:
       Severity must NOT propagate across package boundaries.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "package-alpha", "version": "1.0.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2024-7777",
                                "database_specific": {"severity": "CRITICAL"},
                            }
                        ],
                    },
                    {
                        "package": {"name": "package-beta", "version": "2.0.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2024-7777",
                                "severity": [
                                    {
                                        "type": "CVSS_V4",
                                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                    }
                                ],
                            }
                        ],
                    },
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 2
    # Package alpha finding is CRITICAL
    assert findings[0].file_path == "requirements.txt"
    assert "package-alpha@1.0.0" in findings[0].code_snippet
    assert findings[0].severity == FindingSeverity.CRITICAL
    # Package beta finding MUST NOT inherit from package alpha; must remain UNKNOWN
    assert "package-beta@2.0.0" in findings[1].code_snippet
    assert findings[1].severity == FindingSeverity.UNKNOWN


def test_sibling_severity_does_not_propagate_between_unrelated_vulnerabilities():
    """
    5. Different canonical vulnerability IDs in the same package:
       Severity must NOT propagate between unrelated vulnerabilities.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "multi-vuln-pkg", "version": "1.0.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2024-0001",
                                "database_specific": {"severity": "HIGH"},
                            },
                            {
                                "id": "CVE-2024-0002",
                                "severity": [
                                    {
                                        "type": "CVSS_V4",
                                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                    }
                                ],
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 2
    # CVE-2024-0001 has HIGH severity
    assert findings[0].rule_id == "CVE-2024-0001"
    assert findings[0].severity == FindingSeverity.HIGH
    # CVE-2024-0002 must remain UNKNOWN
    assert findings[1].rule_id == "CVE-2024-0002"
    assert findings[1].severity == FindingSeverity.UNKNOWN


def test_sibling_severity_all_unknown_remain_unknown():
    """
    6. All sibling records UNKNOWN:
       All must remain UNKNOWN.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "no-sev-pkg", "version": "1.0.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2024-9001",
                                "severity": [
                                    {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"}
                                ],
                            },
                            {
                                "id": "PYSEC-2024-9001",
                                "aliases": ["CVE-2024-9001"],
                                "severity": [
                                    {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"}
                                ],
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 2
    assert findings[0].severity == FindingSeverity.UNKNOWN
    assert findings[1].severity == FindingSeverity.UNKNOWN


def test_sibling_severity_existing_cvss3_and_database_specific_unchanged():
    """
    7. Existing CVSS v3 parsing and database-specific severity precedence must remain unchanged.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2018-18074",
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
                                    }
                                ],
                            },
                            {
                                "id": "GHSA-34jh-p97f-mpxf",
                                "aliases": ["CVE-2018-18074"],
                                "database_specific": {"severity": "MODERATE"},
                            },
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload)
    assert len(findings) == 2
    # Both resolve to MEDIUM (CVSS 3.0 vector calculates to 6.5 -> MEDIUM, and MODERATE maps to MEDIUM)
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[1].severity == FindingSeverity.MEDIUM


def test_sibling_severity_path_normalization_and_fields_preserved():
    """
    8. Existing path normalization, finding persistence fields, and parser behavior remain unchanged.
    """
    raw_payload = {
        "results": [
            {
                "source": {"path": "C:\\repo\\subfolder\\requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "demo-pkg", "version": "1.0.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-demo-1234",
                                "aliases": ["CVE-2024-1234"],
                                "summary": "A demo vulnerability",
                                "details": "Extended details about the demo issue",
                                "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]},
                                "references": [{"type": "WEB", "url": "https://example.com/advisory"}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_osv_output(raw_payload, workspace_root="C:\\repo")
    assert len(findings) == 1
    f = findings[0]
    assert f.file_path == "subfolder/requirements.txt"
    assert f.rule_id == "CVE-2024-1234"
    assert f.severity == FindingSeverity.HIGH
    assert f.cwe == ["CWE-79"]
    assert f.references == ["https://example.com/advisory"]
    assert f.code_snippet == "Dependency: demo-pkg@1.0.0 (PyPI)"
    assert f.message == "A demo vulnerability"
    assert f.description == "Extended details about the demo issue"


def test_parse_osv_output_pnpm_lockfile():
    """Verify parser extracts vulnerabilities from pnpm-lock.yaml and normalizes relative paths."""
    raw_payload = {
        "results": [
            {
                "source": {
                    "path": "/workspace/pnpm-lock.yaml",
                    "type": "lockfile",
                },
                "packages": [
                    {
                        "package": {
                            "name": "qs",
                            "version": "6.7.0",
                            "ecosystem": "npm",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-hrpp-h998-j3pp",
                                "summary": "qs vulnerable to Prototype Pollution",
                                "details": "qs before 6.7.3 does not restrict object keys.",
                                "aliases": ["CVE-2022-24999"],
                                "database_specific": {
                                    "severity": "HIGH",
                                    "cwe_ids": ["CWE-1321"],
                                },
                                "references": [
                                    {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2022-24999"},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    findings = parse_osv_output(raw_payload, workspace_root="/workspace")
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner_name == "osv-scanner"
    assert f.file_path == "pnpm-lock.yaml"
    assert f.rule_id == "CVE-2022-24999"
    assert f.code_snippet == "Dependency: qs@6.7.0 (npm)"
    assert f.severity == FindingSeverity.HIGH
    assert f.cwe == ["CWE-1321"]
    assert f.message == "qs vulnerable to Prototype Pollution"
    assert f.description == "qs before 6.7.3 does not restrict object keys."
    assert f.references == ["https://nvd.nist.gov/vuln/detail/CVE-2022-24999"]


def test_parse_osv_output_multi_manifest_monorepo():
    """Verify parsing multiple dependency manifests across ecosystems in a monorepo structure."""
    from app.services.fingerprint_service import generate_finding_fingerprint
    from app.services.deduplication_service import deduplicate_findings

    raw_payload = {
        "results": [
            {
                "source": {
                    "path": "/project/root/backend/requirements.txt",
                    "type": "lockfile",
                },
                "packages": [
                    {
                        "package": {
                            "name": "requests",
                            "version": "2.19.1",
                            "ecosystem": "PyPI",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-c3p9-hx64-v7vv",
                                "summary": "Requests Session object does not strip Authorization header on redirect",
                                "details": "Vulnerability details for CVE-2018-18074 in requests.",
                                "aliases": ["CVE-2018-18074"],
                                "database_specific": {
                                    "severity": "MEDIUM",
                                    "cwe_ids": ["CWE-200"],
                                },
                                "references": [
                                    {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074"}
                                ],
                            }
                        ],
                    }
                ],
            },
            {
                "source": {
                    "path": "/project/root/frontend/package-lock.json",
                    "type": "lockfile",
                },
                "packages": [
                    {
                        "package": {
                            "name": "lodash",
                            "version": "4.17.15",
                            "ecosystem": "npm",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-p6mc-m468-83gw",
                                "summary": "Prototype Pollution in lodash",
                                "details": "Vulnerability details for CVE-2020-8203 in lodash.",
                                "aliases": ["CVE-2020-8203"],
                                "database_specific": {
                                    "severity": "HIGH",
                                    "cwe_ids": ["CWE-1321"],
                                },
                                "references": [
                                    {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8203"}
                                ],
                            }
                        ],
                    }
                ],
            },
        ]
    }

    findings = parse_osv_output(raw_payload, workspace_root="/project/root")
    assert len(findings) == 2

    py_finding = next(f for f in findings if f.file_path == "backend/requirements.txt")
    js_finding = next(f for f in findings if f.file_path == "frontend/package-lock.json")

    # Verify backend Python finding
    assert py_finding.rule_id == "CVE-2018-18074"
    assert py_finding.code_snippet == "Dependency: requests@2.19.1 (PyPI)"
    assert py_finding.severity == FindingSeverity.MEDIUM
    assert py_finding.cwe == ["CWE-200"]

    # Verify frontend JavaScript finding
    assert js_finding.rule_id == "CVE-2020-8203"
    assert js_finding.code_snippet == "Dependency: lodash@4.17.15 (npm)"
    assert js_finding.severity == FindingSeverity.HIGH
    assert js_finding.cwe == ["CWE-1321"]

    # Verify fingerprinting produces distinct hashes and does not merge unrelated packages
    fp_py = generate_finding_fingerprint(
        file_path=py_finding.file_path,
        rule_id=py_finding.rule_id,
        code_snippet=py_finding.code_snippet,
    )
    fp_js = generate_finding_fingerprint(
        file_path=js_finding.file_path,
        rule_id=js_finding.rule_id,
        code_snippet=js_finding.code_snippet,
    )
    assert fp_py is not None
    assert fp_js is not None
    assert fp_py != fp_js

    # Verify deduplication service treats both findings as distinct unique groups
    dedup = deduplicate_findings([py_finding, js_finding])
    assert dedup.raw_count == 2
    assert dedup.unique_count == 2
    assert dedup.deduplication_ratio == 1.0


def test_parse_osv_output_yarn_lockfile():
    """Verify parsing OSV-Scanner output from a yarn.lock manifest."""
    raw_payload = {
        "results": [
            {
                "source": {
                    "path": "/workspace/yarn.lock",
                    "type": "lockfile",
                },
                "packages": [
                    {
                        "package": {
                            "name": "minimist",
                            "version": "1.2.0",
                            "ecosystem": "npm",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-xvch-5ox4-984h",
                                "summary": "Prototype Pollution in minimist",
                                "details": "minimist before 1.2.6 is vulnerable to Prototype Pollution.",
                                "aliases": ["CVE-2021-44906"],
                                "database_specific": {
                                    "severity": "HIGH",
                                    "cwe_ids": ["CWE-1321"],
                                },
                                "references": [
                                    {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44906"}
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    findings = parse_osv_output(raw_payload, workspace_root="/workspace")
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner_name == "osv-scanner"
    assert f.file_path == "yarn.lock"
    assert f.rule_id == "CVE-2021-44906"
    assert f.code_snippet == "Dependency: minimist@1.2.0 (npm)"
    assert f.severity == FindingSeverity.HIGH
    assert f.cwe == ["CWE-1321"]
    assert f.message == "Prototype Pollution in minimist"
    assert f.description == "minimist before 1.2.6 is vulnerable to Prototype Pollution."
    assert f.references == ["https://nvd.nist.gov/vuln/detail/CVE-2021-44906"]



