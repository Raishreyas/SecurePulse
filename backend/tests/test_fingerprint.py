"""Unit tests for finding fingerprinting service (Phase 7A & Hardening)."""
import pytest
from app.services.fingerprint_service import (
    generate_finding_fingerprint,
    extract_dependency_coordinates,
)


def test_fingerprint_same_code_issue_deterministic():
    """Identical code issues generate identical fingerprints."""
    fp1 = generate_finding_fingerprint(
        file_path="src/auth.py",
        rule_id="python.lang.security.deserialization",
        start_line=10,
        end_line=12,
    )
    fp2 = generate_finding_fingerprint(
        file_path="src/auth.py",
        rule_id="python.lang.security.deserialization",
        start_line=10,
        end_line=12,
    )
    assert fp1 == fp2
    assert fp1 is not None
    assert len(fp1) == 64


def test_fingerprint_diff_location_different_hash():
    """Different locations produce different fingerprints."""
    fp1 = generate_finding_fingerprint(
        file_path="src/auth.py",
        rule_id="python.lang.security.deserialization",
        start_line=10,
        end_line=12,
    )
    fp2 = generate_finding_fingerprint(
        file_path="src/auth.py",
        rule_id="python.lang.security.deserialization",
        start_line=20,
        end_line=22,
    )
    assert fp1 != fp2


def test_fingerprint_path_normalization_stability():
    """Windows backslashes and relative path prefixes resolve to same fingerprint."""
    fp_posix = generate_finding_fingerprint(
        file_path="src/sub/app.py",
        rule_id="rule-1",
        start_line=5,
    )
    fp_win = generate_finding_fingerprint(
        file_path="src\\sub\\app.py",
        rule_id="rule-1",
        start_line=5,
    )
    fp_dot_slash = generate_finding_fingerprint(
        file_path="./src/sub/app.py",
        rule_id="rule-1",
        start_line=5,
    )
    assert fp_posix == fp_win
    assert fp_posix == fp_dot_slash


def test_fingerprint_dependency_vulnerability_stability():
    """Dependency vulnerability snippet produces stable coordinate-based fingerprint."""
    snippet1 = "Dependency: requests@2.25.0 (PyPI)"
    snippet2 = "Dependency: requests@2.25.0 (pypi)"
    fp1 = generate_finding_fingerprint(
        file_path="requirements.txt",
        rule_id="GHSA-w5p7-h5w8-2hfq",
        code_snippet=snippet1,
    )
    fp2 = generate_finding_fingerprint(
        file_path="requirements.txt",
        rule_id="ghsa-w5p7-h5w8-2hfq",
        code_snippet=snippet2,
    )
    assert fp1 == fp2


def test_fingerprint_dependency_different_versions_differ():
    """Different package versions produce different fingerprints."""
    fp1 = generate_finding_fingerprint(
        file_path="package-lock.json",
        rule_id="CVE-2023-1234",
        code_snippet="Dependency: lodash@4.17.20 (npm)",
    )
    fp2 = generate_finding_fingerprint(
        file_path="package-lock.json",
        rule_id="CVE-2023-1234",
        code_snippet="Dependency: lodash@4.17.21 (npm)",
    )
    assert fp1 != fp2


def test_fingerprint_missing_identity_returns_none():
    """Findings with missing or unusable identity attributes return None (not a fallback hash)."""
    # Completely empty attributes
    assert generate_finding_fingerprint(
        file_path=None,
        rule_id=None,
        start_line=None,
        end_line=None,
        code_snippet=None,
    ) is None

    # Missing file_path for code finding
    assert generate_finding_fingerprint(
        file_path=None,
        rule_id="some-rule",
        start_line=10,
        end_line=10,
    ) is None

    # Empty rule_id for code finding
    assert generate_finding_fingerprint(
        file_path="src/main.py",
        rule_id="",
        start_line=10,
        end_line=10,
    ) is None

    # Whitespace-only rule_id
    assert generate_finding_fingerprint(
        file_path="src/main.py",
        rule_id="   ",
        start_line=10,
        end_line=10,
    ) is None

    # Dependency snippet without rule_id
    assert generate_finding_fingerprint(
        file_path="package-lock.json",
        rule_id="",
        code_snippet="Dependency: lodash@4.17.21 (npm)",
    ) is None


def test_extract_dependency_coordinates_all_formats():
    """Verify coordinate extraction helper parses varied snippet formats including scoped packages."""
    # 1. Dependency: requests@2.31.0 (PyPI)
    res1 = extract_dependency_coordinates("Dependency: requests@2.31.0 (PyPI)")
    assert res1 == {"package": "requests", "version": "2.31.0", "ecosystem": "pypi"}

    # 2. Dependency: lodash@4.17.21 (npm)
    res2 = extract_dependency_coordinates("Dependency: lodash@4.17.21 (npm)")
    assert res2 == {"package": "lodash", "version": "4.17.21", "ecosystem": "npm"}

    # 3. Dependency: @scope/package@1.2.0 (npm)
    res3 = extract_dependency_coordinates("Dependency: @scope/package@1.2.0 (npm)")
    assert res3 == {"package": "@scope/package", "version": "1.2.0", "ecosystem": "npm"}

    # 4. Dependency: @scope/package (npm)
    res4 = extract_dependency_coordinates("Dependency: @scope/package (npm)")
    assert res4 == {"package": "@scope/package", "version": "", "ecosystem": "npm"}

    # 5. Dependency: requests
    res5 = extract_dependency_coordinates("Dependency: requests")
    assert res5 == {"package": "requests", "version": "", "ecosystem": ""}

    # 6. Malformed dependency snippets
    assert extract_dependency_coordinates(None) is None
    assert extract_dependency_coordinates("def insecure_func():") is None
    assert extract_dependency_coordinates("Dependency: ") is None
    assert extract_dependency_coordinates("Not a dependency line") is None


def test_scoped_package_fingerprint_stability():
    """Scoped packages receive stable fingerprints and differ across scopes/versions."""
    fp1 = generate_finding_fingerprint(
        file_path="package-lock.json",
        rule_id="CVE-2024-0001",
        code_snippet="Dependency: @angular/core@16.0.0 (npm)",
    )
    fp2 = generate_finding_fingerprint(
        file_path="package-lock.json",
        rule_id="cve-2024-0001",
        code_snippet="Dependency: @angular/core@16.0.0 (NPM)",
    )
    fp_diff_scope = generate_finding_fingerprint(
        file_path="package-lock.json",
        rule_id="CVE-2024-0001",
        code_snippet="Dependency: @other/core@16.0.0 (npm)",
    )
    assert fp1 is not None
    assert fp1 == fp2
    assert fp1 != fp_diff_scope


def test_extract_dependency_coordinates_maven_colon():
    """Verify Maven package coordinates containing a colon are extracted and generate dependency fingerprints."""
    snippet = "Dependency: org.apache.logging.log4j:log4j-core@2.14.1 (Maven)"
    coords = extract_dependency_coordinates(snippet)
    assert coords == {
        "package": "org.apache.logging.log4j:log4j-core",
        "version": "2.14.1",
        "ecosystem": "maven",
    }

    # Verify resulting fingerprint uses dependency identity rather than code identity:
    # A dependency fingerprint is independent of file_path and line numbers
    fp_pom = generate_finding_fingerprint(
        file_path="pom.xml",
        rule_id="CVE-2021-44228",
        start_line=15,
        end_line=20,
        code_snippet=snippet,
    )
    fp_gradle = generate_finding_fingerprint(
        file_path="submodule/build.gradle",
        rule_id="CVE-2021-44228",
        start_line=55,
        end_line=60,
        code_snippet=snippet,
    )
    assert fp_pom is not None
    assert fp_gradle is not None
    # For a dependency finding, identical package/version/ecosystem/rule_id produces the same fingerprint
    # regardless of which manifest file or line number it was declared on
    assert fp_pom == fp_gradle

    # Also verify that differing versions produce distinct fingerprints
    fp_diff_version = generate_finding_fingerprint(
        file_path="pom.xml",
        rule_id="CVE-2021-44228",
        code_snippet="Dependency: org.apache.logging.log4j:log4j-core@2.15.0 (Maven)",
    )
    assert fp_diff_version is not None
    assert fp_diff_version != fp_pom


def test_fingerprint_dependency_ecosystem_advisory_casing_stability():
    """Verify non-CVE/GHSA advisory prefixes (PYSEC, RUSTSEC, GO, OSV) produce stable fingerprints across casing."""
    cases = [
        ("PYSEC-2021-123", "pysec-2021-123", "Dependency: requests@2.25.0 (PyPI)"),
        ("RUSTSEC-2020-0001", "rustsec-2020-0001", "Dependency: smallvec@0.6.13 (crates.io)"),
        ("GO-2022-0456", "go-2022-0456", "Dependency: golang.org/x/crypto@0.0.1 (Go)"),
        ("OSV-2021-999", "osv-2021-999", "Dependency: lodash@4.17.21 (npm)"),
    ]
    fps = []
    for id_upper, id_lower, snippet in cases:
        fp_upper = generate_finding_fingerprint("manifest.lock", id_upper, code_snippet=snippet)
        fp_lower = generate_finding_fingerprint("manifest.lock", id_lower, code_snippet=snippet)
        assert fp_upper is not None
        assert fp_lower is not None
        # Uppercase and lowercase forms produce identical fingerprints
        assert fp_upper == fp_lower
        fps.append(fp_upper)

    # Verify that different advisory IDs remain distinct
    assert len(set(fps)) == len(cases)


