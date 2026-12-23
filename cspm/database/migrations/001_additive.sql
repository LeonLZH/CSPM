CREATE TABLE IF NOT EXISTS cspm_schema_migrations (
    version INT UNSIGNED NOT NULL PRIMARY KEY,
    checksum CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    applied_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS cspm_scan_runs (
    scan_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    account_id CHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    benchmark_version VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    started_at DATETIME(6) NOT NULL,
    finished_at DATETIME(6) NOT NULL,
    regional_scope JSON NOT NULL,
    enabled_regions JSON NULL,
    unscanned_enabled_regions JSON NULL,
    region_discovery_error JSON NULL,
    selected_rules JSON NOT NULL,
    rule_catalog_size INT UNSIGNED NOT NULL,
    content_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    KEY cspm_runs_account_started (account_id, started_at),
    CONSTRAINT cspm_valid_run_times CHECK (finished_at >= started_at),
    CONSTRAINT cspm_valid_catalog_size CHECK (rule_catalog_size > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS cspm_rule_definitions (
    benchmark_version VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    cis_control_id VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    profile_revision CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    definition JSON NOT NULL,
    PRIMARY KEY (benchmark_version, cis_control_id, profile_revision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS cspm_control_results (
    result_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    scan_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    result_index INT UNSIGNED NOT NULL,
    benchmark_version VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    cis_control_id VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    profile_revision CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    rule_id VARCHAR(48) NOT NULL,
    region VARCHAR(64) NOT NULL,
    service VARCHAR(64) NOT NULL,
    resource_id TEXT NOT NULL,
    resource_type VARCHAR(120) NOT NULL,
    cis_status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    description TEXT NOT NULL,
    assessed_at DATETIME(6) NOT NULL,
    evidence JSON NOT NULL,
    reason TEXT NOT NULL,
    limitation TEXT NULL,
    remediation JSON NULL,
    UNIQUE KEY cspm_result_scan_index (scan_id, result_index),
    UNIQUE KEY cspm_result_status (result_id, cis_status),
    KEY cspm_scan_status (scan_id, cis_status),
    CONSTRAINT cspm_result_scan_fk FOREIGN KEY (scan_id) REFERENCES cspm_scan_runs (scan_id),
    CONSTRAINT cspm_result_definition_fk FOREIGN KEY (benchmark_version, cis_control_id, profile_revision)
      REFERENCES cspm_rule_definitions (benchmark_version, cis_control_id, profile_revision),
    CONSTRAINT cspm_valid_cis_status CHECK (cis_status IN ('PASS','FAIL','ERROR','NOT_APPLICABLE','MANUAL_REVIEW'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS cspm_risk_assessments (
    result_id BIGINT UNSIGNED NOT NULL,
    cis_status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'FAIL',
    revision INT UNSIGNED NOT NULL,
    stored_at DATETIME(6) NOT NULL,
    risk_status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    final_risk VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NULL,
    content_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    assessment JSON NOT NULL,
    PRIMARY KEY (result_id, revision),
    UNIQUE KEY cspm_unique_risk_revision_payload (result_id, content_hash),
    CONSTRAINT cspm_risk_result_fk FOREIGN KEY (result_id, cis_status)
      REFERENCES cspm_control_results (result_id, cis_status),
    CONSTRAINT cspm_risk_failed_cis_only CHECK (cis_status = 'FAIL'),
    CONSTRAINT cspm_valid_nist_risk CHECK (
      (risk_status = 'MANUAL_REVIEW' AND final_risk IS NULL)
      OR (risk_status = 'COMPLETE' AND final_risk IS NOT NULL
        AND final_risk IN ('Very Low','Low','Moderate','High','Very High'))
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
