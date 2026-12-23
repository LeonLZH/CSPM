CREATE TABLE scan_runs (
    scan_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    aws_account_id VARCHAR(20) DEFAULT NULL,
    scan_start_time DATETIME DEFAULT NULL,
    scan_end_time DATETIME DEFAULT NULL,
    scan_status VARCHAR(20) DEFAULT NULL,
    total_resources INT DEFAULT 0,
    total_checks INT DEFAULT 0,
    passed_checks INT DEFAULT 0,
    failed_checks INT DEFAULT 0,
    manual_checks INT DEFAULT 0,
    error_checks INT DEFAULT 0,
    posture_score DECIMAL(5,2) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE scan_results (
    result_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    scan_id INT NOT NULL,
    rule_id VARCHAR(50) DEFAULT NULL,
    cis_control_id VARCHAR(50) DEFAULT NULL,
    service VARCHAR(50) DEFAULT NULL,
    resource_id VARCHAR(255) DEFAULT NULL,
    resource_type VARCHAR(100) DEFAULT NULL,
    result_status VARCHAR(30) DEFAULT NULL,
    description TEXT,
    evidence TEXT,
    severity_score INT DEFAULT 0,
    severity_level VARCHAR(20) DEFAULT NULL,
    severity_factor INT DEFAULT NULL,
    exposure_factor INT DEFAULT NULL,
    exploitability_factor INT DEFAULT NULL,
    KEY scan_id (scan_id),
    CONSTRAINT scan_results_ibfk_1 FOREIGN KEY (scan_id) REFERENCES scan_runs (scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO scan_runs (scan_id, aws_account_id, posture_score) VALUES (1, '111111111111', 75.00);
INSERT INTO scan_results (result_id, scan_id, rule_id, result_status, evidence,
                          severity_score, severity_level, severity_factor, exposure_factor, exploitability_factor)
VALUES (1, 1, 'IAM-01', 'FAIL', 'Historical fixture evidence', 48, 'HIGH', 3, 2, 2);
