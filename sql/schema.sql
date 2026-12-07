CREATE DATABASE IF NOT EXISTS intrusion_engine;
USE intrusion_engine;

CREATE TABLE IF NOT EXISTS ip_stats (
    ip_address VARCHAR(45) PRIMARY KEY,
    total_requests BIGINT UNSIGNED NOT NULL DEFAULT 0,
    error_requests BIGINT UNSIGNED NOT NULL DEFAULT 0,
    last_seen VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL,
    alert_type VARCHAR(64) NOT NULL,
    request_count BIGINT UNSIGNED NOT NULL,
    details VARCHAR(255) NOT NULL,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_alerts_ip (ip_address)
);
