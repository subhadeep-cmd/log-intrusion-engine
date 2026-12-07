#include "engine.h"
#include "engine.h"
#include <mysql.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *env_or_default(const char *key, const char *fallback) {
    const char *val = getenv(key);
    return (val && val[0] != '\0') ? val : fallback;
}

static unsigned int env_uint_or_default(const char *key, unsigned int fallback) {
    const char *val = getenv(key);
    if (!val || val[0] == '\0') return fallback;
    char *endptr = NULL;
    unsigned long parsed = strtoul(val, &endptr, 10);
    return (endptr != val && parsed > 0) ? (unsigned int)parsed : fallback;
}

int main(int argc, char **argv) {
    int reset_tables = 0;
    const char *log_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--reset") == 0) {
            reset_tables = 1;
        } else if (!log_path) {
            log_path = argv[i];
        } else {
            fprintf(stderr, "Usage: %s [--reset] <path_to_log_file>\n", argv[0]);
            return 1;
        }
    }

    if (!log_path) {
        fprintf(stderr, "Usage: %s [--reset] <path_to_log_file>\n", argv[0]);
        return 1;
    }

    EngineConfig cfg;
    snprintf(cfg.db_host, sizeof(cfg.db_host), "%s", env_or_default("DB_HOST", "127.0.0.1"));
    cfg.db_port = env_uint_or_default("DB_PORT", 3306);
    snprintf(cfg.db_user, sizeof(cfg.db_user), "%s", env_or_default("DB_USER", "root"));
    snprintf(cfg.db_pass, sizeof(cfg.db_pass), "%s", env_or_default("DB_PASS", ""));
    snprintf(cfg.db_name, sizeof(cfg.db_name), "%s", env_or_default("DB_NAME", "intrusion_engine"));
    cfg.fail_threshold = env_uint_or_default("FAIL_THRESHOLD", 3);
    cfg.high_traffic_threshold = env_uint_or_default("HIGH_TRAFFIC_THRESHOLD", 10);

    FILE *fp = fopen(log_path, "r");
    if (!fp) {
        perror("fopen log file");
        return 1;
    }

    DbHandle db;
    if (!db_connect(&db, &cfg)) {
        fclose(fp);
        return 1;
    }

    if (reset_tables) {
        if (mysql_query(db.conn, "TRUNCATE TABLE security_alerts") != 0 ||
            mysql_query(db.conn, "TRUNCATE TABLE ip_stats") != 0) {
            fprintf(stderr, "Failed resetting tables: %s\n", mysql_error(db.conn));
            db_close(&db);
            fclose(fp);
            return 1;
        }
    }

    char line[MAX_LINE_LEN];
    unsigned long long total_lines = 0;
    unsigned long long parsed_lines = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        total_lines++;
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;

        LogEntry entry;
        if (parse_log_line(line, &entry)) {
            parsed_lines++;
            db_record_entry(&db, &entry, &cfg);
        } else {
            fprintf(stderr, "Skipped malformed line %llu\n", total_lines);
        }
    }

    fclose(fp);

    if (!export_alerts_csv(&db, "output\\alerts_report.csv")) {
        fprintf(stderr, "Failed exporting output\\alerts_report.csv\n");
    }
    if (!export_ip_stats_csv(&db, "output\\ip_stats.csv")) {
        fprintf(stderr, "Failed exporting output\\ip_stats.csv\n");
    }

    printf("Processed %llu lines (%llu valid). Reports written to output\\.\n", total_lines, parsed_lines);

    db_close(&db);
    return 0;
}
