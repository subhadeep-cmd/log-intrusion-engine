#include "engine.h"
#include "engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int db_connect(DbHandle *db, const EngineConfig *cfg) {
    if (!db || !cfg) return 0;

    db->conn = mysql_init(NULL);
    if (!db->conn) {
        fprintf(stderr, "mysql_init() failed\n");
        return 0;
    }

    if (!mysql_real_connect(db->conn, cfg->db_host, cfg->db_user, cfg->db_pass,
                            cfg->db_name, cfg->db_port, NULL, 0)) {
        fprintf(stderr, "MySQL connection error: %s\n", mysql_error(db->conn));
        mysql_close(db->conn);
        db->conn = NULL;
        return 0;
    }

    return 1;
}

void db_close(DbHandle *db) {
    if (db && db->conn) {
        mysql_close(db->conn);
        db->conn = NULL;
    }
}

static void insert_alert(MYSQL *conn, const char *ip, const char *alert_type,
                         unsigned long long count, const char *details) {
    char esc_ip[128], esc_type[64], esc_details[MAX_PATH_LEN * 2 + 160];
    mysql_real_escape_string(conn, esc_ip, ip, strlen(ip));
    mysql_real_escape_string(conn, esc_type, alert_type, strlen(alert_type));
    mysql_real_escape_string(conn, esc_details, details, strlen(details));

    char query[MAX_PATH_LEN * 2 + 512];
    snprintf(query, sizeof(query),
             "INSERT INTO security_alerts (ip_address, alert_type, request_count, details) "
             "VALUES ('%s', '%s', %llu, '%s')",
             esc_ip, esc_type, count, esc_details);
    if (mysql_query(conn, query) != 0) {
        fprintf(stderr, "MySQL insert alert error: %s\n", mysql_error(conn));
    }
}

int db_record_entry(DbHandle *db, const LogEntry *entry, const EngineConfig *cfg) {
    if (!db || !db->conn || !entry || !cfg) return 0;

    int is_error = is_error_status(entry->status_code) ? 1 : 0;
    int is_auth_fail = ((entry->status_code == 401 || entry->status_code == 403) &&
                        (strncmp(entry->path, "/login", 6) == 0 ||
                         strncmp(entry->path, "/admin", 6) == 0)) ? 1 : 0;

    char esc_ip[128], esc_ts[128];
    mysql_real_escape_string(db->conn, esc_ip, entry->ip, strlen(entry->ip));
    mysql_real_escape_string(db->conn, esc_ts, entry->timestamp, strlen(entry->timestamp));

    char query[1024];
    snprintf(query, sizeof(query),
             "INSERT INTO ip_stats (ip_address, total_requests, error_requests, last_seen) "
             "VALUES ('%s', 1, %d, '%s') "
             "ON DUPLICATE KEY UPDATE "
             "total_requests = total_requests + 1, "
             "error_requests = error_requests + %d, "
             "last_seen = '%s'",
             esc_ip, is_error, esc_ts, is_error, esc_ts);

    if (mysql_query(db->conn, query) != 0) {
        fprintf(stderr, "MySQL upsert ip_stats error: %s\n", mysql_error(db->conn));
        return 0;
    }

    snprintf(query, sizeof(query),
             "SELECT total_requests, error_requests FROM ip_stats WHERE ip_address = '%s'",
             esc_ip);
    if (mysql_query(db->conn, query) == 0) {
        MYSQL_RES *res = mysql_store_result(db->conn);
        if (res) {
            MYSQL_ROW row = mysql_fetch_row(res);
            if (row && row[0] && row[1]) {
                unsigned long long total_reqs = strtoull(row[0], NULL, 10);
                unsigned long long errs = strtoull(row[1], NULL, 10);
                char details[MAX_PATH_LEN + 128];

                if (is_error && errs >= cfg->fail_threshold) {
                    snprintf(details, sizeof(details),
                             "Exceeded error threshold (%llu errors) on %s",
                             errs, entry->path);
                    insert_alert(db->conn, entry->ip, "ERROR_BURST", errs, details);
                }

                if (is_auth_fail && errs >= cfg->fail_threshold) {
                    snprintf(details, sizeof(details),
                             "Repeated HTTP %d on sensitive path %s (%llu total errors)",
                             entry->status_code, entry->path, errs);
                    insert_alert(db->conn, entry->ip, "AUTH_FAILURE", errs, details);
                }

                if (total_reqs >= cfg->high_traffic_threshold) {
                    snprintf(details, sizeof(details),
                             "Exceeded traffic threshold (%llu total requests) on %s",
                             total_reqs, entry->path);
                    insert_alert(db->conn, entry->ip, "HIGH_TRAFFIC", total_reqs, details);
                }
            }
            mysql_free_result(res);
        }
    }

    return 1;
}


