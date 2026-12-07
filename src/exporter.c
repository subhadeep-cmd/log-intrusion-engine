#include "engine.h"
#include <stdio.h>
#include <stdlib.h>

static void write_csv_field(FILE *fp, const char *val) {
    fputc('"', fp);
    if (val) {
        for (const char *p = val; *p; p++) {
            if (*p == '"') fputc('"', fp);
            fputc(*p, fp);
        }
    }
    fputc('"', fp);
}

int export_alerts_csv(DbHandle *db, const char *csv_path) {
    if (!db || !db->conn || !csv_path) return 0;

    const char *sql =
        "SELECT id, ip_address, alert_type, request_count, details, detected_at "
        "FROM security_alerts ORDER BY detected_at DESC, id DESC";

    if (mysql_query(db->conn, sql) != 0) {
        fprintf(stderr, "export_alerts_csv query error: %s\n", mysql_error(db->conn));
        return 0;
    }

    MYSQL_RES *res = mysql_store_result(db->conn);
    if (!res) return 0;

    FILE *fp = fopen(csv_path, "w");
    if (!fp) {
        perror("fopen alerts csv");
        mysql_free_result(res);
        return 0;
    }

    fprintf(fp, "id,ip_address,alert_type,request_count,details,detected_at\n");
    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)) != NULL) {
        write_csv_field(fp, row[0] ? row[0] : ""); fputc(',', fp);
        write_csv_field(fp, row[1] ? row[1] : ""); fputc(',', fp);
        write_csv_field(fp, row[2] ? row[2] : ""); fputc(',', fp);
        write_csv_field(fp, row[3] ? row[3] : "0"); fputc(',', fp);
        write_csv_field(fp, row[4] ? row[4] : ""); fputc(',', fp);
        write_csv_field(fp, row[5] ? row[5] : "");
        fputc('\n', fp);
    }

    fclose(fp);
    mysql_free_result(res);
    return 1;
}

int export_ip_stats_csv(DbHandle *db, const char *csv_path) {
    if (!db || !db->conn || !csv_path) return 0;

    const char *sql =
        "SELECT ip_address, total_requests, error_requests, last_seen "
        "FROM ip_stats ORDER BY total_requests DESC, ip_address ASC";

    if (mysql_query(db->conn, sql) != 0) {
        fprintf(stderr, "export_ip_stats_csv query error: %s\n", mysql_error(db->conn));
        return 0;
    }

    MYSQL_RES *res = mysql_store_result(db->conn);
    if (!res) return 0;

    FILE *fp = fopen(csv_path, "w");
    if (!fp) {
        perror("fopen ip_stats csv");
        mysql_free_result(res);
        return 0;
    }

    fprintf(fp, "ip_address,total_requests,error_requests,last_seen\n");
    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)) != NULL) {
        write_csv_field(fp, row[0] ? row[0] : ""); fputc(',', fp);
        write_csv_field(fp, row[1] ? row[1] : "0"); fputc(',', fp);
        write_csv_field(fp, row[2] ? row[2] : "0"); fputc(',', fp);
        write_csv_field(fp, row[3] ? row[3] : "");
        fputc('\n', fp);
    }

    fclose(fp);
    mysql_free_result(res);
    return 1;
}