#ifndef ENGINE_H
#define ENGINE_H

#include <mysql.h>
#include <stdbool.h>
#include <stddef.h>

#define MAX_LINE_LEN 2048
#define MAX_IP_LEN 64
#define MAX_TS_LEN 64
#define MAX_PATH_LEN 512

typedef struct {
    char ip[MAX_IP_LEN];
    char timestamp[MAX_TS_LEN];
    char path[MAX_PATH_LEN];
    int status_code;
} LogEntry;

typedef struct {
    char db_host[128];
    unsigned int db_port;
    char db_user[128];
    char db_pass[128];
    char db_name[128];
    unsigned int fail_threshold;
    unsigned int high_traffic_threshold;
} EngineConfig;

typedef struct {
    MYSQL *conn;
} DbHandle;

bool parse_log_line(const char *line, LogEntry *out);
bool is_error_status(int status_code);

int db_connect(DbHandle *db, const EngineConfig *cfg);
void db_close(DbHandle *db);
int db_record_entry(DbHandle *db, const LogEntry *entry, const EngineConfig *cfg);

int export_alerts_csv(DbHandle *db, const char *csv_path);
int export_ip_stats_csv(DbHandle *db, const char *csv_path);

#endif
