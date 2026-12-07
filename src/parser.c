#include "engine.h"
#include "engine.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool is_error_status(int status_code) {
    return status_code >= 400;
}

static void trim_whitespace(char *str) {
    if (!str) return;
    size_t len = strlen(str);
    while (len > 0 && isspace((unsigned char)str[len - 1])) {
        str[--len] = '\0';
    }
    size_t start = 0;
    while (str[start] && isspace((unsigned char)str[start])) {
        start++;
    }
    if (start > 0) {
        memmove(str, str + start, strlen(str + start) + 1);
    }
}

bool parse_log_line(const char *line, LogEntry *out) {
    if (!line || !out) return false;
    memset(out, 0, sizeof(*out));

    char buf[MAX_LINE_LEN];
    size_t line_len = strlen(line);
    if (line_len == 0 || line_len >= sizeof(buf)) return false;
    memcpy(buf, line, line_len + 1);
    trim_whitespace(buf);
    if (buf[0] == '\0') return false;

    char *sp1 = strchr(buf, ' ');
    if (!sp1) return false;
    size_t ip_len = (size_t)(sp1 - buf);
    if (ip_len == 0 || ip_len >= MAX_IP_LEN) return false;
    memcpy(out->ip, buf, ip_len);
    out->ip[ip_len] = '\0';

    char *ts_start = strchr(sp1, '[');
    if (!ts_start) return false;
    ts_start++;
    char *ts_end = strchr(ts_start, ']');
    if (!ts_end) return false;
    size_t ts_len = (size_t)(ts_end - ts_start);
    if (ts_len == 0 || ts_len >= MAX_TS_LEN) return false;
    memcpy(out->timestamp, ts_start, ts_len);
    out->timestamp[ts_len] = '\0';

    char *req_start = strchr(ts_end + 1, '"');
    if (!req_start) return false;
    req_start++;
    char *req_end = strchr(req_start, '"');
    if (!req_end) return false;

    size_t req_len = (size_t)(req_end - req_start);
    if (req_len == 0 || req_len >= sizeof(buf)) return false;
    char req_buf[MAX_LINE_LEN];
    memcpy(req_buf, req_start, req_len);
    req_buf[req_len] = '\0';

    char *method_tok = strtok(req_buf, " \t");
    char *path_tok = strtok(NULL, " \t");
    if (!method_tok || !path_tok) return false;
    if (strlen(path_tok) == 0 || strlen(path_tok) >= MAX_PATH_LEN) return false;
    snprintf(out->path, sizeof(out->path), "%s", path_tok);

    char *after_quote = req_end + 1;
    while (*after_quote && isspace((unsigned char)*after_quote)) {
        after_quote++;
    }
    if (!*after_quote) return false;

    char *endptr = NULL;
    long status_val = strtol(after_quote, &endptr, 10);
    if (endptr == after_quote || status_val < 100 || status_val > 599) {
        return false;
    }
    out->status_code = (int)status_val;

    return true;
}

