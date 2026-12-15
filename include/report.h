#ifndef SYSTRAP_HTML_REPORT_H
#define SYSTRAP_HTML_REPORT_H

/*
 * html_report — renders a self-contained, offline HTML forensic dashboard
 * from the JSON telemetry the threat engine streams. No external assets / CDNs
 * (works air-gapped, e.g. on BlackArch). Dark, tasteful, validated palette.
 *
 * Reads `json_path` (the "[ {event}, ... ]" array), gathers run summary from
 * g_cfg + limon + net_policy, and writes a single .html file to `html_path`.
 * Returns 0 on success, -1 on error.
 */
int html_report_write(const char *json_path, const char *html_path);

#endif /* SYSTRAP_HTML_REPORT_H */
