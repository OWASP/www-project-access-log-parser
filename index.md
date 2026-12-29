---

layout: col-sidebar
title: OWASP Access Log Parser
tags: access-logs log-analysis log-parser incident-response threat-detection
level: 2
type: tool
pitch: Turn web server access logs, even malformed ones, into clean CSV or JSON, and flag the requests that look like attacks.

---

# OALP
### OWASP Access Log Parser - Convert Web Server Access Logs to CSV or JSON

**Current version:** 1.1.0 (December 29, 2026) - [recent changes](https://github.com/OWASP/www-project-access-log-parser/commits/master/)

OALP takes web server access logs and converts them into CSV or JSON that lines up correctly in analysis tools. It reads logs from popular web servers such as Apache, NGINX and IIS, in the common log format, the combined log format, the IIS format or JSON.

Attack traffic often breaks log files. SQL injection (SQLi), cross-site scripting (XSS) and other attacks put quotes, separators and encoded characters into requests, and many tools then drop those rows or put data in the wrong columns. OALP was written to keep those rows and align their columns as accurately as possible, so log evidence isn't missed.

### Features

* **Handles malformed logs:** repairs the column alignment of common and combined log format entries.
* **Detects the format:** works out the log format of each file, so one folder can hold logs of different formats.
* **CSV or JSON output:** JSON output is JSON Lines, one object for each log entry.
* **Deobfuscation:** the integrated Web_Log_Deobfuscate decodes percent-encoding, Unicode escapes, hex and CHAR() commands into readable text.
* **Attack detection:** checks entries against the PHPIDS regex rules and additional rules, such as rules for attacks on IIS, web shells and scanners. You can supply your own rules file and turn off rules you don't need.
* **Review files:** writes rule matches, and entries with suspicious encoding or formatting, to separate files.
* **Nothing else to install:** OALP is a Python 3 script that uses only the standard library.

### Quick start

[Download OALP](https://github.com/OWASP/www-project-access-log-parser/archive/refs/heads/master.zip), unzip it and run it from its folder.

Convert a log, or a folder of logs, to CSV:

```
python oalp.py -i access.log -o output
```

Decode the entries, check them against the rules, and write the matches and other suspicious entries to their own files:

```
python oalp.py -i access.log -o output -d -l -p -r
```

Write JSON instead of CSV:

```
python oalp.py -i access.log -o output --output-format json
```

The [README](https://github.com/OWASP/www-project-access-log-parser/blob/master/README.md) describes every option.

### Articles

* [Formatting and Deobfuscating Web Logs](https://www.randomsecurityblog.com/2020/02/formatting-and-deobfuscating-web-logs.html)
* [Integrating Deobfuscation](https://www.randomsecurityblog.com/2020/02/formatting-and-deobfuscating-web-logs_15.html)
* [Detecting Suspicious Activity](https://www.randomsecurityblog.com/2020/03/formatting-and-deobfuscating-web-logs.html)
* [Quick wins after an IIS vulnerability drops: triage with OALP and JJE](https://www.randomsecurityblog.com/2026/12/quick-wins-after-iis-vulnerability.html)

### Contributing

Bug reports, ideas and sample log lines that don't parse correctly are welcome as [GitHub issues](https://github.com/OWASP/www-project-access-log-parser/issues), and so are pull requests. Please remove private data from log lines before you post them. Thanks to [P-venkatsai](https://github.com/P-venkatsai) for the first community contribution.
