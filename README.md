# SentinelLog

Parses Apache/Nginx access logs and SSH auth logs. Detects attack patterns and generates reports.

## Requirements

Python 3.8+ — no external dependencies. Reads `.gz` logs natively.

## Usage

```
python analyzer.py [options]

Options:
  --web   FILE    Apache/Nginx combined access log (plain or .gz)
  --ssh   FILE    SSH auth.log / /var/log/secure (plain or .gz)
  --demo          Run with built-in synthetic attack data
  --html  FILE    Write HTML dashboard to FILE
  --json  FILE    Write JSON findings to FILE
```

## Examples

```bash
python analyzer.py --demo
python analyzer.py --web /var/log/nginx/access.log
python analyzer.py --ssh /var/log/auth.log
python analyzer.py --web access.log --ssh auth.log --html report.html --json findings.json
python analyzer.py --web access.log.gz --html report.html
```

## Detection rules

**Web log:**

| Rule | Trigger | Severity |
|------|---------|----------|
| SQLi | UNION SELECT, sleep(), information_schema, boolean patterns | CRITICAL |
| XSS | `<script>`, `onerror=`, `document.cookie`, `innerHTML=` | HIGH |
| LFI | `../`, `%2e%2e`, `/etc/passwd`, `/proc/self` | HIGH |
| Scanner UA | sqlmap, nikto, gobuster, dirbuster, burpsuite, acunetix, nessus... | HIGH |
| DirEnum | ≥30 × 404 from same IP | MEDIUM |
| HighRate | ≥300 requests from same IP | HIGH |

**SSH log:**

| Rule | Trigger | Severity |
|------|---------|----------|
| SSHBrute | ≥10 failed passwords from same IP | CRITICAL |

## Thresholds

Edit at top of `analyzer.py`:
```python
BRUTE_THRESHOLD  = 10
ENUM_THRESHOLD   = 30
RATE_THRESHOLD   = 300
```

## Output

Terminal: grouped alerts with severity, source IP, and path/detail.  
HTML: dark dashboard — request stats, severity counters, full alert table.  
JSON: `{"web": {...}, "ssh": [...]}` for SIEM/SOAR integration.
