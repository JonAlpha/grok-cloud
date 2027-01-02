# grok-cloud

<!-- Cursor: start 2027-01-02 00:43 EST -->
## analyze-waf

Start the workflow from a Grok agent session on this repository:

```text
/analyze-waf last 24 hours
```

The workflow script uses only web APIs and `host.agent`. Log download and sanitization run in `scripts/fetch-waf-logs.py`, which needs `python3`, `WAF_LOG_BUCKET` (must start with `aws-waf-logs-`), optional `WAF_LOG_PREFIX`, and AWS credentials that can read that bucket. If a Fetch command starts without those variables, the helper recovers them from the parent session environment.

The Fetch agent asks to run:

```text
python3 scripts/fetch-waf-logs.py --hours 24
```

Approve that command so analysis can continue. The helper writes the sanitized dataset to `/tmp/waf_sanitized.json` and prints only status fields. A read-only agent then loads that file for analysis.
<!-- Cursor: end -->
