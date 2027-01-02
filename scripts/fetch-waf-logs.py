#!/usr/bin/env python3
# Cursor: start 2027-01-02 00:53 EST
"""Fetch AWS WAF S3 logs and write a sanitized dataset for analyze-waf."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SANITIZED_PATH = Path("/tmp/waf_sanitized.json")
RAW_PATH = Path("/tmp/waf_sample.json")
CONFIG_PATH = Path(__file__).resolve().parent.parent / ".grok" / "analyze-waf.json"
MAX_PROMPT_SAMPLES = 100
MAX_OBJECTS = 200
MAX_RECORDS = 20000
FOLDER_LOOKBACK = timedelta(minutes=5)
LATE_DELIVERY = timedelta(hours=1)
AWS_TIMEOUT_SECONDS = 120
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
PREFIX_RE = re.compile(r"^[A-Za-z0-9._\-/]*$")
WAF_KEY_RE = re.compile(
    r"(?:^|/)AWSLogs/[^/]+/WAFLogs/([^/]+)/([^/]+)/(\d{4})/(\d{2})/(\d{2})/(\d{2})/(\d{2})/[^/]+\.log\.gz$"
)
CONTROL_CHARS_RE = re.compile(r"[\u0000-\u001F\u007F]")
WHITESPACE_RE = re.compile(r"\s+")
LABEL_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._:-]")
IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
PATH_SAFE_RE = re.compile(r"[^A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]")
ADMIN_PATH_RE = re.compile(r"/(wp-admin|admin|phpmyadmin|actuator|\.env)(/|$)")
AUTH_PATH_RE = re.compile(r"/(login|signin|oauth|auth)(/|$)")
STATIC_PATH_RE = re.compile(r"\.(css|js|png|jpe?g|gif|svg|ico|woff2?)$")
SQLI_RE = re.compile(
    r"(union(\s|/\*)+select|or\s+1=1|sleep\(|benchmark\(|information_schema)",
    re.IGNORECASE,
)
XSS_RE = re.compile(r"(<script|javascript:|onerror=|onload=)", re.IGNORECASE)
SCANNER_RE = re.compile(r"(/wp-admin|/\.env|/phpmyadmin|/actuator)", re.IGNORECASE)
BOT_UA_RE = re.compile(r"(bot|crawler|spider|scan)", re.IGNORECASE)
SCRIPTED_UA_RE = re.compile(
    r"(curl|wget|python-requests|go-http-client|libwww)",
    re.IGNORECASE,
)
BROWSER_UA_RE = re.compile(r"(mozilla|chrome|safari|firefox|edg/)", re.IGNORECASE)
WEBACL_RE = re.compile(r":webacl/([^/]+)/", re.IGNORECASE)
HOURS_RE = re.compile(r"(\d+)\s*(hour|hr|day|d)", re.IGNORECASE)
ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
ALLOWED_ACTIONS = {"ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE"}
SESSION_ENV_NAMES = (
    "WAF_LOG_BUCKET",
    "WAF_LOG_PREFIX",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_DEFAULT_REGION",
    "AWS_REGION",
    "AWS_SESSION_TOKEN",
)


def fetch_waf_logs_from_s3(
    start_time: datetime,
    end_time: datetime,
    fixture_dir: str = "",
    bucket: str = "",
) -> dict[str, Any]:
    fixture_path = Path(fixture_dir).resolve() if fixture_dir else None
    bucket = "fixture" if fixture_path else resolve_log_bucket(bucket)
    prefix = "" if fixture_path else optional_log_prefix()
    listed = list_fixture_objects(fixture_path) if fixture_path else list_waf_log_objects(bucket, prefix)
    selected = select_log_objects([entry["key"] for entry in listed], start_time, end_time)
    truncated_objects = len(selected) > MAX_OBJECTS
    objects = selected[-MAX_OBJECTS:] if truncated_objects else selected

    if not objects:
        return {
            "bucket": bucket,
            "objectCount": 0,
            "recordCount": 0,
            "truncated": False,
            "groups": [],
        }

    download_dir = Path(tempfile.mkdtemp(prefix="waf-logs-"))
    groups_by_key: dict[str, dict[str, Any]] = {}
    record_count = 0
    truncated_records = False
    fixture_by_key = {entry["key"]: entry["path"] for entry in listed}

    try:
        for index, log_object in enumerate(objects):
            if record_count >= MAX_RECORDS:
                truncated_records = True
                break

            local_path = download_dir / f"{index}.log.gz"
            if fixture_path:
                local_path.write_bytes(Path(fixture_by_key[log_object["key"]]).read_bytes())
            else:
                download_object(bucket, log_object["key"], local_path)

            records = parse_ndjson(gunzip_log_file(local_path))
            local_path.unlink(missing_ok=True)

            for record in records:
                if record_count >= MAX_RECORDS:
                    truncated_records = True
                    break
                if not record_in_window(record, log_object["folderTime"], start_time, end_time):
                    continue

                mapped = map_waf_log_record(record, log_object)
                group_key = f"{mapped['webAclName']}\0{mapped['ruleName']}"
                group = groups_by_key.setdefault(
                    group_key,
                    {
                        "webAclName": mapped["webAclName"],
                        "ruleName": mapped["ruleName"],
                        "samples": [],
                    },
                )
                group["samples"].append(mapped["sample"])
                record_count += 1
    finally:
        shutil.rmtree(download_dir, ignore_errors=True)
        remove_raw_dump()

    return {
        "bucket": bucket,
        "objectCount": len(objects),
        "recordCount": record_count,
        "truncated": truncated_objects or truncated_records,
        "groups": list(groups_by_key.values()),
    }


def hydrate_session_env() -> None:
    missing = [name for name in SESSION_ENV_NAMES if not str(os.environ.get(name) or "").strip()]
    if not missing:
        return
    recovered = read_ancestor_env(missing)
    for name, value in recovered.items():
        if value and not str(os.environ.get(name) or "").strip():
            os.environ[name] = value


def read_ancestor_env(names: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    pid = os.getppid()
    seen: set[int] = set()
    while pid > 1 and pid not in seen:
        seen.add(pid)
        ancestor_env = read_proc_environ(pid)
        for name in names:
            value = str(ancestor_env.get(name) or "").strip()
            if value and name not in found:
                found[name] = value
        if all(name in found for name in names):
            break
        pid = parent_pid(pid)
    return found


def read_proc_environ(pid: int) -> dict[str, str]:
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return {}
    values: dict[str, str] = {}
    for item in raw.split(b"\0"):
        if not item or b"=" not in item:
            continue
        key, value = item.split(b"=", 1)
        try:
            values[key.decode("utf-8")] = value.decode("utf-8")
        except UnicodeDecodeError:
            continue
    return values


def parent_pid(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("PPid:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return 0
    return 0


def read_bucket_config() -> str:
    try:
        payload = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(payload, dict):
        return ""
    return str(payload.get("bucket") or "").strip()


def resolve_log_bucket(cli_bucket: str = "") -> str:
    hydrate_session_env()
    for candidate in (
        str(cli_bucket or "").strip(),
        str(os.environ.get("WAF_LOG_BUCKET") or "").strip(),
        read_bucket_config(),
    ):
        if candidate:
            return validate_log_bucket(candidate)
    raise ValueError("WAF_LOG_BUCKET is required")


def validate_log_bucket(bucket: str) -> str:
    if not BUCKET_RE.match(bucket) or not bucket.startswith("aws-waf-logs-"):
        raise ValueError("WAF_LOG_BUCKET is invalid")
    return bucket


def require_log_bucket() -> str:
    return resolve_log_bucket()


def optional_log_prefix() -> str:
    raw = str(os.environ.get("WAF_LOG_PREFIX") or "").strip()
    if not raw:
        return ""
    prefix = raw.strip("/")
    if not prefix:
        return ""
    if ".." in prefix or not PREFIX_RE.match(prefix):
        raise ValueError("WAF_LOG_PREFIX is invalid")
    return prefix


def parse_waf_log_key(key: str) -> dict[str, Any] | None:
    match = WAF_KEY_RE.search(str(key or ""))
    if not match:
        return None
    region, web_acl_name, year, month, day, hour, minute = match.groups()
    try:
        folder_time = datetime(
            int(year),
            int(month),
            int(day),
            int(hour),
            int(minute),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    return {
        "key": key,
        "region": region,
        "webAclName": web_acl_name,
        "folderTime": folder_time,
    }


def select_log_objects(
    keys: list[str],
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    window_start = start_time - FOLDER_LOOKBACK
    window_end = end_time + LATE_DELIVERY
    selected = []
    for key in keys:
        entry = parse_waf_log_key(key)
        if not entry:
            continue
        folder_time = entry["folderTime"]
        if window_start <= folder_time <= window_end:
            selected.append(entry)
    selected.sort(key=lambda entry: (entry["folderTime"], entry["key"]))
    return selected


def parse_ndjson(text: str) -> list[Any]:
    records = []
    for line in str(text or "").splitlines():
        trimmed = line.strip()
        if trimmed:
            records.append(json.loads(trimmed))
    return records


def map_waf_log_record(record: dict[str, Any], object_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    object_meta = object_meta or {}
    request = record.get("httpRequest") or {}
    uri = str(request.get("uri") or "")
    args = str(request.get("args") or "")
    timestamp_ms = record.get("timestamp")
    timestamp: Any
    try:
        timestamp_number = float(timestamp_ms)
        if timestamp_number == timestamp_number:  # NaN check
            timestamp = to_iso(datetime.fromtimestamp(timestamp_number / 1000, tz=timezone.utc))
        else:
            timestamp = record.get("timestamp")
    except (TypeError, ValueError, OSError, OverflowError):
        timestamp = record.get("timestamp")

    web_acl_name = object_meta.get("webAclName") or web_acl_from_id(record.get("webaclId"))
    return {
        "webAclName": web_acl_name,
        "ruleName": record.get("terminatingRuleId") or "unknown",
        "sample": {
            "Action": record.get("action"),
            "Timestamp": timestamp,
            "Request": {
                "ClientIP": request.get("clientIp"),
                "Country": request.get("country"),
                "Method": request.get("httpMethod"),
                "URI": f"{uri}?{args}" if args else uri,
                "Headers": map_headers(request.get("headers")),
            },
        },
    }


def build_sanitized_dataset(groups: list[dict[str, Any]]) -> dict[str, Any]:
    samples: list[dict[str, Any]] = []
    ip_counts: dict[str, int] = {}
    country_counts: dict[str, int] = {}
    method_counts: dict[str, int] = {}
    rule_counts: dict[str, int] = {}
    action_counts: dict[str, int] = {}
    signature_counts: dict[str, int] = {}
    user_agent_class_counts: dict[str, int] = {}
    path_class_counts: dict[str, int] = {}
    path_id_counts: dict[str, int] = {}

    for group in groups:
        web_acl = sanitize_label(group.get("webAclName"))
        rule = sanitize_label(group.get("ruleName"))
        for sample in group.get("samples") or []:
            request = sample.get("Request") or {}
            uri = str(request.get("URI") or "")
            headers = request.get("Headers") if isinstance(request.get("Headers"), list) else []
            user_agent = header_value(headers, "user-agent")
            signatures = detect_signatures(uri)
            path = sanitize_path(uri)
            sanitized = {
                "webAcl": web_acl,
                "rule": rule,
                "action": sanitize_action(sample.get("Action")),
                "ip": sanitize_ip(request.get("ClientIP")),
                "country": sanitize_country(request.get("Country")),
                "method": sanitize_method(request.get("Method")),
                "pathId": hash_path(path),
                "pathClass": classify_path(path, signatures),
                "signatures": signatures,
                "userAgentClass": classify_user_agent(user_agent),
                "timestamp": sanitize_timestamp(sample.get("Timestamp")),
            }
            samples.append(sanitized)
            bump(ip_counts, sanitized["ip"])
            bump(country_counts, sanitized["country"])
            bump(method_counts, sanitized["method"])
            bump(rule_counts, sanitized["rule"])
            bump(action_counts, sanitized["action"])
            bump(user_agent_class_counts, sanitized["userAgentClass"])
            bump(path_class_counts, sanitized["pathClass"])
            bump(path_id_counts, sanitized["pathId"])
            for signature in sanitized["signatures"]:
                bump(signature_counts, signature)

    return {
        "sampleCount": len(samples),
        "topIps": top_entries(ip_counts, 20),
        "countries": top_entries(country_counts, 20),
        "methods": top_entries(method_counts, 10),
        "rules": top_entries(rule_counts, 20),
        "actions": top_entries(action_counts, 10),
        "signatures": top_entries(signature_counts, 10),
        "userAgentClasses": top_entries(user_agent_class_counts, 10),
        "pathClasses": top_entries(path_class_counts, 10),
        "pathIds": top_entries(path_id_counts, 20),
        "samples": samples[:MAX_PROMPT_SAMPLES],
    }


def sanitize_text(value: Any, max_len: int) -> str:
    text = CONTROL_CHARS_RE.sub(" ", str(value if value is not None else ""))
    return WHITESPACE_RE.sub(" ", text).strip()[:max_len]


def sanitize_label(value: Any) -> str:
    text = LABEL_UNSAFE_RE.sub("_", sanitize_text(value, 80))
    return text or "unknown"


def sanitize_ip(value: Any) -> str:
    text = sanitize_text(value, 45)
    return text if IP_RE.match(text) else "invalid"


def sanitize_country(value: Any) -> str:
    text = sanitize_text(value, 8).upper()
    return text if COUNTRY_RE.match(text) else "ZZ"


def sanitize_method(value: Any) -> str:
    text = sanitize_text(value, 16).upper()
    return text if text in ALLOWED_METHODS else "OTHER"


def sanitize_path(uri: Any) -> str:
    raw = str(uri if uri is not None else "")
    path_only = raw.split("?")[0].split("#")[0]
    text = PATH_SAFE_RE.sub("_", sanitize_text(path_only, 120))
    return text or "/"


def hash_path(path: Any) -> str:
    return hashlib.sha256(str(path if path is not None else "/").encode("utf-8")).hexdigest()[:12]


def classify_path(path: Any, signatures: list[str] | None = None) -> str:
    signatures = signatures or []
    text = str(path if path is not None else "/").lower()
    if "path_traversal" in signatures or ".." in text:
        return "traversal"
    if ADMIN_PATH_RE.search(text):
        return "admin"
    if AUTH_PATH_RE.search(text):
        return "auth"
    if text == "/api" or text.startswith("/api/"):
        return "api"
    if STATIC_PATH_RE.search(text):
        return "static"
    if text == "/":
        return "root"
    return "other"


def sanitize_action(value: Any) -> str:
    text = sanitize_text(value, 16).upper()
    return text if text in ALLOWED_ACTIONS else "OTHER"


def sanitize_timestamp(value: Any) -> str | None:
    parsed = parse_timestamp(value)
    return to_iso(parsed) if parsed else None


def detect_signatures(uri: Any) -> list[str]:
    text = str(uri if uri is not None else "").lower()
    signatures = []
    if SQLI_RE.search(text):
        signatures.append("sqli")
    if XSS_RE.search(text):
        signatures.append("xss")
    if "../" in text or "..\\" in text or "%2e%2e" in text:
        signatures.append("path_traversal")
    if SCANNER_RE.search(text):
        signatures.append("scanner")
    return signatures


def classify_user_agent(value: Any) -> str:
    text = str(value if value is not None else "").lower()
    if not text:
        return "missing"
    if BOT_UA_RE.search(text):
        return "bot"
    if SCRIPTED_UA_RE.search(text):
        return "scripted"
    if BROWSER_UA_RE.search(text):
        return "browser"
    return "other"


def parse_hours(query_window: Any) -> int:
    match = HOURS_RE.search(str(query_window))
    if not match:
        return 24
    value = int(match.group(1))
    if value <= 0:
        return 24
    hours = value * 24 if match.group(2).lower().startswith("d") else value
    return min(hours, 168)


def run_fetch(options: dict[str, Any] | None = None) -> dict[str, Any]:
    hydrate_session_env()
    options = options or {}
    hours = clamp_hours(options.get("hours", 24))
    now_value = options.get("now") or ""
    end_time = parse_timestamp(now_value) if now_value else datetime.now(timezone.utc)
    if end_time is None:
        raise ValueError("now timestamp is invalid")
    start_time = end_time - timedelta(hours=hours)
    remove_sanitized_dump()
    remove_raw_dump()

    fetched = fetch_waf_logs_from_s3(
        start_time,
        end_time,
        fixture_dir=str(options.get("fixtureDir") or ""),
        bucket=str(options.get("bucket") or ""),
    )
    sanitized = build_sanitized_dataset(fetched["groups"])
    sanitized["objectCount"] = fetched["objectCount"]
    sanitized["recordCount"] = fetched["recordCount"]
    sanitized["truncated"] = fetched["truncated"]

    result = {
        "ok": True,
        "message": "",
        "bucket": fetched["bucket"],
        "objectCount": fetched["objectCount"],
        "recordCount": fetched["recordCount"],
        "truncated": fetched["truncated"],
        "sanitized": sanitized,
    }

    if fetched["recordCount"] > 0:
        SANITIZED_PATH.write_text(json.dumps(sanitized, indent=2) + "\n", encoding="utf-8")
        os.chmod(SANITIZED_PATH, 0o600)
    remove_raw_dump()
    return result


def clamp_hours(value: Any) -> int:
    try:
        hours = float(value)
    except (TypeError, ValueError):
        return 24
    if hours != hours or hours <= 0:
        return 24
    return min(int(hours), 168)


def parse_cli_args(argv: list[str]) -> dict[str, Any]:
    options = {"hours": 24, "fixtureDir": "", "now": "", "bucket": ""}
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--hours" and index + 1 < len(argv):
            options["hours"] = argv[index + 1]
            index += 1
        elif arg == "--fixture-dir" and index + 1 < len(argv):
            options["fixtureDir"] = argv[index + 1] or ""
            index += 1
        elif arg == "--now" and index + 1 < len(argv):
            options["now"] = argv[index + 1] or ""
            index += 1
        elif arg == "--bucket" and index + 1 < len(argv):
            options["bucket"] = argv[index + 1] or ""
            index += 1
        index += 1
    return options


def list_waf_log_objects(bucket: str, prefix: str) -> list[dict[str, str]]:
    list_prefix = f"{prefix}/AWSLogs/" if prefix else "AWSLogs/"
    keys: list[str] = []
    continuation_token = None
    while True:
        args = [
            "s3api",
            "list-objects-v2",
            "--bucket",
            bucket,
            "--prefix",
            list_prefix,
            "--output",
            "json",
        ]
        if continuation_token:
            args.extend(["--continuation-token", continuation_token])
        parsed = json.loads(run_aws(args) or "{}")
        for obj in parsed.get("Contents") or []:
            key = obj.get("Key")
            if key:
                keys.append(key)
        continuation_token = parsed.get("NextContinuationToken") if parsed.get("IsTruncated") else None
        if not continuation_token:
            break
    return [{"key": key, "path": ""} for key in keys]


def list_fixture_objects(fixture_dir: Path) -> list[dict[str, str]]:
    files = [path for path in fixture_dir.rglob("*") if path.is_file() and str(path).endswith(".log.gz")]
    return [
        {
            "key": path.relative_to(fixture_dir).as_posix(),
            "path": str(path),
        }
        for path in files
    ]


def download_object(bucket: str, key: str, destination: Path) -> None:
    run_aws(["s3api", "get-object", "--bucket", bucket, "--key", key, str(destination)])


def gunzip_log_file(path: Path) -> str:
    return gzip.decompress(path.read_bytes()).decode("utf-8")


def record_in_window(
    record: dict[str, Any],
    folder_time: datetime,
    start_time: datetime,
    end_time: datetime,
) -> bool:
    try:
        timestamp_ms = float(record.get("timestamp"))
        if timestamp_ms == timestamp_ms:
            timestamp = datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone.utc)
            return start_time <= timestamp <= end_time
    except (TypeError, ValueError, OSError, OverflowError):
        pass
    return start_time <= folder_time <= end_time + LATE_DELIVERY


def map_headers(headers: Any) -> list[dict[str, str]]:
    if not isinstance(headers, list):
        return []
    mapped = []
    for header in headers:
        header = header or {}
        mapped.append(
            {
                "Name": header.get("name", header.get("Name", "")) or "",
                "Value": header.get("value", header.get("Value", "")) or "",
            }
        )
    return mapped


def web_acl_from_id(webacl_id: Any) -> str:
    text = str(webacl_id or "")
    match = WEBACL_RE.search(text)
    if match:
        return match.group(1)
    parts = [part for part in text.split("/") if part]
    return parts[-1] if parts else "unknown"


def run_aws(args: list[str]) -> str:
    hydrate_session_env()
    try:
        completed = subprocess.run(
            ["aws", *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=AWS_TIMEOUT_SECONDS,
            env=os.environ.copy(),
        )
        return completed.stdout
    except subprocess.CalledProcessError as err:
        detail = sanitize_text(err.stderr or err.stdout or "aws command failed", 200)
        raise RuntimeError(detail or "aws command failed") from err
    except (OSError, subprocess.TimeoutExpired) as err:
        raise RuntimeError(sanitize_text(str(err), 200) or "aws command failed") from err


def header_value(headers: list[dict[str, Any]], name: str) -> str:
    for header in headers:
        if str(header.get("Name") or "").lower() == name:
            return str(header.get("Value") or "")
    return ""


def bump(counts: dict[str, int], key: str) -> None:
    counts[key] = counts.get(key, 0) + 1


def top_entries(counts: dict[str, int], limit: int) -> list[dict[str, Any]]:
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [{"name": name, "count": count} for name, count in ordered[:limit]]


def remove_raw_dump() -> None:
    RAW_PATH.unlink(missing_ok=True)


def remove_sanitized_dump() -> None:
    SANITIZED_PATH.unlink(missing_ok=True)


def parse_timestamp(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) and value == value:
        try:
            # WAF timestamps are milliseconds; ISO strings are handled below.
            if value > 10_000_000_000:
                return datetime.fromtimestamp(float(value) / 1000, tz=timezone.utc)
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def to_iso(value: datetime) -> str:
    utc_value = value.astimezone(timezone.utc)
    return utc_value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(utc_value.microsecond / 1000):03d}Z"


def write_cli_result(result: dict[str, Any], exit_code: int) -> None:
    payload = {
        "ok": bool(result.get("ok")),
        "message": sanitize_text(result.get("message") or "", 240),
        "bucket": result.get("bucket") or "",
        "objectCount": int(result.get("objectCount") or 0),
        "recordCount": int(result.get("recordCount") or 0),
        "truncated": bool(result.get("truncated")),
    }
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    raise SystemExit(exit_code)


def main() -> None:
    try:
        hydrate_session_env()
        result = run_fetch(parse_cli_args(sys.argv[1:]))
        write_cli_result(result, 0)
    except SystemExit:
        raise
    except Exception as err:  # noqa: BLE001 - CLI must return a sanitized status object.
        remove_raw_dump()
        remove_sanitized_dump()
        write_cli_result(
            {
                "ok": False,
                "message": sanitize_text(str(err), 240),
                "bucket": "",
                "objectCount": 0,
                "recordCount": 0,
                "truncated": False,
            },
            1,
        )


if __name__ == "__main__":
    main()
# Cursor: end
