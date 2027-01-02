#!/usr/bin/env node
// Cursor: start 2027-01-02 00:08 EST
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";

const SANITIZED_PATH = "/tmp/waf_sanitized.json";
const RAW_PATH = "/tmp/waf_sample.json";
const MAX_PROMPT_SAMPLES = 100;
const MAX_OBJECTS = 200;
const MAX_RECORDS = 20000;
const FOLDER_LOOKBACK_MS = 5 * 60 * 1000;
const LATE_DELIVERY_MS = 60 * 60 * 1000;
const AWS_MAX_BUFFER = 20 * 1024 * 1024;
const BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const PREFIX_RE = /^[A-Za-z0-9._\-/]*$/;
const WAF_KEY_RE =
  /(?:^|\/)AWSLogs\/[^/]+\/WAFLogs\/([^/]+)\/([^/]+)\/(\d{4})\/(\d{2})\/(\d{2})\/(\d{2})\/(\d{2})\/[^/]+\.log\.gz$/;

export function fetchWafLogsFromS3(startTime, endTime, options = {}) {
  const fixtureDir = options.fixtureDir ? resolve(options.fixtureDir) : "";
  const bucket = fixtureDir ? "fixture" : requireLogBucket();
  const prefix = fixtureDir ? "" : optionalLogPrefix();
  const listed = fixtureDir ? listFixtureObjects(fixtureDir) : listWafLogObjects(bucket, prefix);
  const selected = selectLogObjects(
    listed.map((entry) => entry.key),
    startTime,
    endTime
  );
  const truncatedObjects = selected.length > MAX_OBJECTS;
  const objects = truncatedObjects ? selected.slice(-MAX_OBJECTS) : selected;

  if (objects.length === 0) {
    return {
      bucket,
      objectCount: 0,
      recordCount: 0,
      truncated: false,
      groups: [],
    };
  }

  const downloadDir = mkdtempSync(join(tmpdir(), "waf-logs-"));
  const groupsByKey = new Map();
  let recordCount = 0;
  let truncatedRecords = false;
  const fixtureByKey = new Map(listed.map((entry) => [entry.key, entry.path]));

  try {
    for (let index = 0; index < objects.length; index += 1) {
      if (recordCount >= MAX_RECORDS) {
        truncatedRecords = true;
        break;
      }

      const object = objects[index];
      const localPath = join(downloadDir, `${index}.log.gz`);
      if (fixtureDir) {
        writeFileSync(localPath, readFileSync(fixtureByKey.get(object.key)));
      } else {
        downloadObject(bucket, object.key, localPath);
      }
      const records = parseNdjson(gunzipLogFile(localPath));
      unlinkSync(localPath);

      for (const record of records) {
        if (recordCount >= MAX_RECORDS) {
          truncatedRecords = true;
          break;
        }
        if (!recordInWindow(record, object.folderTime, startTime, endTime)) {
          continue;
        }

        const mapped = mapWafLogRecord(record, object);
        const groupKey = `${mapped.webAclName}\0${mapped.ruleName}`;
        if (!groupsByKey.has(groupKey)) {
          groupsByKey.set(groupKey, {
            webAclName: mapped.webAclName,
            ruleName: mapped.ruleName,
            samples: [],
          });
        }
        groupsByKey.get(groupKey).samples.push(mapped.sample);
        recordCount += 1;
      }
    }
  } finally {
    rmSync(downloadDir, { recursive: true, force: true });
    removeRawDump();
  }

  return {
    bucket,
    objectCount: objects.length,
    recordCount,
    truncated: truncatedObjects || truncatedRecords,
    groups: [...groupsByKey.values()],
  };
}

export function requireLogBucket() {
  const bucket = String(process.env.WAF_LOG_BUCKET || "").trim();
  if (!bucket) {
    throw new Error("WAF_LOG_BUCKET is required");
  }
  if (!BUCKET_RE.test(bucket) || !bucket.startsWith("aws-waf-logs-")) {
    throw new Error("WAF_LOG_BUCKET is invalid");
  }
  return bucket;
}

export function optionalLogPrefix() {
  const raw = String(process.env.WAF_LOG_PREFIX || "").trim();
  if (!raw) return "";
  const prefix = raw.replace(/^\/+|\/+$/g, "");
  if (!prefix) return "";
  if (prefix.includes("..") || !PREFIX_RE.test(prefix)) {
    throw new Error("WAF_LOG_PREFIX is invalid");
  }
  return prefix;
}

export function parseWafLogKey(key) {
  const match = String(key || "").match(WAF_KEY_RE);
  if (!match) return null;
  const [, region, webAclName, year, month, day, hour, minute] = match;
  const folderTime = new Date(
    Date.UTC(Number(year), Number(month) - 1, Number(day), Number(hour), Number(minute))
  );
  if (Number.isNaN(folderTime.getTime())) return null;
  return {
    key,
    region,
    webAclName,
    folderTime,
  };
}

export function selectLogObjects(keys, startTime, endTime) {
  const windowStart = startTime.getTime() - FOLDER_LOOKBACK_MS;
  const windowEnd = endTime.getTime() + LATE_DELIVERY_MS;
  return keys
    .map((key) => parseWafLogKey(key))
    .filter((entry) => {
      if (!entry) return false;
      const folderMs = entry.folderTime.getTime();
      return folderMs >= windowStart && folderMs <= windowEnd;
    })
    .sort((a, b) => a.folderTime.getTime() - b.folderTime.getTime() || a.key.localeCompare(b.key));
}

export function parseNdjson(text) {
  const records = [];
  const lines = String(text ?? "").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    records.push(JSON.parse(trimmed));
  }
  return records;
}

export function mapWafLogRecord(record, objectMeta = {}) {
  const request = record?.httpRequest || {};
  const uri = String(request.uri || "");
  const args = String(request.args || "");
  const timestampMs = Number(record?.timestamp);
  const timestamp = Number.isFinite(timestampMs) ? new Date(timestampMs).toISOString() : record?.timestamp;
  const webAclName = objectMeta.webAclName || webAclFromId(record?.webaclId);

  return {
    webAclName,
    ruleName: record?.terminatingRuleId || "unknown",
    sample: {
      Action: record?.action,
      Timestamp: timestamp,
      Request: {
        ClientIP: request.clientIp,
        Country: request.country,
        Method: request.httpMethod,
        URI: args ? `${uri}?${args}` : uri,
        Headers: mapHeaders(request.headers),
      },
    },
  };
}

export function buildSanitizedDataset(groups) {
  const samples = [];
  const ipCounts = new Map();
  const countryCounts = new Map();
  const methodCounts = new Map();
  const ruleCounts = new Map();
  const actionCounts = new Map();
  const signatureCounts = new Map();
  const userAgentClassCounts = new Map();
  const pathClassCounts = new Map();
  const pathIdCounts = new Map();

  for (const group of groups) {
    const webAcl = sanitizeLabel(group.webAclName);
    const rule = sanitizeLabel(group.ruleName);

    for (const sample of group.samples || []) {
      const request = sample?.Request || {};
      const uri = String(request.URI || "");
      const headers = Array.isArray(request.Headers) ? request.Headers : [];
      const userAgent = headerValue(headers, "user-agent");
      const signatures = detectSignatures(uri);
      const path = sanitizePath(uri);
      const record = {
        webAcl,
        rule,
        action: sanitizeAction(sample?.Action),
        ip: sanitizeIp(request.ClientIP),
        country: sanitizeCountry(request.Country),
        method: sanitizeMethod(request.Method),
        pathId: hashPath(path),
        pathClass: classifyPath(path, signatures),
        signatures,
        userAgentClass: classifyUserAgent(userAgent),
        timestamp: sanitizeTimestamp(sample?.Timestamp),
      };

      samples.push(record);
      bump(ipCounts, record.ip);
      bump(countryCounts, record.country);
      bump(methodCounts, record.method);
      bump(ruleCounts, record.rule);
      bump(actionCounts, record.action);
      bump(userAgentClassCounts, record.userAgentClass);
      bump(pathClassCounts, record.pathClass);
      bump(pathIdCounts, record.pathId);
      for (const signature of record.signatures) {
        bump(signatureCounts, signature);
      }
    }
  }

  return {
    sampleCount: samples.length,
    topIps: topEntries(ipCounts, 20),
    countries: topEntries(countryCounts, 20),
    methods: topEntries(methodCounts, 10),
    rules: topEntries(ruleCounts, 20),
    actions: topEntries(actionCounts, 10),
    signatures: topEntries(signatureCounts, 10),
    userAgentClasses: topEntries(userAgentClassCounts, 10),
    pathClasses: topEntries(pathClassCounts, 10),
    pathIds: topEntries(pathIdCounts, 20),
    samples: samples.slice(0, MAX_PROMPT_SAMPLES),
  };
}

export function sanitizeText(value, maxLen) {
  return String(value ?? "")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

export function sanitizeLabel(value) {
  const text = sanitizeText(value, 80).replace(/[^A-Za-z0-9._:-]/g, "_");
  return text || "unknown";
}

export function sanitizeIp(value) {
  const text = sanitizeText(value, 45);
  return /^[0-9a-fA-F:.]+$/.test(text) ? text : "invalid";
}

export function sanitizeCountry(value) {
  const text = sanitizeText(value, 8).toUpperCase();
  return /^[A-Z]{2}$/.test(text) ? text : "ZZ";
}

export function sanitizeMethod(value) {
  const text = sanitizeText(value, 16).toUpperCase();
  return ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(text)
    ? text
    : "OTHER";
}

export function sanitizePath(uri) {
  const raw = String(uri ?? "");
  const pathOnly = raw.split("?")[0].split("#")[0];
  const text = sanitizeText(pathOnly, 120).replace(/[^A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]/g, "_");
  return text || "/";
}

export function hashPath(path) {
  return createHash("sha256").update(String(path ?? "/")).digest("hex").slice(0, 12);
}

export function classifyPath(path, signatures = []) {
  const text = String(path ?? "/").toLowerCase();
  if (signatures.includes("path_traversal") || text.includes("..")) return "traversal";
  if (/\/(wp-admin|admin|phpmyadmin|actuator|\.env)(\/|$)/.test(text)) return "admin";
  if (/\/(login|signin|oauth|auth)(\/|$)/.test(text)) return "auth";
  if (text === "/api" || text.startsWith("/api/")) return "api";
  if (/\.(css|js|png|jpe?g|gif|svg|ico|woff2?)$/.test(text)) return "static";
  if (text === "/") return "root";
  return "other";
}

export function sanitizeAction(value) {
  const text = sanitizeText(value, 16).toUpperCase();
  return ["ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE"].includes(text) ? text : "OTHER";
}

export function sanitizeTimestamp(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export function detectSignatures(uri) {
  const text = String(uri ?? "").toLowerCase();
  const signatures = [];
  if (/(union(\s|\/\*)+select|or\s+1=1|sleep\(|benchmark\(|information_schema)/i.test(text)) {
    signatures.push("sqli");
  }
  if (/(<script|javascript:|onerror=|onload=)/i.test(text)) {
    signatures.push("xss");
  }
  if (text.includes("../") || text.includes("..\\") || text.includes("%2e%2e")) {
    signatures.push("path_traversal");
  }
  if (/(\/wp-admin|\/\.env|\/phpmyadmin|\/actuator)/i.test(text)) {
    signatures.push("scanner");
  }
  return signatures;
}

export function classifyUserAgent(value) {
  const text = String(value ?? "").toLowerCase();
  if (!text) return "missing";
  if (/(bot|crawler|spider|scan)/i.test(text)) return "bot";
  if (/(curl|wget|python-requests|go-http-client|libwww)/i.test(text)) return "scripted";
  if (/(mozilla|chrome|safari|firefox|edg\/)/i.test(text)) return "browser";
  return "other";
}

export function parseHours(queryWindow) {
  const match = String(queryWindow).match(/(\d+)\s*(hour|hr|day|d)/i);
  if (!match) return 24;
  const val = parseInt(match[1], 10);
  if (!Number.isFinite(val) || val <= 0) return 24;
  const hours = match[2].toLowerCase().startsWith("d") ? val * 24 : val;
  return Math.min(hours, 168);
}

export function runFetch(options = {}) {
  const hours = clampHours(options.hours);
  const endTime = options.now ? new Date(options.now) : new Date();
  if (Number.isNaN(endTime.getTime())) {
    throw new Error("now timestamp is invalid");
  }
  const startTime = new Date(endTime.getTime() - hours * 60 * 60 * 1000);
  removeSanitizedDump();
  removeRawDump();

  const fetched = fetchWafLogsFromS3(startTime, endTime, {
    fixtureDir: options.fixtureDir,
  });
  const sanitized = buildSanitizedDataset(fetched.groups);
  sanitized.objectCount = fetched.objectCount;
  sanitized.recordCount = fetched.recordCount;
  sanitized.truncated = fetched.truncated;

  const result = {
    ok: true,
    message: "",
    bucket: fetched.bucket,
    objectCount: fetched.objectCount,
    recordCount: fetched.recordCount,
    truncated: fetched.truncated,
    sanitized,
  };

  if (fetched.recordCount > 0) {
    writeFileSync(SANITIZED_PATH, JSON.stringify(sanitized, null, 2), { mode: 0o600 });
    chmodSync(SANITIZED_PATH, 0o600);
  }
  removeRawDump();
  return result;
}

function clampHours(value) {
  const hours = Number(value);
  if (!Number.isFinite(hours) || hours <= 0) return 24;
  return Math.min(Math.floor(hours), 168);
}

function parseCliArgs(argv) {
  const options = { hours: 24, fixtureDir: "", now: "" };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--hours") {
      options.hours = argv[index + 1];
      index += 1;
    } else if (arg === "--fixture-dir") {
      options.fixtureDir = argv[index + 1] || "";
      index += 1;
    } else if (arg === "--now") {
      options.now = argv[index + 1] || "";
      index += 1;
    }
  }
  return options;
}

function listWafLogObjects(bucket, prefix) {
  const listPrefix = prefix ? `${prefix}/AWSLogs/` : "AWSLogs/";
  const keys = [];
  let continuationToken;

  do {
    const args = [
      "s3api",
      "list-objects-v2",
      "--bucket",
      bucket,
      "--prefix",
      listPrefix,
      "--output",
      "json",
    ];
    if (continuationToken) {
      args.push("--continuation-token", continuationToken);
    }
    const parsed = JSON.parse(runAws(args) || "{}");
    for (const object of parsed.Contents || []) {
      if (object?.Key) keys.push(object.Key);
    }
    continuationToken = parsed.IsTruncated ? parsed.NextContinuationToken : undefined;
  } while (continuationToken);

  return keys.map((key) => ({ key, path: "" }));
}

function listFixtureObjects(fixtureDir) {
  const files = [];
  walkFiles(fixtureDir, files);
  return files
    .filter((path) => path.endsWith(".log.gz"))
    .map((path) => ({
      key: relative(fixtureDir, path).split("\\").join("/"),
      path,
    }));
}

function walkFiles(dir, files) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(path, files);
    } else if (entry.isFile()) {
      files.push(path);
    }
  }
}

function downloadObject(bucket, key, destination) {
  runAws(["s3api", "get-object", "--bucket", bucket, "--key", key, destination]);
}

function gunzipLogFile(path) {
  return gunzipSync(readFileSync(path)).toString("utf8");
}

function recordInWindow(record, folderTime, startTime, endTime) {
  const timestampMs = Number(record?.timestamp);
  if (Number.isFinite(timestampMs)) {
    return timestampMs >= startTime.getTime() && timestampMs <= endTime.getTime();
  }
  const folderMs = folderTime.getTime();
  return folderMs >= startTime.getTime() && folderMs <= endTime.getTime() + LATE_DELIVERY_MS;
}

function mapHeaders(headers) {
  if (!Array.isArray(headers)) return [];
  return headers.map((header) => ({
    Name: header?.name ?? header?.Name ?? "",
    Value: header?.value ?? header?.Value ?? "",
  }));
}

function webAclFromId(webaclId) {
  const text = String(webaclId || "");
  const match = text.match(/:webacl\/([^/]+)\//i);
  if (match) return match[1];
  return text.split("/").filter(Boolean).pop() || "unknown";
}

function runAws(args) {
  try {
    return execFileSync("aws", args, {
      encoding: "utf-8",
      maxBuffer: AWS_MAX_BUFFER,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const detail = sanitizeText(err?.stderr || err?.message || "aws command failed", 200);
    throw new Error(detail || "aws command failed");
  }
}

function headerValue(headers, name) {
  const match = headers.find((header) => String(header?.Name || "").toLowerCase() === name);
  return match?.Value || "";
}

function bump(map, key) {
  map.set(key, (map.get(key) || 0) + 1);
}

function topEntries(map, limit) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
    .slice(0, limit)
    .map(([name, count]) => ({ name, count }));
}

function removeRawDump() {
  try {
    unlinkSync(RAW_PATH);
  } catch {
    // Previous raw dumps are optional to remove.
  }
}

function removeSanitizedDump() {
  try {
    unlinkSync(SANITIZED_PATH);
  } catch {
    // A previous sanitized dump is optional to remove.
  }
}

function writeCliResult(result, exitCode) {
  process.stdout.write(
    `${JSON.stringify({
      ok: Boolean(result?.ok),
      message: sanitizeText(result?.message || "", 240),
      bucket: result?.bucket || "",
      objectCount: Number(result?.objectCount) || 0,
      recordCount: Number(result?.recordCount) || 0,
      truncated: Boolean(result?.truncated),
    })}\n`
  );
  process.exitCode = exitCode;
}

async function main() {
  try {
    const result = runFetch(parseCliArgs(process.argv.slice(2)));
    writeCliResult(result, 0);
  } catch (err) {
    removeRawDump();
    removeSanitizedDump();
    writeCliResult(
      {
        ok: false,
        message: sanitizeText(err?.message || "fetch failed", 240),
        bucket: "",
        objectCount: 0,
        recordCount: 0,
        truncated: false,
        sanitized: null,
      },
      1
    );
  }
}

const invokedDirectly =
  Boolean(process.argv[1]) && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (invokedDirectly) {
  await main();
}
// Cursor: end
