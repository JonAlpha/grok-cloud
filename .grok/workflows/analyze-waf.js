/**
 * ---
 * name: analyze-waf
 * description: Fetch and analyze AWS WAF logs in parallel for anomalies, blocks, and attack patterns
 * phase: Fetch -- Retrieve WAF logs from CloudWatch or S3 for the requested timeframe
 * phase: Analyze -- Parallel specialist agents inspect IPs, URI targets, and rule triggers
 * phase: Report -- Synthesize findings and recommend WAF rule updates
 * ---
 */
export default async function analyzeWaf(args) {
  const queryWindow = args?.query || "last 24 hours";

  // Phase 1: Fetch raw log summary / sampled blocked requests via AWS CLI
  const fetchTask = await host
    .agent(
      `Using the AWS CLI in this cloud environment, fetch AWS WAF blocked requests and top rule matches for the ${queryWindow}. Save the raw JSON output to /tmp/waf_sample.json and summarize the log volume and WebACL names found.`,
      { label: "Fetch/aws-logs", readonly: false }
    )
    .wait();

  if (fetchTask.status !== "completed") {
    return `Failed to fetch AWS WAF logs: ${fetchTask.text}`;
  }

  // Phase 2: Fan out parallel specialist subagents to analyze /tmp/waf_sample.json
  const analysisAngles = [
    "Top offending source IPs, ASNs, and geographic concentration (look for distributed botnets or single-IP floods)",
    "Targeted URIs, HTTP methods, and payload signatures (SQLi, XSS, path traversal, or API abuse)",
    "Triggered WAF rules, rate-based rule thresholds, and potential false positives on legitimate user agents"
  ];

  const findings = await Promise.all(
    analysisAngles.map((angle, idx) =>
      host
        .agent(
          `Read /tmp/waf_sample.json. Analyze specifically for: ${angle}. Cite exact IP addresses, rule IDs, and request counts.`,
          { label: `Analyze/angle-${idx + 1}`, readonly: true }
        )
        .wait()
    )
  );

  const validNotes = findings
    .filter((f) => f.status === "completed")
    .map((f) => f.text)
    .join("\n\n---\n\n");

  // Phase 3: Merge into an executive security report
  const report = await host
    .agent(
      `Synthesize these AWS WAF log analyses into a clear security incident report for the ${queryWindow}. Include: 1) Executive Summary, 2) Top Attack Vectors & Offending IPs, and 3) Actionable AWS WAF rule adjustments.\n\n${validNotes}`,
      { label: "Report/synthesize", readonly: true }
    )
    .wait();

  return report.text;
}
