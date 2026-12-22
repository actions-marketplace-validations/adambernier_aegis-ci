use std::collections::BTreeMap;
use std::fmt;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const TOOL_NAME: &str = "aegis-ci";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const TOOL_INFO_URI: &str = "https://github.com/adambernier/aegis-ci";
const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "note",
        }
    }

    pub const fn sarif_security_severity(self) -> &'static str {
        match self {
            Self::Critical => "9.5",
            Self::High => "8.0",
            Self::Medium => "5.5",
            Self::Low => "2.5",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    Unicode,
    AiConfig,
    Cve,
    Event,
    Workflow,
    SupplyChain,
}

impl CheckKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unicode => "unicode",
            Self::AiConfig => "ai_config",
            Self::Cve => "cve",
            Self::Event => "event",
            Self::Workflow => "workflow",
            Self::SupplyChain => "supply_chain",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Urgency {
    Malware,
    Kev,
    Epss,
    Recent,
}

impl Urgency {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Malware => "MALWARE",
            Self::Kev => "KEV",
            Self::Epss => "EPSS",
            Self::Recent => "RECENT",
        }
    }
}

impl fmt::Display for Urgency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
    Github,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub check: CheckKind,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urgency: Vec<Urgency>,
    pub title: String,
    pub message: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl Finding {
    fn location_display(&self) -> String {
        match (self.line, self.column) {
            (Some(line), Some(col)) => format!("{}:{}:{}", self.path, line, col),
            (Some(line), None) => format!("{}:{}", self.path, line),
            _ => self.path.clone(),
        }
    }

    fn has_urgency(&self, target: Urgency) -> bool {
        self.urgency.contains(&target)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuppressedFinding {
    pub finding: Finding,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressedFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

pub(crate) fn cmp_findings(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    b.severity
        .cmp(&a.severity)
        .then_with(|| {
            b.has_urgency(Urgency::Malware)
                .cmp(&a.has_urgency(Urgency::Malware))
        })
        .then_with(|| {
            b.has_urgency(Urgency::Kev)
                .cmp(&a.has_urgency(Urgency::Kev))
        })
        .then_with(|| {
            b.has_urgency(Urgency::Epss)
                .cmp(&a.has_urgency(Urgency::Epss))
        })
        .then_with(|| {
            b.has_urgency(Urgency::Recent)
                .cmp(&a.has_urgency(Urgency::Recent))
        })
        .then_with(|| a.path.cmp(&b.path))
        .then_with(|| a.line.cmp(&b.line))
        .then_with(|| a.column.cmp(&b.column))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
}

impl ScanReport {
    pub fn new(target: impl Into<String>, files_scanned: usize) -> Self {
        Self {
            tool: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            target: target.into(),
            files_scanned,
            findings: Vec::new(),
            suppressed: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub fn sort_findings(&mut self) {
        self.findings.sort_by(cmp_findings);
        self.suppressed
            .sort_by(|a, b| cmp_findings(&a.finding, &b.finding));
    }

    pub fn exceeds_threshold(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }

    pub fn count_at_or_above(&self, threshold: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= threshold)
            .count()
    }

    pub fn render(&self, format: OutputFormat) -> Result<String, serde_json::Error> {
        self.render_with_options(format, false)
    }

    pub fn render_with_options(
        &self,
        format: OutputFormat,
        show_suppressed: bool,
    ) -> Result<String, serde_json::Error> {
        match format {
            OutputFormat::Text => Ok(self.render_text_with_options(show_suppressed)),
            OutputFormat::Json => self.render_json(),
            OutputFormat::Sarif => self.render_sarif(),
            OutputFormat::Github => Ok(self.render_github_annotations()),
        }
    }

    /// Render active findings as native GitHub Actions workflow annotation commands
    /// (`::error`, `::warning`, `::notice`) for inline PR diff comments.
    pub fn render_github_annotations(&self) -> String {
        let mut out = String::new();
        for finding in &self.findings {
            let level = match finding.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low => "notice",
            };

            let mut props = Vec::new();
            let is_virtual = finding.path.is_empty()
                || finding.path == "stdin"
                || finding.path.starts_with("github:");
            if !is_virtual {
                let normalized_file = normalize_artifact_uri(&finding.path);
                props.push(format!("file={}", escape_github_property(&normalized_file)));
                if let Some(line) = finding.line.filter(|&l| l > 0) {
                    props.push(format!("line={line}"));
                    if let Some(col) = finding.column.filter(|&c| c > 0) {
                        props.push(format!("col={col}"));
                    }
                }
            }

            let mut title = format!("[{}]", finding.severity.label());
            for tag in &finding.urgency {
                title.push_str(&format!(" [{}]", tag.label()));
            }
            title.push_str(&format!(" {} — {}", finding.rule_id, finding.title));
            props.push(format!("title={}", escape_github_property(&title)));

            let mut body = finding.message.clone();
            if let Some(remediation) = &finding.remediation {
                body.push_str(" | Remediation: ");
                body.push_str(remediation);
            }

            out.push_str(&format!(
                "::{level} {}::{}\n",
                props.join(","),
                escape_github_data(&body)
            ));
        }
        out
    }

    pub fn render_text(&self) -> String {
        self.render_text_with_options(false)
    }

    pub fn render_text_with_options(&self, show_suppressed: bool) -> String {
        let mut out = String::new();
        if self.findings.is_empty() {
            if self.suppressed.is_empty() {
                out.push_str(&format!(
                    "{}: 0 findings ({} files scanned)\n",
                    self.tool, self.files_scanned
                ));
            } else {
                out.push_str(&format!(
                    "{}: 0 findings ({} suppressed, {} files scanned)\n",
                    self.tool,
                    self.suppressed.len(),
                    self.files_scanned
                ));
            }
        } else {
            if self.suppressed.is_empty() {
                out.push_str(&format!(
                    "{}: {} finding(s) across {} files scanned\n\n",
                    self.tool,
                    self.findings.len(),
                    self.files_scanned
                ));
            } else {
                out.push_str(&format!(
                    "{}: {} finding(s) ({} suppressed) across {} files scanned\n\n",
                    self.tool,
                    self.findings.len(),
                    self.suppressed.len(),
                    self.files_scanned
                ));
            }

            for finding in &self.findings {
                out.push_str(&format!("[{}]", finding.severity.label()));
                for tag in &finding.urgency {
                    out.push_str(&format!(" [{}]", tag.label()));
                }
                out.push_str(&format!(
                    " {} {} — {}\n",
                    finding.rule_id,
                    finding.location_display(),
                    finding.title
                ));
                out.push_str(&format!("  {}\n", finding.message));
                if let Some(remediation) = &finding.remediation {
                    out.push_str(&format!("  Remediation: {remediation}\n"));
                }
            }
        }

        if show_suppressed && !self.suppressed.is_empty() {
            out.push_str(&format!(
                "\nSuppressed findings ({}):\n",
                self.suppressed.len()
            ));
            for sup in &self.suppressed {
                let finding = &sup.finding;
                out.push_str(&format!(
                    "[SUPPRESSED] [{}] {} {} — {}\n",
                    finding.severity.label(),
                    finding.rule_id,
                    finding.location_display(),
                    finding.title
                ));
                match &sup.expires {
                    Some(exp) => {
                        out.push_str(&format!("  Reason: {} (expires {exp})\n", sup.reason))
                    }
                    None => out.push_str(&format!("  Reason: {}\n", sup.reason)),
                }
            }
        }

        out
    }

    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        let mut s = serde_json::to_string_pretty(self)?;
        s.push('\n');
        Ok(s)
    }

    /// Render a GitHub-Flavored Markdown job summary suitable for `$GITHUB_STEP_SUMMARY`.
    pub fn render_markdown_summary(&self, heading: &str) -> String {
        let mut out = String::new();
        out.push_str(&format!("### {heading}\n\n"));

        if self.findings.is_empty() {
            if self.suppressed.is_empty() {
                out.push_str(&format!(
                    "**0 findings** across {} item(s) scanned.\n",
                    self.files_scanned
                ));
            } else {
                out.push_str(&format!(
                    "**0 active findings** ({} suppressed) across {} item(s) scanned.\n",
                    self.suppressed.len(),
                    self.files_scanned
                ));
            }
            return out;
        }

        if self.suppressed.is_empty() {
            out.push_str(&format!(
                "**{} finding(s)** across {} item(s) scanned:\n\n",
                self.findings.len(),
                self.files_scanned
            ));
        } else {
            out.push_str(&format!(
                "**{} active finding(s)** ({} suppressed) across {} item(s) scanned:\n\n",
                self.findings.len(),
                self.suppressed.len(),
                self.files_scanned
            ));
        }

        out.push_str("| Severity | Urgency | Rule | Location | Summary |\n");
        out.push_str("| --- | --- | --- | --- | --- |\n");

        const MAX_SUMMARY_ROWS: usize = 50;
        for finding in self.findings.iter().take(MAX_SUMMARY_ROWS) {
            let urgency = if finding.urgency.is_empty() {
                "—".to_string()
            } else {
                finding
                    .urgency
                    .iter()
                    .map(|u| format!("`{}`", u.label()))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let loc = escape_md_cell(&finding.location_display());
            let title = escape_md_cell(&finding.title);
            let rule = escape_md_cell(&finding.rule_id);
            out.push_str(&format!(
                "| **{}** | {} | `{}` | `{}` | {} |\n",
                finding.severity.label(),
                urgency,
                rule,
                loc,
                title
            ));
        }

        if self.findings.len() > MAX_SUMMARY_ROWS {
            out.push_str(&format!(
                "\n*…and {} additional finding(s). See workflow logs or SARIF output for full details.*\n",
                self.findings.len() - MAX_SUMMARY_ROWS
            ));
        }

        let upgrade_section = render_grouped_upgrade_commands(&self.findings);
        if !upgrade_section.is_empty() {
            out.push_str(&upgrade_section);
        }

        out
    }

    pub fn render_sarif(&self) -> Result<String, serde_json::Error> {
        let mut rules_map: BTreeMap<&str, (Severity, Value)> = BTreeMap::new();
        for finding in self
            .findings
            .iter()
            .chain(self.suppressed.iter().map(|s| &s.finding))
        {
            match rules_map.get_mut(finding.rule_id.as_str()) {
                Some((existing_sev, rule_val)) => {
                    if finding.severity > *existing_sev {
                        *existing_sev = finding.severity;
                        rule_val["defaultConfiguration"]["level"] =
                            json!(finding.severity.sarif_level());
                        rule_val["properties"]["security-severity"] =
                            json!(finding.severity.sarif_security_severity());
                    }
                }
                None => {
                    rules_map.insert(
                        finding.rule_id.as_str(),
                        (
                            finding.severity,
                            json!({
                                "id": finding.rule_id,
                                "name": finding.title,
                                "shortDescription": {
                                    "text": finding.title
                                },
                                "defaultConfiguration": {
                                    "level": finding.severity.sarif_level()
                                },
                                "properties": {
                                    "check": finding.check.as_str(),
                                    "security-severity": finding.severity.sarif_security_severity()
                                }
                            }),
                        ),
                    );
                }
            }
        }

        let rules: Vec<Value> = rules_map.into_values().map(|(_, v)| v).collect();
        let mut results: Vec<Value> = self
            .findings
            .iter()
            .map(|finding| finding_to_sarif_result(finding, None))
            .collect();
        results.extend(
            self.suppressed
                .iter()
                .map(|sup| finding_to_sarif_result(&sup.finding, Some(sup))),
        );

        let sarif = json!({
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": self.tool,
                        "version": self.version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules
                    }
                },
                "results": results
            }]
        });

        let mut s = serde_json::to_string_pretty(&sarif)?;
        s.push('\n');
        Ok(s)
    }
}

fn finding_to_sarif_result(finding: &Finding, suppression: Option<&SuppressedFinding>) -> Value {
    let mut physical_location = json!({
        "artifactLocation": {
            "uri": normalize_artifact_uri(&finding.path)
        }
    });

    if let Some(line) = finding.line {
        let mut region = json!({ "startLine": line });
        if let Some(col) = finding.column {
            region["startColumn"] = json!(col);
        }
        physical_location["region"] = region;
    }

    let mut message_text = format!("{}: {}", finding.title, finding.message);
    if let Some(remediation) = &finding.remediation {
        message_text.push_str(&format!(" Remediation: {remediation}"));
    }

    let mut props = json!({
        "severity": finding.severity.as_str(),
        "security-severity": finding.severity.sarif_security_severity(),
        "check": finding.check.as_str(),
    });
    if !finding.urgency.is_empty() {
        props["urgency"] = json!(finding.urgency);
    }
    if let Some(remediation) = &finding.remediation {
        props["remediation"] = json!(remediation);
    }
    if let Some(details) = &finding.details {
        props["details"] = details.clone();
    }

    let mut result = json!({
        "ruleId": finding.rule_id,
        "level": finding.severity.sarif_level(),
        "message": {
            "text": message_text
        },
        "locations": [{
            "physicalLocation": physical_location
        }],
        "properties": props
    });

    if let Some(sup) = suppression {
        let justification = match &sup.expires {
            Some(exp) => format!("{} (expires {})", sup.reason, exp),
            None => sup.reason.clone(),
        };
        result["suppressions"] = json!([{
            "kind": "external",
            "status": "accepted",
            "justification": justification,
        }]);
    }

    result
}

fn render_grouped_upgrade_commands(findings: &[Finding]) -> String {
    // Group by (normalized lockfile path, ecosystem) -> package -> highest recommended fixed version.
    let mut groups: BTreeMap<(String, String), BTreeMap<String, String>> = BTreeMap::new();

    for f in findings {
        if f.check != CheckKind::Cve {
            continue;
        }
        let Some(details) = f.details.as_ref() else {
            continue;
        };
        let Some(eco) = details.get("ecosystem").and_then(Value::as_str) else {
            continue;
        };
        if eco.eq_ignore_ascii_case("GitHub Actions") {
            continue;
        }
        let Some(pkg) = details
            .get("package")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(fixed) = details
            .get("recommended_fixed")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let path = normalize_artifact_uri(&f.path);
        let entry = groups
            .entry((path, eco.to_string()))
            .or_default()
            .entry(pkg.to_string());
        entry
            .and_modify(|cur| {
                if cmp_simple_versions(fixed, cur) == std::cmp::Ordering::Greater {
                    *cur = fixed.to_string();
                }
            })
            .or_insert_with(|| fixed.to_string());
    }

    if groups.is_empty() {
        return String::new();
    }

    let mut out = String::from("\n#### Suggested Upgrade Commands\n");
    for ((path, eco), pkgs) in groups {
        let file_name = path
            .rsplit('/')
            .next()
            .unwrap_or(&path)
            .to_ascii_lowercase();
        let (lang, body) = if file_name == "cargo.lock" {
            let lines: Vec<String> = pkgs
                .iter()
                .map(|(p, v)| format!("cargo update -p {p} --precise {v}"))
                .collect();
            ("bash", lines.join("\n"))
        } else if file_name == "package-lock.json" {
            let specs: Vec<String> = pkgs.iter().map(|(p, v)| format!("{p}@{v}")).collect();
            ("bash", format!("npm install {}", specs.join(" ")))
        } else if file_name == "bun.lock" {
            let specs: Vec<String> = pkgs.iter().map(|(p, v)| format!("{p}@{v}")).collect();
            ("bash", format!("bun add {}", specs.join(" ")))
        } else if file_name == "pnpm-lock.yaml" {
            let specs: Vec<String> = pkgs.iter().map(|(p, v)| format!("{p}@{v}")).collect();
            ("bash", format!("pnpm up {}", specs.join(" ")))
        } else if file_name == "yarn.lock" {
            let specs: Vec<String> = pkgs.iter().map(|(p, v)| format!("{p}@{v}")).collect();
            ("bash", format!("yarn up {}", specs.join(" ")))
        } else if file_name == "uv.lock" {
            let specs: Vec<String> = pkgs
                .iter()
                .map(|(p, v)| format!("--upgrade-package \"{p}>={v}\""))
                .collect();
            ("bash", format!("uv lock {}", specs.join(" ")))
        } else if file_name == "poetry.lock" {
            let specs: Vec<String> = pkgs.iter().map(|(p, v)| format!("\"{p}@^{v}\"")).collect();
            ("bash", format!("poetry add {}", specs.join(" ")))
        } else if file_name == "go.mod" || file_name == "go.sum" {
            let specs: Vec<String> = pkgs
                .iter()
                .map(|(p, v)| {
                    if v.starts_with('v') {
                        format!("{p}@{v}")
                    } else {
                        format!("{p}@v{v}")
                    }
                })
                .collect();
            ("bash", format!("go get {} && go mod tidy", specs.join(" ")))
        } else if file_name.starts_with("requirements")
            && (file_name.ends_with(".txt") || file_name.ends_with(".in"))
        {
            let mut lines = vec![format!("# Pin updated versions in {path}:")];
            for (p, v) in &pkgs {
                lines.push(format!("{p}=={v}"));
            }
            ("text", lines.join("\n"))
        } else {
            let lines: Vec<String> = pkgs
                .iter()
                .map(|(p, v)| format!("{p} -> {v} ({eco})"))
                .collect();
            ("text", lines.join("\n"))
        };

        out.push_str(&format!("\n**`{path}`**\n```{lang}\n{body}\n```\n"));
    }

    out
}

fn cmp_simple_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parse_nums = |s: &str| -> Option<Vec<u64>> {
        let core = s
            .trim()
            .trim_start_matches('v')
            .split(['-', '+'])
            .next()
            .unwrap_or("");
        let mut out = Vec::new();
        for seg in core.split('.') {
            out.push(seg.parse::<u64>().ok()?);
        }
        (!out.is_empty()).then_some(out)
    };
    match (parse_nums(a), parse_nums(b)) {
        (Some(na), Some(nb)) => {
            let max_len = na.len().max(nb.len());
            for i in 0..max_len {
                let va = na.get(i).copied().unwrap_or(0);
                let vb = nb.get(i).copied().unwrap_or(0);
                match va.cmp(&vb) {
                    std::cmp::Ordering::Equal => continue,
                    other => return other,
                }
            }
            std::cmp::Ordering::Equal
        }
        _ => a.cmp(b),
    }
}

fn normalize_artifact_uri(path: &str) -> String {
    let mut normalized = path.replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized
}

fn escape_github_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_github_property(s: &str) -> String {
    escape_github_data(s)
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace('\n', " ").replace('\r', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(
        rule_id: &str,
        severity: Severity,
        urgency: Vec<Urgency>,
        path: &str,
        line: Option<usize>,
    ) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            check: CheckKind::Unicode,
            severity,
            urgency,
            title: "Sample finding".to_string(),
            message: "Detected suspicious content".to_string(),
            path: path.to_string(),
            line,
            column: None,
            remediation: Some("Remove the offending sequence".to_string()),
            details: None,
        }
    }

    #[test]
    fn sorts_by_severity_then_urgency_then_location() {
        let mut report = ScanReport::new(".", 4);
        report.findings.push(sample_finding(
            "unicode/zw",
            Severity::Medium,
            vec![],
            "b.rs",
            Some(10),
        ));
        report.findings.push(sample_finding(
            "cve/osv",
            Severity::Critical,
            vec![],
            "Cargo.lock",
            Some(20),
        ));
        report.findings.push(sample_finding(
            "cve/osv-epss",
            Severity::Critical,
            vec![Urgency::Epss],
            "Cargo.lock",
            Some(25),
        ));
        report.findings.push(sample_finding(
            "cve/osv",
            Severity::Critical,
            vec![Urgency::Kev, Urgency::Recent],
            "package-lock.json",
            Some(5),
        ));
        report.findings.push(sample_finding(
            "cve/MAL-2026-0001",
            Severity::Critical,
            vec![Urgency::Malware],
            "requirements.txt",
            Some(2),
        ));
        report.findings.push(sample_finding(
            "unicode/bidi",
            Severity::High,
            vec![],
            "a.rs",
            Some(1),
        ));

        report.sort_findings();

        let keys: Vec<(&str, Severity, &str)> = report
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.severity, f.path.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("cve/MAL-2026-0001", Severity::Critical, "requirements.txt"),
                ("cve/osv", Severity::Critical, "package-lock.json"),
                ("cve/osv-epss", Severity::Critical, "Cargo.lock"),
                ("cve/osv", Severity::Critical, "Cargo.lock"),
                ("unicode/bidi", Severity::High, "a.rs"),
                ("unicode/zw", Severity::Medium, "b.rs"),
            ]
        );
    }

    #[test]
    fn threshold_check_respects_severity_order() {
        let mut report = ScanReport::new(".", 2);
        report.findings.push(sample_finding(
            "actions/unpinned-tag",
            Severity::Medium,
            vec![],
            ".github/workflows/ci.yml",
            Some(12),
        ));

        assert!(!report.exceeds_threshold(Severity::High));
        assert!(report.exceeds_threshold(Severity::Medium));
        assert!(report.exceeds_threshold(Severity::Low));
    }

    #[test]
    fn renders_valid_sarif_2_1_0() {
        let mut report = ScanReport::new(".", 1);
        report.findings.push(sample_finding(
            "unicode/tag-block",
            Severity::Critical,
            vec![],
            "AGENTS.md",
            Some(3),
        ));

        let raw = report.render(OutputFormat::Sarif).expect("sarif renders");
        let parsed: Value = serde_json::from_str(&raw).expect("valid json");

        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], TOOL_NAME);
        assert_eq!(
            parsed["runs"][0]["results"][0]["ruleId"],
            "unicode/tag-block"
        );
        assert_eq!(parsed["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "AGENTS.md"
        );
        assert_eq!(
            parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            3
        );
    }

    #[test]
    fn renders_clean_text_when_empty() {
        let report = ScanReport::new(".", 12);
        let text = report.render(OutputFormat::Text).expect("text renders");
        assert_eq!(text, "aegis-ci: 0 findings (12 files scanned)\n");
    }

    #[test]
    fn renders_suppressed_findings_in_text_json_and_sarif() {
        let mut report = ScanReport::new(".", 5);
        report.suppressed.push(SuppressedFinding {
            finding: sample_finding(
                "ai-config/mcp-unpinned-runner",
                Severity::High,
                vec![],
                ".mcp.json",
                Some(6),
            ),
            reason: "Internal registry pins versions".to_string(),
            expires: Some("2027-02-01".to_string()),
        });

        assert!(!report.exceeds_threshold(Severity::High));

        let text_default = report.render_text();
        assert_eq!(
            text_default,
            "aegis-ci: 0 findings (1 suppressed, 5 files scanned)\n"
        );

        let text_shown = report.render_text_with_options(true);
        assert!(text_shown.contains("Suppressed findings (1):"));
        assert!(
            text_shown.contains("[SUPPRESSED] [HIGH] ai-config/mcp-unpinned-runner .mcp.json:6")
        );
        assert!(
            text_shown.contains("Reason: Internal registry pins versions (expires 2027-02-01)")
        );

        let json_raw = report.render_json().expect("json renders");
        let json_val: Value = serde_json::from_str(&json_raw).expect("valid json");
        assert_eq!(json_val["findings"].as_array().unwrap().len(), 0);
        assert_eq!(json_val["suppressed"].as_array().unwrap().len(), 1);
        assert_eq!(
            json_val["suppressed"][0]["reason"],
            "Internal registry pins versions"
        );

        let sarif_raw = report.render_sarif().expect("sarif renders");
        let sarif_val: Value = serde_json::from_str(&sarif_raw).expect("valid sarif");
        assert_eq!(
            sarif_val["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let result = &sarif_val["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "ai-config/mcp-unpinned-runner");
        assert_eq!(result["suppressions"][0]["kind"], "external");
        assert_eq!(result["suppressions"][0]["status"], "accepted");
        assert_eq!(
            result["suppressions"][0]["justification"],
            "Internal registry pins versions (expires 2027-02-01)"
        );
    }

    #[test]
    fn renders_markdown_summary_for_empty_and_populated_reports() {
        let empty = ScanReport::new(".", 10);
        let md_empty = empty.render_markdown_summary("aegis-ci Scan");
        assert!(md_empty.contains("### aegis-ci Scan"));
        assert!(md_empty.contains("**0 findings** across 10 item(s) scanned."));

        let mut populated = ScanReport::new(".", 3);
        populated.findings.push(sample_finding(
            "cve/MAL-2026-0001",
            Severity::Critical,
            vec![Urgency::Malware],
            "package-lock.json",
            Some(12),
        ));
        let md = populated.render_markdown_summary("aegis-ci PR Diff");
        assert!(md.contains("| Severity | Urgency | Rule | Location | Summary |"));
        assert!(md.contains("| **CRITICAL** | `MALWARE` | `cve/MAL-2026-0001` | `package-lock.json:12` | Sample finding |"));
    }

    #[test]
    fn sarif_includes_security_severity_and_normalizes_artifact_uri() {
        let mut report = ScanReport::new(".", 4);
        report.findings.push(sample_finding(
            "unicode/tag-block",
            Severity::Critical,
            vec![],
            "./src\\main.rs",
            Some(1),
        ));
        report.findings.push(sample_finding(
            "actions/unpinned-branch",
            Severity::High,
            vec![],
            ".github/workflows/ci.yml",
            Some(2),
        ));
        report.findings.push(sample_finding(
            "unicode/zero-width",
            Severity::Medium,
            vec![],
            "README.md",
            Some(3),
        ));
        report.findings.push(sample_finding(
            "actions/unpinned-tag",
            Severity::Low,
            vec![],
            "ci.yml",
            Some(4),
        ));

        let raw = report.render_sarif().expect("sarif renders");
        let parsed: Value = serde_json::from_str(&raw).expect("valid json");
        let results = parsed["runs"][0]["results"].as_array().unwrap();
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/main.rs"
        );
        assert_eq!(results[0]["properties"]["security-severity"], "9.5");
        assert_eq!(results[1]["properties"]["security-severity"], "8.0");
        assert_eq!(results[2]["properties"]["security-severity"], "5.5");
        assert_eq!(results[3]["properties"]["security-severity"], "2.5");

        let rules = parsed["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        let tag_rule = rules
            .iter()
            .find(|r| r["id"] == "unicode/tag-block")
            .unwrap();
        assert_eq!(tag_rule["properties"]["security-severity"], "9.5");
    }

    #[test]
    fn markdown_summary_includes_grouped_deduplicated_upgrade_commands() {
        let mk_cve = |path: &str, eco: &str, pkg: &str, fixed: &str| Finding {
            rule_id: "cve/GHSA-1".to_string(),
            check: CheckKind::Cve,
            severity: Severity::High,
            urgency: vec![],
            title: format!("Vuln {pkg}"),
            message: "msg".to_string(),
            path: path.to_string(),
            line: Some(1),
            column: None,
            remediation: None,
            details: Some(json!({
                "ecosystem": eco,
                "package": pkg,
                "recommended_fixed": fixed,
            })),
        };

        let mut report = ScanReport::new(".", 4);
        report.findings = vec![
            mk_cve("package-lock.json", "npm", "axios", "1.7.4"),
            mk_cve("package-lock.json", "npm", "axios", "1.7.9"),
            mk_cve("Cargo.lock", "crates.io", "serde", "1.0.219"),
            mk_cve("uv.lock", "PyPI", "fastapi", "0.115.6"),
            mk_cve("go.mod", "Go", "golang.org/x/net", "0.33.0"),
        ];
        let md = report.render_markdown_summary("Summary");
        assert!(md.contains("#### Suggested Upgrade Commands"));
        assert!(md.contains("npm install axios@1.7.9"));
        assert!(!md.contains("axios@1.7.4"));
        assert!(md.contains("cargo update -p serde --precise 1.0.219"));
        assert!(md.contains("uv lock --upgrade-package \"fastapi>=0.115.6\""));
        assert!(md.contains("go get golang.org/x/net@v0.33.0 && go mod tidy"));

        let empty_fix = ScanReport::new(".", 1);
        assert!(
            !empty_fix
                .render_markdown_summary("Summary")
                .contains("Suggested Upgrade Commands")
        );
    }
}
