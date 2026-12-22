use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::json;
use yaml_rust2::yaml::Hash as YamlHash;
use yaml_rust2::{Yaml, YamlLoader};

use crate::finding::{CheckKind, Finding, Severity};
use crate::inventory::{Component, Ecosystem};

/// Returns true if `rel_path` is a GitHub Actions workflow YAML file.
pub fn is_workflow_path(rel_path: &str) -> bool {
    let lower = rel_path.trim_start_matches("./").to_ascii_lowercase();
    let in_workflows =
        lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/");
    in_workflows && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

/// Returns true if `rel_path` is a GitHub Actions composite action file
/// (`action.yml`, `action.yaml`, or `.github/actions/**/action.{yml,yaml}`).
pub fn is_composite_action_path(rel_path: &str) -> bool {
    let lower = rel_path
        .trim_start_matches("./")
        .replace('\\', "/")
        .to_ascii_lowercase();
    if matches!(lower.as_str(), "action.yml" | "action.yaml") {
        return true;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(file_name, "action.yml" | "action.yaml")
        && (lower.starts_with(".github/actions/") || lower.contains("/.github/actions/"))
}

/// Returns true if `rel_path` is a GitHub Actions workflow or composite action YAML file.
pub fn is_workflow_or_action_path(rel_path: &str) -> bool {
    is_workflow_path(rel_path) || is_composite_action_path(rel_path)
}

static USES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r##"^\s*(?:-\s+)?uses\s*:\s*['"]?([^'"#\s]+)['"]?"##).unwrap());

static GITHUB_EXPR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{\{([\s\S]*?)\}\}").unwrap());

static UNTRUSTED_EXPR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bgithub\.(head_ref|event\.(pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|issue\.(title|body)|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|head_commit\.(message|author\.(name|email))|commits(?:\[[^\]]*\]|\.\*)\.(message|author\.(name|email))|pages(?:\[[^\]]*\]|\.\*)\.page_name|workflow_run\.(head_branch|display_title|head_commit\.message)))\b",
    )
    .unwrap()
});

static COMPOSITE_INPUT_EXPR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\binputs\.[a-z0-9_-]+\b").unwrap());

static GH_RUN_DOWNLOAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bgh\s+run\s+download\b").unwrap());

static GH_PR_CHECKOUT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bgh\s+pr\s+checkout\b").unwrap());

static ARTIFACT_EXEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[\s;&|])\./|\b(?:sh|bash|zsh|python[23]?|node|npm|pnpm|yarn|cargo|make|tar|unzip)\s+",
    )
    .unwrap()
});

const HIGH_RISK_UNTRUSTED_SCOPES: &[&str] = &[
    "contents",
    "actions",
    "id-token",
    "packages",
    "security-events",
];

const REPO_WRITE_SCOPES: &[&str] = &["contents", "actions", "packages", "security-events"];

const UNTRUSTED_AI_AGENT_TRIGGERS: &[&str] = &[
    "issue_comment",
    "issues",
    "pull_request_target",
    "pull_request_review_comment",
    "discussion",
    "discussion_comment",
];

const AI_AGENT_ACTION_PREFIXES: &[&str] = &[
    "anthropics/claude-code-action@",
    "openai/codex-action@",
    "google-github-actions/run-gemini-cli@",
    "github/copilot-swe-agent@",
    "sweepai/sweep@",
    "openhands/openhands-action@",
];

/// Extract `GitHub Actions` `uses:` references and emit static security/hygiene findings
/// for unpinned refs, script injection (`${{ github.event.* }}` in `run:`/`github-script`),
/// `pull_request_target` PR-head checkouts ("Pwn Request"), and dangerous permissions.
pub fn parse_workflow(rel_path: &str, content: &str) -> (Vec<Component>, Vec<Finding>) {
    let (components, findings, _warnings) = parse_workflow_with_warnings(rel_path, content);
    (components, findings)
}

/// Same as [`parse_workflow`], also returning warnings (e.g., when workflow YAML fails to parse).
pub fn parse_workflow_with_warnings(
    rel_path: &str,
    content: &str,
) -> (Vec<Component>, Vec<Finding>, Vec<String>) {
    let mut components = Vec::new();
    let mut findings = Vec::new();
    let mut warnings = Vec::new();

    match YamlLoader::load_from_str(content) {
        Ok(docs) => {
            if let Some(doc) = docs.into_iter().next()
                && let Some(root) = doc.as_hash()
            {
                if is_composite_action_path(rel_path) {
                    scan_composite_action_yaml(
                        rel_path,
                        content,
                        root,
                        &mut components,
                        &mut findings,
                    );
                } else {
                    scan_workflow_yaml(rel_path, content, root, &mut components, &mut findings);
                }
            }
        }
        Err(err) => {
            warnings.push(format!(
                "failed to parse workflow YAML {rel_path}: {err}; script-injection, pull_request_target, and permissions checks skipped"
            ));
            scan_uses_lines_fallback(rel_path, content, &mut components, &mut findings);
        }
    }

    (components, findings, warnings)
}

fn scan_uses_lines_fallback(
    rel_path: &str,
    content: &str,
    components: &mut Vec<Component>,
    findings: &mut Vec<Finding>,
) {
    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(caps) = USES_RE.captures(line) else {
            continue;
        };
        record_uses_ref(
            rel_path,
            caps[1].trim(),
            Some(line_num),
            components,
            findings,
        );
    }
}

fn record_uses_ref(
    rel_path: &str,
    uses_ref: &str,
    line_num: Option<usize>,
    components: &mut Vec<Component>,
    findings: &mut Vec<Finding>,
) {
    let uses_ref = uses_ref.trim();
    // Ignore local relative actions (`./.github/actions/foo`) and Docker refs (`docker://...`)
    if uses_ref.starts_with("./")
        || uses_ref.starts_with("../")
        || uses_ref.starts_with("docker://")
    {
        return;
    }

    let Some((action_path, git_ref)) = uses_ref.rsplit_once('@') else {
        return;
    };
    if action_path.is_empty() || git_ref.is_empty() {
        return;
    }

    // Canonical GitHub repo is `owner/repo` (strip optional `/subpath` for OSV lookup).
    let mut segments = action_path.split('/');
    let (Some(owner), Some(repo)) = (segments.next(), segments.next()) else {
        return;
    };
    let canonical_repo = format!("{owner}/{repo}");

    let is_full_sha = is_full_commit_sha(git_ref);
    components.push(Component {
        ecosystem: Ecosystem::GitHubActions,
        name: canonical_repo.clone(),
        version: git_ref.to_string(),
        commit: if is_full_sha {
            Some(git_ref.to_string())
        } else {
            None
        },
        path: rel_path.to_string(),
        line: line_num,
        dev: false,
        optional: false,
        dependency_path: None,
    });

    if !is_full_sha {
        if is_version_tag(git_ref) {
            findings.push(Finding {
                rule_id: "actions/unpinned-tag".to_string(),
                check: CheckKind::Workflow,
                severity: Severity::Medium,
                urgency: Vec::new(),
                title: "GitHub Action pinned to mutable version tag".to_string(),
                message: format!(
                    "Workflow references `{uses_ref}` using mutable tag `{git_ref}` instead of an immutable 40-character commit SHA."
                ),
                path: rel_path.to_string(),
                line: line_num,
                column: None,
                remediation: Some(format!(
                    "Pin `{action_path}` to a full 40-character commit SHA (e.g., `uses: {action_path}@<commit-sha> # {git_ref}`)."
                )),
                details: Some(json!({
                    "action": canonical_repo,
                    "uses": uses_ref,
                    "ref": git_ref,
                })),
            });
        } else {
            findings.push(Finding {
                rule_id: "actions/unpinned-branch".to_string(),
                check: CheckKind::Workflow,
                severity: Severity::High,
                urgency: Vec::new(),
                title: "GitHub Action pinned to floating branch or non-version ref".to_string(),
                message: format!(
                    "Workflow references `{uses_ref}` using floating ref `{git_ref}`, allowing immediate upstream supply-chain takeover."
                ),
                path: rel_path.to_string(),
                line: line_num,
                column: None,
                remediation: Some(format!(
                    "Pin `{action_path}` to an immutable 40-character commit SHA instead of `{git_ref}`."
                )),
                details: Some(json!({
                    "action": canonical_repo,
                    "uses": uses_ref,
                    "ref": git_ref,
                })),
            });
        }
    }
}

fn scan_composite_action_yaml(
    rel_path: &str,
    content: &str,
    root: &YamlHash,
    components: &mut Vec<Component>,
    findings: &mut Vec<Finding>,
) {
    let Some(runs) = map_get_str(root, "runs").and_then(Yaml::as_hash) else {
        return;
    };
    let is_composite = map_get_str(runs, "using")
        .and_then(Yaml::as_str)
        .is_some_and(|u| u.trim().eq_ignore_ascii_case("composite"));
    if !is_composite {
        return;
    }
    let Some(steps) = map_get_str(runs, "steps").and_then(Yaml::as_vec) else {
        return;
    };

    let mut search_after_line: usize = 0;
    let mut uses_search_after_line: usize = 0;

    for step in steps {
        let Some(step_map) = step.as_hash() else {
            continue;
        };

        let uses_str = map_get_str(step_map, "uses")
            .and_then(Yaml::as_str)
            .map(str::trim);

        if let Some(uses) = uses_str {
            let line = find_uses_line(content, uses, uses_search_after_line)
                .or_else(|| find_uses_line(content, uses, 0));
            if let Some(ln) = line {
                uses_search_after_line = ln.saturating_add(1);
            }
            record_uses_ref(rel_path, uses, line, components, findings);
        }

        if let Some(run_script) = map_get_str(step_map, "run").and_then(Yaml::as_str) {
            scan_script_injection(
                rel_path,
                content,
                "composite",
                "run",
                run_script,
                true,
                &mut search_after_line,
                findings,
            );
        }

        if let Some(uses) = uses_str
            && uses
                .to_ascii_lowercase()
                .starts_with("actions/github-script@")
            && let Some(script) = map_get_str(step_map, "with")
                .and_then(Yaml::as_hash)
                .and_then(|w| map_get_str(w, "script"))
                .and_then(Yaml::as_str)
        {
            scan_script_injection(
                rel_path,
                content,
                "composite",
                "actions/github-script",
                script,
                true,
                &mut search_after_line,
                findings,
            );
        }
    }
}

fn has_write_permissions_in_scopes(perms: Option<&Yaml>, scopes: &[&str]) -> bool {
    let Some(perms) = perms else {
        return false;
    };
    if let Some(s) = perms.as_str() {
        return s.trim().eq_ignore_ascii_case("write-all");
    }
    if let Some(map) = perms.as_hash() {
        return map.iter().any(|(k, v)| {
            let Some(key) = k.as_str() else {
                return false;
            };
            let Some(val) = v.as_str() else {
                return false;
            };
            val.trim().eq_ignore_ascii_case("write")
                && scopes.iter().any(|s| key.eq_ignore_ascii_case(s))
        });
    }
    false
}

fn has_high_risk_write_permissions(perms: Option<&Yaml>) -> bool {
    has_write_permissions_in_scopes(perms, HIGH_RISK_UNTRUSTED_SCOPES)
}

fn has_repo_write_permissions(perms: Option<&Yaml>) -> bool {
    has_write_permissions_in_scopes(perms, REPO_WRITE_SCOPES)
}

fn has_workflow_run_repo_guard(if_expr: Option<&str>) -> bool {
    let Some(raw) = if_expr else {
        return false;
    };
    let normalized: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    const PATTERNS: &[&str] = &[
        "workflow_run.head_repository.full_name==github.repository",
        "github.repository==github.event.workflow_run.head_repository.full_name",
        "workflow_run.head_repository.id==github.repository_id",
        "github.repository_id==github.event.workflow_run.head_repository.id",
        "workflow_run.event=='push'",
        "workflow_run.event==\"push\"",
        "workflow_run.event=='workflow_dispatch'",
        "workflow_run.event==\"workflow_dispatch\"",
        "workflow_run.event=='schedule'",
        "workflow_run.event==\"schedule\"",
        "workflow_run.event=='release'",
        "workflow_run.event==\"release\"",
        "workflow_run.event!='pull_request'",
        "workflow_run.event!=\"pull_request\"",
    ];
    PATTERNS.iter().any(|p| normalized.contains(p))
}

fn extract_job_needs(job_map: &YamlHash) -> Vec<String> {
    let Some(needs) = map_get_str(job_map, "needs") else {
        return Vec::new();
    };
    match needs {
        Yaml::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_string()]
            }
        }
        Yaml::Array(items) => items
            .iter()
            .filter_map(Yaml::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn if_bypasses_needs_success(if_expr: Option<&str>) -> bool {
    let Some(raw) = if_expr else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    lower.contains("always(") || lower.contains("failure(") || lower.contains("cancelled(")
}

type JobMetaMap = HashMap<String, (Option<String>, Vec<String>)>;

fn job_has_transitive_guard(
    job_name: &str,
    job_meta: &JobMetaMap,
    predicate: fn(Option<&str>) -> bool,
) -> bool {
    fn visit<'a>(
        name: &'a str,
        job_meta: &'a JobMetaMap,
        predicate: fn(Option<&str>) -> bool,
        visited: &mut HashSet<&'a str>,
    ) -> bool {
        if !visited.insert(name) {
            return false;
        }
        let Some((job_if, needs)) = job_meta.get(name) else {
            return false;
        };
        if predicate(job_if.as_deref()) {
            return true;
        }
        if if_bypasses_needs_success(job_if.as_deref()) {
            return false;
        }
        needs
            .iter()
            .any(|dep| visit(dep.as_str(), job_meta, predicate, visited))
    }

    let mut visited = HashSet::new();
    visit(job_name, job_meta, predicate, &mut visited)
}

fn record_artifact_download_path(
    with_map: Option<&YamlHash>,
    download_to_cwd: &mut bool,
    download_paths: &mut Vec<String>,
) {
    let Some(raw_path) = with_map
        .and_then(|w| map_get_str(w, "path"))
        .and_then(Yaml::as_str)
    else {
        *download_to_cwd = true;
        return;
    };
    let normalized = raw_path
        .trim()
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if normalized.is_empty() || normalized == "." {
        *download_to_cwd = true;
        return;
    }
    download_paths.push(normalized.clone());
    if let Some((_, tail)) = normalized.rsplit_once("}}/") {
        let sub = tail.trim_start_matches("./").trim_end_matches('/');
        if !sub.is_empty() && sub != "." && !download_paths.iter().any(|p| p == sub) {
            download_paths.push(sub.to_string());
        }
    }
}

fn step_references_artifact_path(
    step_map: &YamlHash,
    run_script: &str,
    download_paths: &[String],
) -> bool {
    if download_paths.is_empty() {
        return false;
    }
    let run_lower = run_script.to_ascii_lowercase();
    if download_paths.iter().any(|p| run_lower.contains(p)) {
        return true;
    }
    if let Some(wd) = map_get_str(step_map, "working-directory").and_then(Yaml::as_str) {
        let wd_lower = wd.to_ascii_lowercase();
        if download_paths.iter().any(|p| wd_lower.contains(p)) {
            return true;
        }
    }
    if let Some(env_map) = map_get_str(step_map, "env").and_then(Yaml::as_hash) {
        for v in env_map.values() {
            if let Some(val) = v.as_str() {
                let val_lower = val.to_ascii_lowercase();
                if download_paths.iter().any(|p| val_lower.contains(p)) {
                    return true;
                }
            }
        }
    }
    false
}

fn has_actor_or_association_guard(if_expr: Option<&str>) -> bool {
    let Some(raw) = if_expr else {
        return false;
    };
    let upper = raw.to_ascii_uppercase();
    if upper.contains("AUTHOR_ASSOCIATION")
        && (upper.contains("OWNER") || upper.contains("MEMBER") || upper.contains("COLLABORATOR"))
    {
        return true;
    }
    upper.contains("GITHUB.ACTOR") || upper.contains("PERMISSION")
}

fn is_ai_agent_action(uses: &str) -> bool {
    let lower = uses.to_ascii_lowercase();
    AI_AGENT_ACTION_PREFIXES
        .iter()
        .any(|pref| lower.starts_with(pref))
}

fn scan_workflow_yaml(
    rel_path: &str,
    content: &str,
    root: &YamlHash,
    components: &mut Vec<Component>,
    findings: &mut Vec<Finding>,
) {
    let triggers = extract_triggers(root);
    let has_pr_target = triggers.contains("pull_request_target");
    let has_workflow_run = triggers.contains("workflow_run");
    let has_issue_comment = triggers.contains("issue_comment");
    let untrusted_trigger = if has_pr_target {
        Some("pull_request_target")
    } else if has_issue_comment {
        Some("issue_comment")
    } else {
        None
    };
    let untrusted_ai_trigger = UNTRUSTED_AI_AGENT_TRIGGERS
        .iter()
        .find(|&&t| triggers.contains(t))
        .copied();

    let workflow_perms = map_get_str(root, "permissions");
    let workflow_has_high_risk_write = has_high_risk_write_permissions(workflow_perms);
    let workflow_has_repo_write = has_repo_write_permissions(workflow_perms);
    if let Some(perms) = workflow_perms {
        check_permissions(
            rel_path,
            content,
            perms,
            "workflow",
            untrusted_trigger,
            0,
            findings,
        );
    }

    let Some(jobs) = map_get_str(root, "jobs").and_then(Yaml::as_hash) else {
        if let Some(steps) = map_get_str(root, "steps").and_then(Yaml::as_vec) {
            let mut uses_search_after_line: usize = 0;
            for step in steps {
                if let Some(step_map) = step.as_hash()
                    && let Some(uses) = map_get_str(step_map, "uses")
                        .and_then(Yaml::as_str)
                        .map(str::trim)
                {
                    let line = find_uses_line(content, uses, uses_search_after_line)
                        .or_else(|| find_uses_line(content, uses, 0));
                    if let Some(ln) = line {
                        uses_search_after_line = ln.saturating_add(1);
                    }
                    record_uses_ref(rel_path, uses, line, components, findings);
                }
            }
        }
        return;
    };

    let mut job_meta: JobMetaMap = HashMap::new();
    for (job_key, job_val) in jobs {
        if let (Some(name), Some(job_map)) = (job_key.as_str(), job_val.as_hash()) {
            let job_if = map_get_str(job_map, "if")
                .and_then(Yaml::as_str)
                .map(str::to_string);
            let needs = extract_job_needs(job_map);
            job_meta.insert(name.to_string(), (job_if, needs));
        }
    }

    let mut search_after_line: usize = 0;
    let mut uses_search_after_line: usize = 0;
    let mut job_search_after_line: usize = find_line_containing(content, "jobs:", 0)
        .map(|l| l.saturating_add(1))
        .unwrap_or(0);

    for (job_key, job_val) in jobs {
        let job_name = job_key.as_str().unwrap_or("unknown");
        let Some(job_map) = job_val.as_hash() else {
            continue;
        };

        let job_line = find_job_line(content, job_name, job_search_after_line).unwrap_or(0);
        if job_line > 0 {
            job_search_after_line = job_line;
        }

        let job_actor_guarded =
            job_has_transitive_guard(job_name, &job_meta, has_actor_or_association_guard);
        let job_wf_run_guarded =
            job_has_transitive_guard(job_name, &job_meta, has_workflow_run_repo_guard);

        if let Some(job_uses) = map_get_str(job_map, "uses").and_then(Yaml::as_str) {
            let line = find_uses_line(content, job_uses.trim(), uses_search_after_line)
                .or_else(|| find_uses_line(content, job_uses.trim(), 0));
            if let Some(ln) = line {
                uses_search_after_line = ln.saturating_add(1);
            }
            record_uses_ref(rel_path, job_uses, line, components, findings);
        }

        let job_perms = map_get_str(job_map, "permissions");
        let job_has_high_risk_write = match job_perms {
            Some(p) => has_high_risk_write_permissions(Some(p)),
            None => workflow_has_high_risk_write,
        };
        let job_has_repo_write = match job_perms {
            Some(p) => has_repo_write_permissions(Some(p)),
            None => workflow_has_repo_write,
        };
        if let Some(perms) = job_perms {
            check_permissions(
                rel_path,
                content,
                perms,
                &format!("job `{job_name}`"),
                untrusted_trigger,
                job_line,
                findings,
            );
        }

        let Some(steps) = map_get_str(job_map, "steps").and_then(Yaml::as_vec) else {
            continue;
        };

        let mut artifact_download_line: Option<usize> = None;
        let mut artifact_exec_after_download = false;
        let mut artifact_downloaded_to_cwd = false;
        let mut artifact_download_paths: Vec<String> = Vec::new();

        for step in steps {
            let Some(step_map) = step.as_hash() else {
                continue;
            };

            let step_if = map_get_str(step_map, "if").and_then(Yaml::as_str);
            let guarded = job_actor_guarded || has_actor_or_association_guard(step_if);
            let step_wf_run_guarded = job_wf_run_guarded || has_workflow_run_repo_guard(step_if);
            let with_map = map_get_str(step_map, "with").and_then(Yaml::as_hash);

            let uses_str = map_get_str(step_map, "uses")
                .and_then(Yaml::as_str)
                .map(str::trim);

            let mut step_uses_line: Option<usize> = None;
            if let Some(uses) = uses_str {
                let line = find_uses_line(content, uses, uses_search_after_line)
                    .or_else(|| find_uses_line(content, uses, 0));
                if let Some(ln) = line {
                    uses_search_after_line = ln.saturating_add(1);
                }
                step_uses_line = line;
                record_uses_ref(rel_path, uses, line, components, findings);
            }

            // 1. Script injection in `run:` blocks
            if let Some(run_script) = map_get_str(step_map, "run").and_then(Yaml::as_str) {
                scan_script_injection(
                    rel_path,
                    content,
                    job_name,
                    "run",
                    run_script,
                    false,
                    &mut search_after_line,
                    findings,
                );

                // `workflow_run` artifact download/exec detection via `gh run download`
                if has_workflow_run && !step_wf_run_guarded {
                    if artifact_download_line.is_some()
                        && ARTIFACT_EXEC_RE.is_match(run_script)
                        && (artifact_downloaded_to_cwd
                            || step_references_artifact_path(
                                step_map,
                                run_script,
                                &artifact_download_paths,
                            ))
                    {
                        artifact_exec_after_download = true;
                    }
                    if GH_RUN_DOWNLOAD_RE.is_match(run_script) {
                        artifact_downloaded_to_cwd = true;
                        artifact_download_line.get_or_insert_with(|| {
                            find_line_containing(content, "gh run download", search_after_line)
                                .or_else(|| find_line_containing(content, "gh run download", 0))
                                .unwrap_or(job_line.max(1))
                        });
                    }
                }

                // `issue_comment` + `gh pr checkout` without actor/association guard
                if has_issue_comment && !guarded && GH_PR_CHECKOUT_RE.is_match(run_script) {
                    let line = find_line_containing(content, "gh pr checkout", search_after_line)
                        .or_else(|| find_line_containing(content, "gh pr checkout", 0));
                    if let Some(ln) = line {
                        search_after_line = ln;
                    }
                    findings.push(Finding {
                        rule_id: "actions/issue-comment-pr-checkout".to_string(),
                        check: CheckKind::Workflow,
                        severity: Severity::Critical,
                        urgency: Vec::new(),
                        title: "Ungated issue_comment workflow checks out untrusted PR head"
                            .to_string(),
                        message: format!(
                            "Job `{job_name}` is triggered by `issue_comment` and runs `gh pr checkout` without an `author_association`/`github.actor` permission guard."
                        ),
                        path: rel_path.to_string(),
                        line,
                        column: None,
                        remediation: Some(
                            "Gate `issue_comment` PR checkouts on trusted `author_association` (OWNER/MEMBER/COLLABORATOR) or remove write permissions and secrets from the job."
                                .to_string(),
                        ),
                        details: Some(json!({
                            "job": job_name,
                            "sink": "gh pr checkout",
                        })),
                    });
                }
            }

            // 2. Script injection in `actions/github-script` `with.script`
            if let Some(uses) = uses_str
                && uses
                    .to_ascii_lowercase()
                    .starts_with("actions/github-script@")
                && let Some(script) = with_map
                    .and_then(|w| map_get_str(w, "script"))
                    .and_then(Yaml::as_str)
            {
                scan_script_injection(
                    rel_path,
                    content,
                    job_name,
                    "actions/github-script",
                    script,
                    false,
                    &mut search_after_line,
                    findings,
                );
            }

            // 3. `pull_request_target` + untrusted PR head checkout ("Pwn Request")
            if has_pr_target
                && let Some(uses) = uses_str
                && uses.to_ascii_lowercase().starts_with("actions/checkout@")
                && let Some(with_map) = with_map
            {
                check_pr_target_checkout(
                    rel_path,
                    content,
                    job_name,
                    with_map,
                    &mut search_after_line,
                    findings,
                );
            }

            // 4. `workflow_run` Pwn Request: checkout of triggering PR head or artifact download
            if has_workflow_run
                && !step_wf_run_guarded
                && let Some(uses) = uses_str
            {
                let lower_uses = uses.to_ascii_lowercase();
                if lower_uses.starts_with("actions/checkout@")
                    && let Some(with_map) = with_map
                {
                    let ref_val = map_get_str(with_map, "ref").and_then(Yaml::as_str);
                    let repo_val = map_get_str(with_map, "repository").and_then(Yaml::as_str);
                    let bad_ref = ref_val.filter(|r| {
                        let rl = r.to_ascii_lowercase();
                        rl.contains("github.event.workflow_run.head_sha")
                            || rl.contains("github.event.workflow_run.head_branch")
                    });
                    let bad_repo = repo_val.filter(|r| {
                        r.to_ascii_lowercase()
                            .contains("github.event.workflow_run.head_repository")
                    });
                    if let Some(trigger_val) = bad_ref.or(bad_repo) {
                        let line =
                            find_line_containing(content, trigger_val.trim(), search_after_line)
                                .or(step_uses_line)
                                .or_else(|| find_line_containing(content, trigger_val.trim(), 0));
                        if let Some(ln) = line {
                            search_after_line = ln;
                        }
                        findings.push(Finding {
                            rule_id: "actions/workflow-run-pwn-request".to_string(),
                            check: CheckKind::Workflow,
                            severity: Severity::Critical,
                            urgency: Vec::new(),
                            title: "Dangerous workflow_run checkout of untrusted PR head (Pwn Request)"
                                .to_string(),
                            message: format!(
                                "Workflow triggered by `workflow_run` checks out untrusted ref/repo (`{}`) in job `{job_name}` with privileged base-repo context.",
                                trigger_val.trim()
                            ),
                            path: rel_path.to_string(),
                            line,
                            column: None,
                            remediation: Some(
                                "Do not check out `github.event.workflow_run.head_sha` or execute untrusted fork artifacts in a privileged `workflow_run` job."
                                    .to_string(),
                            ),
                            details: Some(json!({
                                "job": job_name,
                                "pattern": "checkout",
                                "value": trigger_val.trim(),
                            })),
                        });
                    }
                } else if lower_uses.starts_with("actions/download-artifact@") {
                    let run_id = with_map
                        .and_then(|w| map_get_str(w, "run-id"))
                        .and_then(Yaml::as_str)
                        .unwrap_or("");
                    if run_id.to_ascii_lowercase().contains("workflow_run.id") {
                        record_artifact_download_path(
                            with_map,
                            &mut artifact_downloaded_to_cwd,
                            &mut artifact_download_paths,
                        );
                        artifact_download_line
                            .get_or_insert_with(|| step_uses_line.unwrap_or(job_line.max(1)));
                    }
                } else if lower_uses.starts_with("dawidd6/action-download-artifact@") {
                    record_artifact_download_path(
                        with_map,
                        &mut artifact_downloaded_to_cwd,
                        &mut artifact_download_paths,
                    );
                    artifact_download_line
                        .get_or_insert_with(|| step_uses_line.unwrap_or(job_line.max(1)));
                }
            }

            // 5. `issue_comment` + `actions/checkout` PR ref without actor/association guard
            if has_issue_comment
                && !guarded
                && let Some(uses) = uses_str
                && uses.to_ascii_lowercase().starts_with("actions/checkout@")
                && let Some(with_map) = with_map
                && let Some(ref_val) = map_get_str(with_map, "ref").and_then(Yaml::as_str)
            {
                let rl = ref_val.to_ascii_lowercase();
                let is_pr_ref = rl.contains("refs/pull/")
                    || rl.contains("github.event.issue.number")
                    || (rl.contains("steps.")
                        && rl.contains(".outputs.")
                        && (rl.contains("head")
                            || rl.contains("sha")
                            || rl.contains("ref")
                            || rl.contains("branch")));
                if is_pr_ref {
                    let line = find_line_containing(content, ref_val.trim(), search_after_line)
                        .or(step_uses_line)
                        .or_else(|| find_line_containing(content, ref_val.trim(), 0));
                    if let Some(ln) = line {
                        search_after_line = ln;
                    }
                    findings.push(Finding {
                        rule_id: "actions/issue-comment-pr-checkout".to_string(),
                        check: CheckKind::Workflow,
                        severity: Severity::Critical,
                        urgency: Vec::new(),
                        title: "Ungated issue_comment workflow checks out untrusted PR head"
                            .to_string(),
                        message: format!(
                            "Job `{job_name}` is triggered by `issue_comment` and checks out `{}` without an `author_association`/`github.actor` permission guard.",
                            ref_val.trim()
                        ),
                        path: rel_path.to_string(),
                        line,
                        column: None,
                        remediation: Some(
                            "Gate `issue_comment` PR checkouts on trusted `author_association` (OWNER/MEMBER/COLLABORATOR) and minimize token permissions."
                                .to_string(),
                        ),
                        details: Some(json!({
                            "job": job_name,
                            "ref": ref_val.trim(),
                        })),
                    });
                }
            }

            // 6. Unsafe AI-agent GitHub Actions configuration
            if let Some(uses) = uses_str
                && is_ai_agent_action(uses)
            {
                check_ai_agent_action(
                    rel_path,
                    content,
                    job_name,
                    uses,
                    with_map,
                    untrusted_ai_trigger,
                    job_has_high_risk_write,
                    job_has_repo_write,
                    guarded,
                    step_uses_line,
                    findings,
                );
            }
        }

        if has_workflow_run
            && !job_wf_run_guarded
            && let Some(dl_line) = artifact_download_line
            && (artifact_exec_after_download || job_has_high_risk_write)
        {
            let reason = if artifact_exec_after_download && job_has_high_risk_write {
                "downloads artifacts from the triggering run, executes/unpacks files, and holds high-risk write permissions"
            } else if artifact_exec_after_download {
                "downloads artifacts from the triggering run and executes/unpacks files in a subsequent step"
            } else {
                "downloads untrusted artifacts from the triggering run while holding high-risk write permissions"
            };
            findings.push(Finding {
                rule_id: "actions/workflow-run-pwn-request".to_string(),
                check: CheckKind::Workflow,
                severity: Severity::Critical,
                urgency: Vec::new(),
                title: "Dangerous workflow_run artifact download in privileged job (Pwn Request)"
                    .to_string(),
                message: format!("Job `{job_name}` {reason}."),
                path: rel_path.to_string(),
                line: Some(dl_line),
                column: None,
                remediation: Some(
                    "Treat `workflow_run` artifacts as untrusted input: never execute them or unpack them inside jobs with write permissions or secrets."
                        .to_string(),
                ),
                details: Some(json!({
                    "job": job_name,
                    "pattern": "artifact-download",
                    "exec_after_download": artifact_exec_after_download,
                    "high_risk_write": job_has_high_risk_write,
                })),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_ai_agent_action(
    rel_path: &str,
    content: &str,
    job_name: &str,
    uses: &str,
    with_map: Option<&YamlHash>,
    untrusted_trigger: Option<&str>,
    has_high_risk_write: bool,
    has_repo_write: bool,
    guarded: bool,
    step_line: Option<usize>,
    findings: &mut Vec<Finding>,
) {
    let mut unsafe_reasons: Vec<String> = Vec::new();
    let mut allows_non_write_users = false;
    if let Some(w) = with_map {
        if let Some(val) = map_get_str(w, "allowed_non_write_users").and_then(Yaml::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                allows_non_write_users = true;
            }
            if trimmed == "*" {
                unsafe_reasons.push("sets `allowed_non_write_users: \"*\"`".to_string());
            }
        }
        for flag in ["dangerously_skip_permissions", "yolo"] {
            if map_get_str(w, flag).and_then(Yaml::as_bool) == Some(true) {
                unsafe_reasons.push(format!("sets `{flag}: true`"));
            }
        }
        if map_get_str(w, "approval_policy")
            .and_then(Yaml::as_str)
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("never"))
        {
            unsafe_reasons.push("sets `approval_policy: \"never\"`".to_string());
        }
        if map_get_str(w, "sandbox_mode")
            .and_then(Yaml::as_str)
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("danger-full-access"))
        {
            unsafe_reasons.push("sets `sandbox_mode: \"danger-full-access\"`".to_string());
        }
        for args_key in ["claude_args", "args"] {
            if let Some(args) = map_get_str(w, args_key).and_then(Yaml::as_str) {
                let lower = args.to_ascii_lowercase();
                if lower.contains("--dangerously-skip-permissions") || lower.contains("--yolo") {
                    unsafe_reasons.push(format!("passes permission-bypass flag in `{args_key}`"));
                }
            }
        }
    }

    let is_claude_action = uses
        .to_ascii_lowercase()
        .starts_with("anthropics/claude-code-action@");
    if let Some(trigger) = untrusted_trigger
        && !guarded
        && (has_repo_write
            || (has_high_risk_write && (!is_claude_action || allows_non_write_users)))
    {
        unsafe_reasons.push(format!(
            "runs on untrusted trigger `{trigger}` with high-risk write permissions and no `author_association`/`github.actor` guard"
        ));
    }

    if unsafe_reasons.is_empty() {
        return;
    }

    findings.push(Finding {
        rule_id: "actions/unsafe-ai-agent-trigger".to_string(),
        check: CheckKind::Workflow,
        severity: Severity::Critical,
        urgency: Vec::new(),
        title: format!("Unsafe AI coding-agent GitHub Action configuration (`{uses}`)"),
        message: format!(
            "Job `{job_name}` invokes AI agent action `{uses}` and {}. Untrusted PR/issue text can hijack the agent into modifying repository code or leaking secrets.",
            unsafe_reasons.join("; ")
        ),
        path: rel_path.to_string(),
        line: step_line.or_else(|| find_line_containing(content, uses, 0)),
        column: None,
        remediation: Some(
            "Restrict AI agent actions to trusted maintainers via `author_association` checks, drop `allowed_non_write_users: \"*\"` and permission-bypass flags, and use least-privilege read-only permissions when possible."
                .to_string(),
        ),
        details: Some(json!({
            "job": job_name,
            "action": uses,
            "trigger": untrusted_trigger,
            "reasons": unsafe_reasons,
        })),
    });
}

fn strip_outer_parens(expr: &str) -> Option<&str> {
    let mut s = expr.trim();
    loop {
        if !s.starts_with('(') {
            return Some(s);
        }
        let bytes = s.as_bytes();
        let mut depth: usize = 0;
        let mut in_quote = false;
        let mut matching_end: Option<usize> = None;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_quote {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_quote = false;
                }
            } else if b == b'\'' {
                in_quote = true;
            } else if b == b'(' {
                depth += 1;
            } else if b == b')' {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    matching_end = Some(i);
                    break;
                }
            }
            i += 1;
        }
        if in_quote || depth != 0 {
            return None;
        }
        if matching_end == Some(bytes.len() - 1) {
            s = s[1..bytes.len() - 1].trim();
        } else {
            return Some(s);
        }
    }
}

fn split_top_level_op<'a>(expr: &'a str, op: &str) -> Option<Vec<&'a str>> {
    let bytes = expr.as_bytes();
    let op_bytes = op.as_bytes();
    let mut parts = Vec::new();
    let mut depth: usize = 0;
    let mut in_quote = false;
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_quote = true;
                i += 1;
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                i += 1;
            }
            _ => {
                if depth == 0 && bytes[i..].starts_with(op_bytes) {
                    parts.push(&expr[start..i]);
                    i += op_bytes.len();
                    start = i;
                } else {
                    i += 1;
                }
            }
        }
    }
    if in_quote || depth != 0 {
        return None;
    }
    parts.push(&expr[start..]);
    Some(parts)
}

fn is_single_quoted_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'\'' {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            return i == bytes.len() - 1;
        }
        i += 1;
    }
    false
}

fn is_numeric_literal(s: &str) -> bool {
    let num = s.strip_prefix('-').unwrap_or(s);
    if num.is_empty() {
        return false;
    }
    let mut saw_dot = false;
    let mut saw_digit = false;
    for b in num.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return false;
        }
    }
    saw_digit
}

fn has_top_level_comparison(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth: usize = 0;
    let mut in_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_quote = true,
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ if depth == 0 => {
                if bytes[i..].starts_with(b"==")
                    || bytes[i..].starts_with(b"!=")
                    || bytes[i..].starts_with(b"<=")
                    || bytes[i..].starts_with(b">=")
                    || b == b'<'
                    || b == b'>'
                {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_safe_builtin_call(s: &str) -> bool {
    const SAFE_BUILTINS: &[&str] = &[
        "contains(",
        "startswith(",
        "endswith(",
        "always(",
        "success(",
        "failure(",
        "cancelled(",
        "hashfiles(",
    ];
    let lower = s.to_ascii_lowercase();
    let Some(prefix) = SAFE_BUILTINS.iter().find(|p| lower.starts_with(*p)) else {
        return false;
    };
    let open_idx = prefix.len() - 1;
    let bytes = s.as_bytes();
    let mut depth: usize = 0;
    let mut in_quote = false;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = false;
            }
        } else if b == b'\'' {
            in_quote = true;
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return i == bytes.len() - 1;
            }
        }
        i += 1;
    }
    false
}

fn is_safe_github_expr(expr: &str) -> bool {
    let Some(s) = strip_outer_parens(expr) else {
        return false;
    };
    if s.is_empty() {
        return false;
    }
    if let Some(or_parts) = split_top_level_op(s, "||")
        && or_parts.len() > 1
    {
        return or_parts.into_iter().all(is_safe_github_expr);
    }
    if let Some(and_parts) = split_top_level_op(s, "&&")
        && and_parts.len() > 1
    {
        return and_parts
            .last()
            .is_some_and(|last| is_safe_github_expr(last));
    }
    if is_single_quoted_literal(s)
        || s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("false")
        || s.eq_ignore_ascii_case("null")
        || is_numeric_literal(s)
        || s.starts_with('!')
        || has_top_level_comparison(s)
        || is_safe_builtin_call(s)
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn scan_script_injection(
    rel_path: &str,
    content: &str,
    job_name: &str,
    sink: &str,
    script: &str,
    allow_composite_inputs: bool,
    search_after_line: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let mut seen_in_step: HashSet<String> = HashSet::new();

    for expr_caps in GITHUB_EXPR_RE.captures_iter(script) {
        let full_expr = expr_caps[0].trim();
        let inner = &expr_caps[1];
        if is_safe_github_expr(inner) {
            continue;
        }
        for hit in UNTRUSTED_EXPR_RE.find_iter(inner) {
            let ctx = hit.as_str().to_string();
            let dedup_key = ctx.to_ascii_lowercase();
            if !seen_in_step.insert(dedup_key) {
                continue;
            }

            let line = find_line_containing(content, full_expr, *search_after_line)
                .or_else(|| find_line_containing(content, &ctx, *search_after_line))
                .or_else(|| find_line_containing(content, &ctx, 0));
            if let Some(ln) = line {
                *search_after_line = ln;
            }

            findings.push(Finding {
                rule_id: "actions/script-injection".to_string(),
                check: CheckKind::Workflow,
                severity: Severity::Critical,
                urgency: Vec::new(),
                title: "GitHub Actions script injection via untrusted expression".to_string(),
                message: format!(
                    "Job `{job_name}` interpolates attacker-controlled expression `{ctx}` directly inside `{sink}` script, enabling arbitrary command/code execution."
                ),
                path: rel_path.to_string(),
                line,
                column: None,
                remediation: Some(format!(
                    "Pass `${{{{ {ctx} }}}}` through a step `env:` variable and reference the quoted environment variable inside `{sink}` instead of direct `${{{{ ... }}}}` interpolation."
                )),
                details: Some(json!({
                    "job": job_name,
                    "sink": sink,
                    "expression": ctx,
                })),
            });
        }

        if allow_composite_inputs {
            for hit in COMPOSITE_INPUT_EXPR_RE.find_iter(inner) {
                let ctx = hit.as_str().to_string();
                let dedup_key = ctx.to_ascii_lowercase();
                if !seen_in_step.insert(dedup_key) {
                    continue;
                }

                let line = find_line_containing(content, full_expr, *search_after_line)
                    .or_else(|| find_line_containing(content, &ctx, *search_after_line))
                    .or_else(|| find_line_containing(content, &ctx, 0));
                if let Some(ln) = line {
                    *search_after_line = ln;
                }

                findings.push(Finding {
                    rule_id: "actions/script-injection".to_string(),
                    check: CheckKind::Workflow,
                    severity: Severity::High,
                    urgency: Vec::new(),
                    title: "Composite action script injection via `${{ inputs.* }}`".to_string(),
                    message: format!(
                        "Composite action interpolates `{ctx}` directly inside `{sink}` script; callers passing untrusted values can inject shell or JS commands."
                    ),
                    path: rel_path.to_string(),
                    line,
                    column: None,
                    remediation: Some(format!(
                        "Pass `${{{{ {ctx} }}}}` through a step `env:` variable and reference the quoted environment variable inside `{sink}`."
                    )),
                    details: Some(json!({
                        "job": job_name,
                        "sink": sink,
                        "expression": ctx,
                    })),
                });
            }
        }
    }
}

fn check_pr_target_checkout(
    rel_path: &str,
    content: &str,
    job_name: &str,
    with_map: &YamlHash,
    search_after_line: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let ref_val = map_get_str(with_map, "ref").and_then(Yaml::as_str);
    let repo_val = map_get_str(with_map, "repository").and_then(Yaml::as_str);

    let untrusted_ref = ref_val.filter(|r| is_untrusted_pr_checkout_ref(r));
    let untrusted_repo = repo_val.filter(|r| {
        r.to_ascii_lowercase()
            .contains("github.event.pull_request.head.repo")
    });

    if untrusted_ref.is_none() && untrusted_repo.is_none() {
        return;
    }

    let trigger_val = untrusted_ref
        .or(untrusted_repo)
        .unwrap_or("pull_request.head");
    let line = find_line_containing(content, trigger_val.trim(), *search_after_line)
        .or_else(|| find_line_containing(content, "actions/checkout@", *search_after_line))
        .or_else(|| find_line_containing(content, trigger_val.trim(), 0));
    if let Some(ln) = line {
        *search_after_line = ln;
    }

    findings.push(Finding {
        rule_id: "actions/pull-request-target-checkout".to_string(),
        check: CheckKind::Workflow,
        severity: Severity::Critical,
        urgency: Vec::new(),
        title: "Dangerous pull_request_target checkout of untrusted PR head (Pwn Request)"
            .to_string(),
        message: format!(
            "Workflow triggered by `pull_request_target` checks out untrusted PR code (`{}`) in job `{job_name}`, exposing base-repo write permissions and secrets to arbitrary PR code.",
            trigger_val.trim()
        ),
        path: rel_path.to_string(),
        line,
        column: None,
        remediation: Some(
            "Use `pull_request` instead of `pull_request_target` when checking out PR head code, or keep `pull_request_target` strictly on the base branch without executing untrusted PR files."
                .to_string(),
        ),
        details: Some(json!({
            "job": job_name,
            "ref": ref_val,
            "repository": repo_val,
        })),
    });
}

fn check_permissions(
    rel_path: &str,
    content: &str,
    perms: &Yaml,
    scope_label: &str,
    untrusted_trigger: Option<&str>,
    search_after_line: usize,
    findings: &mut Vec<Finding>,
) {
    if let Some(perm_str) = perms.as_str()
        && perm_str.trim().eq_ignore_ascii_case("write-all")
    {
        let line = find_permissions_key_line(content, Some("write-all"), search_after_line)
            .or_else(|| find_line_containing(content, "write-all", 0));
        findings.push(Finding {
            rule_id: "actions/dangerous-permissions".to_string(),
            check: CheckKind::Workflow,
            severity: Severity::High,
            urgency: Vec::new(),
            title: "Over-privileged GitHub Actions `permissions: write-all`".to_string(),
            message: format!(
                "Workflow grants `permissions: write-all` at {scope_label} level, violating least privilege for GITHUB_TOKEN."
            ),
            path: rel_path.to_string(),
            line,
            column: None,
            remediation: Some(
                "Replace `permissions: write-all` with minimal explicit read/write scopes (e.g., `contents: read`)."
                    .to_string(),
            ),
            details: Some(json!({
                "scope": scope_label,
                "permissions": "write-all",
            })),
        });
        return;
    }

    let Some(trigger) = untrusted_trigger else {
        return;
    };

    if let Some(perm_map) = perms.as_hash() {
        let mut risky: Vec<String> = Vec::new();
        for (k, v) in perm_map {
            let Some(key) = k.as_str() else {
                continue;
            };
            let Some(val) = v.as_str() else {
                continue;
            };
            if val.trim().eq_ignore_ascii_case("write")
                && HIGH_RISK_UNTRUSTED_SCOPES
                    .iter()
                    .any(|s| key.eq_ignore_ascii_case(s))
            {
                risky.push(format!("{key}: write"));
            }
        }
        if !risky.is_empty() {
            risky.sort();
            let first_key = risky[0].split(':').next().unwrap_or("permissions");
            let line = find_permissions_key_line(content, Some(first_key), search_after_line);
            findings.push(Finding {
                rule_id: "actions/dangerous-permissions".to_string(),
                check: CheckKind::Workflow,
                severity: Severity::High,
                urgency: Vec::new(),
                title: "High-risk write permissions on untrusted workflow trigger".to_string(),
                message: format!(
                    "Workflow triggered by `{trigger}` grants high-risk write permissions ({}) at {scope_label} level.",
                    risky.join(", ")
                ),
                path: rel_path.to_string(),
                line,
                column: None,
                remediation: Some(format!(
                    "Drop high-risk write permissions on `{trigger}` workflows (keep only minimal scopes like `pull-requests: write` or `issues: write` if needed)."
                )),
                details: Some(json!({
                    "scope": scope_label,
                    "trigger": trigger,
                    "risky_permissions": risky,
                })),
            });
        }
    }
}

fn find_uses_line(content: &str, uses_ref: &str, after_line: usize) -> Option<usize> {
    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        if line_num < after_line {
            continue;
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(caps) = USES_RE.captures(line)
            && caps[1].trim() == uses_ref
        {
            return Some(line_num);
        }
    }
    None
}

fn find_job_line(content: &str, job_name: &str, after_line: usize) -> Option<usize> {
    let target = format!("{job_name}:");
    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        if line_num < after_line {
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed == target || trimmed.starts_with(&format!("{target} ")) {
            return Some(line_num);
        }
    }
    None
}

fn find_permissions_key_line(
    content: &str,
    key_needle: Option<&str>,
    after_line: usize,
) -> Option<usize> {
    let lines: Vec<&str> = content.lines().collect();
    let mut perm_idx: Option<(usize, usize)> = None;
    for (idx, raw_line) in lines.iter().enumerate() {
        let line_num = idx + 1;
        if line_num < after_line {
            continue;
        }
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("permissions")
            && rest.trim_start().starts_with(':')
        {
            let indent = raw_line.len() - trimmed.len();
            perm_idx = Some((idx, indent));
            break;
        }
    }
    let (start_idx, perm_indent) = perm_idx?;
    let perm_line_num = start_idx + 1;
    let Some(needle) = key_needle else {
        return Some(perm_line_num);
    };
    let needle_lower = needle.to_ascii_lowercase();
    if lines[start_idx]
        .to_ascii_lowercase()
        .contains(&needle_lower)
    {
        return Some(perm_line_num);
    }

    for (idx, raw_line) in lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - trimmed.len();
        if indent <= perm_indent {
            break;
        }
        if let Some((k, _)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case(&needle_lower)
        {
            return Some(idx + 1);
        }
    }

    Some(perm_line_num)
}

fn extract_triggers(root: &YamlHash) -> HashSet<String> {
    let mut triggers = HashSet::new();
    let on_val = map_get_str(root, "on").or_else(|| root.get(&Yaml::Boolean(true)));
    let Some(val) = on_val else {
        return triggers;
    };

    match val {
        Yaml::String(s) => {
            triggers.insert(s.trim().to_ascii_lowercase());
        }
        Yaml::Array(seq) => {
            for item in seq {
                if let Some(s) = item.as_str() {
                    triggers.insert(s.trim().to_ascii_lowercase());
                }
            }
        }
        Yaml::Hash(map) => {
            for key in map.keys() {
                if let Some(s) = key.as_str() {
                    triggers.insert(s.trim().to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }

    triggers
}

fn map_get_str<'a>(map: &'a YamlHash, key: &str) -> Option<&'a Yaml> {
    map.get(&Yaml::String(key.to_string()))
}

fn is_untrusted_pr_checkout_ref(raw_ref: &str) -> bool {
    let lower = raw_ref.to_ascii_lowercase();
    lower.contains("github.event.pull_request.head.sha")
        || lower.contains("github.event.pull_request.head.ref")
        || lower.contains("github.head_ref")
        || lower.contains("refs/pull/")
}

fn find_line_containing(content: &str, needle: &str, after_line: usize) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let needle_lower = needle.to_ascii_lowercase();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        if line_num < after_line {
            continue;
        }
        if raw_line.to_ascii_lowercase().contains(&needle_lower) {
            return Some(line_num);
        }
    }
    None
}

fn is_full_commit_sha(git_ref: &str) -> bool {
    git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_version_tag(git_ref: &str) -> bool {
    let trimmed = git_ref.strip_prefix('v').unwrap_or(git_ref);
    if trimmed.is_empty() {
        return false;
    }
    let mut parts = trimmed.split('.');
    let first = parts.next().unwrap_or("");
    if first.is_empty() || !first.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    for part in parts {
        // Allow semver suffixes like `4.2.0-rc1`
        let numeric = part.split('-').next().unwrap_or("");
        if numeric.is_empty() || !numeric.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_workflow_actions_and_classifies_pinning() {
        let yml = r#"
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: actions/setup-node@v4
      - uses: third-party/tool/subaction@main
      - uses: ./local-action
      - uses: docker://alpine:3.19
"#;
        let (comps, findings) = parse_workflow(".github/workflows/ci.yml", yml);

        assert_eq!(comps.len(), 3);
        assert_eq!(comps[0].name, "actions/checkout");
        assert_eq!(
            comps[0].commit.as_deref(),
            Some("11bd71901bbe5b1630ceea73d27597364c9af683")
        );
        assert_eq!(comps[1].name, "actions/setup-node");
        assert_eq!(comps[1].version, "v4");
        assert_eq!(comps[1].commit, None);
        assert_eq!(comps[2].name, "third-party/tool");
        assert_eq!(comps[2].version, "main");

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "actions/unpinned-tag");
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].line, Some(9));

        assert_eq!(findings[1].rule_id, "actions/unpinned-branch");
        assert_eq!(findings[1].severity, Severity::High);
        assert_eq!(findings[1].line, Some(10));
    }

    #[test]
    fn detects_script_injection_in_run_and_github_script_but_allows_env_indirection() {
        let yml = r#"
name: PR Title Check
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Safe env indirection
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: echo "$PR_TITLE"
      - name: Unsafe run interpolation
        run: |
          echo "Checking ${{ github.event.pull_request.title }} on ${{ github.head_ref }}"
      - name: Unsafe github-script interpolation
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
        with:
          script: |
            console.log("${{ github.event.comment.body }}")
"#;
        let (_, findings) = parse_workflow(".github/workflows/pr.yml", yml);
        let inj: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "actions/script-injection")
            .collect();
        assert_eq!(inj.len(), 3, "findings: {inj:?}");
        assert!(inj.iter().all(|f| f.severity == Severity::Critical));
        assert!(inj.iter().all(|f| f.check == CheckKind::Workflow));
        let exprs: Vec<&str> = inj
            .iter()
            .map(|f| f.details.as_ref().unwrap()["expression"].as_str().unwrap())
            .collect();
        assert_eq!(
            exprs,
            vec![
                "github.event.pull_request.title",
                "github.head_ref",
                "github.event.comment.body",
            ]
        );
    }

    #[test]
    fn detects_pwn_request_checkout_and_dangerous_permissions_without_false_positives() {
        let unsafe_yml = r#"
name: Pwn Request
on:
  pull_request_target:
    types: [opened, synchronize]
permissions:
  contents: write
  pull-requests: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"#;
        let (_, findings) = parse_workflow(".github/workflows/pwn.yml", unsafe_yml);
        assert!(findings.iter().any(|f| {
            f.rule_id == "actions/pull-request-target-checkout" && f.severity == Severity::Critical
        }));
        assert!(findings.iter().any(|f| {
            f.rule_id == "actions/dangerous-permissions" && f.severity == Severity::High
        }));

        // Safe pull_request_target (no PR head checkout, only pull-requests: write) -> 0 findings
        let safe_yml = r#"
name: Safe Labeler
on:
  pull_request_target:
    types: [opened]
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
      - run: echo "base branch only"
"#;
        let (_, safe_findings) = parse_workflow(".github/workflows/safe.yml", safe_yml);
        assert!(
            safe_findings.is_empty(),
            "expected no findings on safe pull_request_target, got: {safe_findings:?}"
        );

        // Explicit write-all on any trigger -> High finding
        let write_all_yml = r#"
name: Too Broad
on: push
permissions: write-all
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"#;
        let (_, wa_findings) = parse_workflow(".github/workflows/broad.yml", write_all_yml);
        assert_eq!(wa_findings.len(), 1);
        assert_eq!(wa_findings[0].rule_id, "actions/dangerous-permissions");
        assert_eq!(wa_findings[0].severity, Severity::High);
    }

    #[test]
    fn extracts_uses_from_ast_skips_heredocs_and_warns_on_invalid_yaml() {
        let with_heredoc = r#"
name: Docs Check contents
on:
  pull_request_target:
jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - name: Print example workflow
        run: |
          cat <<'EOF' > example.yml
          uses: foo/bar@main
          EOF
  deploy:
    uses: org/repo/.github/workflows/deploy.yml@main
"#;
        let (comps, findings, warnings) =
            parse_workflow_with_warnings(".github/workflows/heredoc.yml", with_heredoc);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        // Only the reusable job-level `uses:` should be extracted, NOT the heredoc line.
        assert_eq!(comps.len(), 1, "components: {comps:?}");
        assert_eq!(comps[0].name, "org/repo");
        assert_eq!(comps[0].version, "main");
        assert_eq!(comps[0].line, Some(17));

        let perm = findings
            .iter()
            .find(|f| f.rule_id == "actions/dangerous-permissions")
            .expect("expected permissions finding");
        assert_eq!(
            perm.line,
            Some(9),
            "should point at permissions block line 9, not line 2 name"
        );

        let broken = "name: broken\non: [push\njobs:\n  build:\n    steps:\n      - run: echo hi\n";
        let (_c, _f, bad_warnings) =
            parse_workflow_with_warnings(".github/workflows/broken.yml", broken);
        assert_eq!(bad_warnings.len(), 1);
        assert!(bad_warnings[0].contains("failed to parse workflow YAML"));
    }

    #[test]
    fn scans_composite_actions_workflow_run_issue_comment_and_ai_agent_actions() {
        assert!(is_composite_action_path("action.yml"));
        assert!(is_composite_action_path(
            ".github/actions/setup/action.yaml"
        ));
        assert!(!is_composite_action_path("sub/action.yml"));

        let composite = r#"
name: My Composite
runs:
  using: composite
  steps:
    - uses: actions/setup-node@v4
    - shell: bash
      env:
        SAFE_VAL: ${{ inputs.safe_arg }}
      run: echo "$SAFE_VAL"
    - shell: bash
      run: echo "${{ inputs.user_arg }}"
"#;
        let (comps, comp_findings) = parse_workflow(".github/actions/demo/action.yml", composite);
        assert_eq!(comps.len(), 1);
        assert!(
            comp_findings
                .iter()
                .any(|f| f.rule_id == "actions/unpinned-tag")
        );
        let inj: Vec<&Finding> = comp_findings
            .iter()
            .filter(|f| f.rule_id == "actions/script-injection")
            .collect();
        assert_eq!(inj.len(), 1, "findings: {inj:?}");
        assert_eq!(inj[0].severity, Severity::High);
        assert_eq!(
            inj[0].details.as_ref().unwrap()["expression"],
            "inputs.user_arg"
        );

        let wf_run_checkout = r#"
name: WF Run Pwn
on: workflow_run
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
      - run: bash ./run-tests.sh
"#;
        let (_, wf_findings) = parse_workflow(".github/workflows/wf-run.yml", wf_run_checkout);
        assert_eq!(
            wf_findings
                .iter()
                .filter(|f| f.rule_id == "actions/workflow-run-pwn-request"
                    && f.severity == Severity::Critical)
                .count(),
            2,
            "findings: {wf_findings:?}"
        );

        let issue_comment_bad = r#"
name: Comment Build
on: issue_comment
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
"#;
        let (_, ic_bad) = parse_workflow(".github/workflows/ic.yml", issue_comment_bad);
        assert!(
            ic_bad
                .iter()
                .any(|f| f.rule_id == "actions/issue-comment-pr-checkout"
                    && f.severity == Severity::Critical)
        );

        let issue_comment_guarded = r#"
name: Comment Build Guarded
on: issue_comment
jobs:
  test:
    if: github.event.comment.author_association == 'OWNER' || github.event.comment.author_association == 'MEMBER'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
"#;
        let (_, ic_ok) = parse_workflow(".github/workflows/ic-ok.yml", issue_comment_guarded);
        assert!(
            !ic_ok
                .iter()
                .any(|f| f.rule_id == "actions/issue-comment-pr-checkout")
        );

        let ai_bad = r#"
name: Claude PR Bot
on: issue_comment
permissions:
  contents: write
  pull-requests: write
jobs:
  claude:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@1111111111111111111111111111111111111111
        with:
          allowed_non_write_users: "*"
"#;
        let (_, ai_findings) = parse_workflow(".github/workflows/ai.yml", ai_bad);
        assert!(
            ai_findings
                .iter()
                .any(|f| f.rule_id == "actions/unsafe-ai-agent-trigger"
                    && f.severity == Severity::Critical)
        );

        let ai_safe = r#"
name: Claude PR Bot Safe
on: issue_comment
permissions:
  contents: read
jobs:
  claude:
    if: github.event.comment.author_association == 'MEMBER'
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@1111111111111111111111111111111111111111
"#;
        let (_, ai_safe_findings) = parse_workflow(".github/workflows/ai-safe.yml", ai_safe);
        assert!(
            !ai_safe_findings
                .iter()
                .any(|f| f.rule_id == "actions/unsafe-ai-agent-trigger")
        );
    }

    #[test]
    fn workflow_run_guards_and_artifact_path_scoping() {
        let guarded_repo = r#"
name: Safe WF Run Repo
on: workflow_run
permissions:
  contents: write
jobs:
  notify:
    if: github.event.workflow_run.head_repository.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
          path: ./out/
      - run: bash ./out/run.sh
"#;
        let (_, f_repo) = parse_workflow(".github/workflows/wf-guarded-repo.yml", guarded_repo);
        assert!(
            !f_repo
                .iter()
                .any(|f| f.rule_id == "actions/workflow-run-pwn-request"),
            "unexpected: {f_repo:?}"
        );

        let guarded_event = r#"
name: Safe WF Run Event
on: workflow_run
permissions:
  contents: write
jobs:
  notify:
    if: github.event.workflow_run.event == 'push'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
"#;
        let (_, f_event) = parse_workflow(".github/workflows/wf-guarded-event.yml", guarded_event);
        assert!(
            !f_event
                .iter()
                .any(|f| f.rule_id == "actions/workflow-run-pwn-request"),
            "unexpected: {f_event:?}"
        );

        let transitive_guarded = r#"
name: Transitive WF Run
on: workflow_run
permissions:
  contents: write
jobs:
  gate:
    if: github.event.workflow_run.head_repository.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  deploy_ok:
    needs: gate
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
  deploy_bypassed:
    needs: gate
    if: always()
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
"#;
        let (_, f_trans) = parse_workflow(".github/workflows/wf-trans.yml", transitive_guarded);
        let wf_hits: Vec<&Finding> = f_trans
            .iter()
            .filter(|f| f.rule_id == "actions/workflow-run-pwn-request")
            .collect();
        assert_eq!(wf_hits.len(), 1, "unexpected: {wf_hits:?}");
        assert_eq!(
            wf_hits[0].details.as_ref().unwrap()["job"],
            "deploy_bypassed"
        );

        let unrelated_exec = r#"
name: Deploy Docs
on: workflow_run
permissions:
  deployments: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
          path: ./site/
      - run: uv run ./scripts/status.py
"#;
        let (_, f_unrel) = parse_workflow(".github/workflows/deploy-docs.yml", unrelated_exec);
        assert!(
            !f_unrel
                .iter()
                .any(|f| f.rule_id == "actions/workflow-run-pwn-request"),
            "unexpected: {f_unrel:?}"
        );

        let related_exec = r#"
name: Exec Downloaded
on: workflow_run
jobs:
  run_direct:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
          path: ./downloaded/
      - run: bash ./downloaded/run.sh
  run_wd:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: ${{ github.event.workflow_run.id }}
          path: ./downloaded/
      - working-directory: ./downloaded
        run: npm test
"#;
        let (_, f_rel) = parse_workflow(".github/workflows/wf-exec.yml", related_exec);
        assert_eq!(
            f_rel
                .iter()
                .filter(|f| f.rule_id == "actions/workflow-run-pwn-request"
                    && f.severity == Severity::Critical)
                .count(),
            2,
            "unexpected: {f_rel:?}"
        );
    }

    #[test]
    fn issue_comment_transitive_needs_and_cycle_handling() {
        let transitive = r#"
name: Bot Brain
on: issue_comment
jobs:
  reasoning:
    if: github.event_name == 'issue_comment' && contains(fromJSON('["COLLABORATOR", "MEMBER", "OWNER"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - run: echo reason
  publish_ok:
    needs: reasoning
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
  publish_always:
    needs: reasoning
    if: always()
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
"#;
        let (_, findings) = parse_workflow(".github/workflows/bot.yml", transitive);
        let hits: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "actions/issue-comment-pr-checkout")
            .collect();
        assert_eq!(hits.len(), 1, "unexpected: {hits:?}");
        assert_eq!(hits[0].details.as_ref().unwrap()["job"], "publish_always");
        assert_eq!(hits[0].severity, Severity::Critical);

        let cyclic = r#"
name: Cyclic
on: issue_comment
jobs:
  a:
    needs: b
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
  b:
    needs: [a]
    runs-on: ubuntu-latest
    steps:
      - run: echo cycle
"#;
        let (_, cyc_findings) = parse_workflow(".github/workflows/cyclic.yml", cyclic);
        assert!(
            cyc_findings
                .iter()
                .any(|f| f.rule_id == "actions/issue-comment-pr-checkout"),
            "expected cyclic unguarded job to still flag: {cyc_findings:?}"
        );
    }

    #[test]
    fn script_injection_skips_safe_boolean_and_literal_ternary_expressions() {
        let composite = r#"
name: Release Helper
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        echo ${{ inputs.npm-tag != 'latest' && '--prerelease' || '' }}
        echo ${{ inputs.dry_run == 'true' }}
        echo ${{ contains(github.event.issue.body, '@bot') && '--bot' || '' }}
    - shell: bash
      run: |
        echo ${{ inputs.tag || 'latest' }}
        echo ${{ inputs.cond && inputs.payload || '' }}
        echo ${{ format('--tag={0}', inputs.fmt_tag) }}
"#;
        let (_, findings) = parse_workflow(".github/actions/rel/action.yml", composite);
        let exprs: Vec<&str> = findings
            .iter()
            .filter(|f| f.rule_id == "actions/script-injection")
            .map(|f| f.details.as_ref().unwrap()["expression"].as_str().unwrap())
            .collect();
        assert_eq!(
            exprs,
            vec![
                "inputs.tag",
                "inputs.cond",
                "inputs.payload",
                "inputs.fmt_tag"
            ],
            "unexpected findings: {findings:?}"
        );
    }

    #[test]
    fn ai_agent_trigger_refines_claude_id_token_write_only() {
        let stock_claude = r#"
name: Claude Code
on: issue_comment
permissions:
  contents: read
  pull-requests: read
  issues: read
  id-token: write
jobs:
  claude:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@1111111111111111111111111111111111111111
"#;
        let (_, f_stock) = parse_workflow(".github/workflows/claude-stock.yml", stock_claude);
        assert!(
            !f_stock
                .iter()
                .any(|f| f.rule_id == "actions/unsafe-ai-agent-trigger"),
            "stock claude starter should not flag: {f_stock:?}"
        );

        let claude_non_write = r#"
name: Claude Triage
on: issue_comment
permissions:
  contents: read
  id-token: write
jobs:
  claude:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@1111111111111111111111111111111111111111
        with:
          allowed_non_write_users: "*"
"#;
        let (_, f_nw) = parse_workflow(".github/workflows/claude-nw.yml", claude_non_write);
        assert!(
            f_nw.iter()
                .any(|f| f.rule_id == "actions/unsafe-ai-agent-trigger"),
            "claude with allowed_non_write_users='*' must flag: {f_nw:?}"
        );

        let claude_contents_write = r#"
name: Claude Write
on: issue_comment
permissions:
  contents: write
jobs:
  claude:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@1111111111111111111111111111111111111111
"#;
        let (_, f_cw) = parse_workflow(".github/workflows/claude-cw.yml", claude_contents_write);
        assert!(
            f_cw.iter()
                .any(|f| f.rule_id == "actions/unsafe-ai-agent-trigger"),
            "claude with contents: write must flag: {f_cw:?}"
        );

        let gemini_oidc = r#"
name: Gemini CLI
on: issue_comment
permissions:
  contents: read
  id-token: write
jobs:
  gemini:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/run-gemini-cli@1111111111111111111111111111111111111111
"#;
        let (_, f_gem) = parse_workflow(".github/workflows/gemini.yml", gemini_oidc);
        assert!(
            f_gem
                .iter()
                .any(|f| f.rule_id == "actions/unsafe-ai-agent-trigger"),
            "non-claude AI action with id-token: write must flag: {f_gem:?}"
        );
    }
}
