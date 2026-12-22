use std::collections::HashMap;

use serde::Deserialize;

use crate::inventory::{Component, Ecosystem};

/// Returns true if `rel_path` looks like a Python requirements file
/// (e.g., `requirements.txt`, `requirements-dev.txt`, `requirements/prod.txt`, `requirements.in`).
pub fn is_requirements_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let is_req_ext = file_name.ends_with(".txt") || file_name.ends_with(".in");
    if is_req_ext && file_name.starts_with("requirements") {
        return true;
    }
    (lower.starts_with("requirements/") || lower.contains("/requirements/"))
        && (lower.ends_with(".txt") || lower.ends_with(".in"))
}

#[derive(Debug, Deserialize)]
struct UvLock {
    #[serde(default)]
    package: Vec<UvPackage>,
}

#[derive(Debug, Deserialize)]
struct UvPackage {
    name: String,
    version: Option<String>,
    source: Option<toml::Value>,
}

/// Parse a `uv.lock` file, skipping local editable/virtual workspace packages.
pub fn parse_uv_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let lock: UvLock = toml::from_str(content).map_err(|e| e.to_string())?;
    let line_index = build_toml_package_line_index(content);
    let mut components = Vec::new();

    for pkg in lock.package {
        let Some(version) = pkg.version else {
            continue;
        };
        if let Some(table) = pkg.source.as_ref().and_then(toml::Value::as_table)
            && (table.contains_key("editable")
                || table.contains_key("virtual")
                || table.contains_key("directory"))
        {
            continue;
        }
        let line = line_index
            .get(&(pkg.name.clone(), version.clone()))
            .copied();
        components.push(Component {
            ecosystem: Ecosystem::PyPi,
            name: pkg.name,
            version,
            commit: None,
            path: rel_path.to_string(),
            line,
            dev: false,
            optional: false,
            dependency_path: None,
        });
    }

    Ok(components)
}

#[derive(Debug, Deserialize)]
struct PoetryLock {
    #[serde(default)]
    package: Vec<PoetryPackage>,
}

#[derive(Debug, Deserialize)]
struct PoetryPackage {
    name: String,
    version: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    optional: bool,
}

/// Parse a `poetry.lock` file.
pub fn parse_poetry_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let lock: PoetryLock = toml::from_str(content).map_err(|e| e.to_string())?;
    let line_index = build_toml_package_line_index(content);
    let mut components = Vec::new();

    for pkg in lock.package {
        let line = line_index
            .get(&(pkg.name.clone(), pkg.version.clone()))
            .copied();
        let dev = if !pkg.groups.is_empty() {
            pkg.groups.iter().all(|g| g.eq_ignore_ascii_case("dev"))
        } else {
            pkg.category
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("dev"))
        };
        components.push(Component {
            ecosystem: Ecosystem::PyPi,
            name: pkg.name,
            version: pkg.version,
            commit: None,
            path: rel_path.to_string(),
            line,
            dev,
            optional: pkg.optional,
            dependency_path: None,
        });
    }

    Ok(components)
}

/// Parse exact `==` pinned dependencies from `requirements.txt`.
pub fn parse_requirements_txt(rel_path: &str, content: &str) -> Vec<Component> {
    let mut components = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        // Strip inline comments and line continuations
        let without_comment = raw.split('#').next().unwrap_or(raw).trim();
        let cleaned = without_comment.trim_end_matches('\\').trim();
        if cleaned.is_empty() || cleaned.starts_with('-') {
            continue;
        }

        // Strip environment markers (`; python_version >= "3.10"`)
        let before_marker = cleaned.split(';').next().unwrap_or(cleaned).trim();
        // Strip inline `--hash=...` flags
        let req_part = before_marker
            .split(" --")
            .next()
            .unwrap_or(before_marker)
            .trim();

        let Some((raw_name, raw_ver)) = req_part
            .split_once("===")
            .or_else(|| req_part.split_once("=="))
        else {
            continue;
        };

        // Strip extras like `uvicorn[standard]`
        let name = raw_name.split('[').next().unwrap_or(raw_name).trim();
        // Take first version token (ignore trailing whitespace or comma constraints)
        let version = raw_ver
            .split(|c: char| c.is_whitespace() || c == ',')
            .next()
            .unwrap_or("")
            .trim();

        if name.is_empty()
            || version.is_empty()
            || version.contains('*')
            || version.starts_with('=')
        {
            continue;
        }

        components.push(Component {
            ecosystem: Ecosystem::PyPi,
            name: name.to_string(),
            version: version.to_string(),
            commit: None,
            path: rel_path.to_string(),
            line: Some(line_num),
            dev: false,
            optional: false,
            dependency_path: None,
        });
    }

    components
}

fn build_toml_package_line_index(content: &str) -> HashMap<(String, String), usize> {
    let mut map = HashMap::new();
    let mut current_name: Option<String> = None;
    let mut current_line: Option<usize> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw.trim();
        if trimmed == "[[package]]" {
            current_name = None;
            current_line = None;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("name = \"")
            && let Some(name) = rest.strip_suffix('"')
        {
            current_name = Some(name.to_string());
            current_line = Some(line_num);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("version = \"")
            && let Some(ver) = rest.strip_suffix('"')
            && let (Some(name), Some(line)) = (current_name.take(), current_line.take())
        {
            map.entry((name, ver.to_string())).or_insert(line);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uv_lock_and_skips_virtual_packages() {
        let uv = r#"
version = 1

[[package]]
name = "my-app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "fastapi"
version = "0.115.6"
source = { registry = "https://pypi.org/simple" }
"#;
        let comps = parse_uv_lock("uv.lock", uv).expect("uv ok");
        assert_eq!(comps.len(), 1);
        assert_eq!(comps[0].name, "fastapi");
        assert_eq!(comps[0].version, "0.115.6");
        assert_eq!(comps[0].line, Some(10));
    }

    #[test]
    fn parses_poetry_lock() {
        let poetry = r#"
[[package]]
name = "requests"
version = "2.32.3"
"#;
        let comps = parse_poetry_lock("poetry.lock", poetry).expect("poetry ok");
        assert_eq!(comps.len(), 1);
        assert_eq!(comps[0].name, "requests");
        assert_eq!(comps[0].version, "2.32.3");
    }

    #[test]
    fn parses_pinned_requirements_txt() {
        let reqs = "\
# comment
-r base.txt
uvicorn[standard]==0.30.6 ; python_version >= \"3.10\"
urllib3==2.2.2 --hash=sha256:abc123 \\
pytest>=8.0.0
";
        let comps = parse_requirements_txt("requirements.txt", reqs);
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].name, "uvicorn");
        assert_eq!(comps[0].version, "0.30.6");
        assert_eq!(comps[0].line, Some(3));
        assert_eq!(comps[1].name, "urllib3");
        assert_eq!(comps[1].version, "2.2.2");
        assert_eq!(comps[1].line, Some(4));
    }

    #[test]
    fn skips_uv_directory_deps_and_handles_arbitrary_equality_requirements() {
        let uv = r#"
version = 1

[[package]]
name = "local-lib"
version = "0.2.0"
source = { directory = "../local-lib" }

[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "https://pypi.org/simple" }
"#;
        let uv_comps = parse_uv_lock("uv.lock", uv).expect("uv ok");
        assert_eq!(uv_comps.len(), 1);
        assert_eq!(uv_comps[0].name, "httpx");

        let reqs = "foo===1.2.3\nbar==2.0.0\n";
        let req_comps = parse_requirements_txt("requirements.txt", reqs);
        assert_eq!(req_comps.len(), 2);
        assert_eq!(req_comps[0].name, "foo");
        assert_eq!(req_comps[0].version, "1.2.3");
        assert_eq!(req_comps[1].name, "bar");
        assert_eq!(req_comps[1].version, "2.0.0");

        assert!(is_requirements_path("requirements.in"));
        assert!(is_requirements_path("requirements-dev.in"));
        assert!(is_requirements_path("requirements/prod.in"));
        assert!(!is_requirements_path("setup.in"));
    }
}
