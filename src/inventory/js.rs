use std::collections::{HashMap, HashSet};

use serde_json::Value as JsonValue;
use yaml_rust2::{Yaml, YamlLoader};

use crate::inventory::{Component, Ecosystem};

/// Parse Bun's JSONC text lockfile (`bun.lock`).
pub fn parse_bun_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let cleaned = crate::checks::supply_chain::strip_jsonc(content);
    let parsed: JsonValue = serde_json::from_str(&cleaned).map_err(|e| e.to_string())?;
    let mut components = Vec::new();

    let mut prod_names: HashSet<String> = HashSet::new();
    let mut dev_names: HashSet<String> = HashSet::new();
    let mut optional_names: HashSet<String> = HashSet::new();
    if let Some(workspaces) = parsed.get("workspaces").and_then(JsonValue::as_object) {
        for ws in workspaces.values() {
            if let Some(deps) = ws.get("dependencies").and_then(JsonValue::as_object) {
                prod_names.extend(deps.keys().cloned());
            }
            if let Some(deps) = ws.get("peerDependencies").and_then(JsonValue::as_object) {
                prod_names.extend(deps.keys().cloned());
            }
            if let Some(deps) = ws.get("devDependencies").and_then(JsonValue::as_object) {
                dev_names.extend(deps.keys().cloned());
            }
            if let Some(deps) = ws
                .get("optionalDependencies")
                .and_then(JsonValue::as_object)
            {
                optional_names.extend(deps.keys().cloned());
            }
        }
    }

    let Some(packages) = parsed.get("packages").and_then(JsonValue::as_object) else {
        return Ok(components);
    };
    let key_lines = index_json_keys(content);

    for (pkg_key, val) in packages {
        let Some(arr) = val.as_array() else {
            continue;
        };
        let Some(spec) = arr.first().and_then(JsonValue::as_str) else {
            continue;
        };
        let Some((name, version)) = spec.rsplit_once('@') else {
            continue;
        };
        let name = name.trim();
        let version = version.trim();
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let ver_lower = version.to_ascii_lowercase();
        if ver_lower.starts_with("workspace:")
            || ver_lower.starts_with("file:")
            || ver_lower.starts_with("link:")
            || ver_lower.starts_with("portal:")
            || ver_lower.starts_with("git:")
            || ver_lower.starts_with("git+")
            || ver_lower.starts_with("github:")
            || ver_lower.starts_with("http:")
            || ver_lower.starts_with("https:")
        {
            continue;
        }

        let in_prod = prod_names.contains(name);
        let dev = !in_prod && dev_names.contains(name);
        let optional = !in_prod && !dev && optional_names.contains(name);
        let dependency_path = extract_bun_parent_path(pkg_key);

        components.push(Component {
            ecosystem: Ecosystem::Npm,
            name: name.to_string(),
            version: version.to_string(),
            commit: None,
            path: rel_path.to_string(),
            line: key_lines.get(pkg_key).copied(),
            dev,
            optional,
            dependency_path,
        });
    }

    Ok(components)
}

fn extract_bun_parent_path(pkg_key: &str) -> Option<String> {
    let parts: Vec<&str> = pkg_key.split('/').collect();
    let mut pkgs = Vec::new();
    let mut i = 0;
    while i < parts.len() {
        if parts[i].starts_with('@') && i + 1 < parts.len() {
            pkgs.push(format!("{}/{}", parts[i], parts[i + 1]));
            i += 2;
        } else {
            pkgs.push(parts[i].to_string());
            i += 1;
        }
    }
    if pkgs.len() <= 1 {
        None
    } else {
        pkgs.pop();
        Some(pkgs.join(" > "))
    }
}

/// Parse npm `package-lock.json` (lockfileVersion 1, 2, and 3).
pub fn parse_package_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let parsed: JsonValue = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let mut components = Vec::new();

    if let Some(packages) = parsed.get("packages").and_then(JsonValue::as_object) {
        let key_lines = index_json_keys(content);
        for (pkg_path, meta) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            if meta.get("link").and_then(JsonValue::as_bool) == Some(true) {
                continue;
            }
            let Some(version) = meta.get("version").and_then(JsonValue::as_str) else {
                continue;
            };
            let name = meta
                .get("name")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .or_else(|| extract_node_modules_name(pkg_path));
            let Some(name) = name else {
                continue;
            };
            let line = key_lines.get(pkg_path).copied();
            let dev_optional = meta
                .get("devOptional")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let dev = dev_optional
                || meta
                    .get("dev")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
            let optional = dev_optional
                || meta
                    .get("optional")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
            let dependency_path = extract_node_modules_parent_path(pkg_path);
            components.push(Component {
                ecosystem: Ecosystem::Npm,
                name,
                version: version.to_string(),
                commit: None,
                path: rel_path.to_string(),
                line,
                dev,
                optional,
                dependency_path,
            });
        }
        return Ok(components);
    }

    // Fallback for npm lockfileVersion 1 (`dependencies` tree).
    if let Some(deps) = parsed.get("dependencies").and_then(JsonValue::as_object) {
        let key_lines = index_json_keys(content);
        let mut parents = Vec::new();
        collect_v1_deps(rel_path, deps, &key_lines, &mut parents, &mut components);
    }

    Ok(components)
}

fn collect_v1_deps(
    rel_path: &str,
    deps: &serde_json::Map<String, JsonValue>,
    key_lines: &HashMap<String, usize>,
    parents: &mut Vec<String>,
    out: &mut Vec<Component>,
) {
    for (name, meta) in deps {
        if let Some(version) = meta.get("version").and_then(JsonValue::as_str) {
            let dev = meta
                .get("dev")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let optional = meta
                .get("optional")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let dependency_path = if parents.is_empty() {
                None
            } else {
                Some(parents.join(" > "))
            };
            out.push(Component {
                ecosystem: Ecosystem::Npm,
                name: name.clone(),
                version: version.to_string(),
                commit: None,
                path: rel_path.to_string(),
                line: key_lines.get(name).copied(),
                dev,
                optional,
                dependency_path,
            });
        }
        if let Some(nested) = meta.get("dependencies").and_then(JsonValue::as_object) {
            parents.push(name.clone());
            collect_v1_deps(rel_path, nested, key_lines, parents, out);
            parents.pop();
        }
    }
}

fn extract_node_modules_name(pkg_path: &str) -> Option<String> {
    let idx = pkg_path.rfind("node_modules/")?;
    let name = &pkg_path[idx + "node_modules/".len()..];
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn extract_node_modules_parent_path(pkg_path: &str) -> Option<String> {
    let trimmed = pkg_path.strip_prefix("node_modules/").unwrap_or(pkg_path);
    let segments: Vec<&str> = trimmed
        .split("/node_modules/")
        .filter(|s| !s.is_empty())
        .collect();
    if segments.len() <= 1 {
        None
    } else {
        Some(segments[..segments.len() - 1].join(" > "))
    }
}

/// Parse `pnpm-lock.yaml` (supports pnpm v6 and v9 `packages` / `snapshots` keys).
pub fn parse_pnpm_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let docs = YamlLoader::load_from_str(content).map_err(|e| e.to_string())?;
    let Some(parsed) = docs.into_iter().next() else {
        return Ok(Vec::new());
    };
    let Some(root) = parsed.as_hash() else {
        return Ok(Vec::new());
    };
    let mut components = Vec::new();
    let line_map = index_yaml_lines(content);

    for section in ["packages", "snapshots"] {
        let Some(map) = root
            .get(&Yaml::String(section.to_string()))
            .and_then(Yaml::as_hash)
        else {
            continue;
        };
        for (key_val, entry) in map {
            let Some(raw_key) = key_val.as_str() else {
                continue;
            };
            let Some((name, version)) = parse_pnpm_package_key(raw_key) else {
                continue;
            };
            let entry_hash = entry.as_hash();
            let dev = entry_hash
                .and_then(|h| h.get(&Yaml::String("dev".to_string())))
                .and_then(Yaml::as_bool)
                .unwrap_or(false);
            let optional = entry_hash
                .and_then(|h| h.get(&Yaml::String("optional".to_string())))
                .and_then(Yaml::as_bool)
                .unwrap_or(false);
            components.push(Component {
                ecosystem: Ecosystem::Npm,
                name,
                version,
                commit: None,
                path: rel_path.to_string(),
                line: line_map.get(raw_key).copied(),
                dev,
                optional,
                dependency_path: None,
            });
        }
    }

    Ok(components)
}

fn parse_pnpm_package_key(raw: &str) -> Option<(String, String)> {
    // Examples:
    //   pnpm v6: "/lodash@4.17.21", "/@babel/core@7.24.0(peer@1.0.0)", "/foo/1.2.3"
    //   pnpm v9: "lodash@4.17.21", "@babel/core@7.24.0(@types/node@20.0.0)"
    let trimmed = raw.trim().trim_start_matches('/');
    // Strip peer dependency suffix `(...)` or `_...`
    let base = trimmed.split('(').next().unwrap_or(trimmed);

    // Handle scoped packages `@scope/name@version` vs unscoped `name@version`
    if let Some(rest) = base.strip_prefix('@') {
        let (scope, after_scope) = rest.split_once('/')?;
        let (pkg, version) = after_scope
            .split_once('@')
            .or_else(|| after_scope.split_once('/'))?;
        let version = version.split('_').next().unwrap_or(version);
        if pkg.is_empty()
            || version.is_empty()
            || version.starts_with("file:")
            || version.starts_with("link:")
        {
            return None;
        }
        return Some((format!("@{scope}/{pkg}"), version.to_string()));
    }

    let (pkg, version) = base.split_once('@').or_else(|| base.split_once('/'))?;
    let version = version.split('_').next().unwrap_or(version);
    if pkg.is_empty()
        || version.is_empty()
        || version.starts_with("file:")
        || version.starts_with("link:")
    {
        return None;
    }
    Some((pkg.to_string(), version.to_string()))
}

/// Parse `yarn.lock` (supports both Yarn v1 classic and Yarn Berry v2+ YAML format).
pub fn parse_yarn_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    if content.contains("__metadata:") {
        return parse_yarn_berry(rel_path, content);
    }
    Ok(parse_yarn_v1(rel_path, content))
}

fn parse_yarn_v1(rel_path: &str, content: &str) -> Vec<Component> {
    let mut components = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_line: Option<usize> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
            let header = trimmed.trim_end_matches(':');
            let first_spec = header
                .split(',')
                .next()
                .unwrap_or(header)
                .trim()
                .trim_matches('"');
            current_name = extract_yarn_package_name(first_spec);
            current_line = Some(line_num);
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("version ") {
            let version = rest.trim().trim_matches('"');
            if let (Some(name), false) = (current_name.take(), version.is_empty()) {
                components.push(Component {
                    ecosystem: Ecosystem::Npm,
                    name,
                    version: version.to_string(),
                    commit: None,
                    path: rel_path.to_string(),
                    line: current_line.take(),
                    dev: false,
                    optional: false,
                    dependency_path: None,
                });
            }
        }
    }

    components
}

fn parse_yarn_berry(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let docs = YamlLoader::load_from_str(content).map_err(|e| e.to_string())?;
    let Some(parsed) = docs.into_iter().next() else {
        return Ok(Vec::new());
    };
    let Some(map) = parsed.as_hash() else {
        return Ok(Vec::new());
    };
    let line_map = index_yaml_lines(content);
    let mut components = Vec::new();

    for (key_val, entry) in map {
        let Some(raw_key) = key_val.as_str() else {
            continue;
        };
        if raw_key == "__metadata" {
            continue;
        }
        let Some(version) = entry
            .as_hash()
            .and_then(|h| h.get(&Yaml::String("version".to_string())))
            .and_then(Yaml::as_str)
        else {
            continue;
        };
        if version.starts_with("0.0.0-use.local") {
            continue;
        }
        let first_spec = raw_key.split(',').next().unwrap_or(raw_key).trim();
        let Some(name) = extract_yarn_package_name(first_spec) else {
            continue;
        };
        components.push(Component {
            ecosystem: Ecosystem::Npm,
            name,
            version: version.to_string(),
            commit: None,
            path: rel_path.to_string(),
            line: line_map.get(raw_key).copied(),
            dev: false,
            optional: false,
            dependency_path: None,
        });
    }

    Ok(components)
}

fn extract_yarn_package_name(spec: &str) -> Option<String> {
    let s = spec.trim().trim_matches('"');
    if let Some(rest) = s.strip_prefix('@') {
        let (scope, after_scope) = rest.split_once('/')?;
        let pkg = after_scope.split('@').next()?;
        if pkg.is_empty() {
            return None;
        }
        return Some(format!("@{scope}/{pkg}"));
    }
    let pkg = s.split('@').next()?;
    if pkg.is_empty() {
        None
    } else {
        Some(pkg.to_string())
    }
}

fn index_json_keys(content: &str) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('"')
            && let Some((key, after)) = rest.split_once('"')
            && after.trim_start().starts_with(':')
        {
            map.entry(key.to_string()).or_insert(idx + 1);
        }
    }
    map
}

fn index_yaml_lines(content: &str) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(before_colon) = trimmed.strip_suffix(':') {
            let key = before_colon.trim().trim_matches('\'').trim_matches('"');
            map.entry(key.to_string()).or_insert(idx + 1);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_package_lock_v3() {
        let raw = r#"{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "demo", "version": "1.0.0" },
    "node_modules/lodash": { "version": "4.17.20" },
    "node_modules/@babel/core": { "version": "7.24.0", "dev": true },
    "node_modules/sharp/node_modules/semver": { "version": "7.8.5", "optional": true },
    "node_modules/@typescript-eslint/typescript-estree/node_modules/semver": { "version": "7.8.0", "dev": true },
    "apps/ui/node_modules/a/node_modules/b": { "version": "1.2.3", "devOptional": true },
    "node_modules/local-pkg": { "version": "0.1.0", "link": true }
  }
}"#;
        let comps = parse_package_lock("package-lock.json", raw).expect("parse ok");
        assert_eq!(comps.len(), 5);

        let lodash = comps.iter().find(|c| c.name == "lodash").unwrap();
        assert!(!lodash.dev);
        assert!(!lodash.optional);
        assert_eq!(lodash.dependency_path, None);

        let babel = comps.iter().find(|c| c.name == "@babel/core").unwrap();
        assert!(babel.dev);
        assert!(!babel.optional);
        assert_eq!(babel.dependency_path, None);

        let sharp_semver = comps
            .iter()
            .find(|c| c.name == "semver" && c.version == "7.8.5")
            .unwrap();
        assert!(!sharp_semver.dev);
        assert!(sharp_semver.optional);
        assert_eq!(sharp_semver.dependency_path.as_deref(), Some("sharp"));

        let ts_semver = comps
            .iter()
            .find(|c| c.name == "semver" && c.version == "7.8.0")
            .unwrap();
        assert!(ts_semver.dev);
        assert!(!ts_semver.optional);
        assert_eq!(
            ts_semver.dependency_path.as_deref(),
            Some("@typescript-eslint/typescript-estree")
        );

        let workspace_b = comps.iter().find(|c| c.name == "b").unwrap();
        assert!(workspace_b.dev);
        assert!(workspace_b.optional);
        assert_eq!(workspace_b.dependency_path.as_deref(), Some("apps/ui > a"));
    }

    #[test]
    fn parses_pnpm_lock_v6_and_v9() {
        let v9 = r#"
lockfileVersion: '9.0'
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-abc}
  '@types/node@20.11.5':
    resolution: {integrity: sha512-def}
snapshots:
  'express@4.18.2(@types/node@20.11.5)': {}
"#;
        let comps = parse_pnpm_lock("pnpm-lock.yaml", v9).expect("parse ok");
        let pairs: Vec<(&str, &str)> = comps
            .iter()
            .map(|c| (c.name.as_str(), c.version.as_str()))
            .collect();
        assert!(pairs.contains(&("lodash", "4.17.21")));
        assert!(pairs.contains(&("@types/node", "20.11.5")));
        assert!(pairs.contains(&("express", "4.18.2")));
    }

    #[test]
    fn parses_yarn_v1_and_berry() {
        let v1 = r#"# yarn lockfile v1

"@scope/pkg@^1.0.0":
  version "1.2.3"

lodash@^4.17.20, lodash@^4.17.21:
  version "4.17.21"
"#;
        let comps = parse_yarn_lock("yarn.lock", v1).expect("v1 ok");
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].name, "@scope/pkg");
        assert_eq!(comps[0].version, "1.2.3");
        assert_eq!(comps[0].line, Some(3));
        assert_eq!(comps[1].name, "lodash");
        assert_eq!(comps[1].version, "4.17.21");

        let berry = r#"__metadata:
  version: 8

"axios@npm:^1.6.0":
  version: 1.6.7
  resolution: "axios@npm:1.6.7"
"#;
        let berry_comps = parse_yarn_lock("yarn.lock", berry).expect("berry ok");
        assert_eq!(berry_comps.len(), 1);
        assert_eq!(berry_comps[0].name, "axios");
        assert_eq!(berry_comps[0].version, "1.6.7");
    }

    #[test]
    fn parses_bun_lock_jsonc_with_scopes_nesting_and_dev_optional() {
        let bun = r#"{
  // Bun lockfile comment
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "dependencies": {
        "express": "^4.18.2",
      },
      "devDependencies": {
        "@types/node": "^20.11.5",
      },
      "optionalDependencies": {
        "fsevents": "^2.3.3",
      },
    },
  },
  "packages": {
    "express": ["express@4.18.2", "", {}, "sha512-aaa"],
    "@types/node": ["@types/node@20.11.5", "", {}, "sha512-bbb"],
    "fsevents": ["fsevents@2.3.3", "", {}, "sha512-ccc"],
    "express/ms": ["ms@2.1.3", "", {}, "sha512-ddd"],
    "@scope/a/b": ["b@1.0.0", "", {}, "sha512-eee"],
    "local-pkg": ["local-pkg@workspace:packages/local"],
  },
}"#;
        let comps = parse_bun_lock("bun.lock", bun).expect("bun ok");
        assert_eq!(comps.len(), 5, "comps: {comps:?}");
        let express = comps.iter().find(|c| c.name == "express").unwrap();
        assert!(!express.dev && !express.optional);
        let types_node = comps.iter().find(|c| c.name == "@types/node").unwrap();
        assert!(types_node.dev);
        let fsevents = comps.iter().find(|c| c.name == "fsevents").unwrap();
        assert!(fsevents.optional);
        let ms = comps.iter().find(|c| c.name == "ms").unwrap();
        assert_eq!(ms.dependency_path.as_deref(), Some("express"));
        let b = comps.iter().find(|c| c.name == "b").unwrap();
        assert_eq!(b.dependency_path.as_deref(), Some("@scope/a"));
    }
}
