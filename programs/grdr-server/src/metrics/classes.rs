// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The request classes the request series are labelled with, read from `request_classes.toml`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::CodedError;
use serde::Deserialize;

use super::CODE_METRICS_SETUP;

const EMBEDDED_CLASSES: &str = include_str!("request_classes.toml");
const CLASSES_SCHEMA: &str = "grdr.metrics.request-classes.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassesFile {
    schema: String,
    fallback: String,
    #[serde(default)]
    class: Vec<ClassEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassEntry {
    name: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    prefixes: Vec<String>,
}

/// Maps the route pattern that served a request to the index of its class name.
#[derive(Debug, Clone)]
pub(crate) struct RequestClasses {
    names: Vec<String>,
    fallback: usize,
    exact: BTreeMap<String, usize>,
    prefixes: Vec<(String, usize)>,
}

impl RequestClasses {
    pub(crate) fn embedded(max_classes: usize) -> Result<Self, CodedError> {
        Self::parse(EMBEDDED_CLASSES, max_classes)
    }

    fn parse(text: &str, max_classes: usize) -> Result<Self, CodedError> {
        let file: ClassesFile =
            toml::from_str(text).map_err(|err| invalid(format!("request class table: {err}")))?;
        if file.schema != CLASSES_SCHEMA {
            return Err(invalid(format!(
                "request class table has schema `{}`, expected `{CLASSES_SCHEMA}`",
                file.schema
            )));
        }
        let mut names: Vec<String> = Vec::new();
        let mut exact = BTreeMap::new();
        let mut prefixes = Vec::new();
        for entry in file.class {
            check_name(&entry.name, &names)?;
            let index = names.len();
            names.push(entry.name);
            for path in entry.paths {
                check_pattern(&path)?;
                if exact.insert(path.clone(), index).is_some() {
                    return Err(invalid(format!(
                        "request class path `{path}` is declared twice"
                    )));
                }
            }
            for prefix in entry.prefixes {
                check_pattern(&prefix)?;
                prefixes.push((prefix, index));
            }
        }
        check_name(&file.fallback, &names)?;
        let fallback = names.len();
        names.push(file.fallback);
        if names.len() > max_classes {
            return Err(invalid(format!(
                "request class table declares {} classes, over the limit of {max_classes} (server.metrics.max_request_classes)",
                names.len()
            )));
        }
        let mut seen = BTreeSet::new();
        if let Some((prefix, _)) = prefixes.iter().find(|(p, _)| !seen.insert(p.clone())) {
            return Err(invalid(format!(
                "request class prefix `{prefix}` is declared twice"
            )));
        }
        prefixes.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Ok(Self {
            names,
            fallback,
            exact,
            prefixes,
        })
    }

    pub(crate) fn names(&self) -> &[String] {
        &self.names
    }

    /// The class of the route pattern `route`; the fallback when the request matched no route.
    pub(crate) fn classify(&self, route: Option<&str>) -> usize {
        let Some(route) = route else {
            return self.fallback;
        };
        if let Some(&index) = self.exact.get(route) {
            return index;
        }
        self.prefixes
            .iter()
            .find(|(prefix, _)| route.starts_with(prefix.as_str()))
            .map_or(self.fallback, |&(_, index)| index)
    }
}

fn check_name(name: &str, taken: &[String]) -> Result<(), CodedError> {
    let well_formed = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !well_formed {
        return Err(invalid(format!(
            "request class name `{name}` must be lower-case letters, digits and underscores"
        )));
    }
    if taken.iter().any(|existing| existing == name) {
        return Err(invalid(format!("request class `{name}` is declared twice")));
    }
    Ok(())
}

fn check_pattern(pattern: &str) -> Result<(), CodedError> {
    if pattern.starts_with('/') {
        return Ok(());
    }
    Err(invalid(format!(
        "request class pattern `{pattern}` must start with `/`"
    )))
}

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_METRICS_SETUP,
        message,
        "Fix programs/grdr-server/src/metrics/request_classes.toml.",
    )
}

#[cfg(test)]
mod tests {
    use grdr_wire::device_request::INGEST_PATH;

    use super::*;

    fn classes() -> RequestClasses {
        RequestClasses::embedded(16).unwrap()
    }

    fn name_of(classes: &RequestClasses, route: Option<&str>) -> String {
        classes
            .names()
            .get(classes.classify(route))
            .cloned()
            .unwrap_or_default()
    }

    #[test]
    fn the_ingest_route_is_the_ingest_class_and_other_verdict_calls_are_decide() {
        let classes = classes();
        assert_eq!(name_of(&classes, Some(INGEST_PATH)), "ingest");
        assert_eq!(
            name_of(
                &classes,
                Some("/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser")
            ),
            "decide"
        );
    }

    #[test]
    fn a_route_no_class_names_is_other_and_so_is_no_route() {
        let classes = classes();
        assert_eq!(name_of(&classes, Some("/somewhere/else")), "other");
        assert_eq!(name_of(&classes, None), "other");
    }

    #[test]
    fn the_longer_prefix_wins() {
        let table = r#"
schema = "grdr.metrics.request-classes.v1"
fallback = "other"
[[class]]
name = "wide"
prefixes = ["/a/"]
[[class]]
name = "narrow"
prefixes = ["/a/b/"]
"#;
        let classes = RequestClasses::parse(table, 8).unwrap();
        assert_eq!(name_of(&classes, Some("/a/b/c")), "narrow");
        assert_eq!(name_of(&classes, Some("/a/x")), "wide");
    }

    #[test]
    fn a_table_over_the_class_limit_is_refused() {
        let err = RequestClasses::embedded(3).unwrap_err();
        assert_eq!(err.code, CODE_METRICS_SETUP);
    }

    #[test]
    fn a_malformed_table_is_refused_with_its_code() {
        for table in [
            "schema = \"other\"\nfallback = \"other\"\n",
            "schema = \"grdr.metrics.request-classes.v1\"\nfallback = \"Other\"\n",
            "schema = \"grdr.metrics.request-classes.v1\"\nfallback = \"x\"\n[[class]]\nname = \"x\"\n",
            "schema = \"grdr.metrics.request-classes.v1\"\nfallback = \"o\"\n[[class]]\nname = \"a\"\npaths = [\"nope\"]\n",
            "schema = \"grdr.metrics.request-classes.v1\"\nfallback = \"o\"\nsurprise = 1\n",
        ] {
            let err = RequestClasses::parse(table, 8).unwrap_err();
            assert_eq!(err.code, CODE_METRICS_SETUP, "{table}");
        }
    }
}
