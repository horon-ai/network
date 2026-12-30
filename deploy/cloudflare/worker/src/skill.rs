//! Pure declarative text-transform skills compatible with `horon-network-adapters::Skill`.
//! Contains zero OS/filesystem/process dependencies so it executes safely in Cloudflare Workers WASM.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

pub const MAX_SKILL_TEXT_BYTES: usize = 64 * 1024;
const MAX_ITEMS: usize = 32;
const MAX_VALUE_BYTES: usize = 1024;
const MAX_NAME_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Skill {
    pub name: String,
    pub version: String,
    pub metadata: Metadata,
    pub input: Constraints,
    pub output: Constraints,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub description: String,
    #[serde(default)]
    pub required_tools: Vec<String>,
    pub permission: Permission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    None,
    Read,
    Write,
    Execute,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constraints {
    #[serde(default)]
    pub min_chars: usize,
    pub max_chars: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "when", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    Contains { value: String },
    NotContains { value: String },
    StartsWith { value: String },
    EndsWith { value: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    Trim {},
    Lowercase {},
    Uppercase {},
    CollapseWhitespace {},
    Replace { from: String, to: String },
    Prefix { text: String },
    Suffix { text: String },
    Truncate { max_chars: usize },
}

impl Skill {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_identifier(&self.name, b"-"),
            "name must be 1-{MAX_NAME_BYTES} of a-z, 0-9 or `-`, starting with a letter or digit"
        );
        validate_version(&self.version)?;
        ensure!(
            !self.metadata.description.trim().is_empty()
                && self.metadata.description.len() <= MAX_VALUE_BYTES
                && !self.metadata.description.contains('\0'),
            "metadata.description must be 1-{MAX_VALUE_BYTES} non-empty bytes"
        );
        let tools = &self.metadata.required_tools;
        ensure!(tools.len() <= MAX_ITEMS, "too many required tools");
        for (index, tool) in tools.iter().enumerate() {
            ensure!(is_identifier(tool, b"-_.:"), "invalid required tool name");
            ensure!(
                !tools[..index].contains(tool),
                "duplicate required tool name"
            );
        }
        ensure!(
            tools.is_empty() || self.metadata.permission != Permission::None,
            "required_tools need a permission other than `none`"
        );
        self.input.validate("input")?;
        self.output.validate("output")?;
        ensure!(self.conditions.len() <= MAX_ITEMS, "too many conditions");
        for condition in &self.conditions {
            condition.validate()?;
        }
        ensure!(self.steps.len() <= MAX_ITEMS, "too many steps");
        for step in &self.steps {
            step.validate()?;
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        let canonical = serde_json::to_vec(self)?;
        let hash = Sha256::digest(canonical);
        Ok(format!("sha256:{}", hex::encode(hash)))
    }

    pub fn run(&self, input: &str) -> Result<String> {
        self.validate()?;
        check_bytes(input, "input")?;
        self.input.check(input, "input")?;
        for condition in &self.conditions {
            if !condition.holds(input) {
                bail!("input did not satisfy skill conditions");
            }
        }
        let mut current = Cow::Borrowed(input);
        for step in &self.steps {
            current = step.apply(current)?;
            check_bytes(&current, "intermediate output")?;
        }
        self.output.check(&current, "output")?;
        Ok(current.into_owned())
    }
}

impl Constraints {
    fn validate(&self, label: &str) -> Result<()> {
        ensure!(
            self.max_chars > 0 && self.max_chars <= MAX_SKILL_TEXT_BYTES,
            "{label}.max_chars must be between 1 and {MAX_SKILL_TEXT_BYTES}"
        );
        ensure!(
            self.min_chars <= self.max_chars,
            "{label}.min_chars exceeds max_chars"
        );
        Ok(())
    }

    fn check(&self, text: &str, label: &str) -> Result<()> {
        let count = text.chars().count();
        ensure!(count >= self.min_chars, "{label} is shorter than min_chars");
        ensure!(count <= self.max_chars, "{label} is longer than max_chars");
        Ok(())
    }
}

impl Condition {
    fn validate(&self) -> Result<()> {
        let value = match self {
            Self::Contains { value }
            | Self::NotContains { value }
            | Self::StartsWith { value }
            | Self::EndsWith { value } => value,
        };
        validate_text(value, "condition value", MAX_VALUE_BYTES)
    }

    fn holds(&self, text: &str) -> bool {
        match self {
            Self::Contains { value } => text.contains(value),
            Self::NotContains { value } => !text.contains(value),
            Self::StartsWith { value } => text.starts_with(value),
            Self::EndsWith { value } => text.ends_with(value),
        }
    }
}

impl Step {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Trim {}
            | Self::Lowercase {}
            | Self::Uppercase {}
            | Self::CollapseWhitespace {} => Ok(()),
            Self::Replace { from, to } => {
                validate_text(from, "replace.from", MAX_VALUE_BYTES)?;
                validate_optional_text(to, "replace.to", MAX_VALUE_BYTES)
            }
            Self::Prefix { text } => validate_optional_text(text, "prefix.text", MAX_VALUE_BYTES),
            Self::Suffix { text } => validate_optional_text(text, "suffix.text", MAX_VALUE_BYTES),
            Self::Truncate { max_chars } => {
                ensure!(
                    *max_chars <= MAX_SKILL_TEXT_BYTES,
                    "truncate.max_chars must be at most {MAX_SKILL_TEXT_BYTES}"
                );
                Ok(())
            }
        }
    }

    fn apply<'a>(&self, text: Cow<'a, str>) -> Result<Cow<'a, str>> {
        match self {
            Self::Trim {} => {
                let trimmed = text.trim();
                if trimmed.len() == text.len() {
                    Ok(text)
                } else {
                    Ok(match text {
                        Cow::Borrowed(s) => Cow::Borrowed(s.trim()),
                        Cow::Owned(s) => Cow::Owned(s.trim().to_owned()),
                    })
                }
            }
            Self::Lowercase {} => Ok(Cow::Owned(text.to_lowercase())),
            Self::Uppercase {} => Ok(Cow::Owned(text.to_uppercase())),
            Self::CollapseWhitespace {} => {
                let mut out = String::with_capacity(text.len());
                for (index, word) in text.split_whitespace().enumerate() {
                    if index > 0 {
                        out.push(' ');
                    }
                    out.push_str(word);
                }
                Ok(Cow::Owned(out))
            }
            Self::Replace { from, to } => {
                let matches = text.match_indices(from.as_str()).count();
                if matches == 0 {
                    return Ok(text);
                }
                let base_len = text.len() - matches * from.len();
                let added = matches
                    .checked_mul(to.len())
                    .and_then(|n| base_len.checked_add(n))
                    .filter(|&total| total <= MAX_SKILL_TEXT_BYTES)
                    .context("replace output exceeds skill text byte limit")?;
                let mut out = String::with_capacity(added);
                let mut rest = text.as_ref();
                while let Some(pos) = rest.find(from.as_str()) {
                    out.push_str(&rest[..pos]);
                    out.push_str(to);
                    rest = &rest[pos + from.len()..];
                }
                out.push_str(rest);
                Ok(Cow::Owned(out))
            }
            Self::Prefix { text: prefix } => {
                let total = prefix
                    .len()
                    .checked_add(text.len())
                    .filter(|&n| n <= MAX_SKILL_TEXT_BYTES)
                    .context("prefix output exceeds skill text byte limit")?;
                let mut out = String::with_capacity(total);
                out.push_str(prefix);
                out.push_str(&text);
                Ok(Cow::Owned(out))
            }
            Self::Suffix { text: suffix } => {
                let total = text
                    .len()
                    .checked_add(suffix.len())
                    .filter(|&n| n <= MAX_SKILL_TEXT_BYTES)
                    .context("suffix output exceeds skill text byte limit")?;
                let mut out = String::with_capacity(total);
                out.push_str(&text);
                out.push_str(suffix);
                Ok(Cow::Owned(out))
            }
            Self::Truncate { max_chars } => {
                let Some((cutoff, _)) = text.char_indices().nth(*max_chars) else {
                    return Ok(text);
                };
                Ok(match text {
                    Cow::Borrowed(s) => Cow::Borrowed(&s[..cutoff]),
                    Cow::Owned(mut s) => {
                        s.truncate(cutoff);
                        Cow::Owned(s)
                    }
                })
            }
        }
    }
}

fn is_identifier(value: &str, punctuation: &[u8]) -> bool {
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    value.len() <= MAX_NAME_BYTES
        && value.bytes().next().is_some_and(alphanumeric)
        && value
            .bytes()
            .all(|b| alphanumeric(b) || punctuation.contains(&b))
}

fn validate_version(version: &str) -> Result<()> {
    ensure!(
        version.len() <= MAX_NAME_BYTES
            && version.split('.').count() == 3
            && version.split('.').all(|part| {
                !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_digit())
                    && (part == "0" || !part.starts_with('0'))
            }),
        "version must be MAJOR.MINOR.PATCH"
    );
    Ok(())
}

fn validate_text(text: &str, label: &str, max_bytes: usize) -> Result<()> {
    ensure!(!text.is_empty(), "{label} must not be empty");
    validate_optional_text(text, label, max_bytes)
}

fn validate_optional_text(text: &str, label: &str, max_bytes: usize) -> Result<()> {
    ensure!(text.len() <= max_bytes, "{label} exceeds {max_bytes} bytes");
    ensure!(!text.contains('\0'), "{label} contains a NUL byte");
    Ok(())
}

fn check_bytes(text: &str, label: &str) -> Result<()> {
    ensure!(
        text.len() <= MAX_SKILL_TEXT_BYTES,
        "{label} exceeds {MAX_SKILL_TEXT_BYTES} bytes"
    );
    ensure!(!text.contains('\0'), "{label} contains a NUL byte");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_skill() -> Skill {
        Skill {
            name: "tidy".into(),
            version: "0.1.0".into(),
            metadata: Metadata {
                description: "Trim text".into(),
                required_tools: Vec::new(),
                permission: Permission::None,
            },
            input: Constraints {
                min_chars: 0,
                max_chars: 8000,
            },
            output: Constraints {
                min_chars: 0,
                max_chars: 8000,
            },
            conditions: Vec::new(),
            steps: vec![Step::Trim {}],
        }
    }

    #[test]
    fn skill_validation_matches_native_adapter_contract() {
        let mut s = base_skill();
        s.metadata.required_tools = vec!["files.read".into(), "mcp_search:v1".into()];
        // Non-empty required_tools requires permission != None.
        assert!(s.validate().is_err());
        s.metadata.permission = Permission::Read;
        s.validate().unwrap();

        // Duplicate tool names are rejected.
        s.metadata.required_tools.push("files.read".into());
        assert!(s.validate().is_err());

        // Leading-zero version and whitespace-only description are rejected.
        let mut bad_ver = base_skill();
        bad_ver.version = "01.0.0".into();
        assert!(bad_ver.validate().is_err());

        let mut blank_desc = base_skill();
        blank_desc.metadata.description = "   \t\n".into();
        assert!(blank_desc.validate().is_err());

        // Truncate(0) is valid and produces empty string when min_chars allows it.
        let mut trunc = base_skill();
        trunc.steps = vec![Step::Truncate { max_chars: 0 }];
        assert_eq!(trunc.run("hello").unwrap(), "");
    }
}
