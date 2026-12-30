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
        validate_name(&self.name)?;
        validate_version(&self.version)?;
        validate_text(
            &self.metadata.description,
            "metadata.description",
            MAX_VALUE_BYTES,
        )?;
        ensure!(
            self.metadata.required_tools.len() <= MAX_ITEMS,
            "too many required tools"
        );
        for tool in &self.metadata.required_tools {
            validate_name(tool).context("invalid required tool name")?;
        }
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
                    *max_chars > 0 && *max_chars <= MAX_SKILL_TEXT_BYTES,
                    "truncate.max_chars must be between 1 and {MAX_SKILL_TEXT_BYTES}"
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

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= MAX_NAME_BYTES,
        "name must be 1 to {MAX_NAME_BYTES} bytes"
    );
    let mut bytes = name.bytes();
    let first = bytes.next().unwrap_or_default();
    ensure!(
        first.is_ascii_lowercase() || first.is_ascii_digit(),
        "name must start with a lowercase letter or digit"
    );
    ensure!(
        bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "name may contain only lowercase letters, digits and hyphens"
    );
    Ok(())
}

fn validate_version(version: &str) -> Result<()> {
    let mut parts = version.split('.');
    let Some(major) = parts.next() else {
        bail!("version must be MAJOR.MINOR.PATCH");
    };
    let Some(minor) = parts.next() else {
        bail!("version must be MAJOR.MINOR.PATCH");
    };
    let Some(patch) = parts.next() else {
        bail!("version must be MAJOR.MINOR.PATCH");
    };
    ensure!(parts.next().is_none(), "version must be MAJOR.MINOR.PATCH");
    for part in [major, minor, patch] {
        ensure!(
            !part.is_empty() && part.len() <= 10 && part.bytes().all(|b| b.is_ascii_digit()),
            "version must be MAJOR.MINOR.PATCH"
        );
    }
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
