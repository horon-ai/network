//! Declarative skills: data that describes a pure text transformation.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

/// Largest text a skill accepts or produces at any step, in bytes.
pub const MAX_SKILL_TEXT_BYTES: usize = 64 * 1024;
const MAX_ITEMS: usize = 32;
const MAX_VALUE_BYTES: usize = 1024;
const MAX_NAME_BYTES: usize = 64;

/// A skill definition. It contains no code and [`Skill::run`] performs no I/O.
///
/// Unknown fields are rejected when deserializing. A definition from an
/// untrusted source must pass [`Skill::validate`], and the operator's approval
/// should be recorded against [`Skill::digest`] so that any later change
/// requires a new approval. Approval is enforced by the caller, not here.
///
/// ```
/// use horon_network_adapters::Skill;
///
/// let skill = Skill::template("tidy")?;
/// assert_eq!(skill.run("  hello  ")?, "hello");
/// assert!(skill.digest()?.starts_with("sha256:"));
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Skill {
    /// Lowercase letters, digits and `-`, starting with a letter or digit, so
    /// that it is safe to use as a file name.
    pub name: String,
    /// `MAJOR.MINOR.PATCH`.
    pub version: String,
    pub metadata: Metadata,
    /// Limits on the text given to [`Skill::run`].
    pub input: Constraints,
    /// Limits on the result of [`Skill::run`].
    pub output: Constraints,
    /// All must hold for the input, otherwise the skill refuses to run.
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// Applied in order.
    #[serde(default)]
    pub steps: Vec<Step>,
}

/// What an operator is asked to approve.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub description: String,
    /// Tools an agent needs when using this skill. Declarative only:
    /// [`Skill::run`] never calls a tool.
    #[serde(default)]
    pub required_tools: Vec<String>,
    /// Highest access level those tools need.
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

/// Length limits in Unicode scalar values.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constraints {
    #[serde(default)]
    pub min_chars: usize,
    pub max_chars: usize,
}

/// A literal, case-sensitive test of the input.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "when", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    Contains { value: String },
    NotContains { value: String },
    StartsWith { value: String },
    EndsWith { value: String },
}

/// One pure transformation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    Trim {},
    Lowercase {},
    Uppercase {},
    /// Turns every run of whitespace into one space and trims the ends.
    CollapseWhitespace {},
    /// Replaces every literal occurrence of `from`, which must not be empty.
    Replace {
        from: String,
        to: String,
    },
    Prefix {
        text: String,
    },
    Suffix {
        text: String,
    },
    Truncate {
        max_chars: usize,
    },
}

impl Skill {
    /// Returns a valid starting definition that trims its input.
    ///
    /// # Errors
    ///
    /// Fails when `name` is not a valid skill name.
    pub fn template(name: &str) -> Result<Self> {
        let limits = Constraints {
            min_chars: 0,
            max_chars: 8000,
        };
        let skill = Self {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            metadata: Metadata {
                description: "Describe what this skill does.".to_owned(),
                required_tools: Vec::new(),
                permission: Permission::None,
            },
            input: limits.clone(),
            output: limits,
            conditions: Vec::new(),
            steps: vec![Step::Trim {}],
        };
        skill.validate()?;
        Ok(skill)
    }

    /// Checks the definition itself without running any step.
    ///
    /// # Errors
    ///
    /// Describes the first invalid field.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_identifier(&self.name, b"-"),
            "name must be 1-{MAX_NAME_BYTES} of a-z, 0-9 or `-`, starting with a letter or digit"
        );
        ensure!(
            is_version(&self.version),
            "version must be MAJOR.MINOR.PATCH"
        );

        let metadata = &self.metadata;
        ensure!(
            !metadata.description.trim().is_empty()
                && metadata.description.len() <= MAX_VALUE_BYTES,
            "description must be 1-{MAX_VALUE_BYTES} bytes"
        );
        let tools = &metadata.required_tools;
        ensure!(tools.len() <= MAX_ITEMS, "too many required_tools");
        for (index, tool) in tools.iter().enumerate() {
            ensure!(is_identifier(tool, b"-_.:"), "invalid tool name");
            ensure!(!tools[..index].contains(tool), "duplicate tool name");
        }
        ensure!(
            tools.is_empty() || metadata.permission != Permission::None,
            "required_tools need a permission other than `none`"
        );

        self.input.validate("input")?;
        self.output.validate("output")?;

        ensure!(self.conditions.len() <= MAX_ITEMS, "too many conditions");
        for condition in &self.conditions {
            let (Condition::Contains { value }
            | Condition::NotContains { value }
            | Condition::StartsWith { value }
            | Condition::EndsWith { value }) = condition;
            ensure!(
                !value.is_empty() && value.len() <= MAX_VALUE_BYTES,
                "condition value must be 1-{MAX_VALUE_BYTES} bytes"
            );
        }

        ensure!(self.steps.len() <= MAX_ITEMS, "too many steps");
        for step in &self.steps {
            match step {
                Step::Replace { from, to } => ensure!(
                    !from.is_empty()
                        && from.len() <= MAX_VALUE_BYTES
                        && to.len() <= MAX_VALUE_BYTES,
                    "replace needs a non-empty `from`, and both sides within {MAX_VALUE_BYTES} bytes"
                ),
                Step::Prefix { text } | Step::Suffix { text } => ensure!(
                    text.len() <= MAX_VALUE_BYTES,
                    "added text exceeds {MAX_VALUE_BYTES} bytes"
                ),
                Step::Trim {}
                | Step::Lowercase {}
                | Step::Uppercase {}
                | Step::CollapseWhitespace {}
                | Step::Truncate { .. } => {}
            }
        }
        Ok(())
    }

    /// Returns `sha256:<hex>` over the whole definition, independent of the
    /// formatting of the file it was read from.
    ///
    /// # Errors
    ///
    /// Fails when the definition is invalid.
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        let canonical = serde_json::to_vec(self).context("cannot serialize the skill")?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(canonical))))
    }

    /// Checks `input` and applies the steps. The result depends only on the
    /// definition and `input`.
    ///
    /// # Errors
    ///
    /// Fails when the definition is invalid, a constraint or condition is not
    /// met, or a step would exceed [`MAX_SKILL_TEXT_BYTES`].
    pub fn run(&self, input: &str) -> Result<String> {
        self.validate()?;
        self.input.check("input", input)?;
        for condition in &self.conditions {
            let met = match condition {
                Condition::Contains { value } => input.contains(value),
                Condition::NotContains { value } => !input.contains(value),
                Condition::StartsWith { value } => input.starts_with(value),
                Condition::EndsWith { value } => input.ends_with(value),
            };
            ensure!(met, "input does not meet the skill's conditions");
        }

        let mut text = Cow::Borrowed(input);
        for step in &self.steps {
            text = step.apply(text)?;
        }
        self.output.check("output", &text)?;
        Ok(text.into_owned())
    }
}

impl Constraints {
    fn validate(&self, side: &str) -> Result<()> {
        ensure!(
            (1..=MAX_SKILL_TEXT_BYTES).contains(&self.max_chars)
                && self.min_chars <= self.max_chars,
            "{side} needs min_chars <= max_chars, with max_chars in 1-{MAX_SKILL_TEXT_BYTES}"
        );
        Ok(())
    }

    fn check(&self, side: &str, text: &str) -> Result<()> {
        if text.len() > MAX_SKILL_TEXT_BYTES {
            bail!("{side} exceeds {MAX_SKILL_TEXT_BYTES} bytes");
        }
        let chars = text.chars().count();
        ensure!(
            (self.min_chars..=self.max_chars).contains(&chars),
            "{side} length is outside {}-{} characters",
            self.min_chars,
            self.max_chars
        );
        Ok(())
    }
}

impl Step {
    fn apply<'a>(&self, text: Cow<'a, str>) -> Result<Cow<'a, str>> {
        let result = match self {
            Self::Trim {} => match text {
                Cow::Borrowed(s) => return Ok(Cow::Borrowed(s.trim())),
                Cow::Owned(s) => {
                    let trimmed = s.trim();
                    if trimmed.len() == s.len() {
                        return Ok(Cow::Owned(s));
                    }
                    trimmed.to_owned()
                }
            },
            Self::Lowercase {} => text.to_lowercase(),
            Self::Uppercase {} => text.to_uppercase(),
            Self::CollapseWhitespace {} => {
                let mut out = String::with_capacity(text.len());
                for (index, word) in text.split_whitespace().enumerate() {
                    if index > 0 {
                        out.push(' ');
                    }
                    out.push_str(word);
                }
                out
            }
            Self::Replace { from, to } => {
                // Sized before allocating: repeated replacement grows geometrically.
                let count = text.matches(from.as_str()).count();
                if count == 0 {
                    return Ok(text);
                }
                let removed = count.checked_mul(from.len()).context("size overflow")?;
                let added = count.checked_mul(to.len()).context("size overflow")?;
                let final_len = text
                    .len()
                    .checked_sub(removed)
                    .and_then(|base| base.checked_add(added))
                    .context("size overflow")?;
                ensure_size(final_len)?;
                text.replace(from, to)
            }
            Self::Prefix { text: prefix } => {
                ensure_size(text.len().saturating_add(prefix.len()))?;
                [prefix.as_str(), &text].concat()
            }
            Self::Suffix { text: suffix } => {
                ensure_size(text.len().saturating_add(suffix.len()))?;
                [&text, suffix.as_str()].concat()
            }
            Self::Truncate { max_chars } => match text.char_indices().nth(*max_chars) {
                Some((end, _)) => match text {
                    Cow::Borrowed(s) => return Ok(Cow::Borrowed(&s[..end])),
                    Cow::Owned(mut s) => {
                        s.truncate(end);
                        return Ok(Cow::Owned(s));
                    }
                },
                None => return Ok(text),
            },
        };
        ensure_size(result.len())?;
        Ok(Cow::Owned(result))
    }
}

fn ensure_size(bytes: usize) -> Result<()> {
    ensure!(
        bytes <= MAX_SKILL_TEXT_BYTES,
        "a step exceeds {MAX_SKILL_TEXT_BYTES} bytes"
    );
    Ok(())
}

fn is_identifier(value: &str, punctuation: &[u8]) -> bool {
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    value.len() <= MAX_NAME_BYTES
        && value.bytes().next().is_some_and(alphanumeric)
        && value
            .bytes()
            .all(|b| alphanumeric(b) || punctuation.contains(&b))
}

fn is_version(value: &str) -> bool {
    value.len() <= MAX_NAME_BYTES
        && value.split('.').count() == 3
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'))
        })
}
