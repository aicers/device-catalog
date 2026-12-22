//! What a check found wrong, and where.

use std::fmt;

/// The place in the repository a value came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// A whole file or directory, as a repository-relative path.
    File(String),
    /// One line of a file, counted from 1.
    Line { file: String, line: usize },
    /// A rule converted from a public source.
    SourceRule { source: String, rule: String },
    /// An OS version a source rule adds to the pack's `normalize.jsonl`.
    SourceVersion { os_name: String, version: String },
    /// An end of support row made of the releases of a public source.
    SourceEol {
        source: String,
        os_name: String,
        version: Option<String>,
    },
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(file) => write!(f, "{file}"),
            Self::Line { file, line } => write!(f, "{file}:{line}"),
            Self::SourceRule { source, rule } => write!(f, "sources/{source} rule {rule:?}"),
            Self::SourceVersion { os_name, version } => write!(
                f,
                "normalize.jsonl version {version:?} of {os_name:?}, added for a source rule"
            ),
            Self::SourceEol {
                source,
                os_name,
                version,
            } => {
                write!(f, "sources/{source} end of support of {os_name:?}")?;
                match version {
                    Some(version) => write!(f, " version {version:?}"),
                    None => Ok(()),
                }
            }
        }
    }
}

/// One violated rule of the format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub location: Location,
    pub message: String,
}

impl Problem {
    pub(crate) fn new(location: Location, message: impl Into<String>) -> Self {
        Self {
            location,
            message: message.into(),
        }
    }

    pub(crate) fn file(file: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(Location::File(file.into()), message)
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.location, self.message)
    }
}

/// Every problem one pass over the input found.
#[derive(Debug)]
pub struct Problems(pub Vec<Problem>);

impl Problems {
    /// Turns a list of problems into a result: `Ok` when it is empty.
    pub(crate) fn check(problems: Vec<Problem>) -> Result<(), Self> {
        if problems.is_empty() {
            Ok(())
        } else {
            Err(Self(problems))
        }
    }
}

impl fmt::Display for Problems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} problem(s) found", self.0.len())?;
        for problem in &self.0 {
            write!(f, "\n{problem}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Problems {}
