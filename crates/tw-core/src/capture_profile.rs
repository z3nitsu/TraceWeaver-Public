//! Immutable, backend-independent capture profile and product target inputs.
//!
//! This module defines intent only. It does not inspect files, resolve ELF
//! symbols, negotiate a Node capability model, or claim runtime readiness.

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use thiserror::Error;

pub const SELECTED_CALLS_PROFILE_NAME: &str = "selected-calls-v1";
pub const SELECTED_CALLS_PROFILE_VERSION: u32 = 1;
pub const SELECTED_CALLS_PROFILE_SCHEMA_VERSION: u32 = 1;
pub const SELECTED_CALLS_DEFINITION_CANONICAL: &str =
    "{\"name\":\"selected-calls-v1\",\"version\":1,\"schema_version\":1,\"target\":\"linux-x86_64-elf-spawn\",\"abi\":\"sysv64-u64-u32\",\"signature\":\"uint32_t f(uint64_t)\",\"selector\":{\"count\":1,\"kind\":\"main-export-c-identifier\",\"max_utf8_bytes\":128,\"alphabet\":\"[A-Za-z_][A-Za-z0-9_]*\"},\"path\":{\"absolute_utf8\":true,\"max_bytes\":4096,\"max_components\":128,\"reject_nul\":true,\"reject_dotdot\":true},\"argv\":{\"max_count\":32,\"max_each_utf8_bytes\":1024,\"max_framed_utf8_bytes\":8192,\"framing\":\"nul-terminator-per-argument\"},\"capabilities\":[\"calls.selected\",\"modules.lifecycle\"],\"budget_profile\":\"bounded_observation_v1\",\"string_bytes\":4096,\"memory_bytes\":1024,\"stack_frames\":16,\"duration_default_seconds\":60,\"duration_min_seconds\":1,\"duration_max_seconds\":600}";

pub const MAX_PRODUCT_TARGET_PATH_BYTES: usize = 4096;
pub const MAX_PRODUCT_TARGET_PATH_COMPONENTS: usize = 128;
pub const MAX_PRODUCT_EXPORT_NAME_BYTES: usize = 128;
pub const MAX_PRODUCT_ARGUMENTS: usize = 32;
pub const MAX_PRODUCT_ARGUMENT_BYTES: usize = 1024;
pub const MAX_PRODUCT_ARGUMENTS_TOTAL_BYTES: usize = 8192;
pub const DEFAULT_PRODUCT_DURATION_SECONDS: u32 = 60;
pub const MIN_PRODUCT_DURATION_SECONDS: u32 = 1;
pub const MAX_PRODUCT_DURATION_SECONDS: u32 = super::CaptureBudgetProfile::BoundedObservationV1
    .limits()
    .timeout_seconds;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CaptureProfileError {
    #[error("unsupported selected-calls profile identity")]
    UnsupportedProfile,
    #[error("invalid product target path")]
    InvalidTargetPath,
    #[error("invalid single main-export identifier")]
    InvalidExportIdentifier,
    #[error("invalid bounded literal arguments")]
    InvalidArguments,
    #[error("duration is outside the selected-calls profile bounds")]
    InvalidDuration,
    #[error("invalid bounded target identifier")]
    InvalidTargetIdentifier,
}

/// The immutable built-in profile identity. The digest is derived from the
/// source-controlled canonical definition above.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedCallsProfile {
    name: String,
    version: u32,
    schema_version: u32,
    definition_sha256: String,
}

impl SelectedCallsProfile {
    pub fn builtin() -> Self {
        Self {
            name: SELECTED_CALLS_PROFILE_NAME.to_owned(),
            version: SELECTED_CALLS_PROFILE_VERSION,
            schema_version: SELECTED_CALLS_PROFILE_SCHEMA_VERSION,
            definition_sha256: crate::sha256_hex(SELECTED_CALLS_DEFINITION_CANONICAL.as_bytes()),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn version(&self) -> u32 {
        SELECTED_CALLS_PROFILE_VERSION
    }

    pub const fn schema_version(&self) -> u32 {
        SELECTED_CALLS_PROFILE_SCHEMA_VERSION
    }

    pub fn definition_sha256(&self) -> &str {
        &self.definition_sha256
    }

    pub fn validate(&self) -> Result<(), CaptureProfileError> {
        let expected = Self::builtin();
        if self != &expected {
            return Err(CaptureProfileError::UnsupportedProfile);
        }
        Ok(())
    }

    pub fn analysis_recipe(
        &self,
        target_id: &str,
        duration_seconds: u32,
    ) -> Result<super::AnalysisRecipe, CaptureProfileError> {
        self.validate()?;
        validate_target_id(target_id)?;
        validate_duration(duration_seconds)?;
        let limits = super::CaptureBudgetProfile::BoundedObservationV1.limits();
        Ok(super::AnalysisRecipe {
            target: target_id.to_owned(),
            requested_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
            string_bytes: limits.string_bytes,
            memory_bytes: limits.memory_bytes,
            stack_frames: limits.stack_frames,
            timeout_seconds: duration_seconds,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectedCallsProfileWire {
    name: BoundedString<32>,
    version: u32,
    schema_version: u32,
    definition_sha256: BoundedString<64>,
}

impl<'de> Deserialize<'de> for SelectedCallsProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = SelectedCallsProfileWire::deserialize(deserializer)?;
        let value = Self {
            name: wire.name.0,
            version: wire.version,
            schema_version: wire.schema_version,
            definition_sha256: wire.definition_sha256.0,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductTargetMode {
    Spawn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductTargetPlatform {
    LinuxX86_64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductTargetAbi {
    Sysv64U64U32,
}

/// Exactly one literal identifier asserted by the operator. It is not
/// evidence that the export exists, is a function, or is ready to hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MainExportSelector {
    export_name: String,
    abi: ProductTargetAbi,
}

impl MainExportSelector {
    pub fn new(export_name: String) -> Result<Self, CaptureProfileError> {
        validate_export_identifier(&export_name)?;
        Ok(Self {
            export_name,
            abi: ProductTargetAbi::Sysv64U64U32,
        })
    }

    pub fn export_name(&self) -> &str {
        &self.export_name
    }

    pub const fn abi(&self) -> ProductTargetAbi {
        self.abi
    }

    pub fn validate(&self) -> Result<(), CaptureProfileError> {
        validate_export_identifier(&self.export_name)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MainExportSelectorWire {
    export_name: BoundedString<MAX_PRODUCT_EXPORT_NAME_BYTES>,
    abi: ProductTargetAbi,
}

impl<'de> Deserialize<'de> for MainExportSelector {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = MainExportSelectorWire::deserialize(deserializer)?;
        let value = Self {
            export_name: wire.export_name.0,
            abi: wire.abi,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

/// Validated product-level target selection. Its arguments are data and are
/// always preserved literally; this type has no shell or expansion semantics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProductTargetSpec {
    schema_version: u32,
    executable_path: String,
    mode: ProductTargetMode,
    platform: ProductTargetPlatform,
    selector: MainExportSelector,
    literal_arguments: Vec<String>,
    duration_seconds: u32,
}

impl ProductTargetSpec {
    pub fn new(
        executable_path: String,
        export_name: String,
        literal_arguments: Vec<String>,
        duration_seconds: Option<u32>,
    ) -> Result<Self, CaptureProfileError> {
        validate_executable_path(&executable_path)?;
        let selector = MainExportSelector::new(export_name)?;
        let duration_seconds = duration_seconds.unwrap_or(DEFAULT_PRODUCT_DURATION_SECONDS);
        validate_duration(duration_seconds)?;
        validate_arguments(&literal_arguments)?;
        Ok(Self {
            schema_version: 1,
            executable_path,
            mode: ProductTargetMode::Spawn,
            platform: ProductTargetPlatform::LinuxX86_64,
            selector,
            literal_arguments,
            duration_seconds,
        })
    }

    pub fn validate(&self) -> Result<(), CaptureProfileError> {
        if self.schema_version != 1
            || self.mode != ProductTargetMode::Spawn
            || self.platform != ProductTargetPlatform::LinuxX86_64
        {
            return Err(CaptureProfileError::UnsupportedProfile);
        }
        validate_executable_path(&self.executable_path)?;
        self.selector.validate()?;
        validate_arguments(&self.literal_arguments)?;
        validate_duration(self.duration_seconds)
    }

    pub fn executable_path(&self) -> &str {
        &self.executable_path
    }

    pub const fn mode(&self) -> ProductTargetMode {
        self.mode
    }

    pub const fn platform(&self) -> ProductTargetPlatform {
        self.platform
    }

    pub fn selector(&self) -> &MainExportSelector {
        &self.selector
    }

    pub fn literal_arguments(&self) -> &[String] {
        &self.literal_arguments
    }

    pub const fn duration_seconds(&self) -> u32 {
        self.duration_seconds
    }

    /// Maps intent to the existing recipe only. It does not negotiate an
    /// effective plan or synthesize capability/runtime readiness.
    pub fn analysis_recipe(
        &self,
        profile: &SelectedCallsProfile,
        target_id: &str,
    ) -> Result<super::AnalysisRecipe, CaptureProfileError> {
        self.validate()?;
        profile.analysis_recipe(target_id, self.duration_seconds)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductTargetSpecWire {
    schema_version: u32,
    executable_path: BoundedString<MAX_PRODUCT_TARGET_PATH_BYTES>,
    mode: ProductTargetMode,
    platform: ProductTargetPlatform,
    selector: MainExportSelector,
    literal_arguments: BoundedArguments,
    duration_seconds: u32,
}

impl<'de> Deserialize<'de> for ProductTargetSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ProductTargetSpecWire::deserialize(deserializer)?;
        let value = Self {
            schema_version: wire.schema_version,
            executable_path: wire.executable_path.0,
            mode: wire.mode,
            platform: wire.platform,
            selector: wire.selector,
            literal_arguments: wire
                .literal_arguments
                .0
                .into_iter()
                .map(|value| value.0)
                .collect(),
            duration_seconds: wire.duration_seconds,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

fn validate_target_id(target_id: &str) -> Result<(), CaptureProfileError> {
    if target_id.is_empty()
        || target_id.len() > 64
        || target_id == "."
        || target_id == ".."
        || !target_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(CaptureProfileError::InvalidTargetIdentifier);
    }
    Ok(())
}

fn validate_duration(duration_seconds: u32) -> Result<(), CaptureProfileError> {
    if !(MIN_PRODUCT_DURATION_SECONDS..=MAX_PRODUCT_DURATION_SECONDS).contains(&duration_seconds) {
        return Err(CaptureProfileError::InvalidDuration);
    }
    Ok(())
}

fn validate_executable_path(path: &str) -> Result<(), CaptureProfileError> {
    if path.is_empty()
        || path.len() > MAX_PRODUCT_TARGET_PATH_BYTES
        || !path.starts_with('/')
        || path.as_bytes().contains(&0)
        || path.split('/').any(|part| part == "." || part == "..")
        || path.ends_with('/')
        || path == "/"
        || path.split('/').filter(|part| !part.is_empty()).count()
            > MAX_PRODUCT_TARGET_PATH_COMPONENTS
    {
        return Err(CaptureProfileError::InvalidTargetPath);
    }
    Ok(())
}

fn validate_export_identifier(name: &str) -> Result<(), CaptureProfileError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PRODUCT_EXPORT_NAME_BYTES
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return Err(CaptureProfileError::InvalidExportIdentifier);
    }
    Ok(())
}

fn validate_arguments(arguments: &[String]) -> Result<(), CaptureProfileError> {
    if arguments.len() > MAX_PRODUCT_ARGUMENTS {
        return Err(CaptureProfileError::InvalidArguments);
    }
    let mut total = 0usize;
    for argument in arguments {
        let size = argument.len();
        if size > MAX_PRODUCT_ARGUMENT_BYTES || argument.as_bytes().contains(&0) {
            return Err(CaptureProfileError::InvalidArguments);
        }
        total = total
            .checked_add(size)
            .and_then(|sum| sum.checked_add(1))
            .ok_or(CaptureProfileError::InvalidArguments)?;
        if total > MAX_PRODUCT_ARGUMENTS_TOTAL_BYTES {
            return Err(CaptureProfileError::InvalidArguments);
        }
    }
    Ok(())
}

struct BoundedString<const MAX: usize>(String);

impl<'de, const MAX: usize> Deserialize<'de> for BoundedString<MAX> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedStringVisitor<const MAX: usize>;

        impl<const MAX: usize> Visitor<'_> for BoundedStringVisitor<MAX> {
            type Value = BoundedString<MAX>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a UTF-8 string of at most {MAX} bytes")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.len() > MAX {
                    return Err(E::custom("string exceeds its bounded size"));
                }
                Ok(BoundedString(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.len() > MAX {
                    return Err(E::custom("string exceeds its bounded size"));
                }
                Ok(BoundedString(value))
            }
        }

        deserializer.deserialize_string(BoundedStringVisitor::<MAX>)
    }
}

struct BoundedArguments(Vec<BoundedString<MAX_PRODUCT_ARGUMENT_BYTES>>);

impl<'de> Deserialize<'de> for BoundedArguments {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedArgumentsVisitor;

        impl<'de> Visitor<'de> for BoundedArgumentsVisitor {
            type Value = BoundedArguments;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "at most {MAX_PRODUCT_ARGUMENTS} bounded literal arguments"
                )
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::with_capacity(
                    sequence
                        .size_hint()
                        .unwrap_or_default()
                        .min(MAX_PRODUCT_ARGUMENTS),
                );
                while let Some(value) =
                    sequence.next_element::<BoundedString<MAX_PRODUCT_ARGUMENT_BYTES>>()?
                {
                    if values.len() == MAX_PRODUCT_ARGUMENTS {
                        return Err(de::Error::custom("too many literal arguments"));
                    }
                    if value.0.as_bytes().contains(&0) {
                        return Err(de::Error::custom("literal argument contains NUL"));
                    }
                    values.push(value);
                }
                let mut total = 0usize;
                for value in &values {
                    total = total
                        .checked_add(value.0.len())
                        .and_then(|sum| sum.checked_add(1))
                        .ok_or_else(|| de::Error::custom("argument framing overflow"))?;
                    if total > MAX_PRODUCT_ARGUMENTS_TOTAL_BYTES {
                        return Err(de::Error::custom("literal arguments exceed total bound"));
                    }
                }
                Ok(BoundedArguments(values))
            }
        }

        deserializer.deserialize_seq(BoundedArgumentsVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(arguments: Vec<String>, duration_seconds: Option<u32>) -> ProductTargetSpec {
        ProductTargetSpec::new(
            "/usr/bin/sample".into(),
            "calculate".into(),
            arguments,
            duration_seconds,
        )
        .unwrap()
    }

    #[test]
    fn builtin_identity_and_recipe_mapping_are_fixed_and_deterministic() {
        let first = SelectedCallsProfile::builtin();
        let second = SelectedCallsProfile::builtin();
        assert_eq!(first, second);
        assert_eq!(first.name(), "selected-calls-v1");
        assert_eq!(first.version(), 1);
        assert_eq!(first.schema_version(), 1);
        assert_eq!(
            first.definition_sha256(),
            "53e5a940127fcf67c39fbb99477ee113181d64072135eec846eb8cf85ef65098"
        );
        let budget = super::super::CaptureBudgetProfile::BoundedObservationV1.limits();
        assert_eq!(
            (
                budget.string_bytes,
                budget.memory_bytes,
                budget.stack_frames
            ),
            (4096, 1024, 16)
        );
        let spec = target(Vec::new(), None);
        assert_eq!(spec.duration_seconds(), 60);
        assert_eq!(MAX_PRODUCT_DURATION_SECONDS, 600);
        assert_eq!(
            spec.analysis_recipe(&first, "ordinary-sample").unwrap(),
            super::super::AnalysisRecipe {
                target: "ordinary-sample".into(),
                requested_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
                string_bytes: 4096,
                memory_bytes: 1024,
                stack_frames: 16,
                timeout_seconds: 60,
            }
        );
    }

    #[test]
    fn validates_duration_export_path_and_literal_argument_bounds() {
        for duration in [Some(0), Some(601), Some(u32::MAX)] {
            assert_eq!(
                ProductTargetSpec::new("/bin/sample".into(), "f".into(), vec![], duration)
                    .unwrap_err(),
                CaptureProfileError::InvalidDuration
            );
        }
        for path in [
            "relative",
            "/bin/../sample",
            "/bin/./sample",
            "/",
            "/bin/sample/",
        ] {
            assert_eq!(
                ProductTargetSpec::new(path.into(), "f".into(), vec![], None).unwrap_err(),
                CaptureProfileError::InvalidTargetPath
            );
        }
        let too_many_components = format!(
            "/{}",
            vec!["a"; MAX_PRODUCT_TARGET_PATH_COMPONENTS + 1].join("/")
        );
        assert_eq!(
            ProductTargetSpec::new(too_many_components, "f".into(), vec![], None).unwrap_err(),
            CaptureProfileError::InvalidTargetPath
        );
        let too_long_path = format!("/{}", "a".repeat(MAX_PRODUCT_TARGET_PATH_BYTES));
        assert_eq!(
            ProductTargetSpec::new(too_long_path, "f".into(), vec![], None).unwrap_err(),
            CaptureProfileError::InvalidTargetPath
        );
        for name in ["", "*", "f*", "a|b", "dir/f", "f()", "λ"] {
            assert_eq!(
                ProductTargetSpec::new("/bin/sample".into(), name.into(), vec![], None)
                    .unwrap_err(),
                CaptureProfileError::InvalidExportIdentifier
            );
        }
        assert_eq!(
            ProductTargetSpec::new(
                "/bin/sample".into(),
                "a".repeat(MAX_PRODUCT_EXPORT_NAME_BYTES + 1),
                vec![],
                None
            )
            .unwrap_err(),
            CaptureProfileError::InvalidExportIdentifier
        );
        assert!(ProductTargetSpec::new(
            "/bin/sample".into(),
            "_symbol9".into(),
            vec!["".into(), "$HOME; $(touch no)".into(), "line\nnext".into()],
            None
        )
        .is_ok());
        assert!(ProductTargetSpec::new(
            "/bin/has space/target".into(),
            "a".repeat(MAX_PRODUCT_EXPORT_NAME_BYTES),
            vec![],
            Some(1)
        )
        .is_ok());
        let max_path = format!("/{}", "a".repeat(MAX_PRODUCT_TARGET_PATH_BYTES - 1));
        assert!(ProductTargetSpec::new(max_path, "f".into(), vec![], None).is_ok());
        assert_eq!(
            ProductTargetSpec::new("/bin/target\0hidden".into(), "f".into(), vec![], None)
                .unwrap_err(),
            CaptureProfileError::InvalidTargetPath
        );
        assert!(SelectedCallsProfile::builtin()
            .analysis_recipe("target-1", 600)
            .is_ok());
        for arguments in [
            vec!["x".repeat(MAX_PRODUCT_ARGUMENT_BYTES + 1)],
            vec![String::new(); MAX_PRODUCT_ARGUMENTS + 1],
            vec!["x".repeat(MAX_PRODUCT_ARGUMENT_BYTES); 8],
            vec!["bad\0argument".into()],
        ] {
            assert_eq!(
                ProductTargetSpec::new("/bin/sample".into(), "f".into(), arguments, None)
                    .unwrap_err(),
                CaptureProfileError::InvalidArguments
            );
        }
        assert!(ProductTargetSpec::new(
            "/bin/sample".into(),
            "f".into(),
            vec!["x".repeat(1023); 8],
            None
        )
        .is_ok());
        assert_eq!(
            ProductTargetSpec::new(
                "/bin/sample".into(),
                "f".into(),
                vec!["x".repeat(1024); 8],
                None
            )
            .unwrap_err(),
            CaptureProfileError::InvalidArguments
        );
        assert!(ProductTargetSpec::new(
            "/bin/sample".into(),
            "f".into(),
            vec!["arg".into(); MAX_PRODUCT_ARGUMENTS],
            None
        )
        .is_ok());
    }

    #[test]
    fn deserialization_rejects_future_versions_unknown_fields_and_malformed_values() {
        let profile = serde_json::to_value(SelectedCallsProfile::builtin()).unwrap();
        let mut future = profile.clone();
        future["version"] = serde_json::json!(2);
        assert!(serde_json::from_value::<SelectedCallsProfile>(future).is_err());
        let mut unknown = profile;
        unknown["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SelectedCallsProfile>(unknown).is_err());
        let literal_arguments = vec![
            " leading and trailing ".into(),
            "quotes ' \" ; $HOME |".into(),
            "line\nnext".into(),
            String::new(),
        ];
        let literal = target(literal_arguments, None);
        let encoded = serde_json::to_vec(&literal).unwrap();
        let decoded: ProductTargetSpec = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, literal);
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["selector"]["abi"], "sysv64-u64-u32");
        for invalid_duration in [
            serde_json::json!(-1),
            serde_json::json!(601),
            serde_json::json!(u64::MAX),
            serde_json::json!("60"),
        ] {
            let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            value["duration_seconds"] = invalid_duration;
            assert!(serde_json::from_value::<ProductTargetSpec>(value).is_err());
        }
        for invalid_abi in [
            serde_json::json!("sysv64-pointer"),
            serde_json::json!(["sysv64-u64-u32"]),
        ] {
            let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            value["selector"]["abi"] = invalid_abi;
            assert!(serde_json::from_value::<ProductTargetSpec>(value).is_err());
        }
        let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        value["schema_version"] = serde_json::json!(2);
        assert!(serde_json::from_value::<ProductTargetSpec>(value).is_err());
        let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        value["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ProductTargetSpec>(value).is_err());
        let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        value["literal_arguments"] = serde_json::json!(vec!["x"; MAX_PRODUCT_ARGUMENTS + 1]);
        assert!(serde_json::from_value::<ProductTargetSpec>(value).is_err());
    }
}
