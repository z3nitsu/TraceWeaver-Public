mod support_summary;

use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::env;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tw_core::{
    sha256_reader_hex, visit_deterministic_correlations, AddressMapping, CallStack, Correlation,
    CorrelationId, CorrelationMethod, DataAvailability, DerivationSource, EvidenceId, Finding,
    FindingId, FindingSeverity, GraphNodeRef, HexAddress, Hypothesis, HypothesisId,
    MultiRunInventory, RunManifest, TraceBundle, TraceBundleWriter, TraceError, TraceLoadLimits,
    TraceRecord, VerifiedStaticMapping, TRACE_SCHEMA_VERSION,
};
use tw_ingest::{Ingestor, DEFAULT_MAX_MESSAGE_BYTES};

const DEFAULT_AGENT: &str = "integrations/frida/agent/traceweaver-agent.js";
const DEFAULT_BRIDGE: &str = "integrations/frida/bridge.py";
const MAX_STATIC_MAPPING_SIDECAR_BYTES: u64 = 64 * 1024 * 1024;
const SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY: &str = "selected-call-input-buffer-v1";
const STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY: &str =
    "string-transformed-metadata-only-v1";
const BRIDGE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(7);
const BRIDGE_REAP_TIMEOUT: Duration = Duration::from_millis(250);
const BRIDGE_IDENTITY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_DIRECT_TARGET_BYTES: u64 = 256 * 1024 * 1024;
static NEXT_EXPORT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn escape_terminal_text(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        let bidi_or_invisible = matches!(
            character,
            '\u{061c}'
                | '\u{200b}'
                | '\u{200c}'
                | '\u{200d}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        );
        if character.is_control() || bidi_or_invisible {
            output.extend(character.escape_unicode());
        } else {
            output.push(character);
        }
    }
    output
}

macro_rules! terminal_println {
    ($($argument:tt)*) => {
        println!("{}", escape_terminal_text(&format!($($argument)*)))
    };
}

fn main() {
    let args = collect_utf8_args(env::args_os().skip(1));
    let result = match args {
        Ok(args) => execute(args),
        Err(message) => Err(invalid_input(message)),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn collect_utf8_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<Vec<String>, &'static str> {
    args.into_iter()
        .map(|value| {
            value
                .into_string()
                .map_err(|_| "command-line input is invalid")
        })
        .collect()
}

fn execute(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let Some(command) = args.first().map(String::as_str) else {
        print_help();
        return Ok(());
    };
    match command {
        "run" => run_command(&args[1..]),
        "inspect" => inspect_command(&args[1..]),
        "compare" => compare_command(&args[1..]),
        "report" => report_command(&args[1..]),
        "support-summary" => support_summary::command(&args[1..]),
        "records" => records_command(&args[1..], false),
        "query-correlations" => query_correlations_command(&args[1..]),
        "finding" => finding_command(&args[1..]),
        "hypothesis" => hypothesis_command(&args[1..]),
        "correlation" => analyst_correlation_command(&args[1..]),
        "diagnostics" => records_command(&args[1..], true),
        "modules" => modules_command(&args[1..]),
        "correlate" => correlate_command(&args[1..]),
        "apply-static-mappings" => apply_static_mappings_command(&args[1..]),
        "export-ghidra" => export_ghidra_command(&args[1..]),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => Err(invalid_input(format!("unknown command {other}"))),
    }
}

fn print_help() {
    println!(
        "TraceWeaver\n\
         \n\
         Usage:\n\
           tw-cli run <test-binary> [--output <bundle>] [--python <python>] [--redaction-policy <selected-call-input-buffer-v1|string-transformed-metadata-only-v1>] [--bridge <bridge.py>] [--agent <agent.js>]\n\
           tw-cli inspect <bundle>\n\
           tw-cli compare <left-bundle> <right-bundle>\n\
           tw-cli support-summary <bundle>\n\
           tw-cli report <bundle> [--format <text|json>]\n\
           tw-cli records <bundle> [--type <record-type>] [--evidence <id>] [--since <sequence>]\n\
           tw-cli query-correlations <bundle> [--evidence <id>] [--node <node-id>]\n\
           tw-cli finding <bundle> --output <new-bundle> --id <finding-id> --created-at <timestamp> --claim <claim> --severity <unspecified|informational|low|medium|high|critical> --analyst <identifier> --evidence <evidence-id> [--evidence <evidence-id> ...]\n\
           tw-cli hypothesis <bundle> --output <new-bundle> --id <hypothesis-id> --created-at <timestamp> --claim <claim> --analyst <identifier> --evidence <evidence-id> [--evidence <evidence-id> ...]\n\
           tw-cli correlation <bundle> --output <new-bundle> --id <correlation-id> --relationship <token> --from <kind:id> --to <kind:id> --analyst <identifier> --evidence <evidence-id> [--evidence <evidence-id> ...]\n\
           tw-cli diagnostics <bundle>\n\
           tw-cli modules <bundle>\n\
           tw-cli correlate <bundle> --output <new-bundle>\n\
           tw-cli apply-static-mappings <bundle> <sidecar.json> --output <new-bundle>\n\
           tw-cli export-ghidra <bundle> [--output <json>]\n\
         run is legacy fixture capture.\n\
         For installed managed selected-calls, use the tw-hub workflow documented in\n\
         docs/demos/installed-local-cli-walkthrough.md.\n\
         Outside the checkout, pass explicit --python <python>, --bridge <bridge.py>,\n\
         and --agent <agent.js> paths."
    );
}

fn run_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let run_options = RunOptions::parse(args)?;
    let target = fs::canonicalize(run_options.target)?;
    if !target.is_file() {
        return Err(invalid_input(format!(
            "target is not a file: {}",
            target.display()
        )));
    }

    let run_id = new_run_id()?;
    let output = run_options
        .output
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("trace").join(&run_id));
    ensure_new_bundle_path(&output)?;

    let python = run_options.python.unwrap_or("py");
    let agent = run_options
        .agent
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AGENT));
    let bridge = run_options
        .bridge
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BRIDGE));
    if !agent.is_file() || !bridge.is_file() {
        return Err(invalid_input(
            "Frida assets were not found; run from the repository root or pass --agent and --bridge",
        ));
    }

    let target_sha256 = hash_bounded_target(&target)?;
    let started_at = unix_timestamp_string()?;
    let child = Command::new(python)
        .arg(&bridge)
        .arg("--target")
        .arg(&target)
        .arg("--agent")
        .arg(&agent)
        .arg("--sha256")
        .arg(&target_sha256)
        .arg("--direct-cli")
        .arg("--run-id")
        .arg(&run_id)
        .args(
            run_options
                .redaction_policy
                .iter()
                .flat_map(|policy| ["--redaction-policy", *policy]),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("failed to start Python Frida bridge using {python}: {error}"),
            )
        })?;
    let mut bridge_process = OwnedBridgeProcess::new(child);
    let stdout = match bridge_process.child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let error = io::Error::new(io::ErrorKind::BrokenPipe, "bridge stdout was unavailable");
            return Err(bridge_process.abort(&error).into());
        }
    };
    let (mut reader, verified_target_sha256) =
        match read_identity_with_timeout(stdout, &target_sha256, BRIDGE_IDENTITY_TIMEOUT) {
            Ok(result) => result,
            Err(error) => {
                return Err(bridge_process.abort(&error).into());
            }
        };
    let manifest = RunManifest::new(
        run_id.clone(),
        started_at,
        target.to_string_lossy().into_owned(),
        verified_target_sha256,
    );
    let mut writer =
        match TraceBundleWriter::create_with_replay_limits(&output, TraceLoadLimits::default()) {
            Ok(writer) => writer,
            Err(error) => {
                return Err(bridge_process.abort(&error).into());
            }
        };
    if let Err(error) = writer.set_manifest_template(&manifest) {
        return Err(bridge_process.abort(&error).into());
    }
    if let Err(error) = write_direct_control(&mut bridge_process.stop_input, b"ACCEPT\n") {
        let cleanup_error = bridge_process.abort(&error);
        let _ = writer.finish_with_completion(manifest, false);
        return Err(cleanup_error.into());
    }
    bridge_process.mark_identity_accepted();
    let mut ingestor = Ingestor::new(&run_id);
    let mut replay_limit = None;
    let capture_result = (|| -> Result<(), Box<dyn Error>> {
        while let Some((line, byte_count)) =
            read_bounded_frame(&mut reader, DEFAULT_MAX_MESSAGE_BYTES)?
        {
            if byte_count > DEFAULT_MAX_MESSAGE_BYTES as u64 {
                match writer.append(&ingestor.oversized_transport_frame(byte_count, &line)) {
                    Ok(()) => {}
                    Err(error @ TraceError::LoadLimit { .. }) => {
                        replay_limit = Some(error);
                        return Ok(());
                    }
                    Err(error) => return Err(Box::new(error)),
                }
                continue;
            }
            if line.is_empty() {
                continue;
            }
            for record in ingestor.ingest(&line) {
                match writer.append(&record) {
                    Ok(()) => {}
                    Err(error @ TraceError::LoadLimit { .. }) => {
                        replay_limit = Some(error);
                        return Ok(());
                    }
                    Err(error) => return Err(Box::new(error)),
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = capture_result {
        drop(reader);
        return Err(bridge_process.abort(error.as_ref()).into());
    }
    if let Some(limit) = replay_limit {
        drop(reader);
        let cleanup = bridge_process.abort(&limit);
        let manifest = writer.finish_with_completion(manifest, false)?;
        println!("Trace bundle: {}", output.display());
        println!("Run ID: {}", manifest.run_id);
        println!("Observations: {}", manifest.observation_count);
        println!("Lifecycle: {}", manifest.lifecycle_count);
        println!("Diagnostics: {}", manifest.diagnostic_count);
        return Err(format!(
            "{limit}; {cleanup}; retained incomplete replayable evidence at {}",
            output.display()
        )
        .into());
    }
    let status = bridge_process.wait()?;
    let manifest = writer.finish_with_completion(manifest, status.success())?;

    println!("Trace bundle: {}", output.display());
    println!("Run ID: {}", manifest.run_id);
    println!("Observations: {}", manifest.observation_count);
    println!("Lifecycle: {}", manifest.lifecycle_count);
    println!("Diagnostics: {}", manifest.diagnostic_count);
    if !status.success() {
        return Err(format!(
            "Frida bridge exited with {status}; retained partial evidence at {}",
            output.display()
        )
        .into());
    }
    if !contains_runtime_evidence(&manifest) {
        return Err(format!(
            "no runtime observation was captured; inspect diagnostics in {}",
            output.display()
        )
        .into());
    }
    Ok(())
}

const DIRECT_IDENTITY_FRAME_TYPE: &str = "traceweaver.direct_target_identity";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectTargetIdentity {
    protocol_version: u32,
    message_type: String,
    target_sha256: String,
}

fn read_direct_target_identity(
    reader: &mut impl BufRead,
    requested_sha256: &str,
) -> Result<String, Box<dyn Error>> {
    let Some((line, byte_count)) = read_bounded_frame(reader, 4096)? else {
        return Err(invalid_input(
            "bridge exited before confirming the spawned executable identity; no bundle was created",
        ));
    };
    if byte_count > 4096 {
        return Err(invalid_input(
            "bridge identity confirmation exceeded its size limit",
        ));
    }
    let identity: DirectTargetIdentity = serde_json::from_slice(&line)?;
    if identity.protocol_version != 1 || identity.message_type != DIRECT_IDENTITY_FRAME_TYPE {
        return Err(invalid_input(
            "bridge sent an invalid target identity confirmation",
        ));
    }
    if !is_sha256_hex(&identity.target_sha256) {
        return Err(invalid_input(
            "bridge target identity was not a SHA-256 digest",
        ));
    }
    if identity.target_sha256 != requested_sha256 {
        return Err(invalid_input(
            "spawned executable identity differs from the requested file; capture was refused",
        ));
    }
    Ok(identity.target_sha256)
}

fn read_identity_with_timeout(
    stdout: ChildStdout,
    requested_sha256: &str,
    timeout: Duration,
) -> Result<(BufReader<ChildStdout>, String), String> {
    let requested_sha256 = requested_sha256.to_owned();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    thread::Builder::new()
        .name("traceweaver-identity-reader".into())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            let result = read_direct_target_identity(&mut reader, &requested_sha256)
                .map_err(|error| error.to_string());
            let _ = sender.send((reader, result));
        })
        .map_err(|error| format!("could not start bounded bridge identity reader: {error}"))?;
    match receiver.recv_timeout(timeout) {
        Ok((reader, Ok(identity))) => Ok((reader, identity)),
        Ok((_, Err(error))) => Err(error),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err("bridge did not confirm spawned executable identity before the deadline".into())
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err("bridge identity reader stopped without a result".into())
        }
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hash_bounded_target(path: &Path) -> Result<String, Box<dyn Error>> {
    let mut file = File::open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() > MAX_DIRECT_TARGET_BYTES {
        return Err(invalid_input(
            "target must be an ordinary file no larger than 256 MiB",
        ));
    }
    let modified_before = before.modified().ok();
    let (digest, total) = sha256_reader_hex(&mut file, MAX_DIRECT_TARGET_BYTES)?;
    let after = file.metadata()?;
    if total != before.len()
        || after.len() != before.len()
        || after.modified().ok() != modified_before
    {
        return Err(invalid_input("target changed while it was being hashed"));
    }
    Ok(digest)
}

fn write_direct_control(input: &mut Option<ChildStdin>, message: &[u8]) -> io::Result<()> {
    let input = input.as_mut().ok_or_else(|| {
        io::Error::new(io::ErrorKind::BrokenPipe, "bridge control pipe is closed")
    })?;
    input.write_all(message)?;
    input.flush()
}

#[derive(Clone, Copy, Debug)]
struct BridgeExit {
    code: Option<i32>,
}

trait BridgeReaper {
    fn try_wait(&mut self) -> io::Result<Option<BridgeExit>>;
    fn kill(&mut self) -> io::Result<()>;
}

impl BridgeReaper for Child {
    fn try_wait(&mut self) -> io::Result<Option<BridgeExit>> {
        Child::try_wait(self).map(|status| status.map(bridge_exit))
    }

    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }
}

fn bridge_exit(status: ExitStatus) -> BridgeExit {
    BridgeExit {
        code: status.code(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BridgeCleanup {
    stop_request_sent: bool,
    bridge_reaped: bool,
    bridge_killed: bool,
    target_cleanup_confirmed: Option<bool>,
}

fn stop_and_reap_bridge<C: BridgeReaper, W: Write>(
    child: &mut C,
    mut stop_input: Option<W>,
    identity_accepted: bool,
    timeout: Duration,
) -> BridgeCleanup {
    let stop_request_sent = stop_input.as_mut().is_some_and(|input| {
        input
            .write_all(b"STOP\n")
            .and_then(|()| input.flush())
            .is_ok()
    });
    drop(stop_input);

    let deadline = Instant::now() + timeout;
    let mut exit = None;
    let mut must_kill = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit = Some(status);
                break;
            }
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Ok(None) | Err(_) => {
                must_kill = true;
                break;
            }
        }
    }
    let bridge_killed = must_kill && child.kill().is_ok();
    if must_kill {
        let reap_deadline = Instant::now() + BRIDGE_REAP_TIMEOUT;
        while Instant::now() < reap_deadline {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit = Some(status);
                    break;
                }
                Ok(None) | Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    }
    let target_cleanup_confirmed = identity_accepted
        .then_some(exit)
        .flatten()
        .and_then(|status| match status.code {
            Some(0 | 2) => Some(true),
            Some(3) => Some(false),
            _ => None,
        });
    BridgeCleanup {
        stop_request_sent,
        bridge_reaped: exit.is_some(),
        bridge_killed,
        target_cleanup_confirmed,
    }
}

struct OwnedBridgeProcess {
    child: Child,
    stop_input: Option<ChildStdin>,
    finished: bool,
    identity_accepted: bool,
}

impl OwnedBridgeProcess {
    fn new(mut child: Child) -> Self {
        let stop_input = child.stdin.take();
        Self {
            child,
            stop_input,
            finished: false,
            identity_accepted: false,
        }
    }

    fn mark_identity_accepted(&mut self) {
        self.identity_accepted = true;
    }

    fn abort(&mut self, original: impl std::fmt::Display) -> String {
        let cleanup = stop_and_reap_bridge(
            &mut self.child,
            self.stop_input.take(),
            self.identity_accepted,
            BRIDGE_CLEANUP_TIMEOUT,
        );
        self.finished = true;
        capture_cleanup_error(original, cleanup)
    }

    fn wait(&mut self) -> Result<ExitStatus, Box<dyn Error>> {
        match self.child.wait() {
            Ok(status) => {
                self.stop_input.take();
                self.finished = true;
                Ok(status)
            }
            Err(error) => Err(self.abort(&error).into()),
        }
    }
}

impl Drop for OwnedBridgeProcess {
    fn drop(&mut self) {
        if !self.finished {
            let _ = stop_and_reap_bridge(
                &mut self.child,
                self.stop_input.take(),
                self.identity_accepted,
                BRIDGE_CLEANUP_TIMEOUT,
            );
            self.finished = true;
        }
    }
}

fn capture_cleanup_error(original: impl std::fmt::Display, cleanup: BridgeCleanup) -> String {
    let target_cleanup = match cleanup.target_cleanup_confirmed {
        Some(true) => "confirmed",
        Some(false) => "unconfirmed",
        None => "unknown",
    };
    format!(
        "{original}; cleanup: stop_request_sent={}, bridge_reaped={}, bridge_killed={}, target_cleanup={target_cleanup}",
        cleanup.stop_request_sent, cleanup.bridge_reaped, cleanup.bridge_killed,
    )
}

#[derive(Debug, Default)]
struct RunOptions<'a> {
    target: &'a str,
    output: Option<&'a str>,
    python: Option<&'a str>,
    bridge: Option<&'a str>,
    agent: Option<&'a str>,
    redaction_policy: Option<&'a str>,
}

impl<'a> RunOptions<'a> {
    fn parse(args: &'a [String]) -> Result<Self, Box<dyn Error>> {
        let mut parsed = Self::default();
        let mut target = None;
        let mut seen = HashSet::new();
        let mut index = 0;
        while index < args.len() {
            let argument = &args[index];
            if argument.starts_with("--") {
                let (name, inline_value) = argument
                    .split_once('=')
                    .map_or((argument.as_str(), None), |(name, value)| {
                        (name, Some(value))
                    });
                if !matches!(
                    name,
                    "--output" | "--python" | "--bridge" | "--agent" | "--redaction-policy"
                ) {
                    return Err(invalid_input(format!("unknown run option {name}")));
                }
                if !seen.insert(name) {
                    return Err(invalid_input(format!("{name} may be specified only once")));
                }
                let value = if let Some(value) = inline_value {
                    value
                } else {
                    index += 1;
                    args.get(index)
                        .filter(|value| !value.starts_with("--"))
                        .map(String::as_str)
                        .ok_or_else(|| invalid_input(format!("{name} requires a value")))?
                };
                if value.is_empty() {
                    return Err(invalid_input(format!("{name} requires a value")));
                }
                match name {
                    "--output" => parsed.output = Some(value),
                    "--python" => parsed.python = Some(value),
                    "--bridge" => parsed.bridge = Some(value),
                    "--agent" => parsed.agent = Some(value),
                    "--redaction-policy" => {
                        if !matches!(
                            value,
                            SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY
                                | STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY
                        ) {
                            return Err(invalid_input(format!(
                                "unsupported redaction policy {value:?}; expected {SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY:?} or {STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY:?}"
                            )));
                        }
                        parsed.redaction_policy = Some(value);
                    }
                    _ => unreachable!("recognized options are exhaustively assigned"),
                }
            } else if target.replace(argument.as_str()).is_some() {
                return Err(invalid_input("run accepts exactly one target path"));
            }
            index += 1;
        }
        parsed.target = target.ok_or_else(|| invalid_input("missing test binary"))?;
        Ok(parsed)
    }
}

fn contains_runtime_evidence(manifest: &RunManifest) -> bool {
    manifest.observation_count != 0
        || manifest.dynamic_resolution_count != 0
        || manifest.permission_transition_count != 0
        || manifest.file_activity_count != 0
        || manifest.registry_write_count != 0
        || manifest.network_activity_count != 0
        || manifest.process_activity_count != 0
}

fn compare_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    if args.len() != 2 || args.iter().any(|value| value.starts_with('-')) {
        return Err(invalid_input(
            "compare requires exactly <left-bundle> <right-bundle>",
        ));
    }
    let left = TraceBundle::load(&args[0])?;
    let right = TraceBundle::load(&args[1])?;
    let comparison: MultiRunInventory = TraceBundle::multi_run_inventory(&left, &right);
    serde_json::to_writer(io::stdout().lock(), &comparison)?;
    println!();
    Ok(())
}

fn report_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let directory = required_positional(args, "trace bundle")?;
    let format = option_value(args, "--format").unwrap_or("text");
    if !matches!(format, "text" | "json") {
        return Err(invalid_input("report --format must be text or json"));
    }
    let (bundle, content_identity) = TraceBundle::load_with_content_identity(directory)?;
    let report = bundle.analysis_report();
    if format == "json" {
        serde_json::to_writer_pretty(
            io::stdout().lock(),
            &serde_json::json!({"bundle_content_identity": content_identity, "report": report}),
        )?;
        println!();
    } else {
        print_text_report(&report, &content_identity);
    }
    Ok(())
}

fn print_text_report(
    report: &tw_core::DeterministicAnalysisReport,
    content_identity: &tw_core::BundleContentIdentity,
) {
    let m = &report.manifest;
    let i = &report.inventory;
    println!("TraceWeaver Analysis Report\n\nBundle\n------\nContent ID: {}\n\nTarget\n\nTarget\n------\nRun: {}\nTarget: {}\nSHA-256: {}\nSchema: {}\nRun status: {}\nRecord count: {}", content_identity.display(), escape_terminal_text(&m.run_id), escape_terminal_text(&m.target_path), escape_terminal_text(&m.target_sha256), m.schema_version, if m.completed { "COMPLETE" } else { "INCOMPLETE — evidence may be incomplete because collection did not finish normally." }, report.record_count);
    println!("\nEvidence\n--------\nRuntime observations: {}\nMemory observations: {}\nCall observations: {}\nLifecycle records: {}\nDynamic resolutions: {}\nPermission transitions: {}", i.runtime_observations, i.memory_observations, i.call_observations, i.lifecycle_records, i.dynamic_resolutions, i.permission_transitions);
    println!("\nRuntime Activity\n----------------\nFile writes: {}\nRegistry writes: {}\nNetwork connects: {}\nProcess spawns: {}", i.file_activity, i.registry_writes, i.network_activity, i.process_activity);
    println!("\nModules\n-------\nModule count: {}", report.modules.len());
    for module in report.modules.iter().take(10) {
        terminal_println!("- {} ({})", module.module_id, module.name);
    }
    println!("\nStatic Mapping\n--------------\nMapped runtime locations: {}\nUnresolved runtime locations: {}\nVerified mappings: {}\nMapped functions: {}", report.static_mapping_coverage.mapped_runtime_locations, report.static_mapping_coverage.unresolved_runtime_locations, report.static_mapping_coverage.verified_mappings, report.static_mapping_coverage.mapped_functions);
    print_correlations(
        "Deterministic Correlations",
        &report.deterministic_correlations,
    );
    print_correlations("Analyst Correlations", &report.analyst_correlations);
    println!("\nAnalyst Findings\n----------------");
    if report.findings.is_empty() {
        println!("None");
    } else {
        for f in &report.findings {
            terminal_println!(
                "- {} [{}] {} evidence={}",
                f.finding_id.0,
                format!("{:?}", f.severity).to_lowercase(),
                f.claim,
                f.evidence_ids
                    .iter()
                    .map(|id| id.0.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
    }
    println!("\nHypotheses\n----------");
    if report.hypotheses.is_empty() {
        println!("None");
    } else {
        for h in &report.hypotheses {
            terminal_println!(
                "- {} {} evidence={}",
                h.hypothesis_id.0,
                h.claim,
                h.evidence_ids
                    .iter()
                    .map(|id| id.0.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
    }
    println!(
        "\nDiagnostics\n-----------\nCount: {}",
        report.diagnostics.len()
    );
    if report.diagnostics.is_empty() {
        println!("None");
    } else {
        for d in report.diagnostics.iter().take(10) {
            terminal_println!("- {} {:?}: {}", d.diagnostic_id.0, d.severity, d.code);
        }
    }
    println!("\nLimitations / Incomplete Evidence\n----------------------------------\nThis report summarizes validated stored records. It does not create findings, hypotheses, ATT&CK mappings, behavior labels, heuristic conclusions, or AI conclusions.");
}

fn print_correlations(title: &str, values: &[Correlation]) {
    println!("\n{title}\n{}", "-".repeat(title.len()));
    if values.is_empty() {
        println!("None");
    } else {
        for value in values.iter().take(20) {
            terminal_println!(
                "- {} {} evidence={}",
                value.correlation_id.0,
                value.relationship,
                value
                    .evidence_ids
                    .iter()
                    .map(|id| id.0.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
    }
}

fn inspect_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let directory = required_positional(args, "trace bundle")?;
    let bundle = TraceBundle::load(directory)?;
    terminal_println!("Run: {}", bundle.manifest.run_id);
    terminal_println!("Target: {}", bundle.manifest.target_path);
    terminal_println!("SHA-256: {}", bundle.manifest.target_sha256);
    terminal_println!("Observations: {}", bundle.manifest.observation_count);
    terminal_println!("Lifecycle: {}", bundle.manifest.lifecycle_count);
    terminal_println!("Diagnostics: {}", bundle.manifest.diagnostic_count);
    terminal_println!("File activity: {}", bundle.manifest.file_activity_count);
    terminal_println!("Registry writes: {}", bundle.manifest.registry_write_count);
    terminal_println!(
        "Network activity: {}",
        bundle.manifest.network_activity_count
    );
    terminal_println!(
        "Process activity: {}",
        bundle.manifest.process_activity_count
    );
    for record in bundle.records {
        match record {
            TraceRecord::CallObservation(observation) => terminal_println!(
                "[evidence] {} Call pid={} tid={} hook={} {:?}",
                observation.evidence_id.0,
                observation.context.process_id,
                observation.context.thread_id,
                observation.context.hook_name,
                observation.data
            ),
            TraceRecord::Observation(observation) => {
                let mapping = address_mapping_summary(&observation.location);
                let process = observation
                    .process_id
                    .map(|process_id| process_id.to_string())
                    .unwrap_or_else(|| "unknown".to_owned());
                let capture = observation
                    .data
                    .capture
                    .as_ref()
                    .map(|capture| {
                        format!(
                            "captured={} truncated={} redaction={:?} availability={:?}",
                            capture.captured_length,
                            capture.truncated,
                            capture.redaction,
                            capture.availability
                        )
                    })
                    .unwrap_or_else(|| "capture=legacy-unspecified".to_owned());
                let call_stack = call_stack_summary(observation.call_stack.as_ref());
                terminal_println!(
                    "[evidence] {} {:?} pid={} tid={} {} {} {} value={:?}",
                    observation.evidence_id.0,
                    observation.kind,
                    process,
                    observation.thread_id,
                    mapping,
                    capture,
                    call_stack,
                    observation.data.transformed_string
                );
            }
            TraceRecord::MemoryObservation(observation) => terminal_println!(
                "[evidence] {} MemoryChanged pid={} tid={} memory={} captured={} {} before={} after={}",
                observation.evidence_id.0,
                observation.process_id,
                observation.thread_id,
                observation.memory_address,
                observation.capture.captured_length,
                call_stack_summary(observation.call_stack.as_ref()),
                observation.before_hex,
                observation.after_hex
            ),
            TraceRecord::DynamicResolutionObservation(observation) => {
                let result = match &observation.result {
                    tw_core::ResolutionResult::Resolved { module, runtime_address, location } => {
                        let mapping = match location {
                            AddressMapping::Mapped { rva, .. } => format!("runtime={runtime_address} module={} rva={rva}", module.module_id),
                            AddressMapping::Unmapped { reason, .. } => format!("runtime={runtime_address} module={} unresolved={reason:?}", module.module_id),
                        };
                        format!("resolved {mapping}")
                    }
                    tw_core::ResolutionResult::Unresolved { reason } => format!("unresolved reason={reason:?}"),
                };
                terminal_println!(
                    "[evidence] {} DynamicResolution pid={} tid={} resolver={} requested={}!{} {}",
                    observation.evidence_id.0,
                    observation.process_id,
                    observation.thread_id,
                    observation.resolver.name,
                    observation.requested_module,
                    observation.requested_symbol,
                    result
                );
            }
            TraceRecord::PermissionTransitionObservation(observation) => {
                let boundary = address_mapping_summary(&observation.location);
                terminal_println!(
                    "[evidence] {} PermissionTransition pid={} tid={} boundary={} range={} size={} {:?}->{:?}",
                    observation.evidence_id.0,
                    observation.process_id,
                    observation.thread_id,
                    boundary,
                    observation.range_start,
                    observation.range_size,
                    observation.before_protection,
                    observation.after_protection
                );
            }
            TraceRecord::FileActivityObservation(observation) => {
                let boundary = address_mapping_summary(&observation.location);
                terminal_println!(
                    "[evidence] {} FileActivity pid={} tid={} boundary={} operation={:?} path={:?} captured={} requested_bytes={} result={:?}",
                    observation.evidence_id.0, observation.process_id, observation.thread_id, boundary,
                    observation.operation, observation.target.path, observation.target.capture.captured_length,
                    observation.requested_bytes, observation.result
                );
            }
            TraceRecord::RegistryWriteObservation(observation) => {
                let boundary = address_mapping_summary(&observation.location);
                terminal_println!(
                    "[evidence] {} RegistryWrite pid={} tid={} boundary={} root_hive={:?} operation={:?} key_path={:?} value_name={:?} key_captured={} value_captured={} result={:?}",
                    observation.evidence_id.0,
                    observation.process_id,
                    observation.thread_id,
                    boundary,
                    observation.root_hive,
                    observation.operation,
                    observation.target.key_path,
                    observation.target.value_name,
                    observation.target.key_capture.captured_length,
                    observation.target.value_capture.captured_length,
                    observation.result
                );
            }
            TraceRecord::NetworkActivityObservation(observation) => {
                let boundary = address_mapping_summary(&observation.location);
                terminal_println!(
                    "[evidence] {} NetworkActivity pid={} tid={} boundary={} operation={:?} address={:?} port={} captured={} result={:?}",
                    observation.evidence_id.0, observation.process_id, observation.thread_id, boundary,
                    observation.operation, observation.target.address, observation.target.port,
                    observation.target.capture.captured_length, observation.result
                );
            }
            TraceRecord::ProcessActivityObservation(observation) => terminal_println!(
                "[evidence] {} ProcessSpawn pid={} tid={} operation={:?} result={:?}",
                observation.evidence_id.0, observation.process_id, observation.thread_id, observation.operation, observation.result
            ),
            TraceRecord::Lifecycle(lifecycle) => terminal_println!(
                "[lifecycle] {} seq={} {:?}",
                lifecycle.evidence_id.0, lifecycle.sequence, lifecycle.data
            ),
            TraceRecord::Diagnostic(diagnostic) => terminal_println!(
                "[diagnostic] {} {}: {}",
                diagnostic.diagnostic_id.0, diagnostic.code, diagnostic.message
            ),
            TraceRecord::Finding(finding) => terminal_println!(
                "[finding] {} severity={:?} evidence={} claim={:?}",
                finding.finding_id.0,
                finding.severity,
                finding.evidence_ids.len(),
                finding.claim
            ),
            TraceRecord::Hypothesis(hypothesis) => terminal_println!(
                "[hypothesis] {} evidence={} claim={:?}",
                hypothesis.hypothesis_id.0,
                hypothesis.evidence_ids.len(),
                hypothesis.claim
            ),
            TraceRecord::Correlation(correlation) => terminal_println!(
                "[correlation] {} {:?} {} evidence={}",
                correlation.correlation_id.0,
                correlation.method,
                correlation.relationship,
                correlation.evidence_ids.len()
            ),
            TraceRecord::VerifiedStaticMapping(mapping) => terminal_println!(
                "[verified-static-mapping] {} runtime={} function={} mapper={} {}",
                mapping.mapping_id,
                mapping.evidence_id.0,
                mapping.function_id,
                mapping.mapper_backend,
                mapping.mapper_version
            ),
        }
    }
    Ok(())
}

/// Drain one frame through its newline, retaining no more than the configured limit.
fn read_bounded_frame(
    reader: &mut impl BufRead,
    limit: usize,
) -> io::Result<Option<(Vec<u8>, u64)>> {
    let mut retained = Vec::new();
    let mut byte_count = 0_u64;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok((byte_count != 0).then_some((retained, byte_count)));
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let length = newline.unwrap_or(available.len());
        let keep = length.min(limit.saturating_sub(retained.len()));
        retained.extend_from_slice(&available[..keep]);
        byte_count = byte_count
            .checked_add(length as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
        reader.consume(length + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some((retained, byte_count)));
        }
    }
}

fn address_mapping_summary(location: &AddressMapping) -> String {
    match location {
        AddressMapping::Mapped {
            runtime_address,
            rva,
            ..
        } => format!("runtime={runtime_address} rva={rva}"),
        AddressMapping::Unmapped {
            runtime_address,
            reason,
        } => format!("runtime={runtime_address} unresolved={reason:?}"),
    }
}

fn call_stack_summary(call_stack: Option<&CallStack>) -> String {
    match call_stack {
        Some(CallStack {
            availability: DataAvailability::Captured,
            truncated,
            frames,
        }) => format!("stack_frames={} stack_truncated={truncated}", frames.len()),
        Some(CallStack {
            availability: DataAvailability::Unavailable { reason },
            ..
        }) => format!("stack_unavailable={reason:?}"),
        None => "stack=legacy-unspecified".to_owned(),
    }
}

fn export_ghidra_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let directory = PathBuf::from(required_positional(args, "trace bundle")?);
    let bundle = TraceBundle::load(&directory)?;
    let output = option_value(args, "--output")
        .map(PathBuf::from)
        .unwrap_or_else(|| directory.join("ghidra-export.json"));
    write_atomic_new_file(&output, |writer| {
        serde_json::to_writer_pretty(&mut *writer, &bundle.ghidra_export())?;
        writer.write_all(b"\n")?;
        Ok(())
    })?;
    println!("Ghidra export: {}", output.display());
    Ok(())
}

#[derive(Clone, Copy)]
enum ExportTempIdentity {
    #[cfg(unix)]
    Unix { device: u64, inode: u64 },
    #[cfg(windows)]
    Windows { volume: u32, file_index: u64 },
}

#[cfg(windows)]
mod windows_export_file_identity {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            file: *mut c_void,
            information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    pub(super) fn identity(file: &File) -> io::Result<(u32, u64, u32)> {
        let mut information = ByHandleFileInformation::default();
        // SAFETY: `file` owns a valid handle for this call and `information`
        // points to the writable structure required by the Win32 API.
        let success =
            unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut information) };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        let file_index =
            (u64::from(information.file_index_high) << 32) | u64::from(information.file_index_low);
        Ok((
            information.volume_serial_number,
            file_index,
            information.file_attributes,
        ))
    }

    pub(super) fn path_identity(path: &std::path::Path) -> Option<(u32, u64)> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .ok()?;
        let (volume, file_index, attributes) = identity(&file).ok()?;
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0).then_some((volume, file_index))
    }
}

struct OwnedExportTemp {
    path: PathBuf,
    identity: Option<ExportTempIdentity>,
}

impl OwnedExportTemp {
    fn still_owns_path(&self) -> bool {
        let Ok(metadata) = fs::symlink_metadata(&self.path) else {
            return false;
        };
        if !metadata.file_type().is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            matches!(self.identity, Some(ExportTempIdentity::Unix { device, inode })
                if (device, inode) == (metadata.dev(), metadata.ino()))
        }
        #[cfg(windows)]
        {
            matches!(self.identity, Some(ExportTempIdentity::Windows { volume, file_index })
                if windows_export_file_identity::path_identity(&self.path)
                    == Some((volume, file_index)))
        }
    }
}

impl Drop for OwnedExportTemp {
    fn drop(&mut self) {
        if self.still_owns_path() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_atomic_new_file(
    output: &Path,
    serialize: impl FnOnce(&mut dyn Write) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    write_atomic_new_file_with_id_source(
        output,
        || NEXT_EXPORT_TEMP_ID.fetch_add(1, Ordering::Relaxed),
        serialize,
    )
}

fn write_atomic_new_file_with_id_source(
    output: &Path,
    mut next_id: impl FnMut() -> u64,
    serialize: impl FnOnce(&mut dyn Write) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    #[cfg(not(any(unix, windows)))]
    return Err(invalid_input(
        "atomic Ghidra export is unsupported on this platform",
    ));

    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let output_name = output
        .file_name()
        .ok_or_else(|| invalid_input("Ghidra export path must name a file"))?;
    let mut opened = None;
    for _ in 0..16 {
        let id = next_id();
        let candidate = parent.join(format!(
            ".traceweaver-export-{}-{id}.tmp",
            std::process::id()
        ));
        if candidate.file_name() == Some(output_name) {
            continue;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                opened = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let (temp_path, file) = opened.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique temporary Ghidra export file",
        )
    })?;
    let mut temp = OwnedExportTemp {
        path: temp_path,
        identity: None,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        temp.identity = Some(ExportTempIdentity::Unix {
            device: metadata.dev(),
            inode: metadata.ino(),
        });
    }
    #[cfg(windows)]
    {
        let (volume, file_index, _) = windows_export_file_identity::identity(&file)?;
        temp.identity = Some(ExportTempIdentity::Windows { volume, file_index });
    }
    let mut writer = BufWriter::new(file);
    serialize(&mut writer)?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    drop(writer);
    if !temp.still_owns_path() {
        return Err(invalid_input(
            "temporary Ghidra export path changed before publication",
        ));
    }

    // Creating a hard link publishes the fully written inode atomically and
    // fails if the destination already names any file, link, or symlink.
    fs::hard_link(&temp.path, output)?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticMappingSidecar {
    mapping_export_version: u32,
    static_mappings: Vec<StaticMappingSidecarEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticMappingSidecarEntry {
    schema_version: u32,
    mapping_id: String,
    run_id: String,
    evidence_id: String,
    mapping_evidence_id: String,
    module_id: String,
    rva: StaticMappingRva,
    #[serde(default)]
    frame_position: Option<u32>,
    function_id: String,
    mapper_backend: String,
    mapper_version: String,
    verification_basis: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StaticMappingRva {
    HexString(String),
    Unsigned(u64),
}

impl StaticMappingSidecarEntry {
    fn into_verified_mapping(self) -> Result<VerifiedStaticMapping, Box<dyn Error>> {
        let rva = match self.rva {
            StaticMappingRva::HexString(value) => parse_static_mapping_rva(&value)?,
            StaticMappingRva::Unsigned(value) => HexAddress(value),
        };
        let mapping = VerifiedStaticMapping {
            schema_version: self.schema_version,
            mapping_id: self.mapping_id,
            run_id: self.run_id,
            evidence_id: EvidenceId(self.evidence_id),
            mapping_evidence_id: EvidenceId(self.mapping_evidence_id),
            module_id: self.module_id,
            rva,
            frame_position: self.frame_position,
            function_id: self.function_id,
            mapper_backend: self.mapper_backend,
            mapper_version: self.mapper_version,
            verification_basis: self.verification_basis,
        };
        mapping.validate()?;
        validate_static_mapping_module_identity(&mapping)?;
        Ok(mapping)
    }
}

fn parse_static_mapping_rva(value: &str) -> Result<HexAddress, Box<dyn Error>> {
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| invalid_input("mapping RVA must be a hexadecimal u64 string"))?;
    if digits.is_empty()
        || digits.len() > 16
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(invalid_input(
            "mapping RVA must be a hexadecimal u64 string",
        ));
    }
    Ok(HexAddress(u64::from_str_radix(digits, 16)?))
}

fn validate_static_mapping_module_identity(
    mapping: &VerifiedStaticMapping,
) -> Result<(), Box<dyn Error>> {
    if let Some(digest) = mapping.module_id.strip_prefix("sha256:") {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(invalid_input(
                "mapping module_id must contain an exact lowercase SHA-256",
            ));
        }
        return Ok(());
    }
    if mapping.verification_basis != "analyst_confirmed_basename" {
        return Err(invalid_input(
            "mapping without exact SHA-256 must retain analyst_confirmed_basename provenance",
        ));
    }
    Ok(())
}

fn read_static_mapping_sidecar(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = open_static_mapping_sidecar(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid_input("mapping sidecar must be a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_STATIC_MAPPING_SIDECAR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATIC_MAPPING_SIDECAR_BYTES {
        return Err(invalid_input("mapping sidecar exceeds 64 MiB limit"));
    }
    Ok(bytes)
}

#[cfg(unix)]
fn open_static_mapping_sidecar(path: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    use std::path::Component;

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = absolute.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "mapping sidecar has no parent directory",
        )
    })?;
    let file_name = absolute.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "mapping sidecar has no file name",
        )
    })?;
    let root = CString::new("/").expect("static path contains no NUL");
    let mut directory_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if directory_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    for component in parent.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => match CString::new(name.as_bytes()) {
                Ok(name) => name,
                Err(_) => {
                    unsafe { libc::close(directory_fd) };
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mapping sidecar path contains NUL",
                    ));
                }
            },
            Component::ParentDir => CString::new("..").expect("static path contains no NUL"),
            Component::Prefix(_) => {
                unsafe { libc::close(directory_fd) };
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "mapping sidecar path prefix is unsupported on Unix",
                ));
            }
        };
        let next_fd = unsafe {
            libc::openat(
                directory_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::close(directory_fd) };
            return Err(error);
        }
        unsafe { libc::close(directory_fd) };
        directory_fd = next_fd;
    }

    let file_name = match CString::new(file_name.as_bytes()) {
        Ok(file_name) => file_name,
        Err(_) => {
            unsafe { libc::close(directory_fd) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mapping sidecar path contains NUL",
            ));
        }
    };
    let file_fd = unsafe {
        libc::openat(
            directory_fd,
            file_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    let open_error = if file_fd < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    unsafe { libc::close(directory_fd) };
    match open_error {
        Some(error) => Err(error),
        None => Ok(unsafe { File::from_raw_fd(file_fd) }),
    }
}

#[cfg(not(unix))]
fn open_static_mapping_sidecar(_path: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "safe mapping sidecar reads require Unix O_NOFOLLOW support",
    ))
}

fn apply_static_mappings_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let input = PathBuf::from(required_positional(args, "trace bundle")?);
    let sidecar = PathBuf::from(
        args.get(1)
            .filter(|value| !value.starts_with('-'))
            .ok_or_else(|| invalid_input("apply-static-mappings requires a mapping sidecar"))?,
    );
    let output = option_value(args, "--output")
        .map(PathBuf::from)
        .ok_or_else(|| invalid_input("apply-static-mappings requires --output <new-bundle>"))?;
    ensure_new_bundle_path(&output)?;
    let bundle = TraceBundle::load(&input)?;
    let bytes = read_static_mapping_sidecar(&sidecar)?;
    let sidecar: StaticMappingSidecar = serde_json::from_slice(&bytes)?;
    if sidecar.mapping_export_version != 1 {
        return Err(invalid_input(format!(
            "unsupported mapping sidecar version {}",
            sidecar.mapping_export_version
        )));
    }
    let manifest = create_static_mapping_bundle(&output, &bundle, sidecar.static_mappings, || {
        TraceBundleWriter::create(&output)
    })?;
    println!("Static-mapping bundle: {}", output.display());
    println!("Total static mappings: {}", manifest.static_mapping_count);
    Ok(())
}

fn create_static_mapping_bundle(
    output: &Path,
    bundle: &TraceBundle,
    mappings: Vec<StaticMappingSidecarEntry>,
    create_writer: impl FnOnce() -> Result<TraceBundleWriter, tw_core::TraceError>,
) -> Result<RunManifest, Box<dyn Error>> {
    // Acquire first: a failed create may mean another process won the name
    // race, so it never authorizes cleanup of that path.
    let mut writer = create_writer()?;
    let output_identity = static_mapping_output_identity(output)?;
    let result = (|| {
        for record in &bundle.records {
            writer.append(record)?;
        }
        for entry in mappings {
            let mapping = entry.into_verified_mapping()?;
            writer.append(&TraceRecord::VerifiedStaticMapping(mapping))?;
        }
        let manifest =
            writer.finish_with_completion(bundle.manifest.clone(), bundle.manifest.completed)?;
        TraceBundle::load(output)?;
        Ok::<_, Box<dyn Error>>(manifest)
    })();
    if result.is_err() {
        remove_static_mapping_output_if_owned(output, output_identity);
    }
    result
}

#[cfg(unix)]
fn static_mapping_output_parent(path: &Path) -> Result<&Path, Box<dyn Error>> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_input("static-mapping output has no parent directory"))?;
    Ok(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })
}

#[cfg(unix)]
fn static_mapping_output_identity(path: &Path) -> Result<Option<(u64, u64)>, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt;

    let parent = static_mapping_output_parent(path)?;
    let parent_metadata = match fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(_) => return Ok(None),
    };
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != unsafe { libc::geteuid() }
        || parent_metadata.mode() & 0o022 != 0
    {
        // Keep an ambiguous output on error instead of recursively removing
        // an entry from a parent another UID can change.
        return Ok(None);
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid_input(
            "created static-mapping output is not a directory",
        ));
    }
    Ok(Some((metadata.dev(), metadata.ino())))
}

#[cfg(not(unix))]
fn static_mapping_output_identity(_path: &Path) -> Result<Option<(u64, u64)>, Box<dyn Error>> {
    Ok(None)
}

fn remove_static_mapping_output_if_owned(path: &Path, identity: Option<(u64, u64)>) {
    #[cfg(unix)]
    if let Some((device, inode)) = identity {
        use std::os::unix::fs::MetadataExt;

        if let Ok(metadata) = fs::symlink_metadata(path) {
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && (metadata.dev(), metadata.ino()) == (device, inode)
            {
                let _ = fs::remove_dir_all(path);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (path, identity);
}

fn finding_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let input = PathBuf::from(required_positional(args, "trace bundle")?);
    let request = FindingRequest::parse(&args[1..])?;
    ensure_new_bundle_path(&request.output)?;
    let bundle = TraceBundle::load(&input)?;
    let known = bundle_evidence_ids(&bundle);
    for evidence_id in &request.evidence_ids {
        if !known.contains(evidence_id) {
            return Err(invalid_input(format!(
                "finding references unknown evidence {}",
                evidence_id.0
            )));
        }
    }
    if bundle.records.iter().any(
        |record| matches!(record, TraceRecord::Finding(value) if value.finding_id.0 == request.id),
    ) {
        return Err(invalid_input(format!(
            "finding ID already exists: {}",
            request.id
        )));
    }
    let finding = Finding {
        schema_version: TRACE_SCHEMA_VERSION,
        finding_id: FindingId(request.id),
        run_id: bundle.manifest.run_id.clone(),
        claim: request.claim,
        severity: request.severity,
        created_at: request.created_at,
        source: DerivationSource::Analyst {
            identifier: request.analyst,
        },
        evidence_ids: request.evidence_ids,
    };
    let output = request.output;
    let manifest = append_derived_bundle(&bundle, &output, TraceRecord::Finding(finding))?;
    println!("Finding bundle: {}", output.display());
    println!("Total findings: {}", manifest.finding_count);
    Ok(())
}

struct FindingRequest {
    output: PathBuf,
    id: String,
    created_at: String,
    claim: String,
    severity: FindingSeverity,
    analyst: String,
    evidence_ids: Vec<EvidenceId>,
}
impl FindingRequest {
    fn parse(args: &[String]) -> Result<Self, Box<dyn Error>> {
        let mut output = None;
        let mut id = None;
        let mut created_at = None;
        let mut claim = None;
        let mut severity = None;
        let mut analyst = None;
        let mut evidence_ids = Vec::new();
        let mut seen = HashSet::new();
        let mut items = args.iter();
        while let Some(option) = items.next() {
            let value = items
                .next()
                .filter(|v| !v.starts_with('-'))
                .ok_or_else(|| invalid_input(format!("missing value for {option}")))?;
            if value.trim().is_empty() {
                return Err(invalid_input(format!("{option} must be nonblank")));
            }
            match option.as_str() {
                "--output" if output.is_none() => output = Some(PathBuf::from(value)),
                "--id" if id.is_none() => id = Some(value.clone()),
                "--created-at" if created_at.is_none() => created_at = Some(value.clone()),
                "--claim" if claim.is_none() => claim = Some(value.clone()),
                "--severity" if severity.is_none() => {
                    severity = Some(parse_finding_severity(value)?)
                }
                "--analyst" if analyst.is_none() => analyst = Some(value.clone()),
                "--evidence" if seen.insert(value.clone()) => {
                    evidence_ids.push(EvidenceId(value.clone()))
                }
                "--evidence" => return Err(invalid_input(format!("repeated evidence ID {value}"))),
                _ => {
                    return Err(invalid_input(format!(
                        "unknown or repeated option {option}"
                    )))
                }
            }
        }
        Ok(Self {
            output: output
                .ok_or_else(|| invalid_input("finding requires --output <new-bundle>"))?,
            id: id.ok_or_else(|| invalid_input("finding requires --id"))?,
            created_at: created_at.ok_or_else(|| invalid_input("finding requires --created-at"))?,
            claim: claim.ok_or_else(|| invalid_input("finding requires --claim"))?,
            severity: severity.ok_or_else(|| invalid_input("finding requires --severity"))?,
            analyst: analyst.ok_or_else(|| invalid_input("finding requires --analyst"))?,
            evidence_ids: if evidence_ids.is_empty() {
                return Err(invalid_input("finding requires one or more --evidence IDs"));
            } else {
                evidence_ids
            },
        })
    }
}

fn hypothesis_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let input = PathBuf::from(required_positional(args, "trace bundle")?);
    let request = HypothesisRequest::parse(&args[1..])?;
    ensure_new_bundle_path(&request.output)?;
    let bundle = TraceBundle::load(&input)?;
    let known = bundle_evidence_ids(&bundle);
    for evidence_id in &request.evidence_ids {
        if !known.contains(evidence_id) {
            return Err(invalid_input(format!(
                "hypothesis references unknown evidence {}",
                evidence_id.0
            )));
        }
    }
    if bundle.records.iter().any(
        |record| matches!(record, TraceRecord::Hypothesis(value) if value.hypothesis_id.0 == request.id),
    ) {
        return Err(invalid_input(format!(
            "hypothesis ID already exists: {}",
            request.id
        )));
    }
    let hypothesis = Hypothesis {
        schema_version: TRACE_SCHEMA_VERSION,
        hypothesis_id: HypothesisId(request.id),
        run_id: bundle.manifest.run_id.clone(),
        claim: request.claim,
        created_at: request.created_at,
        source: DerivationSource::Analyst {
            identifier: request.analyst,
        },
        evidence_ids: request.evidence_ids,
    };
    let output = request.output;
    let manifest = append_derived_bundle(&bundle, &output, TraceRecord::Hypothesis(hypothesis))?;
    println!("Hypothesis bundle: {}", output.display());
    println!("Total hypotheses: {}", manifest.hypothesis_count);
    Ok(())
}

struct HypothesisRequest {
    output: PathBuf,
    id: String,
    created_at: String,
    claim: String,
    analyst: String,
    evidence_ids: Vec<EvidenceId>,
}
impl HypothesisRequest {
    fn parse(args: &[String]) -> Result<Self, Box<dyn Error>> {
        let mut output = None;
        let mut id = None;
        let mut created_at = None;
        let mut claim = None;
        let mut analyst = None;
        let mut evidence_ids = Vec::new();
        let mut seen = HashSet::new();
        let mut items = args.iter();
        while let Some(option) = items.next() {
            let value = items
                .next()
                .filter(|v| !v.starts_with('-'))
                .ok_or_else(|| invalid_input(format!("missing value for {option}")))?;
            if value.trim().is_empty() {
                return Err(invalid_input(format!("{option} must be nonblank")));
            }
            match option.as_str() {
                "--output" if output.is_none() => output = Some(PathBuf::from(value)),
                "--id" if id.is_none() => id = Some(value.clone()),
                "--created-at" if created_at.is_none() => created_at = Some(value.clone()),
                "--claim" if claim.is_none() => claim = Some(value.clone()),
                "--analyst" if analyst.is_none() => analyst = Some(value.clone()),
                "--evidence" if seen.insert(value.clone()) => {
                    evidence_ids.push(EvidenceId(value.clone()))
                }
                "--evidence" => return Err(invalid_input(format!("repeated evidence ID {value}"))),
                _ => {
                    return Err(invalid_input(format!(
                        "unknown or repeated option {option}"
                    )))
                }
            }
        }
        Ok(Self {
            output: output
                .ok_or_else(|| invalid_input("hypothesis requires --output <new-bundle>"))?,
            id: id.ok_or_else(|| invalid_input("hypothesis requires --id"))?,
            created_at: created_at
                .ok_or_else(|| invalid_input("hypothesis requires --created-at"))?,
            claim: claim.ok_or_else(|| invalid_input("hypothesis requires --claim"))?,
            analyst: analyst.ok_or_else(|| invalid_input("hypothesis requires --analyst"))?,
            evidence_ids: if evidence_ids.is_empty() {
                return Err(invalid_input(
                    "hypothesis requires one or more --evidence IDs",
                ));
            } else {
                evidence_ids
            },
        })
    }
}

fn analyst_correlation_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let input = PathBuf::from(required_positional(args, "trace bundle")?);
    let request = AnalystCorrelationRequest::parse(&args[1..])?;
    ensure_new_bundle_path(&request.output)?;
    let bundle = TraceBundle::load(&input)?;
    let known_evidence = bundle_evidence_ids(&bundle);
    for evidence_id in &request.evidence_ids {
        if !known_evidence.contains(evidence_id) {
            return Err(invalid_input(format!(
                "correlation references unknown evidence {}",
                evidence_id.0
            )));
        }
    }
    let mut known_nodes: HashSet<GraphNodeRef> = known_evidence
        .iter()
        .cloned()
        .map(GraphNodeRef::Evidence)
        .collect();
    for record in &bundle.records {
        match record {
            TraceRecord::Finding(value) => {
                known_nodes.insert(GraphNodeRef::Finding(value.finding_id.clone()));
            }
            TraceRecord::Hypothesis(value) => {
                known_nodes.insert(GraphNodeRef::Hypothesis(value.hypothesis_id.clone()));
            }
            TraceRecord::Correlation(value) => {
                known_nodes.insert(value.from.clone());
                known_nodes.insert(value.to.clone());
            }
            _ => {}
        }
    }
    if !known_nodes.contains(&request.from) || !known_nodes.contains(&request.to) {
        return Err(invalid_input(
            "correlation endpoints must be existing exact graph-node identities",
        ));
    }
    if bundle.records.iter().any(|record| matches!(record, TraceRecord::Correlation(value) if value.correlation_id.0 == request.id)) { return Err(invalid_input(format!("correlation ID already exists: {}", request.id))); }
    let correlation = Correlation {
        schema_version: TRACE_SCHEMA_VERSION,
        correlation_id: CorrelationId(request.id),
        run_id: bundle.manifest.run_id.clone(),
        relationship: request.relationship,
        from: request.from,
        to: request.to,
        method: CorrelationMethod::AnalystAsserted,
        source: DerivationSource::Analyst {
            identifier: request.analyst,
        },
        evidence_ids: request.evidence_ids,
    };
    let output = request.output;
    let manifest = append_derived_bundle(&bundle, &output, TraceRecord::Correlation(correlation))?;
    println!("Correlation bundle: {}", output.display());
    println!("Total correlations: {}", manifest.correlation_count);
    Ok(())
}

fn append_derived_bundle(
    bundle: &TraceBundle,
    output: &Path,
    record: TraceRecord,
) -> Result<RunManifest, Box<dyn Error>> {
    publish_derived_bundle(output, |staged_bundle| {
        write_derived_bundle(bundle, staged_bundle, record)
    })
}

fn publish_derived_bundle<T>(
    output: &Path,
    write_staged: impl FnOnce(&Path) -> Result<T, Box<dyn Error>>,
) -> Result<T, Box<dyn Error>> {
    #[cfg(target_os = "linux")]
    {
        let staging = PrivateBundleStaging::create(output)?;
        let staged_bundle = staging.bundle_path();
        let result = (|| {
            let result = write_staged(&staged_bundle)?;
            staging.publish(output)?;
            Ok::<_, Box<dyn Error>>(result)
        })();

        match (result, staging.cleanup()) {
            (Ok(result), Ok(())) => Ok(result),
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(cleanup_error)) => Err(io::Error::other(format!(
                "{error}; private staging cleanup failed: {cleanup_error}"
            ))
            .into()),
            (Ok(result), Err(cleanup_error)) => {
                eprintln!("warning: bundle was published but private staging cleanup was incomplete: {cleanup_error}");
                Ok(result)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Other platforms keep direct bundle creation. They never recursively
        // remove the destination on failure because ownership cannot be proven.
        write_staged(output)
    }
}

fn write_derived_bundle(
    bundle: &TraceBundle,
    output: &Path,
    record: TraceRecord,
) -> Result<RunManifest, Box<dyn Error>> {
    let mut writer = TraceBundleWriter::create(output)?;
    for source_record in &bundle.records {
        writer.append(source_record)?;
    }
    writer.append(&record)?;
    let manifest =
        writer.finish_with_completion(bundle.manifest.clone(), bundle.manifest.completed)?;
    TraceBundle::load(output)?;
    Ok(manifest)
}

#[cfg(target_os = "linux")]
struct PrivateBundleStaging {
    parent: File,
    container: File,
    container_name: String,
}

#[cfg(target_os = "linux")]
impl PrivateBundleStaging {
    fn create(output: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let parent_path = output
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent_path)?;
        let parent = File::open(parent_path)?;
        let parent_metadata = parent.metadata()?;
        let parent_uid = parent_metadata.uid();
        let parent_mode = parent_metadata.mode();
        let trusted_owner = parent_uid == unsafe { libc::geteuid() } || parent_uid == 0;
        let protected_parent = trusted_owner && parent_mode & 0o022 == 0;
        let sticky_parent = trusted_owner && parent_mode & 0o1000 != 0;
        if !parent_metadata.is_dir() || (!protected_parent && !sticky_parent) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "output parent is not a protected or trusted sticky directory",
            ));
        }

        for attempt in 0..8u8 {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let container_name = format!(
                ".traceweaver-derived-{}-{nonce}-{attempt}",
                std::process::id()
            );
            let name = std::ffi::CString::new(container_name.as_bytes())
                .expect("generated name has no NUL");
            let created = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
            if created != 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(error);
            }

            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let container = unsafe { File::from_raw_fd(fd) };
            let metadata = container.metadata()?;
            let named_path = parent_fd_path(&parent, &container_name);
            let named_metadata = fs::symlink_metadata(named_path)?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o7777 != 0o700
                || !named_metadata.is_dir()
                || named_metadata.file_type().is_symlink()
                || metadata.dev() != named_metadata.dev()
                || metadata.ino() != named_metadata.ino()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "private staging directory failed ownership, mode, or identity validation",
                ));
            }
            return Ok(Self {
                parent,
                container,
                container_name,
            });
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve a unique private staging directory",
        ))
    }

    fn bundle_path(&self) -> PathBuf {
        use std::os::unix::io::AsRawFd;
        PathBuf::from(format!(
            "/proc/self/fd/{}/bundle",
            self.container.as_raw_fd()
        ))
    }

    fn publish(&self, output: &Path) -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;

        let output_name = output.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "output path has no final component",
            )
        })?;
        let output_name = std::ffi::CString::new(output_name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "output name contains NUL"))?;
        let bundle_name = std::ffi::CString::new("bundle").expect("static name has no NUL");
        // SAFETY: both names are NUL-terminated owned strings and directory
        // descriptors stay open; RENAME_NOREPLACE atomically refuses an existing name.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.container.as_raw_fd(),
                bundle_name.as_ptr(),
                self.parent.as_raw_fd(),
                output_name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn cleanup(&self) -> io::Result<()> {
        self.validate_container_name()?;
        let staged_bundle = self.bundle_path();
        match fs::symlink_metadata(&staged_bundle) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                let mut entries = Vec::new();
                for entry in fs::read_dir(&staged_bundle)?.take(3) {
                    entries.push(entry?);
                }
                if entries.len() > 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "private staging bundle has unexpected contents; left untouched",
                    ));
                }
                for entry in &entries {
                    let name = entry.file_name();
                    if name != "manifest.json" && name != "events.jsonl" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "private staging bundle has an unexpected entry; left untouched",
                        ));
                    }
                    let entry_metadata = fs::symlink_metadata(entry.path())?;
                    if !entry_metadata.is_file() || entry_metadata.file_type().is_symlink() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "private staging bundle has a non-regular entry; left untouched",
                        ));
                    }
                }
                for entry in entries {
                    fs::remove_file(entry.path())?;
                }
                fs::remove_dir(&staged_bundle)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "private staging bundle is not a real directory; left untouched",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        self.validate_container_name()?;
        fs::remove_dir(parent_fd_path(&self.parent, &self.container_name))
    }

    fn validate_container_name(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let container_metadata = self.container.metadata()?;
        let named_metadata =
            fs::symlink_metadata(parent_fd_path(&self.parent, &self.container_name))?;
        if !named_metadata.is_dir()
            || named_metadata.file_type().is_symlink()
            || named_metadata.uid() != unsafe { libc::geteuid() }
            || named_metadata.mode() & 0o7777 != 0o700
            || named_metadata.dev() != container_metadata.dev()
            || named_metadata.ino() != container_metadata.ino()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private staging directory changed; left untouched",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn parent_fd_path(parent: &File, name: &str) -> PathBuf {
    use std::os::unix::io::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}/{}", parent.as_raw_fd(), name))
}

fn bundle_evidence_ids(bundle: &TraceBundle) -> HashSet<EvidenceId> {
    bundle
        .records
        .iter()
        .filter_map(|record| match record {
            TraceRecord::CallObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::Observation(value) => Some(value.evidence_id.clone()),
            TraceRecord::MemoryObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::Lifecycle(value) => Some(value.evidence_id.clone()),
            TraceRecord::DynamicResolutionObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::PermissionTransitionObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::FileActivityObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::RegistryWriteObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::NetworkActivityObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::ProcessActivityObservation(value) => Some(value.evidence_id.clone()),
            TraceRecord::VerifiedStaticMapping(value) => Some(value.mapping_evidence_id.clone()),
            _ => None,
        })
        .collect()
}

struct AnalystCorrelationRequest {
    output: PathBuf,
    id: String,
    relationship: String,
    from: GraphNodeRef,
    to: GraphNodeRef,
    analyst: String,
    evidence_ids: Vec<EvidenceId>,
}
impl AnalystCorrelationRequest {
    fn parse(args: &[String]) -> Result<Self, Box<dyn Error>> {
        let mut output = None;
        let mut id = None;
        let mut relationship = None;
        let mut from = None;
        let mut to = None;
        let mut analyst = None;
        let mut evidence_ids = Vec::new();
        let mut seen = HashSet::new();
        let mut items = args.iter();
        while let Some(option) = items.next() {
            let value = items
                .next()
                .filter(|v| !v.starts_with('-'))
                .ok_or_else(|| invalid_input(format!("missing value for {option}")))?;
            if value.trim().is_empty() {
                return Err(invalid_input(format!("{option} must be nonblank")));
            }
            match option.as_str() {
                "--output" if output.is_none() => output = Some(PathBuf::from(value)),
                "--id" if id.is_none() => id = Some(value.clone()),
                "--relationship" if relationship.is_none() => relationship = Some(value.clone()),
                "--from" if from.is_none() => from = Some(graph_node_from_text(value)?),
                "--to" if to.is_none() => to = Some(graph_node_from_text(value)?),
                "--analyst" if analyst.is_none() => analyst = Some(value.clone()),
                "--evidence" if seen.insert(value.clone()) => {
                    evidence_ids.push(EvidenceId(value.clone()))
                }
                "--evidence" => return Err(invalid_input(format!("repeated evidence ID {value}"))),
                _ => {
                    return Err(invalid_input(format!(
                        "unknown or repeated option {option}"
                    )))
                }
            }
        }
        let from = from.ok_or_else(|| invalid_input("correlation requires --from <kind:id>"))?;
        let to = to.ok_or_else(|| invalid_input("correlation requires --to <kind:id>"))?;
        if from == to {
            return Err(invalid_input("correlation endpoints must differ"));
        }
        Ok(Self {
            output: output
                .ok_or_else(|| invalid_input("correlation requires --output <new-bundle>"))?,
            id: id.ok_or_else(|| invalid_input("correlation requires --id"))?,
            relationship: relationship
                .ok_or_else(|| invalid_input("correlation requires --relationship"))?,
            from,
            to,
            analyst: analyst.ok_or_else(|| invalid_input("correlation requires --analyst"))?,
            evidence_ids: if evidence_ids.is_empty() {
                return Err(invalid_input(
                    "correlation requires one or more --evidence IDs",
                ));
            } else {
                evidence_ids
            },
        })
    }
}
fn graph_node_from_text(value: &str) -> Result<GraphNodeRef, Box<dyn Error>> {
    let (kind, id) = value
        .split_once(':')
        .ok_or_else(|| invalid_input("graph node must be kind:id"))?;
    if id.trim().is_empty() {
        return Err(invalid_input("graph node ID must be nonblank"));
    }
    Ok(match kind {
        "evidence" => GraphNodeRef::Evidence(EvidenceId(value.into())),
        "module" => GraphNodeRef::Module(id.into()),
        "instruction" => GraphNodeRef::Instruction(id.into()),
        "function" => GraphNodeRef::Function(id.into()),
        "session" => GraphNodeRef::Session(id.into()),
        "process" => GraphNodeRef::Process(id.into()),
        "thread" => GraphNodeRef::Thread(id.into()),
        "stack_frame" => GraphNodeRef::StackFrame(id.into()),
        "memory_region" => GraphNodeRef::MemoryRegion(id.into()),
        "api_call" => GraphNodeRef::ApiCall(id.into()),
        "buffer" => GraphNodeRef::Buffer(id.into()),
        "string" => GraphNodeRef::String(id.into()),
        "file" => GraphNodeRef::File(id.into()),
        "registry_operation" => GraphNodeRef::RegistryOperation(id.into()),
        "network_operation" => GraphNodeRef::NetworkOperation(id.into()),
        "finding" => GraphNodeRef::Finding(FindingId(value.into())),
        "hypothesis" => GraphNodeRef::Hypothesis(HypothesisId(value.into())),
        _ => return Err(invalid_input(format!("unknown graph node kind {kind}"))),
    })
}

fn parse_finding_severity(value: &str) -> Result<FindingSeverity, Box<dyn Error>> {
    Ok(match value {
        "unspecified" => FindingSeverity::Unspecified,
        "informational" => FindingSeverity::Informational,
        "low" => FindingSeverity::Low,
        "medium" => FindingSeverity::Medium,
        "high" => FindingSeverity::High,
        "critical" => FindingSeverity::Critical,
        _ => return Err(invalid_input(format!("unknown finding severity {value}"))),
    })
}

fn correlate_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let directory = required_positional(args, "trace bundle")?;
    let output = option_value(args, "--output")
        .map(PathBuf::from)
        .ok_or_else(|| invalid_input("correlate requires --output <new-bundle>"))?;
    ensure_new_bundle_path(&output)?;
    let limits = TraceLoadLimits::default();
    let bundle = TraceBundle::load_with_limits(directory, limits)?;
    let (manifest, added) = append_correlated_bundle(&bundle, &output, limits)?;
    println!("Correlated bundle: {}", output.display());
    println!("Added correlations: {added}");
    println!("Total correlations: {}", manifest.correlation_count);
    Ok(())
}

fn append_correlated_bundle(
    bundle: &TraceBundle,
    output: &Path,
    limits: TraceLoadLimits,
) -> Result<(RunManifest, usize), Box<dyn Error>> {
    publish_derived_bundle(output, |staged_bundle| {
        write_correlated_bundle(bundle, staged_bundle, limits)
    })
}

fn write_correlated_bundle(
    bundle: &TraceBundle,
    output: &Path,
    limits: TraceLoadLimits,
) -> Result<(RunManifest, usize), Box<dyn Error>> {
    let mut writer = TraceBundleWriter::create(output)?;
    let mut record_count = 0;
    let mut events_bytes = 0;
    for record in &bundle.records {
        append_bounded_record(
            &mut writer,
            record,
            limits,
            &mut record_count,
            &mut events_bytes,
        )?;
    }

    let existing_correlations: HashMap<&str, &Correlation> = bundle
        .records
        .iter()
        .filter_map(|record| match record {
            TraceRecord::Correlation(value) => Some((value.correlation_id.0.as_str(), value)),
            _ => None,
        })
        .collect();
    let mut added = 0;
    visit_deterministic_correlations(
        &bundle.records,
        |correlation| -> Result<(), Box<dyn Error>> {
            match existing_correlations.get(correlation.correlation_id.0.as_str()) {
                Some(existing) if *existing == &correlation => return Ok(()),
                Some(_) => {
                    return Err(invalid_input(
                        "generated correlation conflicts with an existing correlation ID",
                    ));
                }
                None => {}
            }
            append_bounded_record(
                &mut writer,
                &TraceRecord::Correlation(correlation),
                limits,
                &mut record_count,
                &mut events_bytes,
            )?;
            added += 1;
            Ok(())
        },
    )?;

    let manifest =
        writer.finish_with_completion(bundle.manifest.clone(), bundle.manifest.completed)?;
    TraceBundle::load_with_limits(output, limits)?;
    Ok((manifest, added))
}

fn append_bounded_record(
    writer: &mut TraceBundleWriter,
    record: &TraceRecord,
    limits: TraceLoadLimits,
    record_count: &mut usize,
    events_bytes: &mut usize,
) -> Result<(), Box<dyn Error>> {
    if *record_count >= limits.max_records {
        return Err(invalid_input(format!(
            "correlate output exceeds the {}-record limit",
            limits.max_records
        )));
    }
    let record_bytes = serialized_record_size(record, limits.max_record_bytes)?;
    let line_bytes = record_bytes
        .checked_add(1)
        .ok_or_else(|| invalid_input("correlate output record size overflowed"))?;
    let next_events_bytes = events_bytes
        .checked_add(line_bytes)
        .ok_or_else(|| invalid_input("correlate output size overflowed"))?;
    if next_events_bytes > limits.max_events_bytes {
        return Err(invalid_input(format!(
            "correlate output exceeds the {}-byte events limit",
            limits.max_events_bytes
        )));
    }

    writer.append(record)?;
    *record_count += 1;
    *events_bytes = next_events_bytes;
    Ok(())
}

fn serialized_record_size(record: &TraceRecord, max_bytes: usize) -> Result<usize, Box<dyn Error>> {
    let mut counter = JsonByteCounter {
        bytes: 0,
        max_bytes,
    };
    match serde_json::to_writer(&mut counter, record) {
        Ok(()) => Ok(counter.bytes),
        Err(error) if error.io_error_kind() == Some(io::ErrorKind::InvalidData) => {
            Err(invalid_input(format!(
                "correlate output record exceeds the {max_bytes}-byte line limit"
            )))
        }
        Err(error) => Err(Box::new(error)),
    }
}

struct JsonByteCounter {
    bytes: usize,
    max_bytes: usize,
}

impl Write for JsonByteCounter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() > self.max_bytes.saturating_sub(self.bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized JSON exceeds byte limit",
            ));
        }
        self.bytes += buffer.len();
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct RecordFilter {
    record_type: Option<String>,
    evidence: Option<String>,
    since: Option<u64>,
}

impl RecordFilter {
    fn parse(args: &[String]) -> Result<Self, Box<dyn Error>> {
        let mut filter = Self::default();
        let mut options = args.iter();
        while let Some(option) = options.next() {
            let value = options
                .next()
                .ok_or_else(|| invalid_input(format!("missing value for {option}")))?;
            match option.as_str() {
                "--type" if filter.record_type.is_none() => {
                    if ![
                        "observation",
                        "memory_observation",
                        "call_observation",
                        "dynamic_resolution_observation",
                        "permission_transition_observation",
                        "file_activity_observation",
                        "registry_write_observation",
                        "network_activity_observation",
                        "process_activity_observation",
                        "verified_static_mapping",
                        "lifecycle",
                        "diagnostic",
                        "finding",
                        "hypothesis",
                        "correlation",
                    ]
                    .contains(&value.as_str())
                    {
                        return Err(invalid_input(format!("unknown record type {value}")));
                    }
                    filter.record_type = Some(value.clone());
                }
                "--evidence" if filter.evidence.is_none() && !value.is_empty() => {
                    filter.evidence = Some(value.clone());
                }
                "--since" if filter.since.is_none() => filter.since = Some(value.parse()?),
                _ => {
                    return Err(invalid_input(format!(
                        "unknown or repeated option {option}"
                    )))
                }
            }
        }
        Ok(filter)
    }

    fn matches(&self, value: &serde_json::Value) -> bool {
        if self
            .record_type
            .as_ref()
            .is_some_and(|kind| value["record_type"].as_str() != Some(kind.as_str()))
        {
            return false;
        }
        if self.since.is_some_and(|since| {
            value["sequence"]
                .as_u64()
                .is_none_or(|sequence| sequence < since)
        }) {
            return false;
        }
        if let Some(id) = &self.evidence {
            let record_type = value["record_type"].as_str();
            let mapper_evidence = record_type == Some("verified_static_mapping")
                && value["mapping_evidence_id"].as_str() == Some(id.as_str());
            let own = value["evidence_id"].as_str() == Some(id.as_str())
                || value["data"]["entry_evidence_id"].as_str() == Some(id.as_str())
                || mapper_evidence;
            let cited = value["evidence_ids"].as_array().is_some_and(|ids| {
                ids.iter()
                    .any(|candidate| candidate.as_str() == Some(id.as_str()))
            });
            if !own && !cited {
                return false;
            }
        }
        true
    }
}

fn write_records(
    bundle: &TraceBundle,
    filter: &RecordFilter,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    for record in &bundle.records {
        if filter.matches(&serde_json::to_value(record)?) {
            serde_json::to_writer(&mut *output, record)?;
            output.write_all(b"\n")?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct CorrelationQuery {
    evidence: Option<String>,
    node: Option<String>,
}

impl CorrelationQuery {
    fn parse(args: &[String]) -> Result<Self, Box<dyn Error>> {
        let mut query = Self::default();
        let mut options = args.iter();
        while let Some(option) = options.next() {
            let value = options
                .next()
                .ok_or_else(|| invalid_input(format!("missing value for {option}")))?;
            match option.as_str() {
                "--evidence" if query.evidence.is_none() && !value.is_empty() => {
                    query.evidence = Some(value.clone())
                }
                "--node" if query.node.is_none() && !value.is_empty() => {
                    query.node = Some(value.clone())
                }
                _ => {
                    return Err(invalid_input(format!(
                        "unknown or repeated option {option}"
                    )))
                }
            }
        }
        if query.evidence.is_none() && query.node.is_none() {
            return Err(invalid_input(
                "query-correlations requires --evidence or --node",
            ));
        }
        Ok(query)
    }
    fn matches(&self, correlation: &tw_core::Correlation) -> bool {
        let evidence = match &self.evidence {
            None => true,
            Some(id) => correlation
                .evidence_ids
                .iter()
                .any(|candidate| &candidate.0 == id),
        };
        let node = match &self.node {
            None => true,
            Some(id) => {
                graph_node_id(&correlation.from).is_some_and(|candidate| candidate == id)
                    || graph_node_id(&correlation.to).is_some_and(|candidate| candidate == id)
            }
        };
        evidence && node
    }
}

fn graph_node_id(node: &tw_core::GraphNodeRef) -> Option<&str> {
    match node {
        tw_core::GraphNodeRef::Evidence(value) => Some(&value.0),
        tw_core::GraphNodeRef::Module(value)
        | tw_core::GraphNodeRef::Instruction(value)
        | tw_core::GraphNodeRef::Function(value)
        | tw_core::GraphNodeRef::Process(value)
        | tw_core::GraphNodeRef::Thread(value)
        | tw_core::GraphNodeRef::Session(value)
        | tw_core::GraphNodeRef::StackFrame(value)
        | tw_core::GraphNodeRef::MemoryRegion(value)
        | tw_core::GraphNodeRef::ApiCall(value)
        | tw_core::GraphNodeRef::Buffer(value)
        | tw_core::GraphNodeRef::String(value)
        | tw_core::GraphNodeRef::File(value)
        | tw_core::GraphNodeRef::RegistryOperation(value)
        | tw_core::GraphNodeRef::NetworkOperation(value) => Some(value),
        tw_core::GraphNodeRef::Finding(value) => Some(&value.0),
        tw_core::GraphNodeRef::Hypothesis(value) => Some(&value.0),
    }
}

fn query_correlations_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let directory = required_positional(args, "trace bundle")?;
    let query = CorrelationQuery::parse(&args[1..])?;
    let bundle = TraceBundle::load(directory)?;
    let stdout = io::stdout();
    let mut output = stdout.lock();
    for record in &bundle.records {
        if let TraceRecord::Correlation(correlation) = record {
            if query.matches(correlation) {
                serde_json::to_writer(&mut output, record)?;
                output.write_all(b"\n")?;
            }
        }
    }
    Ok(())
}

fn records_command(args: &[String], diagnostics_only: bool) -> Result<(), Box<dyn Error>> {
    let directory = required_positional(args, "trace bundle")?;
    let mut filter = RecordFilter::parse(&args[1..])?;
    if diagnostics_only {
        if !args[1..].is_empty() {
            return Err(invalid_input("diagnostics accepts only a bundle path"));
        }
        filter.record_type = Some("diagnostic".into());
    }
    let bundle = TraceBundle::load(directory)?;
    let mut output = io::stdout().lock();
    write_records(&bundle, &filter, &mut output)?;
    output.flush()?;
    Ok(())
}

fn modules_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let directory = required_positional(args, "trace bundle")?;
    if args.len() != 1 {
        return Err(invalid_input("modules accepts only a bundle path"));
    }
    let bundle = TraceBundle::load(directory)?;
    let mut output = io::stdout().lock();
    for module in &bundle.manifest.modules {
        serde_json::to_writer(&mut output, module)?;
        output.write_all(b"\n")?;
    }
    output.flush()?;
    Ok(())
}

fn required_positional<'a>(
    args: &'a [String],
    description: &str,
) -> Result<&'a str, Box<dyn Error>> {
    args.first()
        .filter(|value| !value.starts_with('-'))
        .map(String::as_str)
        .ok_or_else(|| invalid_input(format!("missing {description}")))
}

fn option_value<'a>(args: &'a [String], option: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == option)
        .map(|pair| pair[1].as_str())
}

fn ensure_new_bundle_path(path: &Path) -> Result<(), Box<dyn Error>> {
    if path.exists() {
        return Err(invalid_input(format!(
            "output already exists: {}; choose a new bundle path",
            path.display()
        )));
    }
    Ok(())
}

fn unix_millis() -> Result<u128, Box<dyn Error>> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
}

fn unix_timestamp_string() -> Result<String, Box<dyn Error>> {
    Ok(format!("unix-ms:{}", unix_millis()?))
}

fn new_run_id() -> Result<String, Box<dyn Error>> {
    Ok(format!("run-{}-{}", unix_millis()?, std::process::id()))
}

fn invalid_input(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(io::ErrorKind::InvalidInput, message.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeBridge {
        polls_before_exit: usize,
        exit: Option<BridgeExit>,
        killed: bool,
        try_wait_errors: usize,
        kill_fails: bool,
    }

    impl BridgeReaper for FakeBridge {
        fn try_wait(&mut self) -> io::Result<Option<BridgeExit>> {
            if self.try_wait_errors > 0 {
                self.try_wait_errors -= 1;
                return Err(io::Error::other("synthetic poll failure"));
            }
            if self.polls_before_exit > 0 {
                self.polls_before_exit -= 1;
                return Ok(None);
            }
            Ok(self.exit)
        }

        fn kill(&mut self) -> io::Result<()> {
            if self.kill_fails {
                return Err(io::Error::other("synthetic kill failure"));
            }
            self.killed = true;
            self.exit = Some(BridgeExit { code: None });
            Ok(())
        }
    }

    fn fake_bridge(code: Option<i32>, polls_before_exit: usize) -> FakeBridge {
        FakeBridge {
            polls_before_exit,
            exit: code.map(|code| BridgeExit { code: Some(code) }),
            killed: false,
            try_wait_errors: 0,
            kill_fails: false,
        }
    }

    fn correlate_fixture_bundle(completed: bool) -> TraceBundle {
        let run_id = "run-correlate-limits".to_owned();
        let record = TraceRecord::Lifecycle(tw_core::LifecycleObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run-correlate-limits:1".into()),
            evidence_id: tw_core::EvidenceId(
                "evidence:run-correlate-limits:1:session-started".into(),
            ),
            run_id: run_id.clone(),
            sequence: 1,
            observed_at: "2026-09-03T12:00:00Z".into(),
            source: tw_core::ObservationSource {
                backend: "test".into(),
                agent_version: "1".into(),
                protocol_version: tw_core::COLLECTOR_PROTOCOL_VERSION,
            },
            data: Box::new(tw_core::LifecycleData::SessionStarted {
                process_id: 42,
                executable_path: "fixture.exe".into(),
            }),
        });
        let mut manifest = RunManifest::new(
            run_id,
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        manifest.completed = completed;
        TraceBundle {
            manifest,
            records: vec![record],
        }
    }

    fn assert_no_private_correlation_staging(parent: &Path) {
        assert!(fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .all(|entry| !entry
                .file_name()
                .to_string_lossy()
                .starts_with(".traceweaver-derived-")));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arguments_are_rejected_without_echoing_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let value = std::ffi::OsString::from_vec(b"ARG_SECRET_SENTINEL\xff".to_vec());
        let error = collect_utf8_args([value]).unwrap_err();
        assert_eq!(error, "command-line input is invalid");
        assert!(!error.contains("ARG_SECRET_SENTINEL"));
    }

    #[test]
    fn finding_request_requires_explicit_unique_analyst_inputs() {
        let parse = |args: &[&str]| {
            FindingRequest::parse(
                &args
                    .iter()
                    .map(|value| (*value).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        let valid = parse(&[
            "--output",
            "new-bundle",
            "--id",
            "finding:1",
            "--created-at",
            "now",
            "--claim",
            "analyst claim",
            "--severity",
            "high",
            "--analyst",
            "analyst@example",
            "--evidence",
            "e:1",
            "--evidence",
            "e:2",
        ])
        .unwrap();
        assert_eq!(
            valid.evidence_ids,
            vec![EvidenceId("e:1".into()), EvidenceId("e:2".into())]
        );
        for args in [
            vec![
                "--output",
                "new",
                "--id",
                "f",
                "--created-at",
                "now",
                "--claim",
                "c",
                "--analyst",
                "a",
            ],
            vec![
                "--output",
                "new",
                "--id",
                "f",
                "--created-at",
                "now",
                "--claim",
                "c",
                "--analyst",
                "a",
                "--evidence",
                "e",
                "--evidence",
                "e",
            ],
            vec![
                "--output",
                "new",
                "--id",
                "f",
                "--created-at",
                "now",
                "--claim",
                " ",
                "--analyst",
                "a",
                "--evidence",
                "e",
            ],
        ] {
            assert!(parse(&args).is_err());
        }
    }

    #[test]
    fn hypothesis_request_requires_explicit_unique_analyst_inputs() {
        let parse = |args: &[&str]| {
            HypothesisRequest::parse(
                &args
                    .iter()
                    .map(|value| (*value).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        let valid = parse(&[
            "--output",
            "new-bundle",
            "--id",
            "hypothesis:1",
            "--created-at",
            "now",
            "--claim",
            "analyst claim",
            "--analyst",
            "analyst@example",
            "--evidence",
            "e:1",
            "--evidence",
            "e:2",
        ])
        .unwrap();
        assert_eq!(
            valid.evidence_ids,
            vec![EvidenceId("e:1".into()), EvidenceId("e:2".into())]
        );
        for args in [
            vec![
                "--output",
                "new",
                "--id",
                "f",
                "--created-at",
                "now",
                "--claim",
                "c",
                "--analyst",
                "a",
            ],
            vec![
                "--output",
                "new",
                "--id",
                "f",
                "--created-at",
                "now",
                "--claim",
                "c",
                "--analyst",
                "a",
                "--evidence",
                "e",
                "--evidence",
                "e",
            ],
            vec![
                "--output",
                "new",
                "--id",
                "f",
                "--created-at",
                "now",
                "--claim",
                " ",
                "--analyst",
                "a",
                "--evidence",
                "e",
            ],
        ] {
            assert!(parse(&args).is_err());
        }
    }

    #[test]
    fn analyst_correlation_request_requires_explicit_existing_node_syntax() {
        let parse = |args: &[&str]| {
            AnalystCorrelationRequest::parse(
                &args.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>(),
            )
        };
        let request = parse(&[
            "--output",
            "new",
            "--id",
            "correlation:1",
            "--relationship",
            "analyst_link",
            "--from",
            "evidence:one",
            "--to",
            "evidence:two",
            "--analyst",
            "analyst@example",
            "--evidence",
            "evidence:one",
            "--evidence",
            "evidence:two",
        ])
        .unwrap();
        assert!(matches!(request.from, GraphNodeRef::Evidence(_)));
        assert!(parse(&[
            "--output",
            "new",
            "--id",
            "c",
            "--relationship",
            "r",
            "--from",
            "evidence:one",
            "--to",
            "evidence:one",
            "--analyst",
            "a",
            "--evidence",
            "evidence:one"
        ])
        .is_err());
        assert!(graph_node_from_text("unknown:value").is_err());
    }

    #[test]
    fn direct_run_parser_consumes_every_option_before_side_effects() {
        let args = |values: &[&str]| values.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        let parsed_args = args(&[
            "fixture",
            "--output=trace/out",
            "--python",
            "python3",
            "--bridge=bridge.py",
            "--agent",
            "agent.js",
            "--redaction-policy=selected-call-input-buffer-v1",
        ]);
        let options = RunOptions::parse(&parsed_args).unwrap();
        assert_eq!(options.target, "fixture");
        assert_eq!(options.output, Some("trace/out"));
        assert_eq!(options.python, Some("python3"));
        assert_eq!(options.bridge, Some("bridge.py"));
        assert_eq!(options.agent, Some("agent.js"));
        assert_eq!(
            options.redaction_policy,
            Some(SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY)
        );
        assert_eq!(
            RunOptions::parse(&args(&["fixture"]))
                .unwrap()
                .redaction_policy,
            None
        );

        for invalid in [
            vec!["missing-target", "--redaction-policy=unknown"],
            vec!["fixture", "--redaction-policy"],
            vec!["fixture", "--redaction-policy=secret-policy"],
            vec![
                "fixture",
                "--redaction-policy=selected-call-input-buffer-v1",
                "--redaction-policy",
                "string-transformed-metadata-only-v1",
            ],
            vec!["fixture", "--unknown-option"],
            vec!["fixture", "second-fixture"],
            vec!["fixture", "--output", "first", "--output=second"],
        ] {
            assert!(
                RunOptions::parse(&args(&invalid)).is_err(),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn direct_identity_requires_a_bounded_exact_digest_match() {
        let digest = "a".repeat(64);
        let frame = format!(
            "{{\"protocol_version\":1,\"message_type\":\"{DIRECT_IDENTITY_FRAME_TYPE}\",\"target_sha256\":\"{digest}\"}}\n"
        );
        assert_eq!(
            read_direct_target_identity(&mut frame.as_bytes(), &digest).unwrap(),
            digest
        );
        assert!(read_direct_target_identity(&mut frame.as_bytes(), &"b".repeat(64)).is_err());
        let malformed = format!(
            "{{\"protocol_version\":1,\"message_type\":\"{DIRECT_IDENTITY_FRAME_TYPE}\",\"target_sha256\":\"{}\"}}\n",
            "A".repeat(64)
        );
        assert!(read_direct_target_identity(&mut malformed.as_bytes(), &"a".repeat(64)).is_err());
        let oversized = format!("{}\n", "x".repeat(4097));
        assert!(read_direct_target_identity(&mut oversized.as_bytes(), &digest).is_err());
    }

    #[test]
    fn direct_bridge_cleanup_is_bounded_owned_and_truthful() {
        let mut normal = fake_bridge(Some(2), 0);
        let mut stop = Vec::new();
        let result = stop_and_reap_bridge(&mut normal, Some(&mut stop), true, Duration::ZERO);
        assert_eq!(stop, b"STOP\n");
        assert!(result.stop_request_sent);
        assert!(result.bridge_reaped);
        assert!(!result.bridge_killed);
        assert_eq!(result.target_cleanup_confirmed, Some(true));

        let mut stuck = fake_bridge(None, 0);
        let result = stop_and_reap_bridge(&mut stuck, None::<&mut Vec<u8>>, true, Duration::ZERO);
        assert!(stuck.killed);
        assert!(result.bridge_killed);
        assert!(result.bridge_reaped);
        assert_eq!(result.target_cleanup_confirmed, None);

        let mut unkillable = fake_bridge(None, 0);
        unkillable.try_wait_errors = usize::MAX;
        unkillable.kill_fails = true;
        let result =
            stop_and_reap_bridge(&mut unkillable, None::<&mut Vec<u8>>, false, Duration::ZERO);
        assert!(!unkillable.killed);
        assert!(!result.bridge_killed);
        assert!(!result.bridge_reaped);
        assert_eq!(result.target_cleanup_confirmed, None);

        let mut unconfirmed = fake_bridge(Some(3), 0);
        let result =
            stop_and_reap_bridge(&mut unconfirmed, None::<&mut Vec<u8>>, true, Duration::ZERO);
        assert_eq!(result.target_cleanup_confirmed, Some(false));
        let error = capture_cleanup_error(io::Error::other("append failure"), result);
        assert!(error.starts_with("append failure; cleanup:"));
        assert!(error.contains("target_cleanup=unconfirmed"));

        for code in [0, 2] {
            let mut before_identity = fake_bridge(Some(code), 0);
            let result = stop_and_reap_bridge(
                &mut before_identity,
                None::<&mut Vec<u8>>,
                false,
                Duration::ZERO,
            );
            assert_eq!(result.target_cleanup_confirmed, None);
        }
    }

    #[test]
    fn ghidra_export_publication_is_atomic_and_no_replace() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("tw-cli-atomic-export-{unique}"));
        fs::create_dir(&root).unwrap();
        let output = root.join("new-export.json");
        write_atomic_new_file(&output, |writer| {
            writer.write_all(b"complete\n")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read(&output).unwrap(), b"complete\n");

        let existing = root.join("existing.json");
        fs::write(&existing, b"keep").unwrap();
        assert!(write_atomic_new_file(&existing, |writer| {
            writer.write_all(b"replace")?;
            Ok(())
        })
        .is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"keep");

        let failed = root.join("failed.json");
        assert!(write_atomic_new_file(&failed, |writer| {
            writer.write_all(b"partial")?;
            Err(invalid_input("synthetic serialization failure"))
        })
        .is_err());
        assert!(!failed.exists());

        let collision_root = root.join("collision-phase");
        fs::create_dir(&collision_root).unwrap();
        let collision_output = collision_root.join("collision.json");
        let collision_id = 510_001;
        let preexisting_temp = collision_root.join(format!(
            ".traceweaver-export-{}-{collision_id}.tmp",
            std::process::id()
        ));
        fs::write(&preexisting_temp, b"preexisting sentinel").unwrap();
        let mut collision_ids = [collision_id, collision_id + 1].into_iter();
        write_atomic_new_file_with_id_source(
            &collision_output,
            || collision_ids.next().unwrap(),
            |writer| {
                writer.write_all(b"published")?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            fs::read(&preexisting_temp).unwrap(),
            b"preexisting sentinel"
        );
        assert_eq!(fs::read(&collision_output).unwrap(), b"published");

        let replacement_root = root.join("replacement-phase");
        fs::create_dir(&replacement_root).unwrap();
        let replaced_output = replacement_root.join("replaced.json");
        let replacement_id = 520_001;
        let replacement_path = replacement_root.join(format!(
            ".traceweaver-export-{}-{replacement_id}.tmp",
            std::process::id()
        ));
        let error = write_atomic_new_file_with_id_source(
            &replaced_output,
            || replacement_id,
            |writer| {
                writer.write_all(b"owned bytes")?;
                fs::remove_file(&replacement_path)?;
                fs::write(&replacement_path, b"replacement sentinel")?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("changed before publication"));
        assert!(!replaced_output.exists());
        assert_eq!(
            fs::read(&replacement_path).unwrap(),
            b"replacement sentinel"
        );
        let long_output = root.join("x".repeat(250));
        write_atomic_new_file(&long_output, |writer| {
            writer.write_all(b"long name works")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read(long_output).unwrap(), b"long name works");
        let entry_names = |directory: &Path| -> std::collections::HashSet<std::ffi::OsString> {
            fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect()
        };
        assert!(entry_names(&root)
            .iter()
            .all(|name| !name.to_string_lossy().starts_with(".traceweaver-export-")));
        assert_eq!(
            entry_names(&collision_root),
            std::collections::HashSet::from([
                collision_output.file_name().unwrap().to_os_string(),
                preexisting_temp.file_name().unwrap().to_os_string(),
            ])
        );
        assert_eq!(
            entry_names(&replacement_root),
            std::collections::HashSet::from([replacement_path.file_name().unwrap().to_os_string()])
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn oversized_transport_frame_is_drained_before_next_event() {
        let mut bytes = vec![b'x'; 100_000];
        bytes.extend_from_slice(b"\n{}\nlast");
        let mut reader = BufReader::with_capacity(7, bytes.as_slice());
        let (prefix, size) = read_bounded_frame(&mut reader, 16).unwrap().unwrap();
        assert_eq!(prefix.len(), 16);
        assert_eq!(size, 100_000);
        let diagnostic = Ingestor::new("run").oversized_transport_frame(size, &prefix);
        let TraceRecord::Diagnostic(diagnostic) = diagnostic else {
            panic!("expected diagnostic")
        };
        assert_eq!(diagnostic.code, "message_too_large");
        assert!(diagnostic.raw_sha256.is_none());
        assert_eq!(
            read_bounded_frame(&mut reader, 16).unwrap(),
            Some((b"{}".to_vec(), 2))
        );
        assert_eq!(
            read_bounded_frame(&mut reader, 4).unwrap(),
            Some((b"last".to_vec(), 4))
        );
        assert!(read_bounded_frame(&mut reader, 16).unwrap().is_none());
        let mut empty = io::Cursor::new(b"\n");
        assert_eq!(
            read_bounded_frame(&mut empty, 16).unwrap(),
            Some((vec![], 0))
        );
    }

    #[test]
    fn correlation_query_is_exact_and_evidence_linked() {
        let correlation = tw_core::Correlation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            correlation_id: CorrelationId("c:1".into()),
            run_id: "run".into(),
            relationship: "verified_static_function".into(),
            from: tw_core::GraphNodeRef::Evidence(tw_core::EvidenceId("e:1".into())),
            to: tw_core::GraphNodeRef::Function("function:abc:1".into()),
            method: tw_core::CorrelationMethod::Deterministic,
            source: tw_core::DerivationSource::DeterministicRule {
                rule_id: "test".into(),
                rule_version: "1".into(),
            },
            evidence_ids: vec![
                tw_core::EvidenceId("e:1".into()),
                tw_core::EvidenceId("mapper:1".into()),
            ],
        };
        let parse = |args: &[&str]| {
            CorrelationQuery::parse(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
        };
        assert!(parse(&["--evidence", "e:1"]).unwrap().matches(&correlation));
        assert!(parse(&["--node", "function:abc:1"])
            .unwrap()
            .matches(&correlation));
        assert!(
            parse(&["--evidence", "mapper:1", "--node", "function:abc:1"])
                .unwrap()
                .matches(&correlation)
        );
        assert!(!parse(&["--evidence", "e:1", "--node", "other"])
            .unwrap()
            .matches(&correlation));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--node", "x", "--node", "y"]).is_err());
    }

    #[test]
    fn filters_follow_evidence_and_apply_sequence_only_to_sequenced_records() {
        let evidence = serde_json::json!({
            "record_type": "memory_observation", "sequence": 3, "evidence_id": "e:3"
        });
        let edge = serde_json::json!({
            "record_type": "correlation", "evidence_ids": ["e:3"]
        });
        let parse = |args: &[&str]| {
            RecordFilter::parse(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
                .unwrap()
        };
        let transition = serde_json::json!({
            "record_type": "permission_transition_observation", "sequence": 5, "evidence_id": "e:5"
        });
        assert!(parse(&[
            "--type",
            "permission_transition_observation",
            "--evidence",
            "e:5"
        ])
        .matches(&transition));
        let file_activity = serde_json::json!({
            "record_type": "file_activity_observation", "sequence": 6, "evidence_id": "e:6"
        });
        assert!(
            parse(&["--type", "file_activity_observation", "--evidence", "e:6"])
                .matches(&file_activity)
        );
        let registry_write = serde_json::json!({
            "record_type": "registry_write_observation", "sequence": 7, "evidence_id": "e:7"
        });
        assert!(
            parse(&["--type", "registry_write_observation", "--evidence", "e:7"])
                .matches(&registry_write)
        );
        let filter = parse(&["--evidence", "e:3"]);
        assert!(filter.matches(&evidence));
        assert!(filter.matches(&edge));
        let returned = serde_json::json!({
            "record_type": "call_observation", "sequence": 4, "evidence_id": "e:4",
            "data": {"phase": "return", "entry_evidence_id": "e:3"}
        });
        assert!(filter.matches(&returned));
        assert!(parse(&["--type", "call_observation", "--evidence", "e:3"]).matches(&returned));
        assert!(!parse(&["--evidence", "other"]).matches(&returned));
        assert!(!parse(&["--evidence", "other"]).matches(&edge));
        assert!(parse(&["--since", "3"]).matches(&evidence));
        assert!(!parse(&["--since", "4"]).matches(&evidence));
        assert!(!parse(&["--since", "0"]).matches(&edge));
        assert!(!parse(&["--type", "diagnostic"]).matches(&evidence));
        for args in [
            vec!["--since"],
            vec!["--since", "-1"],
            vec!["--type", "typo"],
            vec!["--unknown", "x"],
            vec!["--since", "0", "--since", "1"],
        ] {
            assert!(RecordFilter::parse(
                &args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>()
            )
            .is_err());
        }
    }

    #[test]
    fn parses_option_values_without_extra_dependencies() {
        let args = vec![
            "fixture.exe".to_owned(),
            "--output".to_owned(),
            "trace/demo".to_owned(),
        ];
        assert_eq!(option_value(&args, "--output"), Some("trace/demo"));
        assert_eq!(required_positional(&args, "target").unwrap(), "fixture.exe");
    }

    #[test]
    fn export_refuses_existing_destinations_without_modifying_evidence() {
        let unique = unix_millis().unwrap();
        let directory = std::env::temp_dir().join(format!("tw-cli-export-{unique}"));
        TraceBundleWriter::create(&directory)
            .unwrap()
            .finish(RunManifest::new(
                "run-export".into(),
                "now".into(),
                "fixture".into(),
                "abc".into(),
            ))
            .unwrap();
        let source = directory.to_string_lossy().into_owned();
        export_ghidra_command(std::slice::from_ref(&source)).unwrap();
        let export = directory.join("ghidra-export.json");
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&export).unwrap()).unwrap();
        assert!(value.is_object());
        for path in [
            directory.join("events.jsonl"),
            directory.join("manifest.json"),
            export,
        ] {
            let before = fs::read(&path).unwrap();
            assert!(export_ghidra_command(&[
                source.clone(),
                "--output".into(),
                path.to_string_lossy().into_owned()
            ])
            .is_err());
            assert_eq!(fs::read(&path).unwrap(), before);
        }
        assert!(export_ghidra_command(&[source]).is_err());
        TraceBundle::load(&directory).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn analyst_bundle_staging_cleans_owned_failures_and_never_replaces_output() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("tw-cli-derived-staging-{unique}"));
        fs::create_dir(&root).unwrap();
        let output = root.join("success");
        let failed_output = root.join("failed");
        let competing_output = root.join("competing");
        let evidence_id = EvidenceId("evidence:run-derived:1".into());
        let mut manifest = RunManifest::new(
            "run-derived".into(),
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        manifest.lifecycle_count = 1;
        let bundle = TraceBundle {
            manifest,
            records: vec![TraceRecord::Lifecycle(tw_core::LifecycleObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: tw_core::EventId("event:run-derived:1".into()),
                evidence_id: evidence_id.clone(),
                run_id: "run-derived".into(),
                sequence: 1,
                observed_at: "2026-09-03T12:00:00Z".into(),
                source: tw_core::ObservationSource {
                    backend: "test".into(),
                    agent_version: "1".into(),
                    protocol_version: tw_core::COLLECTOR_PROTOCOL_VERSION,
                },
                data: Box::new(tw_core::LifecycleData::SessionStarted {
                    process_id: 42,
                    executable_path: "fixture.exe".into(),
                }),
            })],
        };
        let source_before = bundle.clone();
        let finding = Finding {
            schema_version: TRACE_SCHEMA_VERSION,
            finding_id: FindingId("finding:derived-output-test".into()),
            run_id: bundle.manifest.run_id.clone(),
            claim: "explicit test claim".into(),
            severity: FindingSeverity::Unspecified,
            created_at: "now".into(),
            source: DerivationSource::Analyst {
                identifier: "test analyst".into(),
            },
            evidence_ids: vec![evidence_id],
        };

        ensure_new_bundle_path(&output).unwrap();
        let successful =
            append_derived_bundle(&bundle, &output, TraceRecord::Finding(finding.clone())).unwrap();
        assert_eq!(successful.finding_count, 1);
        assert_eq!(
            TraceBundle::load(&output).unwrap().manifest.finding_count,
            1
        );

        ensure_new_bundle_path(&failed_output).unwrap();
        let mut invalid_finding = finding.clone();
        invalid_finding.claim.clear();
        assert!(append_derived_bundle(
            &bundle,
            &failed_output,
            TraceRecord::Finding(invalid_finding)
        )
        .is_err());
        assert!(!failed_output.exists());

        fs::create_dir(&competing_output).unwrap();
        let marker = competing_output.join("foreign-marker");
        fs::write(&marker, b"already-occupied destination").unwrap();
        assert!(
            append_derived_bundle(&bundle, &competing_output, TraceRecord::Finding(finding))
                .is_err()
        );
        assert_eq!(fs::read(&marker).unwrap(), b"already-occupied destination");
        assert_eq!(bundle, source_before);
        assert!(fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .all(|entry| !entry
                .file_name()
                .to_string_lossy()
                .starts_with(".traceweaver-derived-")));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn correlation_command_writes_a_new_replayable_bundle() {
        for completed in [false, true] {
            let unique = unix_millis().unwrap();
            let input = std::env::temp_dir().join(format!("tw-cli-correlate-input-{unique}"));
            let output = std::env::temp_dir().join(format!("tw-cli-correlate-output-{unique}"));
            let output_again =
                std::env::temp_dir().join(format!("tw-cli-correlate-output-again-{unique}"));
            let run_id = "run-correlate".to_owned();
            let mut writer = TraceBundleWriter::create(&input).unwrap();
            writer
                .append(&TraceRecord::Lifecycle(tw_core::LifecycleObservation {
                    schema_version: tw_core::TRACE_SCHEMA_VERSION,
                    event_id: tw_core::EventId("event:run-correlate:1".into()),
                    evidence_id: tw_core::EvidenceId(
                        "evidence:run-correlate:1:session-started".into(),
                    ),
                    run_id: run_id.clone(),
                    sequence: 1,
                    observed_at: "2026-09-03T12:00:00Z".into(),
                    source: tw_core::ObservationSource {
                        backend: "test".into(),
                        agent_version: "1".into(),
                        protocol_version: tw_core::COLLECTOR_PROTOCOL_VERSION,
                    },
                    data: Box::new(tw_core::LifecycleData::SessionStarted {
                        process_id: 42,
                        executable_path: "fixture.exe".into(),
                    }),
                }))
                .unwrap();
            writer
                .finish_with_completion(
                    RunManifest::new(
                        run_id,
                        "2026-09-03T12:00:00Z".into(),
                        "fixture.exe".into(),
                        "abc".into(),
                    ),
                    completed,
                )
                .unwrap();

            correlate_command(&[
                input.to_string_lossy().into_owned(),
                "--output".into(),
                output.to_string_lossy().into_owned(),
            ])
            .unwrap();
            let bundle = TraceBundle::load(&output).unwrap();
            assert_eq!(bundle.manifest.completed, completed);
            assert_eq!(bundle.manifest.correlation_count, 1);
            let mut jsonl = Vec::new();
            write_records(&bundle, &RecordFilter::default(), &mut jsonl).unwrap();
            let replayed: Vec<TraceRecord> = std::str::from_utf8(&jsonl)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(replayed, bundle.records);
            assert!(matches!(
                bundle.records.last(),
                Some(TraceRecord::Correlation(value))
                    if value.relationship == "process_in_session"
            ));
            assert_eq!(
                TraceBundle::load(&input)
                    .unwrap()
                    .manifest
                    .correlation_count,
                0
            );
            correlate_command(&[
                output.to_string_lossy().into_owned(),
                "--output".into(),
                output_again.to_string_lossy().into_owned(),
            ])
            .unwrap();
            let repeated = TraceBundle::load(&output_again).unwrap();
            assert_eq!(repeated.manifest.correlation_count, 1);
            assert_eq!(repeated.records, bundle.records);
            fs::remove_dir_all(input).unwrap();
            fs::remove_dir_all(output).unwrap();
            fs::remove_dir_all(output_again).unwrap();
        }
    }

    #[test]
    fn correlate_rejects_saved_id_conflicts_without_changing_source_or_publishing() {
        let unique = unix_millis().unwrap();
        let root = std::env::temp_dir().join(format!("tw-cli-correlate-conflict-{unique}"));
        fs::create_dir(&root).unwrap();
        let input = root.join("input");
        let output = root.join("output");
        let mut bundle = correlate_fixture_bundle(false);
        let mut conflicting = tw_core::derive_deterministic_correlations(&bundle.records)
            .into_iter()
            .next()
            .unwrap();
        conflicting.relationship = "analyst-defined relation".into();
        conflicting.method = CorrelationMethod::AnalystAsserted;
        conflicting.source = DerivationSource::Analyst {
            identifier: "fixture analyst".into(),
        };
        bundle.records.push(TraceRecord::Correlation(conflicting));
        let mut writer = TraceBundleWriter::create(&input).unwrap();
        for record in &bundle.records {
            writer.append(record).unwrap();
        }
        writer
            .finish_with_completion(bundle.manifest.clone(), bundle.manifest.completed)
            .unwrap();
        let source_events = fs::read(input.join("events.jsonl")).unwrap();
        let source_manifest = fs::read(input.join("manifest.json")).unwrap();

        let error = correlate_command(&[
            input.to_string_lossy().into_owned(),
            "--output".into(),
            output.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("generated correlation conflicts with an existing correlation ID"));
        assert!(!output.exists());
        assert_eq!(fs::read(input.join("events.jsonl")).unwrap(), source_events);
        assert_eq!(
            fs::read(input.join("manifest.json")).unwrap(),
            source_manifest
        );
        assert_no_private_correlation_staging(&root);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn correlate_respects_exact_limits_and_keeps_failed_or_competing_outputs_private() {
        let unique = unix_millis().unwrap();
        let root = std::env::temp_dir().join(format!("tw-cli-correlate-bounds-{unique}"));
        fs::create_dir(&root).unwrap();
        let bundle = correlate_fixture_bundle(false);
        let source_record = &bundle.records[0];
        let derived = tw_core::derive_deterministic_correlations(&bundle.records);
        assert_eq!(derived.len(), 1);
        let derived_record = TraceRecord::Correlation(derived[0].clone());
        let defaults = TraceLoadLimits::default();
        let source_bytes =
            serialized_record_size(source_record, defaults.max_record_bytes).unwrap();
        let derived_bytes =
            serialized_record_size(&derived_record, defaults.max_record_bytes).unwrap();
        let record_limit = source_bytes.max(derived_bytes);
        let events_limit = source_bytes + 1 + derived_bytes + 1;
        let exact = TraceLoadLimits {
            max_record_bytes: record_limit,
            max_events_bytes: events_limit,
            max_records: 2,
            ..defaults
        };

        let exact_output = root.join("exact");
        let (manifest, added) = append_correlated_bundle(&bundle, &exact_output, exact).unwrap();
        assert_eq!(added, 1);
        assert_eq!(manifest.correlation_count, 1);
        let replayed = TraceBundle::load_with_limits(&exact_output, exact).unwrap();
        assert!(!replayed.manifest.completed);
        assert!(matches!(
            replayed.records.first(),
            Some(TraceRecord::Lifecycle(_))
        ));
        assert!(matches!(
            replayed.records.last(),
            Some(TraceRecord::Correlation(_))
        ));

        for (name, limits) in [
            (
                "line-limit",
                TraceLoadLimits {
                    max_record_bytes: record_limit - 1,
                    ..exact
                },
            ),
            (
                "events-limit",
                TraceLoadLimits {
                    max_events_bytes: events_limit - 1,
                    ..exact
                },
            ),
            (
                "record-count-limit",
                TraceLoadLimits {
                    max_records: 1,
                    ..exact
                },
            ),
        ] {
            let output = root.join(name);
            assert!(append_correlated_bundle(&bundle, &output, limits).is_err());
            assert!(!output.exists());
            assert_no_private_correlation_staging(&root);
        }

        let occupied = root.join("occupied");
        fs::create_dir(&occupied).unwrap();
        let marker = occupied.join("foreign-marker");
        fs::write(&marker, b"preexisting destination").unwrap();
        assert!(append_correlated_bundle(&bundle, &occupied, exact).is_err());
        assert_eq!(fs::read(&marker).unwrap(), b"preexisting destination");
        assert_no_private_correlation_staging(&root);

        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn static_mapping_command_creates_replayable_bundle_and_cleans_invalid_output() {
        let unique = unix_millis().unwrap();
        let input = std::env::temp_dir().join(format!("tw-cli-mappings-input-{unique}"));
        let output_parent = std::env::temp_dir().join(format!("tw-cli-mappings-parent-{unique}"));
        fs::create_dir(&output_parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&output_parent, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let output = output_parent.join("output");
        let invalid_output = output_parent.join("invalid-output");
        let sidecar = std::env::temp_dir().join(format!("tw-cli-mappings-{unique}.json"));
        let module_sha256 = "a".repeat(64);
        let module = tw_core::ModuleInfo {
            module_id: format!("sha256:{module_sha256}"),
            name: "fixture.exe".into(),
            path: "fixture.exe".into(),
            base_address: tw_core::HexAddress(0x1000),
            size: 0x1000,
            sha256: Some(module_sha256),
        };
        let observation = tw_core::RuntimeObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run:1".into()),
            evidence_id: tw_core::EvidenceId("evidence:run:1".into()),
            run_id: "run".into(),
            sequence: 1,
            observed_at: "now".into(),
            source: tw_core::ObservationSource {
                backend: "test".into(),
                agent_version: "1".into(),
                protocol_version: tw_core::COLLECTOR_PROTOCOL_VERSION,
            },
            kind: tw_core::ObservationKind::StringTransformed,
            module: module.clone(),
            location: tw_core::AddressNormalizer::normalize_in_module(
                &module,
                tw_core::HexAddress(0x1020),
            ),
            process_id: Some(1),
            thread_id: 1,
            call_stack: None,
            data: Box::new(tw_core::StringTransformation {
                transformed_string: "x".into(),
                truncated: false,
                capture: Some(tw_core::CaptureMetadata {
                    requested_length: tw_core::RequestedLength::Known { bytes: 1 },
                    captured_length: 1,
                    truncated: false,
                    redaction: tw_core::Redaction::None,
                    availability: tw_core::DataAvailability::Captured,
                }),
            }),
        };
        let mut writer = TraceBundleWriter::create(&input).unwrap();
        writer
            .append(&TraceRecord::Observation(observation.clone()))
            .unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let mapping = serde_json::json!({"schema_version": 1, "mapping_id": "mapping:1", "run_id": "run", "evidence_id": observation.evidence_id, "mapping_evidence_id": "mapper:1", "module_id": module.module_id, "rva": "0x20", "function_id": "function:abc:1", "mapper_backend": "test", "mapper_version": "1", "verification_basis": "exact_sha256"});
        let payload =
            serde_json::json!({"mapping_export_version": 1, "static_mappings": [mapping]});
        fs::write(&sidecar, serde_json::to_vec(&payload).unwrap()).unwrap();
        let source_before = fs::read(input.join("events.jsonl")).unwrap();
        let sidecar_before = fs::read(&sidecar).unwrap();
        apply_static_mappings_command(&[
            input.to_string_lossy().into_owned(),
            sidecar.to_string_lossy().into_owned(),
            "--output".into(),
            output.to_string_lossy().into_owned(),
        ])
        .unwrap();
        let applied = TraceBundle::load(&output).unwrap();
        assert_eq!(applied.manifest.static_mapping_count, 1);
        let filter =
            RecordFilter::parse(&["--type".into(), "verified_static_mapping".into()]).unwrap();
        let mut filtered = Vec::new();
        write_records(&applied, &filter, &mut filtered).unwrap();
        let filtered: Vec<serde_json::Value> = std::str::from_utf8(&filtered)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            filtered.len(),
            1,
            "runtime observation must be filtered out"
        );
        assert_eq!(filtered[0]["evidence_id"], "evidence:run:1");
        assert_eq!(filtered[0]["rva"], "0x20");
        let evidence_filter = |record_type: &str, id: &str| {
            RecordFilter::parse(&[
                "--type".into(),
                record_type.into(),
                "--evidence".into(),
                id.into(),
            ])
            .unwrap()
        };
        let mapper_filter = evidence_filter("verified_static_mapping", "mapper:1");
        let mut mapper_records = Vec::new();
        write_records(&applied, &mapper_filter, &mut mapper_records).unwrap();
        assert_eq!(
            std::str::from_utf8(&mapper_records)
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert!(evidence_filter("verified_static_mapping", "evidence:run:1").matches(&filtered[0]));
        let mismatch_filter = evidence_filter("verified_static_mapping", "mapper:other");
        let mut mismatched_records = Vec::new();
        write_records(&applied, &mismatch_filter, &mut mismatched_records).unwrap();
        assert!(mismatched_records.is_empty());
        assert!(!mismatch_filter.matches(&filtered[0]));
        let mut observation = filtered[0].clone();
        observation["record_type"] = serde_json::json!("observation");
        assert!(!evidence_filter("observation", "mapper:1").matches(&observation));
        assert_eq!(fs::read(input.join("events.jsonl")).unwrap(), source_before);
        assert_eq!(fs::read(&sidecar).unwrap(), sidecar_before);
        let competing_output =
            std::env::temp_dir().join(format!("tw-cli-mappings-competing-{unique}"));
        let competing_marker = competing_output.join("foreign-marker");
        let acquisition =
            create_static_mapping_bundle(&competing_output, &applied, Vec::new(), || {
                fs::create_dir(&competing_output).unwrap();
                fs::write(&competing_marker, b"created by the competing writer").unwrap();
                TraceBundleWriter::create(&competing_output)
            });
        assert!(acquisition.is_err());
        assert_eq!(
            fs::read(&competing_marker).unwrap(),
            b"created by the competing writer"
        );
        let bad = serde_json::json!({"mapping_export_version": 1, "static_mappings": [{"schema_version": 1, "mapping_id": "bad", "run_id": "run", "evidence_id": "evidence:run:1", "mapping_evidence_id": "mapper:bad", "module_id": "sha256:wrong", "rva": "0x20", "function_id": "function:bad", "mapper_backend": "test", "mapper_version": "1", "verification_basis": "exact"}]});
        fs::write(&sidecar, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(apply_static_mappings_command(&[
            input.to_string_lossy().into_owned(),
            sidecar.to_string_lossy().into_owned(),
            "--output".into(),
            invalid_output.to_string_lossy().into_owned()
        ])
        .is_err());
        assert!(!invalid_output.exists());
        #[cfg(unix)]
        {
            let symlink_sidecar =
                std::env::temp_dir().join(format!("tw-cli-mappings-symlink-{unique}.json"));
            std::os::unix::fs::symlink(&sidecar, &symlink_sidecar).unwrap();
            assert!(apply_static_mappings_command(&[
                input.to_string_lossy().into_owned(),
                symlink_sidecar.to_string_lossy().into_owned(),
                "--output".into(),
                invalid_output.to_string_lossy().into_owned()
            ])
            .is_err());
            assert!(!invalid_output.exists());
            fs::remove_file(symlink_sidecar).unwrap();
        }
        fs::remove_dir_all(input).unwrap();
        fs::remove_dir_all(output_parent).unwrap();
        fs::remove_dir_all(competing_output).unwrap();
        fs::remove_file(sidecar).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn relative_static_mapping_output_uses_current_directory_for_identity_checks() {
        assert_eq!(
            static_mapping_output_parent(Path::new("baseline-derived")).unwrap(),
            Path::new(".")
        );
    }

    #[cfg(unix)]
    #[test]
    fn static_mapping_cleanup_refuses_group_writable_parent() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let unique = unix_millis().unwrap();
        let parent = std::env::temp_dir().join(format!("tw-cli-mappings-unsafe-parent-{unique}"));
        let output = parent.join("output");
        let marker = output.join("marker");
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&output).unwrap();
        fs::write(&marker, b"retain under unsafe parent").unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).unwrap();

        let parent_mode = fs::symlink_metadata(&parent).unwrap().mode();
        assert_ne!(parent_mode & 0o022, 0);
        let identity = static_mapping_output_identity(&output).unwrap();
        assert!(identity.is_none());
        remove_static_mapping_output_if_owned(&output, identity);
        assert_eq!(fs::read(&marker).unwrap(), b"retain under unsafe parent");

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(parent).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sidecar_reader_rejects_parent_symlinks_and_nonregular_fifo_promptly() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::time::Duration;

        let unique = unix_millis().unwrap();
        let root = std::env::temp_dir().join(format!("tw-cli-sidecar-types-{unique}"));
        let target = root.join("target");
        let alias = root.join("alias");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("sidecar.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        assert!(read_static_mapping_sidecar(&alias.join("sidecar.json")).is_err());

        let fifo = root.join("sidecar.fifo");
        let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(
                read_static_mapping_sidecar(&fifo)
                    .map(|bytes| bytes.len())
                    .map_err(|error| error.to_string()),
            );
        });
        let result = receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("nonblocking sidecar open must reject a FIFO promptly");
        assert!(result.is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
