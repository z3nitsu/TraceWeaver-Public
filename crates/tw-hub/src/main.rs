use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
mod enrollment_cli;
mod linux_doctor;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_TLS_PEM_FILE_BYTES: usize = 64 * 1024;
const MAX_ARGUMENT_BYTES: usize = 4096;
// Includes the newline printed by hub-run show; matches the owner payload bound.
const MAX_COMPACT_RUN_REVIEW_OUTPUT_BYTES: usize = 1024 * 1024;
const VALIDATION_SPOOL_MAX_BYTES: usize = 1024 * 1024;
const VALIDATION_SPOOL_MAX_ENTRIES: usize = 16;

#[cfg(unix)]
static HUB_RUN_FINISH_INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn mark_hub_run_finish_interrupted(_: libc::c_int) {
    HUB_RUN_FINISH_INTERRUPTED.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
fn install_hub_run_finish_interrupt_handler() -> Result<(), String> {
    HUB_RUN_FINISH_INTERRUPTED.store(false, Ordering::Relaxed);
    // The handler only sets a lock-free atomic flag; the async loop observes
    // it and exits without issuing a finalization RPC.
    let previous = unsafe {
        libc::signal(
            libc::SIGINT,
            mark_hub_run_finish_interrupted as *const () as libc::sighandler_t,
        )
    };
    if previous == libc::SIG_ERR {
        return Err("cannot monitor Ctrl-C for bounded finish wait".into());
    }
    Ok(())
}

fn bounded_file(path: &str) -> Result<Vec<u8>, String> {
    bounded_file_path(Path::new(path))
}

fn bounded_file_path(path: &Path) -> Result<Vec<u8>, String> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_ARGUMENT_BYTES {
        return Err("invalid certificate material path".into());
    }
    let metadata = fs::metadata(path).map_err(|_| "cannot inspect certificate material")?;
    if !metadata.is_file() {
        return Err("certificate material must be a regular file".into());
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| "cannot open certificate material")?
    };
    #[cfg(not(unix))]
    let mut file = fs::File::open(path).map_err(|_| "cannot open certificate material")?;
    if !file
        .metadata()
        .map_err(|_| "cannot inspect certificate material")?
        .is_file()
    {
        return Err("certificate material must be a regular file".into());
    }
    let mut bytes = Vec::with_capacity(MAX_TLS_PEM_FILE_BYTES.min(4096));
    file.by_ref()
        .take((MAX_TLS_PEM_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read certificate material")?;
    if bytes.is_empty() || bytes.len() > MAX_TLS_PEM_FILE_BYTES {
        return Err("certificate material is empty or exceeds 64 KiB".into());
    }
    Ok(bytes)
}

fn option_values(
    args: Vec<String>,
    allowed: &[&str],
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if !allowed.contains(&flag.as_str()) {
            return Err(format!("unknown option {flag}"));
        }
        let value = iter
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if value.is_empty() || value.len() > MAX_ARGUMENT_BYTES {
            return Err(format!("invalid bounded value for {flag}"));
        }
        values.entry(flag).or_default().push(value);
    }
    Ok(values)
}

fn required_once(values: &mut BTreeMap<String, Vec<String>>, name: &str) -> Result<String, String> {
    match values.remove(name) {
        Some(mut entries) if entries.len() == 1 => Ok(entries.remove(0)),
        _ => Err(format!("{name} must be supplied exactly once")),
    }
}

fn no_remaining_options(values: BTreeMap<String, Vec<String>>) -> Result<(), String> {
    if values.is_empty() {
        Ok(())
    } else {
        Err("duplicate or unsupported option".into())
    }
}

#[derive(Debug)]
struct ProductRunCreateOptions {
    config: Option<String>,
    node_id: String,
    path: String,
    export: String,
    arguments: Vec<String>,
    timeout_seconds: Option<u32>,
    expected_target_sha256: Option<String>,
}

const PRODUCT_RUN_CREATE_HELP: &str = "Usage: tw-hub hub-run create --config HUB_CONFIG --node-id NODE_ID --profile selected-calls-v1 --target-path ABSOLUTE_NODE_LOCAL_PATH --export C_EXPORT [--arg LITERAL ...] [--target-sha256 LOWERCASE_SHA256] [--duration-seconds 1..600]\nCreates a protected, unverified Linux x86-64 spawn request only; it does not assign or execute a Run. The profile fixes ABI uint32_t f(uint64_t), and exactly one exported function name is required; the Node-local path is not inspected by the Hub. An optional lowercase target SHA-256 is bound to the immutable request and checked during Node planning. Duration defaults to 60 seconds (1\u{2013}600); argv accepts up to 32 literal values, 1024 bytes each and 8192 framed bytes total.";

#[derive(Debug)]
struct RunShowOptions {
    config: Option<String>,
    run_id: String,
    format: String,
}

#[derive(Debug)]
struct NodeRunControlOptions {
    config: Option<String>,
    policy: Option<String>,
    run_id: Option<String>,
    execute: bool,
    resume_delivery: bool,
}

fn parse_node_run_control_options(args: Vec<String>) -> Result<NodeRunControlOptions, String> {
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut execute = false;
    let mut resume_delivery = false;
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--execute" => {
                if execute {
                    return Err("duplicate node-run-control mode option".into());
                }
                execute = true;
            }
            "--resume-delivery" => {
                if resume_delivery {
                    return Err("duplicate node-run-control mode option".into());
                }
                resume_delivery = true;
            }
            "--config" | "--policy" | "--id" => {
                let value = iter
                    .next()
                    .ok_or("node-run-control option is missing its value")?;
                let maximum = match flag.as_str() {
                    "--config" | "--policy" => MAX_ARGUMENT_BYTES,
                    "--id" => tw_hub::MAX_RUN_ID_BYTES,
                    _ => unreachable!("matched node-run-control value option"),
                };
                if value.is_empty() || value.len() > maximum {
                    return Err("node-run-control option is empty or exceeds its bound".into());
                }
                values.entry(flag).or_default().push(value);
            }
            _ => return Err("unsupported node-run-control option".into()),
        }
    }
    let config = optional_once(&mut values, "--config")?;
    let policy = optional_once(&mut values, "--policy")?;
    let run_id = optional_once(&mut values, "--id")?;
    no_remaining_options(values)?;
    if execute && resume_delivery {
        return Err("--execute and --resume-delivery are mutually exclusive".into());
    }
    if resume_delivery && run_id.is_none() {
        return Err("--resume-delivery requires an exact --id".into());
    }
    Ok(NodeRunControlOptions {
        config,
        policy,
        run_id,
        execute,
        resume_delivery,
    })
}

#[derive(Debug)]
struct NodeProductRuntimeOptions {
    config: Option<String>,
    profile: String,
    python: String,
    bridge: String,
    sensor: String,
}

fn parse_node_product_runtime_show_config(args: Vec<String>) -> Result<Option<String>, String> {
    let mut config_values = Vec::new();
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if flag != "--config" {
            return Err("unsupported node-product-runtime show option".into());
        }
        let value = iter
            .next()
            .ok_or("node-product-runtime show --config is missing its value")?;
        if value.is_empty() || value.len() > MAX_ARGUMENT_BYTES {
            return Err("node-product-runtime show --config is empty or exceeds its bound".into());
        }
        config_values.push(value);
    }
    match config_values.len() {
        0 => Ok(None),
        1 => Ok(config_values.pop()),
        _ => Err("node-product-runtime show --config may be supplied at most once".into()),
    }
}
fn parse_node_product_runtime_disable_options(
    args: Vec<String>,
) -> Result<(Option<String>, String), String> {
    let mut values = option_values(args, &["--config", "--profile"])?;
    let config = optional_once(&mut values, "--config")?;
    let profile = required_once(&mut values, "--profile")?;
    no_remaining_options(values)?;
    Ok((config, profile))
}

fn parse_node_product_runtime_options(
    args: Vec<String>,
) -> Result<NodeProductRuntimeOptions, String> {
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if !matches!(
            flag.as_str(),
            "--config" | "--profile" | "--python" | "--bridge" | "--sensor"
        ) {
            return Err("unsupported node-product-runtime option".into());
        }
        let value = iter
            .next()
            .ok_or("node-product-runtime option is missing its value")?;
        if value.is_empty() || value.len() > MAX_ARGUMENT_BYTES {
            return Err("node-product-runtime option is empty or exceeds its bound".into());
        }
        values.entry(flag).or_default().push(value);
    }
    let config = optional_once(&mut values, "--config")?;
    let profile = required_once(&mut values, "--profile")?;
    let python = required_once(&mut values, "--python")?;
    let bridge = required_once(&mut values, "--bridge")?;
    let sensor = required_once(&mut values, "--sensor")?;
    no_remaining_options(values)?;
    Ok(NodeProductRuntimeOptions {
        config,
        profile,
        python,
        bridge,
        sensor,
    })
}

fn declare_selected_calls_product_capabilities(
    config: &mut tw_hub::identity_config::NodeConfig,
    pidfd_status: tw_core::CapabilityStatus,
) -> Result<(), String> {
    if config.platform.as_deref() != Some("linux")
        || config.architecture.as_deref() != Some("x86_64")
    {
        return Err("selected-calls-v1 requires a configured Linux x86-64 Node".into());
    }
    let model = config
        .capability_model
        .as_mut()
        .ok_or("Node configuration has no capability model to update")?;
    if model.node_id.0 != config.node_id
        || model.platform != tw_core::NodePlatform::Linux
        || model.architecture != "x86_64"
    {
        return Err("Node capability model does not match selected-calls-v1 platform".into());
    }
    if !model.adapters.contains(&tw_core::CaptureAdapterKind::Frida) {
        model.adapters.push(tw_core::CaptureAdapterKind::Frida);
    }
    for name in ["calls.selected", "modules.lifecycle"] {
        if let Some(capability) = model
            .capture_capabilities
            .iter_mut()
            .find(|capability| capability.name == name)
        {
            capability.status = tw_core::CapabilityStatus::Available;
            capability.detail = Some(
                "selected-calls-v1 explicitly configured with the validated local runtime".into(),
            );
        } else {
            model.capture_capabilities.push(tw_core::NodeCapability {
                name: name.into(),
                status: tw_core::CapabilityStatus::Available,
                detail: Some(
                    "selected-calls-v1 explicitly configured with the validated local runtime"
                        .into(),
                ),
            });
        }
    }
    let pidfd_detail = match pidfd_status {
        tw_core::CapabilityStatus::Available => {
            "behavioral PIDFD_GET_INFO exit-status probe passed"
        }
        tw_core::CapabilityStatus::Unavailable => {
            "behavioral PIDFD_GET_INFO exit-status probe was unavailable"
        }
        tw_core::CapabilityStatus::Unsupported => {
            "behavioral PIDFD_GET_INFO exit-status probe is unsupported"
        }
    };
    if let Some(capability) = model
        .capture_capabilities
        .iter_mut()
        .find(|capability| capability.name == tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS)
    {
        capability.status = pidfd_status;
        capability.detail = Some(pidfd_detail.into());
    } else {
        model.capture_capabilities.push(tw_core::NodeCapability {
            name: tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS.into(),
            status: pidfd_status,
            detail: Some(pidfd_detail.into()),
        });
    }
    model
        .validate()
        .map_err(|_| "updated Node capability model is invalid")?;
    config
        .validate()
        .map_err(|_| "updated Node configuration is invalid".to_owned())
}
fn disable_selected_calls_product_capabilities(
    config: &mut tw_hub::identity_config::NodeConfig,
) -> Result<bool, String> {
    if config.platform.as_deref() != Some("linux")
        || config.architecture.as_deref() != Some("x86_64")
    {
        return Err("selected-calls-v1 requires a configured Linux x86-64 Node".into());
    }
    let model = config
        .capability_model
        .as_mut()
        .ok_or("Node configuration has no capability model to update")?;
    if model.node_id.0 != config.node_id
        || model.platform != tw_core::NodePlatform::Linux
        || model.architecture != "x86_64"
    {
        return Err("Node capability model does not match selected-calls-v1 platform".into());
    }
    let before = model.capture_capabilities.len();
    model.capture_capabilities.retain(|capability| {
        !matches!(
            capability.name.as_str(),
            "calls.selected" | "modules.lifecycle"
        )
    });
    model
        .validate()
        .map_err(|_| "updated Node capability model is invalid")?;
    let changed = before != model.capture_capabilities.len();
    config
        .validate()
        .map_err(|_| "updated Node configuration is invalid".to_owned())?;
    Ok(changed)
}

#[derive(Debug, PartialEq, Eq)]
struct RunCapacityOptions {
    config: Option<String>,
}

fn parse_run_capacity_options(args: Vec<String>) -> Result<RunCapacityOptions, String> {
    let mut args = args.into_iter();
    let mut config = None;
    while let Some(flag) = args.next() {
        if flag != "--config" {
            return Err("unsupported option in hub-run capacity".into());
        }
        if config.is_some() {
            return Err("hub-run capacity --config may be supplied once".into());
        }
        let value = args
            .next()
            .ok_or("hub-run capacity --config is missing its value")?;
        if value.is_empty() || value.len() > MAX_ARGUMENT_BYTES {
            return Err("hub-run capacity --config is empty or exceeds its bound".into());
        }
        config = Some(value);
    }
    Ok(RunCapacityOptions { config })
}

#[derive(Debug, PartialEq, Eq)]
struct RunListPageOptions {
    config: Option<String>,
    page_size: Option<u32>,
    cursor: Option<String>,
}

fn parse_run_list_page_options(args: Vec<String>) -> Result<RunListPageOptions, String> {
    let mut values = option_values(args, &["--config", "--page-size", "--cursor"])?;
    let config = optional_once(&mut values, "--config")?;
    let page_size = optional_once(&mut values, "--page-size")?
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| "Run list page size must be 1..32".to_owned())
        })
        .transpose()?;
    if page_size
        .is_some_and(|size| size == 0 || size > tw_hub::enrollment_control::MAX_RUN_LIST_PAGE_SIZE)
    {
        return Err("Run list page size must be 1..32".into());
    }
    let cursor = optional_once(&mut values, "--cursor")?;
    if cursor
        .as_ref()
        .is_some_and(|value| value.len() > tw_hub::enrollment_control::MAX_RUN_LIST_CURSOR_BYTES)
    {
        return Err("Run list cursor exceeds its bound".into());
    }
    no_remaining_options(values)?;
    Ok(RunListPageOptions {
        config,
        page_size,
        cursor,
    })
}

fn run_list_page_json(page: &tw_hub::enrollment_control::HubRunListPage) -> Result<String, String> {
    serde_json::to_string(page).map_err(|_| "cannot encode Run list page".into())
}

async fn hub_run_list_page(args: Vec<String>) -> Result<(), String> {
    let options = parse_run_list_page_options(args)?;
    let config_path = select_config_path(options.config, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    let page = match tw_hub::enrollment_control::call_operator(
        &config_path,
        tw_hub::enrollment_control::OperatorRequest::RunListPage {
            page_size: options.page_size,
            cursor: options.cursor,
        },
    )
    .await?
    {
        tw_hub::enrollment_control::OperatorResponse::RunListPage(page) => page,
        _ => return Err("unexpected Hub Run list-page response".into()),
    };
    println!("{}", run_list_page_json(&page)?);
    Ok(())
}

async fn hub_run_capacity(args: Vec<String>) -> Result<(), String> {
    let options = parse_run_capacity_options(args)?;
    let config_path = select_config_path(options.config, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    let report = match tw_hub::enrollment_control::call_operator(
        &config_path,
        tw_hub::enrollment_control::OperatorRequest::RunCapacity,
    )
    .await?
    {
        tw_hub::enrollment_control::OperatorResponse::RunCapacity(report) => report,
        _ => return Err("unexpected Hub Run capacity response".into()),
    };
    println!(
        "{}",
        serde_json::to_string(&report).map_err(|_| "cannot encode Hub Run capacity report")?
    );
    Ok(())
}

fn parse_run_show_options(args: Vec<String>) -> Result<RunShowOptions, String> {
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if !matches!(flag.as_str(), "--config" | "--id" | "--format") {
            return Err("unsupported option in hub-run show".into());
        }
        let value = iter
            .next()
            .ok_or("hub-run show option is missing its value")?;
        let maximum = match flag.as_str() {
            "--config" => MAX_ARGUMENT_BYTES,
            "--id" => tw_hub::MAX_RUN_ID_BYTES,
            "--format" => 8,
            _ => unreachable!("show option checked above"),
        };
        if value.is_empty()
            || (value.len() > maximum && !(flag == "--format" && value == "json-compact"))
        {
            return Err("hub-run show option is empty or exceeds its bound".into());
        }
        values.entry(flag).or_default().push(value);
    }
    let config = optional_once(&mut values, "--config")?;
    let run_id = required_once(&mut values, "--id")?;
    let format = optional_once(&mut values, "--format")?.unwrap_or_else(|| "text".into());
    no_remaining_options(values)?;
    if !matches!(format.as_str(), "text" | "json" | "json-compact") {
        return Err("hub-run show format must be text or json".into());
    }
    Ok(RunShowOptions {
        config,
        run_id,
        format,
    })
}

fn parse_product_run_create_options(args: Vec<String>) -> Result<ProductRunCreateOptions, String> {
    const ALLOWED: &[&str] = &[
        "--config",
        "--node-id",
        "--profile",
        "--target-path",
        "--export",
        "--arg",
        "--duration-seconds",
        "--target-sha256",
    ];
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut arguments = Vec::new();
    let mut framed_argument_bytes = 0usize;
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if !ALLOWED.contains(&flag.as_str()) {
            return Err("unsupported option in product hub-run create".into());
        }
        let value = iter
            .next()
            .ok_or("product hub-run create option is missing its value")?;
        if flag == "--arg" {
            if value.len() > tw_core::capture_profile::MAX_PRODUCT_ARGUMENT_BYTES {
                return Err("literal argument exceeds the selected-calls profile bound".into());
            }
            if arguments.len() >= tw_core::capture_profile::MAX_PRODUCT_ARGUMENTS {
                return Err(
                    "literal argument count exceeds the selected-calls profile bound".into(),
                );
            }
            framed_argument_bytes = framed_argument_bytes
                .checked_add(value.len() + 1)
                .filter(|bytes| {
                    *bytes <= tw_core::capture_profile::MAX_PRODUCT_ARGUMENTS_TOTAL_BYTES
                })
                .ok_or("literal argument bytes exceed the selected-calls profile bound")?;
            arguments.push(value);
        } else {
            let maximum = match flag.as_str() {
                "--config" | "--target-path" => {
                    tw_core::capture_profile::MAX_PRODUCT_TARGET_PATH_BYTES
                }
                "--node-id" => tw_hub::MAX_NODE_ID_BYTES,
                "--profile" => 32,
                "--export" => tw_core::capture_profile::MAX_PRODUCT_EXPORT_NAME_BYTES,
                "--duration-seconds" => 3,
                "--target-sha256" => 64,
                _ => unreachable!("allowed product option has a value bound"),
            };
            if value.is_empty() || value.len() > maximum {
                return Err("product hub-run option is empty or exceeds its bound".into());
            }
            values.entry(flag).or_default().push(value);
        }
    }
    let config = optional_once(&mut values, "--config")?;
    let node_id = required_once(&mut values, "--node-id")?;
    let profile = required_once(&mut values, "--profile")?;
    if profile != tw_core::capture_profile::SELECTED_CALLS_PROFILE_NAME {
        return Err("unsupported selected-calls profile identity".into());
    }
    let path = required_once(&mut values, "--target-path")?;
    let export = required_once(&mut values, "--export")?;
    let timeout_seconds = optional_once(&mut values, "--duration-seconds")?
        .map(|value| value.parse::<u32>().map_err(|_| "invalid bounded duration"))
        .transpose()?;
    let expected_target_sha256 = optional_once(&mut values, "--target-sha256")?;
    if expected_target_sha256
        .as_deref()
        .is_some_and(|digest| !tw_hub::hub_run_control::is_valid_expected_target_sha256(digest))
    {
        return Err("target SHA-256 must be 64 lowercase hexadecimal characters".into());
    }
    no_remaining_options(values)?;
    Ok(ProductRunCreateOptions {
        config,
        node_id,
        path,
        export,
        arguments,
        timeout_seconds,
        expected_target_sha256,
    })
}

fn is_product_run_create(args: &[String]) -> bool {
    let is_product_option = |arg: &str| {
        matches!(
            arg,
            "--profile"
                | "--target-path"
                | "--export"
                | "--arg"
                | "--duration-seconds"
                | "--abi"
                | "--target-sha256"
                | "--target-descriptor"
        )
    };
    let mut options = args.iter();
    while let Some(option) = options.next() {
        if is_product_option(option) {
            return true;
        }
        let _value = options.next();
    }
    false
}

fn safe_run_review_json(review: &tw_hub::hub_run_control::HubRunReview) -> Result<String, String> {
    let encoded =
        serde_json::to_string_pretty(review).map_err(|_| "cannot encode bounded Run review")?;
    if encoded.len() > 64 * 1024 {
        return Err("Run review exceeds its bounded output limit".into());
    }
    Ok(encoded)
}

fn safe_compact_run_review_json(
    review: &tw_hub::hub_run_control::HubRunReview,
) -> Result<String, String> {
    let encoded = serde_json::to_string(review).map_err(|_| "cannot encode bounded Run review")?;
    if encoded.len() >= MAX_COMPACT_RUN_REVIEW_OUTPUT_BYTES {
        return Err("Run review exceeds its bounded output limit".into());
    }
    Ok(encoded)
}

fn terminal_safe_json_text(json: &str) -> String {
    escape_terminal_text(json)
}

fn planning_rejection_diagnostic(reason: tw_hub::hub_run_control::RejectionReason) -> String {
    match reason {
        tw_hub::hub_run_control::RejectionReason::TargetSha256Mismatch => {
            "target SHA-256 mismatch".into()
        }
        other => format!("{other:?}"),
    }
}

fn product_run_next_step_guidance(review: &tw_hub::hub_run_control::HubRunReview) -> &'static str {
    use tw_hub::hub_run_control::{PublicationReviewState, RunPlanningReview};
    use tw_hub::HubRunState;

    const REJECTION_GUIDANCE: &str =
        "Owner: review the rejection and resolve its reported cause (request or Node prerequisite) before creating a new Run.";

    if review.capture_request.is_none() {
        return "Legacy Run: inspect its history and use the matching legacy workflow.";
    }

    match review.publication.state {
        PublicationReviewState::Published => {
            return if matches!(
                review.control_state,
                HubRunState::CaptureEnded
                    | HubRunState::CaptureFailed
                    | HubRunState::CaptureInterrupted
                    | HubRunState::Cancelled
            ) {
                "Publication is recorded; review the outcome and completeness."
            } else {
                "Publication is recorded; review the Run state before taking another step."
            };
        }
        PublicationReviewState::Prepared => {
            return "Owner: review the prepared publication and finalize only if canonical evidence is eligible.";
        }
        PublicationReviewState::ServiceUnavailable | PublicationReviewState::NotInspected => {
            return "Publication status is unavailable; restore owner review availability and inspect again before deciding whether to finalize.";
        }
        PublicationReviewState::NoReceipt => {}
    }

    match review.control_state {
        HubRunState::Created => "Owner: assign this Run to its selected Node.",
        HubRunState::Assigned => "Node: review and submit the Run plan with node-run-control.",
        HubRunState::Accepted => match &review.planning {
            RunPlanningReview::Rejected { .. } => REJECTION_GUIDANCE,
            RunPlanningReview::Unavailable => {
                "Node: submit the Run plan with node-run-control, then review the result."
            }
            RunPlanningReview::Accepted { .. } if !review.execution_authorized => {
                "Owner: review the accepted plan and explicitly authorize execution if appropriate."
            }
            RunPlanningReview::Accepted { .. } => {
                "Node: execute the explicitly authorized Run, then review its progress."
            }
        },
        HubRunState::CaptureStarting | HubRunState::Capturing => {
            "Wait for Node progress, then review the Run again; cancel explicitly if needed."
        }
        HubRunState::DeliveryPending => {
            "Node: verify current Run ownership before resuming retained delivery; then review again."
        }
        HubRunState::CancelRequested => {
            "Wait for Node cancellation and owned cleanup confirmation, then review again."
        }
        HubRunState::CaptureEnded
        | HubRunState::CaptureFailed
        | HubRunState::CaptureInterrupted
        | HubRunState::Cancelled => {
            if review.outcome.is_some() {
                "Owner: review terminal outcome and delivery, then finalize if eligible."
            } else {
                "Terminal outcome is unavailable; inspect retained Run history before taking action."
            }
        }
        HubRunState::Rejected => REJECTION_GUIDANCE,
        HubRunState::Active | HubRunState::Completed | HubRunState::Aborted => {
            "Legacy or unexpected Run state: inspect retained history and choose the matching workflow."
        }
    }
}

fn print_run_review(review: &tw_hub::hub_run_control::HubRunReview) -> Result<(), String> {
    let request = match &review.capture_request {
        Some(request) => request,
        None => {
            println!("Run: {}", escape_terminal_text(&review.run_id));
            println!("Node: {}", escape_terminal_text(&review.node_id));
            println!("Target: {}", escape_terminal_text(&review.target_id));
            println!("Control state: {:?}", review.control_state);
            println!(
                "Review facts: {}",
                terminal_safe_json_text(&safe_run_review_json(review)?)
            );
            println!(
                "Outcome: {:?}",
                review.outcome.as_ref().map(|value| value.outcome)
            );
            println!("Completeness: {:?}", review.completeness);
            println!("Publication: {:?}", review.publication.state);
            if let Some(identity) = &review.publication.content_identity {
                println!("Content identity: {}", identity.display());
            }
            println!("Next step: {}", product_run_next_step_guidance(review));
            return Ok(());
        }
    };
    let escaped_path = escape_terminal_text(&request.node_local_path);
    println!("Run: {}", escape_terminal_text(&review.run_id));
    println!("Node: {}", escape_terminal_text(&review.node_id));
    println!(
        "Profile: {} v{} ({})",
        request.profile_name, request.profile_version, request.profile_definition_sha256
    );
    println!("ABI: {} (uint32_t f(uint64_t))", request.abi);
    println!("Node-local path: {escaped_path}");
    if let Some(expected_sha256) = &request.expected_target_sha256 {
        println!("Expected target SHA-256: {expected_sha256}");
    }
    println!("Export: {}", escape_terminal_text(&request.export_name));
    println!(
        "Literal argv: {} values (sha256 {})",
        request.argv_count, request.argv_sha256
    );
    println!(
        "Requested capabilities: {}",
        request.requested_capabilities.join(", ")
    );
    println!(
        "Requested limits: strings={} bytes, memory={} bytes, stack={} frames, duration={} seconds",
        request.requested_limits.string_bytes,
        request.requested_limits.memory_bytes,
        request.requested_limits.stack_frames,
        request.requested_limits.timeout_seconds
    );
    println!("Control state: {:?}", review.control_state);
    match &review.planning {
        tw_hub::hub_run_control::RunPlanningReview::Unavailable => {
            println!("Planning: unavailable")
        }
        tw_hub::hub_run_control::RunPlanningReview::Rejected { reason } => {
            println!(
                "Planning: rejected ({})",
                planning_rejection_diagnostic(*reason)
            )
        }
        tw_hub::hub_run_control::RunPlanningReview::Accepted { .. } => {
            println!("Planning: accepted; stored M8 truth follows");
            println!(
                "M8 plan facts: {}",
                terminal_safe_json_text(&safe_run_review_json(review)?)
            );
        }
    }
    if let Some(outcome) = &review.outcome {
        println!(
            "Outcome: {:?} (classification={:?}, source={:?})",
            outcome.outcome, outcome.classification, outcome.source
        );
    } else {
        println!("Outcome: unavailable");
    }
    println!("Completeness: {:?}", review.completeness);
    println!("Publication: {:?}", review.publication.state);
    if let Some(identity) = &review.publication.content_identity {
        println!("Content identity: {}", identity.display());
    }
    println!("Next step: {}", product_run_next_step_guidance(review));
    Ok(())
}
fn optional_once(
    values: &mut BTreeMap<String, Vec<String>>,
    name: &str,
) -> Result<Option<String>, String> {
    match values.remove(name) {
        None => Ok(None),
        Some(mut entries) if entries.len() == 1 => Ok(entries.pop()),
        _ => Err(format!("{name} may be supplied at most once")),
    }
}

fn resolve_value<T>(command_line: Option<T>, persisted: Option<T>) -> Option<T> {
    command_line.or(persisted)
}

fn resolve_node_identity(
    command_line: Option<String>,
    persisted: Option<&tw_hub::identity_config::NodeConfig>,
) -> Result<String, String> {
    if let (Some(config), Some(command_line)) = (persisted, command_line.as_ref()) {
        if command_line != &config.node_id {
            return Err("CLI --node-id cannot replace the persisted Node identity".into());
        }
    }
    resolve_value(command_line, persisted.map(|config| config.node_id.clone()))
        .ok_or("--node-id is required by CLI or persisted configuration".into())
}

fn select_config_path(
    explicit: Option<String>,
    file_name: &str,
) -> Result<Option<PathBuf>, String> {
    let was_explicit = explicit.is_some();
    let explicit = explicit.map(PathBuf::from);
    let Some(path) = tw_hub::identity_config::config_path(explicit.as_deref(), file_name)? else {
        return Ok(None);
    };
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(Some(path)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !was_explicit => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err("explicit configuration file does not exist".into())
        }
        Err(_) => Err("cannot inspect configuration file".into()),
    }
}

fn has_managed_pki_state(config: &tw_hub::identity_config::HubConfig) -> bool {
    config.managed_ca_private_key.is_some()
        || config.managed_ca_private_key_sha256.is_some()
        || config.managed_server_spki_sha256.is_some()
}

fn load_hub_configuration(
    values: &mut BTreeMap<String, Vec<String>>,
) -> Result<Option<tw_hub::identity_config::HubConfig>, String> {
    let explicit = optional_once(values, "--config")?;
    let Some(path) = select_config_path(explicit, "hub.json")? else {
        return Ok(None);
    };
    let config = tw_hub::identity_config::load_hub_config(&path)?;
    if has_managed_pki_state(&config) {
        let inspected = tw_hub::managed_pki::inspect_hub_init(&path)?
            .ok_or("managed Hub PKI state is missing")?;
        if inspected != config {
            return Err("managed Hub configuration changed during validation".into());
        }
    }
    Ok(Some(config))
}

fn load_node_configuration(
    values: &mut BTreeMap<String, Vec<String>>,
) -> Result<Option<tw_hub::identity_config::NodeConfig>, String> {
    let explicit = optional_once(values, "--config")?;
    select_config_path(explicit, "node.json")?
        .as_deref()
        .map(tw_hub::identity_config::load_node_config)
        .transpose()
}

fn resolved_credential_path(
    command_line: Option<String>,
    persisted: Option<tw_hub::identity_config::CredentialFileRef>,
    name: &str,
) -> Result<PathBuf, String> {
    resolve_value(
        command_line.map(PathBuf::from),
        persisted.map(|reference| reference.as_path().to_path_buf()),
    )
    .ok_or_else(|| format!("{name} is required by CLI or persisted configuration"))
}
struct HubInitCliOptions {
    init: tw_hub::managed_pki::HubInitOptions,
    ca_passphrase_file: Option<PathBuf>,
}

fn parse_hub_init_options(args: Vec<String>) -> Result<HubInitCliOptions, String> {
    let mut values = option_values(
        args,
        &[
            "--config",
            "--listen",
            "--enrollment-listen",
            "--dns-san",
            "--ip-san",
            "--ca-passphrase-file",
        ],
    )?;
    let ca_passphrase_file = optional_once(&mut values, "--ca-passphrase-file")?.map(PathBuf::from);
    let explicit = optional_once(&mut values, "--config")?.map(PathBuf::from);
    let config_path = tw_hub::identity_config::config_path(explicit.as_deref(), "hub.json")?
        .ok_or("cannot discover a Hub configuration path; supply --config")?;
    let mut options = tw_hub::managed_pki::HubInitOptions::loopback(config_path);
    if let Some(address) = optional_once(&mut values, "--listen")? {
        options.listen_address = address.parse().map_err(|_| "invalid Hub listen address")?;
    }
    if let Some(address) = optional_once(&mut values, "--enrollment-listen")? {
        options.enrollment_listen_address = Some(
            address
                .parse()
                .map_err(|_| "invalid Hub enrollment listen address")?,
        );
    }
    options.dns_sans = values.remove("--dns-san").unwrap_or_default();
    options.ip_sans = values
        .remove("--ip-san")
        .unwrap_or_default()
        .into_iter()
        .map(|value| value.parse().map_err(|_| "invalid Hub IP SAN"))
        .collect::<Result<Vec<_>, _>>()?;
    no_remaining_options(values)?;
    tw_hub::managed_pki::validate_options(&options)?;
    Ok(HubInitCliOptions {
        init: options,
        ca_passphrase_file,
    })
}

fn read_ca_passphrase_file(path: &Path) -> Result<zeroize::Zeroizing<String>, String> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_ARGUMENT_BYTES {
        return Err("invalid Hub CA passphrase file path".into());
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "cannot inspect Hub CA passphrase file")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("Hub CA passphrase file must be a regular file, not a symlink".into());
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("Hub CA passphrase file permissions are too broad".into());
        }
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| "cannot open Hub CA passphrase file")?
    };
    #[cfg(not(unix))]
    let mut file = fs::File::open(path).map_err(|_| "cannot open Hub CA passphrase file")?;
    let opened = file
        .metadata()
        .map_err(|_| "cannot inspect Hub CA passphrase file")?;
    if !opened.is_file() {
        return Err("Hub CA passphrase file must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if opened.permissions().mode() & 0o077 != 0 {
            return Err("Hub CA passphrase file permissions are too broad".into());
        }
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.by_ref()
        .take(1027)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read Hub CA passphrase file")?;
    if bytes.len() > 1026 {
        return Err("Hub CA passphrase exceeds 1024 bytes".into());
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.len() > 1024 || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err("Hub CA passphrase exceeds 1024 bytes or has multiple lines".into());
    }
    let value = std::str::from_utf8(&bytes).map_err(|_| "Hub CA passphrase file is not UTF-8")?;
    Ok(zeroize::Zeroizing::new(value.to_owned()))
}

fn hub_init(args: Vec<String>) -> Result<(), String> {
    let options = parse_hub_init_options(args)?;
    if let Some(config) = tw_hub::managed_pki::inspect_hub_init(&options.init.config_path)? {
        println!("Hub already initialized: {}", config.hub_id);
        return Ok(());
    }
    #[cfg(unix)]
    tw_hub::managed_pki::validate_new_hub_socket_path(&options.init.config_path)?;
    let passphrase_path = options
        .ca_passphrase_file
        .as_deref()
        .ok_or("--ca-passphrase-file is required for new Hub initialization")?;
    let passphrase = read_ca_passphrase_file(passphrase_path)?;
    match tw_hub::managed_pki::initialize_hub(&options.init, &passphrase)? {
        tw_hub::managed_pki::HubInitOutcome::Created {
            hub_id,
            config_path,
        } => println!(
            "Initialized Hub {hub_id}; configuration: {}",
            config_path.display()
        ),
        tw_hub::managed_pki::HubInitOutcome::AlreadyInitialized { hub_id, .. } => {
            println!("Hub already initialized: {hub_id}");
        }
    }
    Ok(())
}

fn display_unix_time(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| format!("unix:{seconds}"))
}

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
        } else if character == '\\' {
            output.push_str("\\\\");
        } else {
            output.push(character);
        }
    }
    output
}

fn render_invitation_bundle_saved(path: &Path) -> String {
    format!(
        "Invitation bundle saved at {}",
        escape_terminal_text(&path.to_string_lossy())
    )
}

fn print_invitation_view(view: &tw_hub::enrollment_invitation::InvitationView) {
    println!("{}", render_invitation_view(view));
}

fn render_invitation_view(view: &tw_hub::enrollment_invitation::InvitationView) -> String {
    let mut output = format!(
        "Invitation ID: {}\nState: {:?}\nCreated: {}\nExpires: {}",
        view.invitation_id,
        view.state,
        display_unix_time(view.created_at_unix),
        display_unix_time(view.expires_at_unix),
    );
    if let Some(name) = &view.display_name {
        output.push_str(&format!("\nDisplay name: {}", escape_terminal_text(name)));
    }
    if let Some(pending) = &view.pending {
        output.push_str(&format!(
            "\nRequest ID: {}\nProtocol version: {}\nRequested alias: {}\nCSR SHA-256: {}\nPublic-key SHA-256: {}\nFirst presented: {}\nApproval deadline: {}",
            pending.request_id,
            pending.protocol_version,
            escape_terminal_text(&pending.requested_alias),
            pending.csr_sha256,
            pending.public_key_sha256,
            display_unix_time(pending.first_presented_at_unix),
            display_unix_time(pending.approval_deadline_unix),
        ));
    }
    if let Some(approval) = &view.approval {
        output.push_str(&format!(
            "\nAssigned Node ID: {}\nApproved request ID: {}\nApproved public-key SHA-256: {}\nApproved at: {}\nApproval deadline: {}",
            approval.node_id,
            approval.request_id,
            approval.public_key_sha256,
            display_unix_time(approval.approved_at_unix),
            display_unix_time(approval.approval_deadline_unix),
        ));
    }
    if let Some(rejected_at) = view.rejected_at_unix {
        output.push_str(&format!(
            "\nRejected at: {}",
            display_unix_time(rejected_at)
        ));
    }
    output
}

fn render_created_invitation(
    invitation: &tw_hub::enrollment_invitation::CreatedInvitation,
    display_name: Option<&str>,
) -> zeroize::Zeroizing<String> {
    use std::fmt::Write as _;
    let mut output = zeroize::Zeroizing::new(String::new());
    let _ = writeln!(&mut *output, "Enrollment invitation created");
    let _ = writeln!(&mut *output, "Invitation ID: {}", invitation.invitation_id);
    let _ = writeln!(
        &mut *output,
        "Expires: {}",
        display_unix_time(invitation.expires_at_unix)
    );
    if let Some(name) = display_name {
        let _ = writeln!(&mut *output, "Display name: {}", escape_terminal_text(name));
    }
    let _ = writeln!(&mut *output, "Code: {}", invitation.code.as_str());
    let _ = writeln!(&mut *output, "Hub ID: {}", invitation.bootstrap.hub_id);
    let _ = writeln!(
        &mut *output,
        "Hub endpoint: {}",
        invitation.bootstrap.endpoint
    );
    let _ = writeln!(
        &mut *output,
        "Expected TLS server name: {}",
        invitation.bootstrap.expected_tls_server_name
    );
    let _ = writeln!(
        &mut *output,
        "Hub CA certificate SHA-256: {}",
        invitation.bootstrap.ca_certificate_sha256
    );
    let _ = writeln!(
        &mut *output,
        "Hub server SPKI SHA-256: {}",
        invitation.bootstrap.server_spki_sha256
    );
    let _ = writeln!(
        &mut *output,
        "Deliver the code and Hub identity pins through an operator-authenticated channel."
    );
    let _ = writeln!(
        &mut *output,
        "The invitation code alone does not authenticate the Hub."
    );
    output
}

fn parse_hub_enroll_arguments(
    args: Vec<String>,
) -> Result<(String, BTreeMap<String, Vec<String>>), String> {
    let mut args = args.into_iter();
    let operation = args
        .next()
        .ok_or("hub-enroll requires create, list, show, cancel, approve, reject, or issue")?;
    let rest = args.collect::<Vec<_>>();
    let allowed = match operation.as_str() {
        "create" => &["--config", "--name", "--output", "--endpoint"][..],
        "list" => &["--config"][..],
        "show" | "cancel" => &["--config", "--id"][..],
        "approve" | "reject" => &["--config", "--id", "--request-id", "--public-key-sha256"][..],
        "issue" => &[
            "--config",
            "--id",
            "--request-id",
            "--public-key-sha256",
            "--ca-passphrase-file",
        ][..],
        _ => {
            return Err(
                "hub-enroll requires create, list, show, cancel, approve, reject, or issue".into(),
            )
        }
    };
    let values = option_values(rest, allowed).map_err(|error| {
        if error.starts_with("unknown option ") {
            "unsupported hub-enroll argument".to_owned()
        } else {
            error
        }
    })?;
    Ok((operation, values))
}

fn parse_hub_node_arguments(
    args: Vec<String>,
) -> Result<
    (
        &'static str,
        std::collections::BTreeMap<String, Vec<String>>,
    ),
    String,
> {
    let mut args = args.into_iter();
    let operation = args
        .next()
        .ok_or("hub-node requires preview-disable or disable")?;
    let operation = match operation.as_str() {
        "preview-disable" => "preview-disable",
        "disable" => "disable",
        _ => return Err("hub-node requires preview-disable or disable".into()),
    };
    let allowed: &[&str] = if operation == "preview-disable" {
        &["--config", "--node-id", "--bundle-root"]
    } else {
        &["--config", "--node-id", "--bundle-root", "--confirm"]
    };
    let values = option_values(args.collect(), allowed).map_err(|error| {
        if error.starts_with("unknown option ") {
            "unsupported hub-node argument".to_owned()
        } else {
            error
        }
    })?;
    Ok((operation, values))
}

fn hub_node(args: Vec<String>) -> Result<(), String> {
    let (operation, mut values) = parse_hub_node_arguments(args)?;
    let config_path = optional_once(&mut values, "--config")?
        .ok_or("--config is required for hub-node operations")?;
    let node_id = required_once(&mut values, "--node-id")?;
    let bundle_root = optional_once(&mut values, "--bundle-root")?.map(PathBuf::from);
    if operation == "preview-disable" {
        no_remaining_options(values)?;
        let preview = tw_hub::enrollment_invitation::preview_node_disable(
            Path::new(&config_path),
            &node_id,
            bundle_root.as_deref(),
        )?;
        println!("Hub ID: {}", escape_terminal_text(&preview.hub_id));
        println!("Node ID: {}", escape_terminal_text(&preview.node_id));
        println!(
            "Certificate SHA-256: {}",
            escape_terminal_text(&preview.certificate_sha256)
        );
        println!(
            "Provisioning state SHA-256: {}",
            escape_terminal_text(&preview.store_sha256)
        );
        println!(
            "Bundle root: {}",
            escape_terminal_text(&preview.bundle_root)
        );
        println!(
            "Run history SHA-256: {}",
            escape_terminal_text(&preview.history_sha256)
        );
        println!(
            "Confirmation SHA-256: {}",
            escape_terminal_text(&preview.confirmation_sha256)
        );
        println!("Disabling preserves enrollment and certificate history and removes trust authorization.");
        println!("A replacement enrollment creates a new Node ID.");
    } else {
        let confirmation = required_once(&mut values, "--confirm")?;
        no_remaining_options(values)?;
        let disabled = tw_hub::enrollment_invitation::disable_node(
            Path::new(&config_path),
            &node_id,
            bundle_root.as_deref(),
            &confirmation,
        )?;
        println!(
            "Disabled guided Node {}",
            escape_terminal_text(&disabled.node_id)
        );
        println!("Hub ID: {}", escape_terminal_text(&disabled.hub_id));
        println!(
            "Certificate SHA-256: {}",
            escape_terminal_text(&disabled.certificate_sha256)
        );
        println!("Enrollment history and the issued certificate are retained.");
    }
    Ok(())
}

async fn hub_enroll(args: Vec<String>) -> Result<(), String> {
    let (operation, mut values) = parse_hub_enroll_arguments(args)?;
    let config_option = optional_once(&mut values, "--config")?;
    let explicit_config = config_option.is_some();
    let config_path = select_config_path(config_option, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    match operation.as_str() {
        "create" => {
            let name = optional_once(&mut values, "--name")?;
            let output_path = optional_once(&mut values, "--output")?;
            let endpoint = optional_once(&mut values, "--endpoint")?;
            no_remaining_options(values)?;
            if endpoint.is_some() && output_path.is_none() {
                return Err("--endpoint requires --output".into());
            }
            if let Some(output_path) = output_path {
                if !explicit_config {
                    return Err("--config is required with --output".into());
                }
                let output_path = PathBuf::from(output_path);
                enrollment_cli::validate_invitation_output_path(&output_path)?;
                if let Some(endpoint) = endpoint.as_deref() {
                    enrollment_cli::validate_enrollment_endpoint(endpoint)?;
                }
                let hub_ca_pem = enrollment_cli::hub_ca_pem_from_config(&config_path)?;
                let invitation = owner_create(&config_path, name.clone()).await?;
                enrollment_cli::write_invitation_file(
                    &output_path,
                    &invitation,
                    &hub_ca_pem,
                    endpoint.as_deref(),
                )?;
                println!(
                    "Created enrollment invitation {}",
                    escape_terminal_text(&invitation.invitation_id)
                );
                println!("{}", render_invitation_bundle_saved(&output_path));
                println!(
                    "Hub ID: {}",
                    escape_terminal_text(&invitation.bootstrap.hub_id)
                );
                println!(
                    "Node enrollment endpoint: {}",
                    escape_terminal_text(
                        endpoint
                            .as_deref()
                            .unwrap_or(&invitation.bootstrap.endpoint)
                    )
                );
                println!(
                    "Expected TLS server name: {}",
                    escape_terminal_text(&invitation.bootstrap.expected_tls_server_name)
                );
                println!(
                    "Hub CA certificate SHA-256: {}",
                    escape_terminal_text(&invitation.bootstrap.ca_certificate_sha256)
                );
                println!(
                    "Hub server SPKI SHA-256: {}",
                    escape_terminal_text(&invitation.bootstrap.server_spki_sha256)
                );
                println!("The private invitation code is stored only in the owner-private bundle.");
                return Ok(());
            }
            let invitation = owner_create(&config_path, name.clone()).await?;
            let output = render_created_invitation(&invitation, name.as_deref());
            print!("{}", output.as_str());
        }
        "list" => {
            no_remaining_options(values)?;
            let invitations = owner_list(&config_path).await?;
            if invitations.is_empty() {
                println!("No enrollment invitations");
            }
            for invitation in invitations {
                print_invitation_view(&invitation);
                println!();
            }
        }
        "show" => {
            let id = required_once(&mut values, "--id")?;
            no_remaining_options(values)?;
            let invitation = owner_invitation(
                &config_path,
                tw_hub::enrollment_control::OperatorRequest::Show { invitation_id: id },
            )
            .await?;
            print_invitation_view(&invitation);
        }
        "cancel" => {
            let id = required_once(&mut values, "--id")?;
            no_remaining_options(values)?;
            let invitation = owner_invitation(
                &config_path,
                tw_hub::enrollment_control::OperatorRequest::Cancel { invitation_id: id },
            )
            .await?;
            println!("Enrollment invitation cancelled");
            print_invitation_view(&invitation);
        }
        "approve" | "reject" => {
            let id = required_once(&mut values, "--id")?;
            let request_id = required_once(&mut values, "--request-id")?;
            let public_key_sha256 = required_once(&mut values, "--public-key-sha256")?;
            no_remaining_options(values)?;
            let request = if operation == "approve" {
                tw_hub::enrollment_control::OperatorRequest::Approve {
                    invitation_id: id,
                    request_id,
                    public_key_sha256,
                }
            } else {
                tw_hub::enrollment_control::OperatorRequest::Reject {
                    invitation_id: id,
                    request_id,
                    public_key_sha256,
                }
            };
            let invitation = owner_invitation(&config_path, request).await?;
            println!(
                "Enrollment request {}",
                if operation == "approve" {
                    "approved"
                } else {
                    "rejected"
                }
            );
            print_invitation_view(&invitation);
        }
        "issue" => {
            let id = required_once(&mut values, "--id")?;
            let request_id = required_once(&mut values, "--request-id")?;
            let public_key_sha256 = required_once(&mut values, "--public-key-sha256")?;
            let ca_passphrase_file =
                PathBuf::from(required_once(&mut values, "--ca-passphrase-file")?);
            no_remaining_options(values)?;
            let issued = match tw_hub::enrollment_control::call_operator(
                &config_path,
                tw_hub::enrollment_control::OperatorRequest::Issue {
                    invitation_id: id,
                    request_id,
                    public_key_sha256,
                    ca_passphrase_file,
                },
            )
            .await?
            {
                tw_hub::enrollment_control::OperatorResponse::Issued(issued) => issued,
                _ => return Err("unexpected response from Hub owner".into()),
            };
            println!("Enrollment certificate issued");
            println!("Invitation ID: {}", issued.invitation_id);
            println!("Node ID: {}", issued.node_id);
            println!("Request ID: {}", issued.request_id);
            println!("Public-key SHA-256: {}", issued.public_key_sha256);
            println!("Certificate SHA-256: {}", issued.certificate_sha256);
            println!("Serial: {}", issued.serial_hex);
            println!(
                "Validity: {} through {}",
                issued.not_before_unix, issued.not_after_unix
            );
        }
        _ => unreachable!("operation validated above"),
    }
    Ok(())
}

async fn hub_run_product_create(args: Vec<String>) -> Result<(), String> {
    let options = parse_product_run_create_options(args)?;
    let config_path = select_config_path(options.config, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    let target = tw_core::capture_profile::ProductTargetSpec::new(
        options.path,
        options.export,
        options.arguments,
        options.timeout_seconds,
    )
    .map_err(|_| "invalid bounded selected-calls request")?;
    let request = tw_hub::hub_run_control::CaptureRequest::builtin(options.node_id, target)?
        .with_expected_target_sha256(options.expected_target_sha256)?;
    let review = match tw_hub::enrollment_control::call_operator(
        &config_path,
        tw_hub::enrollment_control::OperatorRequest::RunCreateProduct { request },
    )
    .await?
    {
        tw_hub::enrollment_control::OperatorResponse::RunReview(review) => *review,
        _ => return Err("unexpected Hub Run review response".into()),
    };
    print_run_review(&review)
}

async fn hub_run_show(args: Vec<String>) -> Result<(), String> {
    let options = parse_run_show_options(args)?;
    let config_path = select_config_path(options.config, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    let review = match tw_hub::enrollment_control::call_operator(
        &config_path,
        tw_hub::enrollment_control::OperatorRequest::RunShow {
            run_id: options.run_id,
        },
    )
    .await?
    {
        tw_hub::enrollment_control::OperatorResponse::RunReview(review) => *review,
        _ => return Err("unexpected Hub Run review response".into()),
    };
    if options.format == "json" {
        println!("{}", safe_run_review_json(&review)?);
    } else if options.format == "json-compact" {
        println!("{}", safe_compact_run_review_json(&review)?);
    } else {
        print_run_review(&review)?;
    }
    Ok(())
}

async fn hub_run_execute(args: Vec<String>) -> Result<(), String> {
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if !matches!(flag.as_str(), "--config" | "--id") {
            return Err("unsupported option in hub-run execute".into());
        }
        let value = iter
            .next()
            .ok_or("hub-run execute option is missing its value")?;
        let maximum = if flag == "--id" {
            tw_hub::MAX_RUN_ID_BYTES
        } else {
            MAX_ARGUMENT_BYTES
        };
        if value.is_empty() || value.len() > maximum {
            return Err("hub-run execute option is empty or exceeds its bound".into());
        }
        values.entry(flag).or_default().push(value);
    }
    let config = match values.remove("--config") {
        None => None,
        Some(mut entries) if entries.len() == 1 => Some(entries.remove(0)),
        _ => return Err("hub-run execute --config may be supplied once".into()),
    };
    let run_id = match values.remove("--id") {
        Some(mut entries) if entries.len() == 1 => entries.remove(0),
        _ => return Err("hub-run execute requires exactly one --id".into()),
    };
    if !values.is_empty() {
        return Err("duplicate or unsupported hub-run execute option".into());
    }
    let config_path = select_config_path(config, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    let review = match tw_hub::enrollment_control::call_operator(
        &config_path,
        tw_hub::enrollment_control::OperatorRequest::RunExecute { run_id },
    )
    .await?
    {
        tw_hub::enrollment_control::OperatorResponse::RunReview(review) => *review,
        _ => return Err("unexpected Hub Run review response".into()),
    };
    print_run_review(&review)
}

async fn hub_run_finish(args: Vec<String>) -> Result<(), String> {
    #[cfg(unix)]
    install_hub_run_finish_interrupt_handler()?;
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if !matches!(flag.as_str(), "--config" | "--id" | "--wait-seconds") {
            return Err("unsupported option in hub-run finish".into());
        }
        let value = iter
            .next()
            .ok_or("hub-run finish option is missing its value")?;
        let maximum = if flag == "--id" {
            tw_hub::MAX_RUN_ID_BYTES
        } else if flag == "--wait-seconds" {
            3
        } else {
            MAX_ARGUMENT_BYTES
        };
        if value.is_empty() || value.len() > maximum {
            return Err("hub-run finish option is empty or exceeds its bound".into());
        }
        values.entry(flag).or_default().push(value);
    }
    let config = optional_once(&mut values, "--config")?;
    let run_id = required_once(&mut values, "--id")?;
    let wait_seconds = optional_once(&mut values, "--wait-seconds")?
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| "invalid bounded finish deadline")
        })
        .transpose()?
        .unwrap_or(900);
    no_remaining_options(values)?;
    if !(2..=900).contains(&wait_seconds) {
        return Err("hub-run finish deadline must be between 2 and 900 seconds".into());
    }
    let config_path = select_config_path(config, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(wait_seconds));
    loop {
        #[cfg(unix)]
        if HUB_RUN_FINISH_INTERRUPTED.swap(false, Ordering::Relaxed) {
            return Err("finish wait cancelled; Run and evidence were left unchanged".into());
        }
        let review = match tw_hub::enrollment_control::call_operator(
            &config_path,
            tw_hub::enrollment_control::OperatorRequest::RunShow {
                run_id: run_id.clone(),
            },
        )
        .await?
        {
            tw_hub::enrollment_control::OperatorResponse::RunReview(review) => *review,
            _ => return Err("unexpected Hub Run review response".into()),
        };
        // A Ctrl-C delivered while RunShow was in flight must still prevent
        // the follow-up publication mutation.
        #[cfg(unix)]
        if HUB_RUN_FINISH_INTERRUPTED.swap(false, Ordering::Relaxed) {
            return Err("finish wait cancelled; Run and evidence were left unchanged".into());
        }
        if review.outcome.is_some() {
            #[cfg(unix)]
            if HUB_RUN_FINISH_INTERRUPTED.swap(false, Ordering::Relaxed) {
                return Err("finish wait cancelled; Run and evidence were left unchanged".into());
            }
            let outcome = review
                .outcome
                .as_ref()
                .ok_or("terminal Run review is missing its outcome")?;
            let outcome_kind = outcome.outcome;
            let outcome_classification = outcome.classification;
            let outcome_source = outcome.source;
            let receipt = match tw_hub::enrollment_control::call_operator(
                &config_path,
                tw_hub::enrollment_control::OperatorRequest::RunFinalize {
                    run_id: run_id.clone(),
                },
            )
            .await?
            {
                tw_hub::enrollment_control::OperatorResponse::Finalized(receipt) => receipt,
                _ => return Err("unexpected Hub finalization response".into()),
            };
            println!(
                "finished Hub Run {} for Node {} (outcome={:?}, classification={:?}, source={:?}, completed={}, bundle={}, content={})",
                receipt.run_id,
                receipt.node_id,
                outcome_kind,
                outcome_classification,
                outcome_source,
                receipt.completed,
                escape_terminal_text(&receipt.bundle_directory),
                receipt.content_identity.display(),
            );
            return finish_outcome_exit(outcome_kind);
        }
        if matches!(
            review.control_state,
            tw_hub::HubRunState::Rejected | tw_hub::HubRunState::Cancelled
        ) {
            return Err("Run has no executed terminal outcome to finalize".into());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            println!("finish wait timed out with publication uncommitted; current status follows");
            print_run_review(&review)?;
            return Err("bounded finish wait expired; Run and evidence were left unchanged".into());
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(std::cmp::min(remaining, std::time::Duration::from_secs(2))).await;
        #[cfg(unix)]
        if HUB_RUN_FINISH_INTERRUPTED.swap(false, Ordering::Relaxed) {
            return Err("finish wait cancelled; Run and evidence were left unchanged".into());
        }
    }
}

fn finish_outcome_exit(outcome: tw_hub::hub_run_control::CaptureOutcome) -> Result<(), String> {
    if outcome == tw_hub::hub_run_control::CaptureOutcome::Succeeded {
        Ok(())
    } else {
        Err(format!(
            "Run was canonically published with {outcome:?} outcome; execution did not succeed"
        ))
    }
}

fn node_product_runtime_capability_declaration(
    config: &tw_hub::identity_config::NodeConfig,
    name: &str,
) -> &'static str {
    config
        .capability_model
        .as_ref()
        .and_then(|model| {
            model
                .capture_capabilities
                .iter()
                .find(|capability| capability.name == name)
        })
        .map(|capability| match capability.status {
            tw_core::CapabilityStatus::Available => "available",
            tw_core::CapabilityStatus::Unavailable => "unavailable",
            tw_core::CapabilityStatus::Unsupported => "unsupported",
        })
        .unwrap_or("not declared")
}

fn node_product_runtime_configure_input_error(error: String) -> String {
    const UNTRUSTED_PYTHON: &str = "local Python interpreter path is not a trusted executable";
    if error == UNTRUSTED_PYTHON {
        format!(
            "{UNTRUSTED_PYTHON}. Next step: select an already trusted absolute interpreter in a protected user/root-owned location outside a group/world-writable checkout, preserve its virtual-environment invocation path, and rerun configure with --python. Do not change permissions or symlinks to bypass this check."
        )
    } else {
        error
    }
}

fn node_product_runtime_show_report(config_path: &Path) -> Result<String, String> {
    let config = tw_hub::identity_config::load_node_config(config_path).map_err(|_| {
        "Node configuration is invalid or cannot be read; inspect its format, permissions, and supported schema"
            .to_owned()
    })?;
    if config.platform.as_deref() != Some("linux")
        || config.architecture.as_deref() != Some("x86_64")
    {
        return Err("selected-calls-v1 requires a configured Linux x86-64 Node".into());
    }
    let policy_path = tw_hub::hub_run_control::node_product_runtime_policy_path_read_only(&config)?;
    match fs::symlink_metadata(&policy_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(
                "Node product runtime policy is missing; run node-product-runtime configure first"
                    .into(),
            )
        }
        Err(_) => return Err("cannot inspect Node product runtime policy".into()),
    }
    let policy = tw_hub::hub_run_control::validate_node_product_runtime_policy_file(&policy_path)
        .map_err(|error| {
            let guidance = if error.contains("asset")
                || error.contains("pin")
                || error.contains("Python")
            {
                "inspect or restore trusted local interpreter/assets, then rerun node-product-runtime configure"
            } else {
                "restore the protected policy from a trusted backup before rerunning node-product-runtime configure; do not hand-edit protected state"
            };
            format!("Node product runtime inspection refused: {guidance}.")
        })?;

    Ok(format!(
        "Node product runtime: selected-calls-v1\n\
         Node configuration: valid (Linux x86_64)\n\
         Protected runtime policy: valid (schema {})\n\
         Local Python executable: trusted by local path rules; no content digest is stored\n\
         Bridge asset: current packaged pin {}\n\
         Sensor asset: current packaged pin {}\n\
         Persisted capability declarations (not runtime checks):\n\
         - calls.selected: {}\n\
         - modules.lifecycle: {}\n\
         - target.terminal_status.authoritative: {}\n\
         Planning availability: unknown; this command does not plan a Run\n\
         Execution availability: unknown; this command does not start capture",
        policy.schema_version,
        policy.bridge_sha256,
        policy.sensor_sha256,
        node_product_runtime_capability_declaration(&config, "calls.selected"),
        node_product_runtime_capability_declaration(&config, "modules.lifecycle"),
        node_product_runtime_capability_declaration(
            &config,
            tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS,
        ),
    ))
}

fn node_product_runtime_show(config_option: Option<String>) -> Result<(), String> {
    let config_path = select_config_path(config_option, "node.json")?
        .ok_or("--config is required when no default Node configuration exists")?;
    let report = node_product_runtime_show_report(&config_path)?;
    println!("{report}");
    Ok(())
}

fn node_product_runtime_disable(args: Vec<String>) -> Result<(), String> {
    let (config, profile) = parse_node_product_runtime_disable_options(args)?;
    if profile != tw_core::capture_profile::SELECTED_CALLS_PROFILE_NAME {
        return Err("unsupported Node product runtime profile".into());
    }
    let config_path = select_config_path(config, "node.json")?
        .ok_or("--config is required when no default Node configuration exists")?;
    let original = tw_hub::identity_config::load_node_config(&config_path)?;
    let mut config = original.clone();
    let changed = disable_selected_calls_product_capabilities(&mut config)?;
    if changed {
        tw_hub::identity_config::save_node_config_if_unchanged(&config_path, &original, &config)?;
        println!("Node product runtime selected-calls-v1 disabled; capability declarations were removed. The protected runtime policy and assets remain unchanged; rerun node-product-runtime configure to restore profile availability.");
    } else {
        println!("Node product runtime selected-calls-v1 is already disabled; protected state was left unchanged.");
    }
    Ok(())
}

fn node_product_runtime(args: Vec<String>) -> Result<(), String> {
    let mut args = args.into_iter();
    let operation = args
        .next()
        .ok_or("node-product-runtime requires configure, disable, or show")?;
    let raw_options = args.collect::<Vec<_>>();
    if raw_options.len() == 1 && raw_options[0] == "--help" {
        match operation.as_str() {
            "configure" => println!("Usage: tw-hub node-product-runtime configure --config NODE_CONFIG --profile selected-calls-v1 --python PATH --bridge PATH --sensor PATH\nValidates already-installed Node-local Python and packaged assets, then declares this profile's capabilities in protected Node state. Performs passive Frida device discovery; does not inspect a target, install assets or run a capture."),
            "show" => println!("Usage: tw-hub node-product-runtime show [--config NODE_CONFIG]\nReads the existing protected Node runtime policy, validates current local trust pins, and summarizes persisted capability declarations. Does not create state, probe Frida, prepare a target, connect to the Hub, or capture."),
            "disable" => println!("Usage: tw-hub node-product-runtime disable --config NODE_CONFIG --profile selected-calls-v1\nRemoves only the selected-calls-v1 capability declarations from protected Node state. Preserves Node identity, credentials, unrelated capabilities and the validated runtime policy/assets so configure can restore the profile. Does not connect to the Hub, inspect a target or run a capture."),
            _ => return Err("unsupported node-product-runtime operation".into()),
        }
        return Ok(());
    }
    if operation == "show" {
        return node_product_runtime_show(parse_node_product_runtime_show_config(raw_options)?);
    }
    if operation == "disable" {
        return node_product_runtime_disable(raw_options);
    }
    if operation != "configure" {
        return Err("unsupported node-product-runtime operation".into());
    }
    let options = parse_node_product_runtime_options(raw_options)?;
    let config_path = select_config_path(options.config, "node.json")?
        .ok_or("--config is required when no default Node configuration exists")?;
    if options.profile != tw_core::capture_profile::SELECTED_CALLS_PROFILE_NAME {
        return Err("unsupported Node product runtime profile".into());
    }
    let mut config = tw_hub::identity_config::load_node_config(&config_path)?;
    if config.platform.as_deref() != Some("linux")
        || config.architecture.as_deref() != Some("x86_64")
    {
        return Err("selected-calls-v1 requires a configured Linux x86-64 Node".into());
    }
    let python_path = tw_hub::hub_run_control::validate_node_product_runtime_inputs(
        Path::new(&options.python),
        Path::new(&options.bridge),
        Path::new(&options.sensor),
    )
    .map_err(node_product_runtime_configure_input_error)?;
    let runtime = tw_hub::capture_plan::probe_python_frida(&python_path);
    if !runtime.available() {
        return Err(
            "passive local Frida runtime/device discovery is unavailable; no product capabilities were declared".into(),
        );
    }
    declare_selected_calls_product_capabilities(&mut config, runtime.pidfd_get_info_status)?;
    let policy_path = tw_hub::hub_run_control::create_node_product_runtime_policy(
        &config,
        python_path,
        PathBuf::from(options.bridge),
        PathBuf::from(options.sensor),
    )?;
    tw_hub::identity_config::save_node_config(&config_path, &config)?;
    println!(
        "Node product runtime policy configured at {}; calls.selected and modules.lifecycle are locally declared available, and target.terminal_status.authoritative is {:?}. Effective planning remains pending; target preparation and capture have not started.",
        escape_terminal_text(&policy_path.to_string_lossy()),
        runtime.pidfd_get_info_status
    );
    Ok(())
}

async fn hub_run(args: Vec<String>) -> Result<(), String> {
    let mut args = args.into_iter();
    let operation = args.next().ok_or(
        "hub-run requires create, assign, list, list-page, show, capacity, execute, cancel, finalize, or finish",
    )?;
    let raw_options = args.collect::<Vec<_>>();
    if raw_options.len() == 1 && raw_options[0] == "--help" {
        match operation.as_str() {
            "create" => println!("{PRODUCT_RUN_CREATE_HELP}"),
            "list-page" => println!(
                "Usage: tw-hub hub-run list-page --config HUB_CONFIG [--page-size 1..32] [--cursor TOKEN]\nPrints one bounded JSON review page. The first page defaults to 16 rows; continuation inherits its page size when omitted. Reuse next_cursor unchanged while the ledger snapshot remains current; omit it to start again."
            ),
            "capacity" => println!(
                "Usage: tw-hub hub-run capacity --config HUB_CONFIG\nPrints current normalized metadata usage and conservative retained-row lifecycle projections. Admission stays inactive; other budgets remain unqualified."
            ),
            "show" => println!(
                "Usage: tw-hub hub-run show --config HUB_CONFIG --id RUN_ID [--format text|json|json-compact]\nShows a bounded, redacted review; literal argument values are never displayed."
            ),
            "finish" => println!(
                "Usage: tw-hub hub-run finish --config HUB_CONFIG --id RUN_ID [--wait-seconds 2..900]\nWaits at a bounded interval for an authoritative terminal outcome, then calls existing canonical finalization. Ctrl-C cancels only the wait."
            ),
            _ => println!(
                "Usage: tw-hub hub-run <create|assign|list|list-page|show|capacity|execute|cancel|finalize|finish> [options]\nUse create --help or show --help for bounded request/review commands; execute authorizes an accepted product Run but does not start the Node."
            ),
        }
        return Ok(());
    }
    if operation == "list-page" {
        return hub_run_list_page(raw_options).await;
    }
    if operation == "capacity" {
        return hub_run_capacity(raw_options).await;
    }
    if operation == "show" {
        return hub_run_show(raw_options).await;
    }
    if operation == "execute" {
        return hub_run_execute(raw_options).await;
    }
    if operation == "finish" {
        return hub_run_finish(raw_options).await;
    }
    if operation == "create" && is_product_run_create(&raw_options) {
        return hub_run_product_create(raw_options).await;
    }
    let allowed: &[&str] =
        match operation.as_str() {
            "create" => &[
                "--config",
                "--node-id",
                "--target",
                "--features",
                "--timeout-seconds",
            ],
            "assign" | "cancel" | "finalize" => &["--config", "--id"],
            "list" => &["--config"],
            _ => return Err(
                "hub-run requires create, assign, list, list-page, show, capacity, execute, cancel, finalize, or finish"
                    .into(),
            ),
        };
    let mut values = option_values(raw_options, allowed)?;
    let config_path = select_config_path(optional_once(&mut values, "--config")?, "hub.json")?
        .ok_or("--config is required when no default Hub configuration exists")?;
    match operation.as_str() {
        "create" => {
            let node_id = required_once(&mut values, "--node-id")?;
            let target_id = optional_once(&mut values, "--target")?
                .unwrap_or_else(|| "dynamic_loading_linux_x86_64".into());
            let mut requested_capabilities = required_once(&mut values, "--features")?
                .split(',')
                .map(str::to_owned)
                .collect::<Vec<_>>();
            requested_capabilities.sort();
            requested_capabilities.dedup();
            let timeout_seconds = optional_once(&mut values, "--timeout-seconds")?
                .map(|v| v.parse::<u32>().map_err(|_| "invalid --timeout-seconds"))
                .transpose()?
                .unwrap_or(600);
            no_remaining_options(values)?;
            let recipe = tw_core::AnalysisRecipe {
                target: target_id.clone(),
                requested_capabilities,
                string_bytes: 4096,
                memory_bytes: 1024,
                stack_frames: 16,
                timeout_seconds,
            };
            let run = match tw_hub::enrollment_control::call_operator(
                &config_path,
                tw_hub::enrollment_control::OperatorRequest::RunCreate {
                    node_id,
                    target_id,
                    recipe,
                },
            )
            .await?
            {
                tw_hub::enrollment_control::OperatorResponse::Run(run) => run,
                _ => return Err("unexpected Hub Run response".into()),
            };
            println!(
                "created Hub Run {} for Node {} ({:?})",
                run.run_id, run.node_id, run.status
            );
        }
        "assign" | "cancel" => {
            let run_id = required_once(&mut values, "--id")?;
            no_remaining_options(values)?;
            let request = match operation.as_str() {
                "assign" => tw_hub::enrollment_control::OperatorRequest::RunAssign { run_id },
                _ => tw_hub::enrollment_control::OperatorRequest::RunCancel { run_id },
            };
            match tw_hub::enrollment_control::call_operator(&config_path, request).await? {
                tw_hub::enrollment_control::OperatorResponse::Run(run) => {
                    println!("Hub Run {} is {:?}", run.run_id, run.status);
                }
                tw_hub::enrollment_control::OperatorResponse::RunReview(review) => {
                    print_run_review(&review)?;
                }
                _ => return Err("unexpected Hub Run response".into()),
            }
        }
        "finalize" => {
            let run_id = required_once(&mut values, "--id")?;
            no_remaining_options(values)?;
            let receipt = match tw_hub::enrollment_control::call_operator(
                &config_path,
                tw_hub::enrollment_control::OperatorRequest::RunFinalize { run_id },
            )
            .await?
            {
                tw_hub::enrollment_control::OperatorResponse::Finalized(receipt) => receipt,
                _ => return Err("unexpected Hub finalization response".into()),
            };
            println!(
                "finalized Hub Run {} for Node {} (completed={}, bundle={}, content={})",
                receipt.run_id,
                receipt.node_id,
                receipt.completed,
                receipt.bundle_directory,
                receipt.content_identity.display(),
            );
        }
        "list" => {
            no_remaining_options(values)?;
            let runs = match tw_hub::enrollment_control::call_operator(
                &config_path,
                tw_hub::enrollment_control::OperatorRequest::RunList,
            )
            .await?
            {
                tw_hub::enrollment_control::OperatorResponse::Runs(runs) => runs,
                _ => return Err("unexpected Hub Run response".into()),
            };
            for run in runs {
                println!(
                    "{}\t{}\t{}\t{:?}",
                    run.run_id, run.node_id, run.target_id, run.control_state
                );
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

async fn enrollment_serve(
    options: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut values = option_values(options, &["--config"])?;
    let config_option = optional_once(&mut values, "--config")?;
    no_remaining_options(values)?;
    let config_path = select_config_path(config_option, "hub.json")?
        .ok_or("enrollment-serve requires a managed Hub configuration")?;
    let config = tw_hub::managed_pki::inspect_hub_init(&config_path)?
        .ok_or("managed Hub PKI state is not initialized")?;
    let address = config
        .enrollment_listen_address
        .as_deref()
        .ok_or("managed Hub enrollment listener is not configured")?
        .parse::<std::net::SocketAddr>()
        .map_err(|_| "invalid Hub enrollment listener address")?;
    if config
        .listen_address
        .as_deref()
        .and_then(|value| value.parse::<std::net::SocketAddr>().ok())
        == Some(address)
    {
        return Err("enrollment listener must differ from the mTLS Node listener".into());
    }
    let listener = tokio::net::TcpListener::bind(address).await?;
    tw_hub::enrollment_transport::serve_enrollment_transport(listener, config_path).await?;
    Ok(())
}

async fn analyst_handshake(
    options: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut values = option_values(options, &["--config"])?;
    let config_option = optional_once(&mut values, "--config")?;
    no_remaining_options(values)?;
    let config_path = select_config_path(config_option, "hub.json")?
        .ok_or("analyst-handshake requires a managed Hub configuration")?;
    let response = tw_hub::analyst_query::call_handshake(&config_path).await?;
    if !response.accepted {
        return Err(response
            .error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "analyst handshake rejected".into())
            .into());
    }
    let budgets = response
        .budgets
        .ok_or("analyst handshake omitted its bounded budget advertisement")?;
    println!(
        "analyst handshake accepted (version={}, role={}, hub_id={}, product_version={}, request_bytes={}, response_bytes={}, page_default={}, page_max={}, deadline_seconds={})",
        response.version,
        response.role,
        response.hub_id,
        response.product_version,
        budgets.max_request_frame_bytes,
        budgets.max_response_frame_bytes,
        budgets.default_page_items,
        budgets.max_page_items,
        budgets.deadline_seconds,
    );
    Ok(())
}

async fn mtls_serve(
    address: Option<String>,
    options: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut values = option_values(
        options,
        &[
            "--config",
            "--server-cert",
            "--server-key",
            "--client-ca",
            "--node-binding",
            "--trust-registry",
            "--bundle-root",
        ],
    )?;
    let config_hint = values
        .get("--config")
        .and_then(|paths| (paths.len() == 1).then(|| paths[0].clone()));
    let managed_config_path = select_config_path(config_hint, "hub.json")?;
    let stored = load_hub_configuration(&mut values)?;
    let managed_mode = stored.as_ref().is_some_and(has_managed_pki_state);
    if managed_mode {
        if ["--server-cert", "--server-key", "--client-ca"]
            .iter()
            .any(|flag| values.contains_key(*flag))
        {
            return Err("managed mtls-serve TLS identity is fixed by Hub configuration".into());
        }
        if let Some(requested) = address.as_deref() {
            let requested = requested.parse::<std::net::SocketAddr>()?;
            let configured = stored
                .as_ref()
                .and_then(|config| config.listen_address.as_deref())
                .ok_or("managed Hub has no configured mTLS listen address")?
                .parse::<std::net::SocketAddr>()?;
            if requested != configured {
                return Err("managed mtls-serve address is fixed by Hub configuration".into());
            }
        }
    }
    let address = resolve_value(
        address,
        stored
            .as_ref()
            .and_then(|config| config.listen_address.clone()),
    )
    .unwrap_or_else(|| "127.0.0.1:7443".into())
    .parse()?;
    let server_certificate = resolved_credential_path(
        optional_once(&mut values, "--server-cert")?,
        stored
            .as_ref()
            .and_then(|config| config.server_certificate.clone()),
        "--server-cert",
    )?;
    let server_private_key = resolved_credential_path(
        optional_once(&mut values, "--server-key")?,
        stored
            .as_ref()
            .and_then(|config| config.server_private_key.clone()),
        "--server-key",
    )?;
    let trusted_node_ca = resolved_credential_path(
        optional_once(&mut values, "--client-ca")?,
        stored
            .as_ref()
            .and_then(|config| config.trusted_node_ca.clone()),
        "--client-ca",
    )?;
    let server_certificate_pem = bounded_file_path(&server_certificate)?;
    let server_private_key_pem = bounded_file_path(&server_private_key)?;
    let trusted_node_ca_pem = bounded_file_path(&trusted_node_ca)?;
    let bindings = values.remove("--node-binding").unwrap_or_default();
    if bindings.len() > 1024 {
        return Err("too many --node-binding values".into());
    }
    let cli_registry_path = optional_once(&mut values, "--trust-registry")?;
    let bundle_root = resolve_value(
        optional_once(&mut values, "--bundle-root")?.map(PathBuf::from),
        stored
            .as_ref()
            .and_then(|config| config.bundle_root.clone()),
    );
    let mut node_certificate_sha256 = BTreeMap::new();
    let has_cli_bindings = !bindings.is_empty();
    for binding in bindings {
        let (node_id, fingerprint) = binding
            .split_once('=')
            .ok_or("--node-binding must be NODE_ID=LOWERCASE_SHA256")?;
        if node_id.is_empty()
            || fingerprint.is_empty()
            || node_certificate_sha256
                .insert(fingerprint.into(), node_id.into())
                .is_some()
        {
            return Err("invalid or duplicate --node-binding".into());
        }
    }
    if let Some(config_path) = managed_config_path.as_deref() {
        if managed_mode {
            if has_cli_bindings || cli_registry_path.is_some() {
                return Err("managed mtls-serve trust is owned by the running Hub state".into());
            }
            no_remaining_options(values)?;
            let service = bundle_root
                .map(tw_hub::HubService::with_bundle_root)
                .unwrap_or_default();
            return tw_hub::serve_managed_hub_with_owner(
                address,
                service,
                tw_hub::MtlsHubTransportConfig {
                    server_certificate_pem,
                    server_private_key_pem,
                    trusted_node_ca_pem,
                    node_certificate_sha256: BTreeMap::new(),
                },
                config_path,
            )
            .await;
        }
    }
    if !has_cli_bindings {
        let registry_path = resolve_value(
            cli_registry_path.map(PathBuf::from),
            stored
                .as_ref()
                .and_then(|config| config.trust_registry.clone()),
        )
        .ok_or("mTLS Hub requires --node-binding or a configured trust registry")?;
        node_certificate_sha256 =
            tw_hub::identity_config::load_trust_registry(&registry_path)?.mtls_bindings()?;
    } else if cli_registry_path.is_some() {
        return Err("use either --node-binding or --trust-registry".into());
    }
    no_remaining_options(values)?;
    let service = bundle_root
        .map(tw_hub::HubService::with_bundle_root)
        .unwrap_or_default();
    tw_hub::serve_mtls_with_service(
        address,
        service,
        tw_hub::MtlsHubTransportConfig {
            server_certificate_pem,
            server_private_key_pem,
            trusted_node_ca_pem,
            node_certificate_sha256,
        },
    )
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeliveryValidationMode {
    Stage,
    Flush,
}

struct NodeDeliveryArguments {
    endpoint: String,
    transport: tw_hub::MtlsNodeTransportConfig,
    node_id: String,
    node_version: String,
    platform: String,
    architecture: String,
    run_id: String,
    node_session_id: String,
    spool_directory: PathBuf,
    mode: DeliveryValidationMode,
    capability_model: Option<tw_core::NodeCapabilityModel>,
}

struct ConfiguredNodeOptions {
    endpoint: String,
    options: Vec<String>,
    capability_model: Option<tw_core::NodeCapabilityModel>,
    managed_identity: Option<tw_hub::node_join::ManagedNodeIdentity>,
}

fn bounded_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
fn configured_node_options(
    endpoint: Option<String>,
    options: Vec<String>,
    delivery: bool,
) -> Result<ConfiguredNodeOptions, String> {
    let mut allowed = vec![
        "--config",
        "--hub-ca",
        "--node-cert",
        "--node-key",
        "--server-name",
        "--node-id",
        "--node-version",
        "--platform",
        "--architecture",
    ];
    if delivery {
        allowed.extend(["--run-id", "--node-session-id", "--spool-dir", "--mode"]);
    }
    let mut values = option_values(options, &allowed)?;
    let stored = load_node_configuration(&mut values)?;
    let managed = stored
        .as_ref()
        .and_then(|config| config.managed_enrollment.as_ref());
    if let (Some(config), Some(_managed)) = (stored.as_ref(), managed) {
        if endpoint
            .as_ref()
            .is_some_and(|requested| Some(requested) != config.hub_endpoint.as_ref())
            || [
                "--hub-ca",
                "--node-cert",
                "--node-key",
                "--server-name",
                "--node-id",
                "--node-version",
                "--platform",
                "--architecture",
            ]
            .iter()
            .any(|flag| values.contains_key(*flag))
        {
            return Err("managed Node identity cannot be overridden by CLI options".into());
        }
        tw_hub::node_join::validate_managed_node_config(config)?;
    }
    let endpoint = resolve_value(
        endpoint,
        stored
            .as_ref()
            .and_then(|config| config.hub_endpoint.clone()),
    )
    .ok_or("Hub endpoint is required by CLI or persisted configuration")?;
    let authority = endpoint
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or_default();
    if endpoint.len() > MAX_ARGUMENT_BYTES
        || authority.is_empty()
        || authority.starts_with(':')
        || authority.contains('@')
        || tonic::transport::Endpoint::from_shared(endpoint.clone()).is_err()
    {
        return Err("mTLS endpoint must be a valid bounded https URL".into());
    }
    let mut resolved = Vec::new();
    for (flag, persisted) in [
        (
            "--hub-ca",
            stored.as_ref().and_then(|config| config.hub_ca.clone()),
        ),
        (
            "--node-cert",
            stored
                .as_ref()
                .and_then(|config| config.node_certificate.clone()),
        ),
        (
            "--node-key",
            stored
                .as_ref()
                .and_then(|config| config.node_private_key.clone()),
        ),
    ] {
        let path = resolved_credential_path(optional_once(&mut values, flag)?, persisted, flag)?;
        resolved.extend([flag.to_owned(), path.to_string_lossy().into_owned()]);
    }
    let server_name = resolve_value(
        optional_once(&mut values, "--server-name")?,
        stored
            .as_ref()
            .and_then(|config| config.expected_server_name.clone()),
    )
    .ok_or("--server-name is required by CLI or persisted configuration")?;
    let node_id = resolve_node_identity(optional_once(&mut values, "--node-id")?, stored.as_ref())?;
    let node_version = resolve_value(
        optional_once(&mut values, "--node-version")?,
        stored
            .as_ref()
            .and_then(|config| config.node_version.clone()),
    )
    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").into());
    let platform = resolve_value(
        optional_once(&mut values, "--platform")?,
        stored.as_ref().and_then(|config| config.platform.clone()),
    )
    .unwrap_or_else(|| std::env::consts::OS.into());
    let architecture = resolve_value(
        optional_once(&mut values, "--architecture")?,
        stored
            .as_ref()
            .and_then(|config| config.architecture.clone()),
    )
    .unwrap_or_else(|| std::env::consts::ARCH.into());
    for (flag, value) in [
        ("--server-name", server_name),
        ("--node-id", node_id),
        ("--node-version", node_version),
        ("--platform", platform),
        ("--architecture", architecture),
    ] {
        resolved.extend([flag.to_owned(), value]);
    }
    if delivery {
        for flag in ["--run-id", "--node-session-id", "--mode"] {
            let value = required_once(&mut values, flag)?;
            resolved.extend([flag.to_owned(), value]);
        }
        let spool = resolve_value(
            optional_once(&mut values, "--spool-dir")?,
            stored.as_ref().and_then(|config| {
                config
                    .spool_directory
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned())
            }),
        )
        .map(PathBuf::from)
        .or(tw_hub::identity_config::default_node_spool_directory()?)
        .ok_or("Node spool directory requires --spool-dir or a platform user path")?;
        resolved.extend(["--spool-dir".into(), spool.to_string_lossy().into_owned()]);
    }
    no_remaining_options(values)?;
    let capability_model = stored
        .as_ref()
        .and_then(|config| config.capability_model.clone());
    let managed_identity = stored.as_ref().and_then(|config| {
        config
            .managed_enrollment
            .as_ref()
            .map(|metadata| tw_hub::node_join::ManagedNodeIdentity {
                node_id: config.node_id.clone(),
                metadata: metadata.clone(),
            })
    });
    Ok(ConfiguredNodeOptions {
        endpoint,
        options: resolved,
        capability_model,
        managed_identity,
    })
}

impl NodeDeliveryArguments {
    fn parse(
        endpoint: String,
        options: Vec<String>,
        capability_model: Option<tw_core::NodeCapabilityModel>,
        managed_identity: Option<tw_hub::node_join::ManagedNodeIdentity>,
    ) -> Result<Self, String> {
        if endpoint.len() > MAX_ARGUMENT_BYTES || !endpoint.starts_with("https://") {
            return Err("mTLS delivery endpoint must be a bounded https URL".into());
        }
        let mut values = option_values(
            options,
            &[
                "--hub-ca",
                "--node-cert",
                "--node-key",
                "--server-name",
                "--node-id",
                "--node-version",
                "--platform",
                "--architecture",
                "--run-id",
                "--node-session-id",
                "--spool-dir",
                "--mode",
            ],
        )?;
        let transport = tw_hub::MtlsNodeTransportConfig {
            hub_ca_pem: bounded_file(&required_once(&mut values, "--hub-ca")?)?,
            node_certificate_pem: bounded_file(&required_once(&mut values, "--node-cert")?)?,
            node_private_key_pem: bounded_file(&required_once(&mut values, "--node-key")?)?,
            expected_server_name: required_once(&mut values, "--server-name")?,
            managed_identity,
        };
        let node_id = required_once(&mut values, "--node-id")?;
        let node_version = required_once(&mut values, "--node-version")?;
        let platform = required_once(&mut values, "--platform")?;
        let architecture = required_once(&mut values, "--architecture")?;
        let run_id = required_once(&mut values, "--run-id")?;
        let node_session_id = required_once(&mut values, "--node-session-id")?;
        let spool_directory = PathBuf::from(required_once(&mut values, "--spool-dir")?);
        let mode = match required_once(&mut values, "--mode")?.as_str() {
            "stage" => DeliveryValidationMode::Stage,
            "flush" => DeliveryValidationMode::Flush,
            _ => return Err("--mode must be stage or flush".into()),
        };
        no_remaining_options(values)?;
        if !bounded_identifier(&node_id, tw_hub::MAX_NODE_ID_BYTES)
            || !bounded_identifier(&run_id, tw_hub::MAX_RUN_ID_BYTES)
            || !bounded_identifier(&node_session_id, tw_hub::MAX_NODE_SESSION_ID_BYTES)
            || node_version.len() > tw_hub::MAX_NODE_VERSION_BYTES
            || platform.len() > tw_hub::MAX_PLATFORM_BYTES
            || architecture.len() > tw_hub::MAX_ARCHITECTURE_BYTES
            || spool_directory.as_os_str().is_empty()
            || spool_directory.as_os_str().len() > MAX_ARGUMENT_BYTES
        {
            return Err("invalid bounded Node delivery validation configuration".into());
        }
        transport.validate()?;
        Ok(Self {
            endpoint,
            transport,
            node_id,
            node_version,
            platform,
            architecture,
            run_id,
            node_session_id,
            spool_directory,
            mode,
            capability_model,
        })
    }
}

fn validation_collector_messages() -> Vec<Vec<u8>> {
    let envelope = |payload| {
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2,
            "message_type": "traceweaver.event",
            "payload": payload,
        }))
        .expect("fixed validation collector messages serialize")
    };
    vec![
        envelope(serde_json::json!({
            "event_type": "session_started",
            "sequence": 1,
            "observed_at": "2026-09-16T00:00:00Z",
            "agent_version": "node-delivery-validation",
            "process_id": 4242,
            "executable_path": "traceweaver-validation-fixture.exe",
        })),
        envelope(serde_json::json!({
            "event_type": "module_loaded",
            "sequence": 2,
            "observed_at": "2026-09-16T00:00:01Z",
            "agent_version": "node-delivery-validation",
            "process_id": 4242,
            "module": {
                "name": "traceweaver-validation-fixture.exe",
                "path": "traceweaver-validation-fixture.exe",
                "base_address": "0x140000000",
                "size": 8192,
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            },
        })),
        envelope(serde_json::json!({
            "event_type": "session_ended",
            "sequence": 3,
            "observed_at": "2026-09-16T00:00:02Z",
            "agent_version": "node-delivery-validation",
            "process_id": 4242,
            "reason": "benign transport validation complete",
        })),
    ]
}

async fn register_delivery_node(
    arguments: &NodeDeliveryArguments,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut client =
        tw_hub::connect_mtls_node_registry_client(arguments.endpoint.clone(), &arguments.transport)
            .await?;
    let capability_fields = registration_capability_fields(
        arguments.capability_model.as_ref(),
        &arguments.node_id,
        &arguments.platform,
        &arguments.architecture,
    )
    .map_err(std::io::Error::other)?;
    let response = client
        .register_node(tw_hub::protocol::RegisterNodeRequest {
            supported_run_control_versions: tw_hub::CURRENT_RUN_CONTROL_VERSION_OFFERS.to_vec(),
            protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
            node_id: arguments.node_id.clone(),
            node_version: arguments.node_version.clone(),
            platform: arguments.platform.clone(),
            architecture: arguments.architecture.clone(),
            capture_adapters: capability_fields.capture_adapters,
            capture_capabilities: capability_fields.capture_capabilities,
            environment_capabilities: capability_fields.environment_capabilities,
        })
        .await?
        .into_inner();
    if response.accepted_protocol_version != tw_hub::HUB_NODE_PROTOCOL_VERSION
        || response.node_id != arguments.node_id
    {
        return Err("Hub returned an invalid Node registration response".into());
    }
    tw_hub::validate_registration_run_control_selection(
        response.selected_run_control_version,
        tw_hub::CURRENT_RUN_CONTROL_VERSION_OFFERS,
    )?;
    Ok(())
}

struct RegistrationCapabilityFields {
    capture_adapters: Vec<String>,
    capture_capabilities: Vec<tw_hub::protocol::RegistrationCapability>,
    environment_capabilities: Vec<tw_hub::protocol::RegistrationCapability>,
}

fn registration_capability_fields(
    model: Option<&tw_core::NodeCapabilityModel>,
    node_id: &str,
    platform: &str,
    architecture: &str,
) -> Result<RegistrationCapabilityFields, String> {
    let Some(model) = model else {
        return Ok(RegistrationCapabilityFields {
            capture_adapters: Vec::new(),
            capture_capabilities: Vec::new(),
            environment_capabilities: Vec::new(),
        });
    };
    model
        .validate()
        .map_err(|_| "invalid persisted Node capability model")?;
    if model.node_id.0 != node_id
        || model.architecture != architecture
        || platform != capability_platform_name(&model.platform)
    {
        return Err("Node capability model does not match registration identity".into());
    }
    let adapter_name = |adapter: &tw_core::CaptureAdapterKind| {
        match adapter {
            tw_core::CaptureAdapterKind::Frida => "frida",
            tw_core::CaptureAdapterKind::Local => "local",
            tw_core::CaptureAdapterKind::Other => "other",
        }
        .to_owned()
    };
    let capability = |item: &tw_core::NodeCapability| {
        let status = match item.status {
            tw_core::CapabilityStatus::Available => tw_hub::protocol::CapabilityStatus::Available,
            tw_core::CapabilityStatus::Unavailable => {
                tw_hub::protocol::CapabilityStatus::Unavailable
            }
            tw_core::CapabilityStatus::Unsupported => {
                tw_hub::protocol::CapabilityStatus::Unsupported
            }
        };
        tw_hub::protocol::RegistrationCapability {
            name: item.name.clone(),
            status: status as i32,
            detail: item.detail.clone().unwrap_or_default(),
        }
    };
    Ok(RegistrationCapabilityFields {
        capture_adapters: model.adapters.iter().map(adapter_name).collect(),
        capture_capabilities: model.capture_capabilities.iter().map(capability).collect(),
        environment_capabilities: model
            .environment_capabilities
            .iter()
            .map(capability)
            .collect(),
    })
}

fn capability_platform_name(platform: &tw_core::NodePlatform) -> &'static str {
    match platform {
        tw_core::NodePlatform::Windows => "windows",
        tw_core::NodePlatform::Linux => "linux",
        tw_core::NodePlatform::Macos => "macos",
        tw_core::NodePlatform::Android => "android",
        tw_core::NodePlatform::Ios => "ios",
        tw_core::NodePlatform::Other => "other",
    }
}

fn open_validation_spool(
    arguments: &NodeDeliveryArguments,
) -> Result<tw_hub::DurableNodeSpool, String> {
    tw_hub::DurableNodeSpool::open(
        &arguments.spool_directory,
        tw_hub::DurableNodeSpoolLimits {
            max_bytes: VALIDATION_SPOOL_MAX_BYTES,
            max_entries: VALIDATION_SPOOL_MAX_ENTRIES,
            max_entry_bytes: tw_hub::MAX_ADAPTER_LINE_BYTES,
        },
    )
}

fn stage_validation_deliveries(
    spool: &mut tw_hub::DurableNodeSpool,
    arguments: &NodeDeliveryArguments,
) -> Result<(), String> {
    if !spool.entries().is_empty() {
        return Err(
            "durable Node spool already contains retained deliveries; use --mode flush".into(),
        );
    }
    for (index, collector_message) in validation_collector_messages().into_iter().enumerate() {
        let stream_sequence =
            u64::try_from(index + 1).map_err(|_| "validation delivery sequence overflow")?;
        spool.enqueue(tw_hub::DurableNodeSpoolEntry {
            node_id: arguments.node_id.clone(),
            run_id: arguments.run_id.clone(),
            stream_sequence,
            payload_sha256: tw_core::sha256_hex(&collector_message),
            collector_message,
        })?;
    }
    Ok(())
}

async fn mtls_delivery_validation(
    endpoint: Option<String>,
    options: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let configured = configured_node_options(endpoint, options, true)?;
    let arguments = NodeDeliveryArguments::parse(
        configured.endpoint,
        configured.options,
        configured.capability_model,
        configured.managed_identity,
    )?;
    let mut spool = open_validation_spool(&arguments)?;
    match arguments.mode {
        DeliveryValidationMode::Stage => {
            stage_validation_deliveries(&mut spool, &arguments)?;
            println!("staged {} bounded deliveries", spool.entries().len());
        }
        DeliveryValidationMode::Flush => {
            if spool.entries().is_empty() {
                return Err("durable Node spool has no retained deliveries to flush".into());
            }
            register_delivery_node(&arguments).await?;
            let accepted = tw_hub::flush_durable_node_spool_mtls(
                &mut spool,
                arguments.endpoint.clone(),
                &arguments.transport,
                arguments.node_session_id.clone(),
            )
            .await?;
            println!(
                "flushed {accepted} bounded deliveries; retained={}",
                spool.entries().len()
            );
        }
    }
    Ok(())
}

async fn mtls_register(
    endpoint: Option<String>,
    options: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let configured = configured_node_options(endpoint, options, false)?;
    let mut values = option_values(
        configured.options,
        &[
            "--hub-ca",
            "--node-cert",
            "--node-key",
            "--server-name",
            "--node-id",
            "--node-version",
            "--platform",
            "--architecture",
        ],
    )?;
    let config = tw_hub::MtlsNodeTransportConfig {
        hub_ca_pem: bounded_file(&required_once(&mut values, "--hub-ca")?)?,
        node_certificate_pem: bounded_file(&required_once(&mut values, "--node-cert")?)?,
        node_private_key_pem: bounded_file(&required_once(&mut values, "--node-key")?)?,
        expected_server_name: required_once(&mut values, "--server-name")?,
        managed_identity: configured.managed_identity,
    };
    let node_id = required_once(&mut values, "--node-id")?;
    let node_version = required_once(&mut values, "--node-version")?;
    let platform = required_once(&mut values, "--platform")?;
    let architecture = required_once(&mut values, "--architecture")?;
    no_remaining_options(values)?;
    let capability_fields = registration_capability_fields(
        configured.capability_model.as_ref(),
        &node_id,
        &platform,
        &architecture,
    )?;
    let mut client =
        tw_hub::connect_mtls_node_registry_client(configured.endpoint, &config).await?;
    let response = client
        .register_node(tw_hub::protocol::RegisterNodeRequest {
            supported_run_control_versions: tw_hub::CURRENT_RUN_CONTROL_VERSION_OFFERS.to_vec(),
            protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
            node_id,
            node_version,
            platform,
            architecture,
            capture_adapters: capability_fields.capture_adapters,
            capture_capabilities: capability_fields.capture_capabilities,
            environment_capabilities: capability_fields.environment_capabilities,
        })
        .await?
        .into_inner();
    tw_hub::validate_registration_run_control_selection(
        response.selected_run_control_version,
        tw_hub::CURRENT_RUN_CONTROL_VERSION_OFFERS,
    )?;
    println!("registered Node {} ({})", response.node_id, response.state);
    Ok(())
}

#[cfg(unix)]
async fn node_run_control(
    args: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let options = parse_node_run_control_options(args)?;
    let explicit_config = options.config.as_deref().map(Path::new);
    let config_path = tw_hub::identity_config::config_path(explicit_config, "node.json")?
        .ok_or("Node Run control requires --config")?;
    let node = tw_hub::identity_config::load_node_config(&config_path)?;
    let policy_path = match (&options.policy, &options.run_id) {
        (Some(path), _) => PathBuf::from(path),
        (None, Some(_)) => tw_hub::hub_run_control::node_product_runtime_policy_path(&node)?,
        (None, None) => return Err("legacy node-run-control requires --policy".into()),
    };
    let endpoint = node
        .hub_endpoint
        .clone()
        .ok_or("Node configuration has no Hub endpoint")?;
    if !endpoint.starts_with("https://") {
        return Err("Node Run control requires a normal HTTPS Hub endpoint".into());
    }
    let node_id = node.node_id.clone();
    let platform = node
        .platform
        .clone()
        .ok_or("Node configuration has no platform")?;
    let architecture = node
        .architecture
        .clone()
        .ok_or("Node configuration has no architecture")?;
    let model = node
        .capability_model
        .clone()
        .ok_or("Node configuration has no bounded capability model")?;
    if model.node_id.0 != node_id || model.validate().is_err() {
        return Err("Node capability model does not match configured identity".into());
    }
    let transport = tw_hub::MtlsNodeTransportConfig {
        hub_ca_pem: bounded_file_path(
            node.hub_ca
                .as_ref()
                .ok_or("Node configuration has no Hub CA reference")?
                .as_path(),
        )?,
        node_certificate_pem: bounded_file_path(
            node.node_certificate
                .as_ref()
                .ok_or("Node configuration has no Node certificate reference")?
                .as_path(),
        )?,
        node_private_key_pem: bounded_file_path(
            node.node_private_key
                .as_ref()
                .ok_or("Node configuration has no Node key reference")?
                .as_path(),
        )?,
        expected_server_name: node
            .expected_server_name
            .clone()
            .ok_or("Node configuration has no expected Hub server name")?,
        managed_identity: node.managed_enrollment.as_ref().map(|metadata| {
            tw_hub::node_join::ManagedNodeIdentity {
                node_id: node_id.clone(),
                metadata: metadata.clone(),
            }
        }),
    };
    let mut client =
        tw_hub::connect_mtls_node_registry_client(endpoint.clone(), &transport).await?;
    let capability_fields =
        registration_capability_fields(Some(&model), &node_id, &platform, &architecture)?;
    let registered = client
        .register_node(tw_hub::protocol::RegisterNodeRequest {
            supported_run_control_versions: tw_hub::CURRENT_RUN_CONTROL_VERSION_OFFERS.to_vec(),
            protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
            node_id: node_id.clone(),
            node_version: node
                .node_version
                .clone()
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").into()),
            platform,
            architecture,
            capture_adapters: capability_fields.capture_adapters,
            capture_capabilities: capability_fields.capture_capabilities,
            environment_capabilities: capability_fields.environment_capabilities,
        })
        .await?
        .into_inner();
    if registered.node_id != node_id {
        return Err("Hub returned a conflicting Node registration".into());
    }
    let selection = tw_hub::normalize_registration_run_control_selection(
        registered.selected_run_control_version,
        tw_hub::CURRENT_RUN_CONTROL_VERSION_OFFERS,
    )?;
    if let Some(run_id) = options.run_id.as_deref() {
        let acquired = client
            .acquire_assigned_run(tw_hub::protocol::AcquireAssignedRunRequest {
                protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
                control_version: selection.version(),
                node_id: node_id.clone(),
                requested_run_id: run_id.to_owned(),
            })
            .await?
            .into_inner();
        let decoded = if options.resume_delivery {
            tw_hub::hub_run_control::decode_product_assignment_for_delivery_resume_with_selection(
                acquired, &node_id, run_id, &model, selection,
            )?
        } else {
            tw_hub::hub_run_control::decode_product_assignment_with_selection(
                acquired, &node_id, run_id, &model, selection,
            )?
        };
        let Some(assignment) = decoded else {
            println!("no exact product Run {run_id} is available for Node {node_id}");
            return Ok(());
        };
        return node_product_run_control(
            &mut client,
            NodeProductRunControlContext {
                endpoint: &endpoint,
                transport: &transport,
                node: &node,
                model: &model,
                policy_path: &policy_path,
            },
            &assignment,
            options.execute,
            options.resume_delivery,
            selection,
        )
        .await;
    }
    let acquired = client
        .acquire_assigned_run(tw_hub::protocol::AcquireAssignedRunRequest {
            protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
            control_version: selection.version(),
            node_id: node_id.clone(),
            requested_run_id: String::new(),
        })
        .await?
        .into_inner();
    let Some(assignment) =
        tw_hub::hub_run_control::decode_assignment_with_selection(acquired, &node_id, selection)?
    else {
        println!("no assigned Run for Node {node_id}");
        return Ok(());
    };
    if matches!(
        assignment.status,
        tw_hub::HubRunState::Accepted | tw_hub::HubRunState::Rejected
    ) {
        let result = match assignment.status {
            tw_hub::HubRunState::Accepted => Ok(assignment
                .plan
                .clone()
                .ok_or("accepted Run result is missing its plan")?),
            tw_hub::HubRunState::Rejected => Err(assignment
                .result_reason
                .ok_or("rejected Run result is missing its reason")?),
            _ => unreachable!(),
        };
        tw_hub::hub_run_control::validate_cached_assignment(
            &tw_hub::hub_run_control::CachedPlanningResult {
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                result,
                product_planning_identity: None,
            },
            &assignment.recipe,
            &model,
            &assignment.target.target_id,
        )?;
        if assignment.status == tw_hub::HubRunState::Rejected {
            println!("Run {} remains rejected", assignment.run_id);
            return Ok(());
        }
        if !options.execute {
            println!(
                "Run {} has an accepted planning result; pass --execute to start its one-shot capture",
                assignment.run_id
            );
            return Ok(());
        }
        let accepted_plan = assignment
            .plan
            .clone()
            .ok_or("accepted Run result is missing its plan")?;
        let policy =
            validate_capture_execution_policy(&policy_path, &assignment, &model, &accepted_plan)?;
        if accepted_plan.enabled_capabilities.is_empty() {
            return Err(
                "accepted Run has no enabled capture features; refusing target start".into(),
            );
        }
        let mut capture_spool =
            tw_hub::managed_capture::open_capture_spool(&node, &assignment.run_id)?;
        if !capture_spool.entries().is_empty() {
            return Err(
                "one-shot Run capture spool already contains data; refusing a new Sensor session"
                    .into(),
            );
        }
        let claim = client
            .claim_run_capture(tw_hub::protocol::ClaimRunCaptureRequest {
                protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
                control_version: selection.version(),
                node_id: node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            })
            .await?
            .into_inner();
        if claim.protocol_version != tw_hub::HUB_NODE_PROTOCOL_VERSION
            || claim.control_version != selection.version()
            || claim.node_id != node_id
            || claim.run_id != assignment.run_id
            || claim.assignment_fingerprint != assignment.assignment_fingerprint
            || claim.state != "capture_starting"
        {
            return Err("Hub returned a conflicting Run capture claim".into());
        }
        let execution = tw_hub::managed_capture::execute_claimed_capture_with_selection(
            &mut client,
            tw_hub::managed_capture::ClaimedCaptureExecution {
                endpoint: &endpoint,
                transport: &transport,
                node: &node,
                assignment: &assignment,
                plan: &accepted_plan,
                policy: &policy,
            },
            &mut capture_spool,
            selection,
        )
        .await;
        if let Err(error) = execution {
            if let Err(recovery_error) =
                tw_hub::managed_capture::mark_claimed_capture_failure_with_selection(
                    &mut client,
                    &node_id,
                    &assignment,
                    selection,
                )
                .await
            {
                return Err(format!(
                    "{error}; Hub rejected the bounded capture-failure recovery report: {recovery_error}"
                )
                .into());
            }
            return Err(error);
        }
        return Ok(());
    }
    if matches!(
        assignment.status,
        tw_hub::HubRunState::CaptureStarting
            | tw_hub::HubRunState::Capturing
            | tw_hub::HubRunState::DeliveryPending
            | tw_hub::HubRunState::CaptureEnded
            | tw_hub::HubRunState::CaptureFailed
            | tw_hub::HubRunState::CaptureInterrupted
            | tw_hub::HubRunState::CancelRequested
            | tw_hub::HubRunState::Cancelled
    ) {
        if assignment.status == tw_hub::HubRunState::Cancelled {
            println!(
                "Run {} is cancelled; no capture data route is reopened",
                assignment.run_id
            );
            return Ok(());
        }
        if !options.execute {
            println!(
                "Run {} already consumed its one-shot capture claim; no Sensor session was started",
                assignment.run_id
            );
            return Ok(());
        }
        tw_hub::managed_capture::replay_claimed_capture_spool_with_selection(
            &mut client,
            &endpoint,
            &transport,
            &node,
            &assignment,
            selection,
        )
        .await?;
        return Ok(());
    }
    let recipe = assignment.recipe.clone();
    let cached = tw_hub::hub_run_control::cached_result(
        &node,
        &assignment.run_id,
        &assignment.assignment_fingerprint,
    )?;
    let result = if let Some(cached) = cached {
        tw_hub::hub_run_control::validate_cached_assignment(
            &cached,
            &recipe,
            &model,
            &assignment.target.target_id,
        )?;
        cached.result
    } else {
        tw_hub::hub_run_control::prepare_node_planning_result(
            &node,
            &policy_path,
            &assignment,
            &model,
        )?
        .result
    };
    let (disposition, reason, plan) = match result {
        Ok(plan) => (
            tw_hub::protocol::RunPlanningDisposition::Accepted as i32,
            tw_hub::protocol::RunPlanningReason::Unspecified as i32,
            Some(tw_hub::hub_run_control::plan_to_proto(&plan)),
        ),
        Err(reason) => {
            let wire_reason = match reason {
                tw_hub::hub_run_control::RejectionReason::LocalPolicyMismatch => {
                    tw_hub::protocol::RunPlanningReason::LocalPolicyMismatch
                }
                tw_hub::hub_run_control::RejectionReason::InvalidAssignment => {
                    tw_hub::protocol::RunPlanningReason::InvalidAssignment
                }
                tw_hub::hub_run_control::RejectionReason::TargetSha256Mismatch => {
                    tw_hub::protocol::RunPlanningReason::TargetSha256Mismatch
                }
                tw_hub::hub_run_control::RejectionReason::UnsupportedPlan => {
                    tw_hub::protocol::RunPlanningReason::UnsupportedPlan
                }
                tw_hub::hub_run_control::RejectionReason::RuntimeUnavailable => {
                    tw_hub::protocol::RunPlanningReason::RuntimeUnavailable
                }
            };
            (
                tw_hub::protocol::RunPlanningDisposition::Rejected as i32,
                wire_reason as i32,
                None,
            )
        }
    };
    let reported = client
        .report_run_planning_result(tw_hub::protocol::ReportRunPlanningResultRequest {
            protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
            control_version: selection.version(),
            node_id,
            run_id: assignment.run_id.clone(),
            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            disposition,
            reason,
            plan,
            product_planning_identity_json: Vec::new(),
        })
        .await?
        .into_inner();
    let expected_state = if disposition == tw_hub::protocol::RunPlanningDisposition::Accepted as i32
    {
        "accepted"
    } else {
        "rejected"
    };
    if reported.protocol_version != tw_hub::HUB_NODE_PROTOCOL_VERSION
        || reported.control_version != selection.version()
        || reported.run_id != assignment.run_id
        || reported.assignment_fingerprint != assignment.assignment_fingerprint
        || reported.state != expected_state
    {
        return Err("Hub returned a conflicting Run planning acknowledgement".into());
    }
    println!(
        "Run {} planning state {} (execution remains disabled)",
        reported.run_id, reported.state
    );
    Ok(())
}

#[cfg(unix)]
struct NodeProductRunControlContext<'a> {
    endpoint: &'a str,
    transport: &'a tw_hub::MtlsNodeTransportConfig,
    node: &'a tw_hub::identity_config::NodeConfig,
    model: &'a tw_core::NodeCapabilityModel,
    policy_path: &'a Path,
}

#[cfg(unix)]
async fn node_product_run_control(
    client: &mut tw_hub::managed_capture::RegistryClient,
    context: NodeProductRunControlContext<'_>,
    assignment: &tw_hub::hub_run_control::RunRecord,
    execute: bool,
    resume_delivery: bool,
    selection: tw_hub::RunControlSelection,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use tw_hub::managed_capture::{
        report_product_preparation_failure_with_selection, ProductPreparationFailureKind,
    };
    use tw_hub::HubRunState;

    let NodeProductRunControlContext {
        endpoint,
        transport,
        node,
        model,
        policy_path,
    } = context;

    let request = assignment
        .capture_request
        .as_ref()
        .ok_or("exact product assignment has no immutable request")?;
    if assignment.node_id != node.node_id || request.node_id() != model.node_id.0 {
        return Err("product Run identity does not match this configured Node".into());
    }
    if assignment.status == HubRunState::Assigned {
        if execute || resume_delivery {
            return Err("assigned product Run is not authorized for capture or replay".into());
        }
        let policy =
            tw_hub::hub_run_control::validate_node_product_runtime_policy_file(policy_path)?;
        let cached = tw_hub::hub_run_control::cached_result(
            node,
            &assignment.run_id,
            &assignment.assignment_fingerprint,
        )?;
        let checkpoint = match cached {
            Some(checkpoint) => {
                tw_hub::hub_run_control::validate_cached_product_assignment(
                    &checkpoint,
                    request,
                    model,
                )?;
                if checkpoint
                    .product_planning_identity
                    .as_ref()
                    .is_some_and(|identity| {
                        identity.bridge_sha256 != policy.bridge_sha256
                            || identity.sensor_sha256 != policy.sensor_sha256
                    })
                {
                    return Err(
                        "cached product plan conflicts with current Node-local asset pins".into(),
                    );
                }
                checkpoint
            }
            None => tw_hub::hub_run_control::prepare_node_planning_result(
                node,
                policy_path,
                assignment,
                model,
            )?,
        };
        let (disposition, reason, plan) = match &checkpoint.result {
            Ok(plan) => (
                tw_hub::protocol::RunPlanningDisposition::Accepted as i32,
                tw_hub::protocol::RunPlanningReason::Unspecified as i32,
                Some(tw_hub::hub_run_control::plan_to_proto(plan)),
            ),
            Err(reason) => {
                let reason = match reason {
                    tw_hub::hub_run_control::RejectionReason::LocalPolicyMismatch => {
                        tw_hub::protocol::RunPlanningReason::LocalPolicyMismatch
                    }
                    tw_hub::hub_run_control::RejectionReason::InvalidAssignment => {
                        tw_hub::protocol::RunPlanningReason::InvalidAssignment
                    }
                    tw_hub::hub_run_control::RejectionReason::TargetSha256Mismatch => {
                        tw_hub::protocol::RunPlanningReason::TargetSha256Mismatch
                    }
                    tw_hub::hub_run_control::RejectionReason::UnsupportedPlan => {
                        tw_hub::protocol::RunPlanningReason::UnsupportedPlan
                    }
                    tw_hub::hub_run_control::RejectionReason::RuntimeUnavailable => {
                        tw_hub::protocol::RunPlanningReason::RuntimeUnavailable
                    }
                };
                (
                    tw_hub::protocol::RunPlanningDisposition::Rejected as i32,
                    reason as i32,
                    None,
                )
            }
        };
        let product_planning_identity_json = checkpoint
            .product_planning_identity
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let reported = client
            .report_run_planning_result(tw_hub::protocol::ReportRunPlanningResultRequest {
                protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
                control_version: selection.version(),
                node_id: node.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                disposition,
                reason,
                plan,
                product_planning_identity_json,
            })
            .await?
            .into_inner();
        let expected_state =
            if disposition == tw_hub::protocol::RunPlanningDisposition::Accepted as i32 {
                "accepted"
            } else {
                "rejected"
            };
        if reported.protocol_version != tw_hub::HUB_NODE_PROTOCOL_VERSION
            || reported.control_version != selection.version()
            || reported.run_id != assignment.run_id
            || reported.assignment_fingerprint != assignment.assignment_fingerprint
            || reported.state != expected_state
        {
            return Err("Hub returned a conflicting product planning acknowledgement".into());
        }
        println!(
            "Run {} planning state {} (target was only prepared and inspected; capture was not started)",
            reported.run_id, reported.state
        );
        if disposition == tw_hub::protocol::RunPlanningDisposition::Rejected as i32 {
            return Err(
                "product planning was durably rejected; execution prerequisites are unavailable"
                    .into(),
            );
        }
        return Ok(());
    }

    if assignment.status == HubRunState::Accepted {
        if resume_delivery {
            return Err("accepted product Run has no retained capture delivery to resume".into());
        }
        if !execute {
            println!(
                "Run {} has an accepted SHA-bound plan; owner authorization and Node-local --execute are both required",
                assignment.run_id
            );
            return Ok(());
        }
        let authorization = assignment
            .execution_authorization
            .as_ref()
            .ok_or("accepted product Run lacks owner execution authorization")?;
        let plan = assignment
            .plan
            .as_ref()
            .ok_or("accepted product Run lacks its effective plan")?;
        let planned_identity = assignment
            .product_planning_identity
            .as_ref()
            .ok_or("accepted product Run lacks its prepared target identity")?;
        let policy =
            tw_hub::hub_run_control::validate_node_product_runtime_policy_file(policy_path)?;
        if authorization.assignment_fingerprint != assignment.assignment_fingerprint
            || authorization.plan_sha256 != tw_hub::hub_run_control::accepted_plan_digest(plan)?
            || authorization.planning_identity_sha256 != planned_identity.digest()?
            || planned_identity.bridge_sha256 != policy.bridge_sha256
            || planned_identity.sensor_sha256 != policy.sensor_sha256
        {
            return Err(
                "accepted product execution authorization or local assets do not match".into(),
            );
        }
        let before_claim = client
            .get_run_capture_state(tw_hub::protocol::GetRunCaptureStateRequest {
                protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
                control_version: selection.version(),
                node_id: node.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            })
            .await?
            .into_inner();
        if before_claim.protocol_version != tw_hub::HUB_NODE_PROTOCOL_VERSION
            || before_claim.control_version != selection.version()
            || before_claim.node_id != node.node_id
            || before_claim.run_id != assignment.run_id
            || before_claim.assignment_fingerprint != assignment.assignment_fingerprint
        {
            return Err("Hub returned a conflicting product pre-claim state".into());
        }
        if before_claim.state == "cancelled" {
            println!(
                "Run {} was cancelled before claim; no preparation or spool state was opened",
                assignment.run_id
            );
            return Err("product execution refused: Run was cancelled before claim".into());
        }
        if before_claim.state != "accepted" {
            return Err("product Run is no longer accepted for a one-shot claim".into());
        }
        let _guard = tw_hub::managed_capture::acquire_run_spool_guard(node, &assignment.run_id)?;
        let mut spool = tw_hub::managed_capture::open_capture_spool(node, &assignment.run_id)?;
        if !spool.entries().is_empty() {
            return Err(
                "product capture spool already contains retained data; use --resume-delivery"
                    .into(),
            );
        }
        let claim = client
            .claim_run_capture(tw_hub::protocol::ClaimRunCaptureRequest {
                protocol_version: tw_hub::HUB_NODE_PROTOCOL_VERSION,
                control_version: selection.version(),
                node_id: node.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            })
            .await?
            .into_inner();
        if claim.protocol_version != tw_hub::HUB_NODE_PROTOCOL_VERSION
            || claim.control_version != selection.version()
            || claim.node_id != node.node_id
            || claim.run_id != assignment.run_id
            || claim.assignment_fingerprint != assignment.assignment_fingerprint
            || claim.state != "capture_starting"
        {
            return Err("Hub returned a conflicting product Run capture claim".into());
        }
        if tw_hub::managed_capture::report_product_cancel_before_preparation_with_selection(
            client,
            &node.node_id,
            assignment,
            selection,
        )
        .await?
        {
            println!(
                "Run {} was cancelled after claim and before target preparation",
                assignment.run_id
            );
            return Err(
                "product execution refused: Run was cancelled before target preparation".into(),
            );
        }
        let fresh =
            match tw_hub::target_preparation::prepare_target(request.profile(), request.target()) {
                Ok(prepared) => prepared,
                Err(_) => {
                    report_product_preparation_failure_with_selection(
                        client,
                        &node.node_id,
                        assignment,
                        ProductPreparationFailureKind::FreshTargetPreparation,
                        selection,
                    )
                    .await?;
                    return Err("fresh target preparation failed after the one-shot claim".into());
                }
            };
        let current_identity = match tw_hub::hub_run_control::ProductPlanningIdentity::from_prepared(
            request,
            &fresh,
            policy.bridge_sha256.clone(),
            policy.sensor_sha256.clone(),
        ) {
            Ok(identity) => identity,
            Err(_) => {
                report_product_preparation_failure_with_selection(
                    client,
                    &node.node_id,
                    assignment,
                    ProductPreparationFailureKind::ReviewedTargetIdentityChanged,
                    selection,
                )
                .await?;
                return Err(
                    "fresh target identity conflicts with the reviewed product plan".into(),
                );
            }
        };
        if &current_identity != planned_identity
            || tw_hub::hub_run_control::validate_product_plan_binding(
                plan,
                request,
                &current_identity,
                model,
            )
            .is_err()
        {
            report_product_preparation_failure_with_selection(
                client,
                &node.node_id,
                assignment,
                ProductPreparationFailureKind::ReviewedTargetIdentityChanged,
                selection,
            )
            .await?;
            return Err("fresh target identity differs from immutable accepted planning".into());
        }
        if tw_hub::managed_capture::report_product_cancel_before_preparation_with_selection(
            client,
            &node.node_id,
            assignment,
            selection,
        )
        .await?
        {
            println!(
                "Run {} was cancelled before selected-calls execution",
                assignment.run_id
            );
            return Err(
                "product execution refused: Run was cancelled before target execution".into(),
            );
        }
        let outcome = tw_hub::managed_capture::execute_claimed_product_capture_with_selection(
            client,
            tw_hub::managed_capture::ClaimedProductCaptureExecution {
                endpoint,
                transport,
                node,
                assignment,
                request,
                prepared: fresh,
                plan,
                policy_path,
                policy: &policy,
                model,
            },
            &mut spool,
            selection,
        )
        .await?;
        println!(
            "Run {} canonical terminal outcome: {:?}",
            assignment.run_id, outcome
        );
        if outcome != tw_hub::hub_run_control::CaptureOutcome::Succeeded {
            return Err(format!("product capture ended with {outcome:?} outcome").into());
        }
        return Ok(());
    }

    if matches!(
        assignment.status,
        HubRunState::CaptureStarting
            | HubRunState::Capturing
            | HubRunState::DeliveryPending
            | HubRunState::CaptureEnded
            | HubRunState::CaptureFailed
            | HubRunState::CaptureInterrupted
            | HubRunState::CancelRequested
    ) {
        if execute {
            return Err(
                "product one-shot claim is already consumed; capture will not restart".into(),
            );
        }
        if resume_delivery {
            let _guard =
                tw_hub::managed_capture::acquire_run_spool_guard(node, &assignment.run_id)?;
            tw_hub::managed_capture::replay_claimed_capture_spool_with_selection(
                client, endpoint, transport, node, assignment, selection,
            )
            .await?;
        } else {
            println!(
                "Run {} has consumed its one-shot claim ({:?}); use --resume-delivery only to replay retained data",
                assignment.run_id, assignment.status
            );
        }
        return Ok(());
    }
    if assignment.status == HubRunState::Cancelled {
        if execute {
            return Err("cancelled product Run cannot execute".into());
        }
        if resume_delivery {
            let terminal_is_cancelled = match assignment.terminal_outcome.as_ref() {
                Some(terminal) => {
                    terminal.outcome == tw_hub::hub_run_control::CaptureOutcome::Cancelled
                }
                None => false,
            };
            if !terminal_is_cancelled {
                return Err(
                    "pre-claim cancelled product Run has no terminal delivery to reconcile".into(),
                );
            }
            let _guard =
                tw_hub::managed_capture::acquire_run_spool_guard(node, &assignment.run_id)?;
            tw_hub::managed_capture::replay_claimed_capture_spool_with_selection(
                client, endpoint, transport, node, assignment, selection,
            )
            .await?;
            return Ok(());
        }
        println!(
            "Run {} was cancelled; target was not started",
            assignment.run_id
        );
        return Ok(());
    }
    if assignment.status == HubRunState::Rejected {
        if execute || resume_delivery {
            return Err("rejected product Run cannot execute or resume delivery".into());
        }
        println!("Run {} remains rejected", assignment.run_id);
        return Err(
            "product Run planning was rejected; execution prerequisites are unavailable".into(),
        );
    }
    Err("product Run is not in a supported Node control state".into())
}

#[cfg(unix)]
fn validate_capture_execution_policy(
    policy_path: &Path,
    assignment: &tw_hub::hub_run_control::RunRecord,
    node_model: &tw_core::NodeCapabilityModel,
    accepted_plan: &tw_core::EffectiveCapturePlan,
) -> Result<tw_hub::hub_run_control::NodeRunPolicy, String> {
    let policy = tw_hub::hub_run_control::validate_node_policy_file(policy_path)?;
    let target_name = policy
        .target_path
        .file_name()
        .and_then(|name| name.to_str());
    let plugin_name = policy
        .plugin_path
        .file_name()
        .and_then(|name| name.to_str());
    let target_parent = policy
        .target_path
        .parent()
        .and_then(|path| path.canonicalize().ok());
    let plugin_parent = policy
        .plugin_path
        .parent()
        .and_then(|path| path.canonicalize().ok());
    if target_name != Some("tw-test-dynamic-loading")
        || plugin_name != Some("libtw_test_dynamic_plugin.so")
        || target_parent.is_none()
        || target_parent != plugin_parent
        || assignment.recipe.target != assignment.target.target_id
    {
        return Err(
            "local Run policy does not identify the allowlisted fixture and sibling plugin".into(),
        );
    }
    for asset in [
        &policy.target_path,
        &policy.plugin_path,
        &policy.bridge_path,
        &policy.sensor_path,
    ] {
        validate_trusted_capture_asset(asset)?;
    }
    let truth = accepted_plan
        .capture_truth
        .as_ref()
        .ok_or("accepted Run has no detailed capture plan")?;
    if truth.target_sha256.as_deref() != Some(policy.target_sha256.as_str())
        || truth.target_mode != tw_core::CaptureTargetMode::Spawn
        || accepted_plan.enabled_capabilities.is_empty()
        || accepted_plan.enabled_capabilities.iter().any(|name| {
            !truth.features.iter().any(|feature| {
                feature.name == *name && feature.requested && feature.available && feature.enabled
            })
        })
    {
        return Err("accepted Run plan has no executable bounded feature selection".into());
    }
    let adapter = tw_hub::FridaAdapter {
        backend: tw_hub::PythonBridgeBackend {
            python: policy.python.to_string_lossy().into_owned(),
            bridge: policy.bridge_path.clone(),
        },
    };
    let target = tw_hub::capture_plan::TrustedTargetFacts {
        target: assignment.recipe.target.clone(),
        platform: tw_core::NodePlatform::Linux,
        architecture: "x86_64".into(),
        sha256: policy.target_sha256.clone(),
        exported_functions: policy.target_exports.clone(),
    };
    let current_plan = tw_hub::capture_plan::query_capture_plan(
        &adapter,
        &policy.sensor_path,
        &tw_hub::capture_plan::CaptureAssetPin {
            expected_sha256: policy.bridge_sha256.clone(),
        },
        &tw_hub::capture_plan::CaptureAssetPin {
            expected_sha256: policy.sensor_sha256.clone(),
        },
        &assignment.recipe,
        node_model,
        Some(&target),
        tw_core::CaptureTargetMode::Spawn,
    )
    .map_err(|_| "current local capture prerequisites no longer match the accepted plan")?;
    if &current_plan != accepted_plan {
        return Err("current local capture plan differs from accepted Hub plan".into());
    }
    Ok(policy)
}

#[cfg(unix)]
fn validate_trusted_capture_asset(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata =
        fs::symlink_metadata(path).map_err(|_| "cannot inspect a trusted managed-capture asset")?;
    if !metadata.file_type().is_file() {
        return Err("managed-capture assets must be regular files".into());
    }
    if metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0 {
        return Err("managed-capture assets must be owned by this user or root".into());
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err("managed-capture asset is writable by group or other users".into());
    }
    let parent = path
        .parent()
        .ok_or("managed-capture asset has no trusted parent directory")?;
    let parent_metadata = fs::metadata(parent)
        .map_err(|_| "cannot inspect managed-capture asset parent directory")?;
    if !parent_metadata.is_dir()
        || (parent_metadata.uid() != unsafe { libc::geteuid() } && parent_metadata.uid() != 0)
    {
        return Err(
            "managed-capture asset parent must be a directory owned by this user or root".into(),
        );
    }
    if parent_metadata.permissions().mode() & 0o022 != 0 {
        return Err("managed-capture asset parent is writable by group or other users".into());
    }
    Ok(())
}

#[cfg(not(unix))]
async fn node_run_control(
    _args: Vec<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err("managed Run control is unavailable on this platform".into())
}

fn node_join_complete(args: Vec<String>) -> Result<(), String> {
    let mut values = option_values(args, &["--state", "--config", "--hub-endpoint"])?;
    let state_path = optional_once(&mut values, "--state")?.map(PathBuf::from);
    let explicit_config = optional_once(&mut values, "--config")?.map(PathBuf::from);
    let config_path =
        tw_hub::identity_config::config_path(explicit_config.as_deref(), "node.json")?
            .ok_or("cannot discover the Node configuration path; supply --config")?;
    let endpoint = required_once(&mut values, "--hub-endpoint")?;
    no_remaining_options(values)?;
    let config =
        tw_hub::node_join::complete_node_join(state_path.as_deref(), &config_path, &endpoint)?;
    println!("completed Node join for {} at {}", config.node_id, endpoint);
    Ok(())
}

fn split_optional_positional(mut args: Vec<String>) -> (Option<String>, Vec<String>) {
    if args
        .first()
        .map(|value| !value.starts_with("--"))
        .unwrap_or(false)
    {
        (Some(args.remove(0)), args)
    } else {
        (None, args)
    }
}

const HUB_STORAGE_USAGE_HELP: &str = "Usage: tw-hub hub-storage usage --bundle-root PATH\nInspects bounded aggregate filesystem metadata for one explicit existing root. Emits a fixed JSON report; reads no file contents, config, or credentials and creates no state.";

fn parse_hub_storage_usage(args: Vec<String>) -> Result<Option<PathBuf>, &'static str> {
    if args == ["--help"] || args == ["usage", "--help"] {
        return Ok(None);
    }
    let mut args = args.into_iter();
    if args.next().as_deref() != Some("usage") {
        return Err("hub-storage requires usage");
    }
    let mut root = None;
    while let Some(option) = args.next() {
        if option != "--bundle-root" || root.is_some() {
            return Err("unsupported hub-storage usage option");
        }
        let value = args.next().ok_or("bundle_root_unavailable")?;
        if value.is_empty() {
            return Err("bundle_root_unavailable");
        }
        root = Some(PathBuf::from(value));
    }
    root.map(Some).ok_or("bundle_root_unavailable")
}

fn hub_storage(args: Vec<String>) -> Result<(), String> {
    let Some(bundle_root) = parse_hub_storage_usage(args).map_err(str::to_owned)? else {
        println!("{HUB_STORAGE_USAGE_HELP}");
        return Ok(());
    };
    let report = tw_hub::storage_usage::collect(&bundle_root).map_err(str::to_owned)?;
    let output = serde_json::to_string(&report).map_err(|_| "storage_report_encoding_failed")?;
    println!("{output}");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if matches!(first.as_deref(), Some("--help" | "-h" | "help")) {
        println!(
            "TraceWeaver Hub\n\n\
             Usage: tw-hub <command> [options]\n\n\
             Commands:\n\
               doctor                 report bounded local Linux capability facts\n\
               hub-storage            inspect bounded storage metadata\n\
               hub-init               initialize protected managed Hub state\n\
               hub-enroll             manage local enrollment invitations\n\
               node-enroll            enroll a Node through the managed endpoint\n\
               node-product-runtime   configure, disable or inspect trusted runtime assets\n\
               hub-run                stage and review managed product Runs\n\
               mtls-serve             run the managed Hub service\n\
               mtls-register          register with a configured Hub\n\
               node-run-control       run the managed Node control loop\n\
               embedded               run the bounded embedded development service\n\
               client-api             run the loopback development Client API\n\n\
             Use a command-specific --help where available. This help command does not start a service."
        );
        return Ok(());
    }
    if first.as_deref() == Some("doctor") {
        return linux_doctor::run(args.collect()).map_err(Into::into);
    }
    if first.as_deref() == Some("hub-storage") {
        return hub_storage(args.collect()).map_err(Into::into);
    }
    if first.as_deref() == Some("hub-init") {
        return hub_init(args.collect()).map_err(Into::into);
    }
    if first.as_deref() == Some("enrollment-serve") {
        return enrollment_serve(args.collect()).await;
    }
    if first.as_deref() == Some("analyst-handshake") {
        return analyst_handshake(args.collect()).await;
    }
    if first.as_deref() == Some("hub-enroll") {
        return hub_enroll(args.collect()).await.map_err(Into::into);
    }
    if first.as_deref() == Some("hub-node") {
        return hub_node(args.collect()).map_err(Into::into);
    }
    if first.as_deref() == Some("node-enroll") {
        return enrollment_cli::node_enroll(args.collect())
            .await
            .map_err(Into::into);
    }
    if first.as_deref() == Some("hub-run") {
        return hub_run(args.collect()).await.map_err(Into::into);
    }
    if first.as_deref() == Some("mtls-serve") {
        let (address, options) = split_optional_positional(args.collect());
        return mtls_serve(address, options).await;
    }
    if first.as_deref() == Some("mtls-register") {
        let (endpoint, options) = split_optional_positional(args.collect());
        return mtls_register(endpoint, options).await;
    }
    if first.as_deref() == Some("node-join-complete") {
        return node_join_complete(args.collect()).map_err(Into::into);
    }
    if first.as_deref() == Some("node-product-runtime") {
        return node_product_runtime(args.collect()).map_err(Into::into);
    }
    if first.as_deref() == Some("node-run-control") {
        return node_run_control(args.collect()).await;
    }
    if first.as_deref() == Some("mtls-delivery-validation") {
        let (endpoint, options) = split_optional_positional(args.collect());
        return mtls_delivery_validation(endpoint, options).await;
    }
    if first.as_deref() == Some("embedded") {
        let grpc_address = args
            .next()
            .unwrap_or_else(|| "127.0.0.1:50051".into())
            .parse()?;
        let client_address = args
            .next()
            .unwrap_or_else(|| tw_hub::client_api::EMBEDDED_CLIENT_API_LISTEN_ADDRESS.into())
            .parse()?;
        let bundle_root = args
            .next()
            .ok_or("embedded requires [grpc-address] [client-address] <bundle-root>")?;
        if args.next().is_some() {
            return Err(
                "embedded accepts only [grpc-address] [client-address] <bundle-root>".into(),
            );
        }
        tw_hub::serve_embedded(grpc_address, client_address, bundle_root).await?;
        return Ok(());
    }
    if first.as_deref() == Some("client-api") {
        let address = args
            .next()
            .unwrap_or_else(|| tw_hub::client_api::EMBEDDED_CLIENT_API_LISTEN_ADDRESS.into())
            .parse()?;
        let bundle_root = args
            .next()
            .ok_or("client-api requires a bundle-root argument")?;
        if args.next().is_some() {
            return Err("client-api accepts only [listen-address] <bundle-root>".into());
        }
        tw_hub::client_api::serve_client_api(address, bundle_root).await?;
        return Ok(());
    }
    let address = first.unwrap_or_else(|| "127.0.0.1:50051".into()).parse()?;
    if let Some(bundle_root) = args.next() {
        if args.next().is_some() {
            return Err("Hub gRPC server accepts only [listen-address] [bundle-root]".into());
        }
        tw_hub::serve_with_bundle_root(address, bundle_root).await?;
    } else {
        tw_hub::serve(address).await?;
    }
    Ok(())
}

async fn owner_create(
    config_path: &Path,
    display_name: Option<String>,
) -> Result<tw_hub::enrollment_invitation::CreatedInvitation, String> {
    match tw_hub::enrollment_control::call_operator(
        config_path,
        tw_hub::enrollment_control::OperatorRequest::Create { display_name },
    )
    .await?
    {
        tw_hub::enrollment_control::OperatorResponse::Created(created) => {
            Ok(tw_hub::enrollment_invitation::CreatedInvitation {
                invitation_id: created.invitation_id,
                code: created.code,
                created_at_unix: created.created_at_unix,
                expires_at_unix: created.expires_at_unix,
                bootstrap: created.bootstrap,
            })
        }
        _ => Err("unexpected response from Hub owner".into()),
    }
}

async fn owner_list(
    config_path: &Path,
) -> Result<Vec<tw_hub::enrollment_invitation::InvitationView>, String> {
    match tw_hub::enrollment_control::call_operator(
        config_path,
        tw_hub::enrollment_control::OperatorRequest::List,
    )
    .await?
    {
        tw_hub::enrollment_control::OperatorResponse::List(invitations) => Ok(invitations),
        _ => Err("unexpected response from Hub owner".into()),
    }
}

async fn owner_invitation(
    config_path: &Path,
    request: tw_hub::enrollment_control::OperatorRequest,
) -> Result<tw_hub::enrollment_invitation::InvitationView, String> {
    match tw_hub::enrollment_control::call_operator(config_path, request).await? {
        tw_hub::enrollment_control::OperatorResponse::Invitation(invitation) => Ok(invitation),
        _ => Err("unexpected response from Hub owner".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_command_accepts_one_bounded_config_option() {
        assert_eq!(
            parse_run_capacity_options(vec![
                "--config".into(),
                "/ordinary-fixture/hub.json".into(),
            ])
            .unwrap(),
            RunCapacityOptions {
                config: Some("/ordinary-fixture/hub.json".into()),
            },
        );
    }

    #[test]
    fn owner_run_list_page_cli_valid_options_and_json() {
        use base64::Engine;

        let defaults = parse_run_list_page_options(vec![]).unwrap();
        assert_eq!(
            defaults,
            RunListPageOptions {
                config: None,
                page_size: None,
                cursor: None
            }
        );
        let cursor_json = format!(
            r#"{{"version":1,"hub_id":"hub-page-fixture","snapshot_sha256":"{}","page_size":2,"next_index":2}}"#,
            "a".repeat(64),
        );
        let cursor = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cursor_json);
        let continuation = parse_run_list_page_options(vec![
            "--config".into(),
            "/ordinary-fixture/hub.json".into(),
            "--cursor".into(),
            cursor.clone(),
        ])
        .unwrap();
        assert_eq!(
            continuation.config.as_deref(),
            Some("/ordinary-fixture/hub.json")
        );
        // None reaches the owner so a continuation inherits its original size.
        assert_eq!(continuation.page_size, None);
        assert_eq!(continuation.cursor.as_deref(), Some(cursor.as_str()));
        let explicit = parse_run_list_page_options(vec![
            "--page-size".into(),
            "2".into(),
            "--cursor".into(),
            cursor,
        ])
        .unwrap();
        assert_eq!(explicit.page_size, Some(2));

        let page = tw_hub::enrollment_control::HubRunListPage {
            schema_version: 1,
            hub_id: "hub-page-fixture".into(),
            snapshot_sha256: "a".repeat(64),
            page_size: 16,
            runs: vec![],
            next_cursor: None,
        };
        let json = run_list_page_json(&page).unwrap();
        assert!(!json.contains('\n'));
        assert_eq!(
            serde_json::from_str::<tw_hub::enrollment_control::HubRunListPage>(&json).unwrap(),
            page,
        );
    }

    #[test]
    fn hub_storage_parser_requires_one_explicit_root_and_has_help_mode() {
        assert_eq!(
            parse_hub_storage_usage(vec!["usage".into()]),
            Err("bundle_root_unavailable")
        );
        assert_eq!(
            parse_hub_storage_usage(vec![
                "usage".into(),
                "--bundle-root".into(),
                "/tmp/bundle".into(),
            ]),
            Ok(Some(PathBuf::from("/tmp/bundle")))
        );
        assert_eq!(
            parse_hub_storage_usage(vec![
                "usage".into(),
                "--bundle-root".into(),
                "/tmp/a".into(),
                "--bundle-root".into(),
                "/tmp/b".into(),
            ]),
            Err("unsupported hub-storage usage option")
        );
        assert_eq!(
            parse_hub_storage_usage(vec!["usage".into(), "--help".into()]),
            Ok(None)
        );
    }
    #[cfg(unix)]
    use std::io::Write;

    #[test]
    fn terminal_embedded_review_json_escapes_bidi_path_but_keeps_machine_json_valid() {
        let path = "/node/sample\u{202e}txt";
        let machine_json = serde_json::to_string(&serde_json::json!({
            "node_local_path": path,
        }))
        .unwrap();
        assert!(machine_json.contains('\u{202e}'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&machine_json).unwrap()["node_local_path"],
            path
        );

        let terminal_text = terminal_safe_json_text(&machine_json);
        assert!(!terminal_text.contains('\u{202e}'));
        assert!(terminal_text.contains("\\u{202e}"));
    }

    #[test]
    fn finish_reports_partial_publication_as_nonzero_without_rewriting_outcome() {
        assert!(finish_outcome_exit(tw_hub::hub_run_control::CaptureOutcome::Succeeded).is_ok());
        for outcome in [
            tw_hub::hub_run_control::CaptureOutcome::Failed,
            tw_hub::hub_run_control::CaptureOutcome::Cancelled,
            tw_hub::hub_run_control::CaptureOutcome::Interrupted,
        ] {
            let error = finish_outcome_exit(outcome).unwrap_err();
            assert!(error.contains(&format!("{outcome:?}")));
            assert!(error.contains("canonically published"));
        }
    }

    #[test]
    fn product_run_parser_preserves_empty_and_shell_sensitive_literal_arguments() {
        let parsed = parse_product_run_create_options(vec![
            "--config".into(),
            "hub.json".into(),
            "--node-id".into(),
            "node-exact-01".into(),
            "--profile".into(),
            "selected-calls-v1".into(),
            "--target-path".into(),
            "/node/path with spaces/sample".into(),
            "--export".into(),
            "sample_export".into(),
            "--arg".into(),
            String::new(),
            "--arg".into(),
            "two words".into(),
            "--arg".into(),
            ";|$`*?'\"".into(),
            "--duration-seconds".into(),
            "60".into(),
        ])
        .unwrap();
        assert_eq!(parsed.node_id, "node-exact-01");
        assert_eq!(parsed.path, "/node/path with spaces/sample");
        assert_eq!(parsed.export, "sample_export");
        assert_eq!(parsed.timeout_seconds, Some(60));
        assert_eq!(parsed.expected_target_sha256, None);
        assert_eq!(
            parsed.arguments,
            vec![String::new(), "two words".into(), ";|$`*?'\"".into()]
        );
    }

    #[test]
    fn product_run_parser_accepts_optional_lowercase_target_sha_and_rejects_invalid_values() {
        let digest = "a".repeat(64);
        let parsed = parse_product_run_create_options(vec![
            "--node-id".into(),
            "node-exact-01".into(),
            "--profile".into(),
            "selected-calls-v1".into(),
            "--target-path".into(),
            "/node/sample".into(),
            "--export".into(),
            "sample_export".into(),
            "--target-sha256".into(),
            digest.clone(),
        ])
        .unwrap();
        assert_eq!(
            parsed.expected_target_sha256.as_deref(),
            Some(digest.as_str())
        );

        for invalid in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
            let error = parse_product_run_create_options(vec![
                "--node-id".into(),
                "node-exact-01".into(),
                "--profile".into(),
                "selected-calls-v1".into(),
                "--target-path".into(),
                "/node/sample".into(),
                "--export".into(),
                "sample_export".into(),
                "--target-sha256".into(),
                invalid,
            ])
            .unwrap_err();
            assert_eq!(
                error,
                "target SHA-256 must be 64 lowercase hexadecimal characters"
            );
        }

        let duplicate = parse_product_run_create_options(vec![
            "--node-id".into(),
            "node-exact-01".into(),
            "--profile".into(),
            "selected-calls-v1".into(),
            "--target-path".into(),
            "/node/sample".into(),
            "--export".into(),
            "sample_export".into(),
            "--target-sha256".into(),
            digest.clone(),
            "--target-sha256".into(),
            digest,
        ])
        .unwrap_err();
        assert_eq!(duplicate, "--target-sha256 may be supplied at most once");
    }

    #[test]
    fn product_run_help_documents_optional_target_sha256() {
        assert!(PRODUCT_RUN_CREATE_HELP.contains("[--target-sha256 LOWERCASE_SHA256]"));
        assert!(PRODUCT_RUN_CREATE_HELP.contains("checked during Node planning"));
    }

    #[test]
    fn target_sha256_mismatch_diagnostic_is_safe_and_specific() {
        assert_eq!(
            planning_rejection_diagnostic(
                tw_hub::hub_run_control::RejectionReason::TargetSha256Mismatch
            ),
            "target SHA-256 mismatch"
        );
    }

    #[test]
    fn product_run_parser_requires_profile_and_rejects_mixed_or_unknown_options_safely() {
        let missing_profile = parse_product_run_create_options(vec![
            "--node-id".into(),
            "node-exact-01".into(),
            "--target-path".into(),
            "/node/sample".into(),
            "--export".into(),
            "sample_export".into(),
        ])
        .unwrap_err();
        assert!(missing_profile.contains("--profile"));

        let mixed = parse_product_run_create_options(vec![
            "--profile".into(),
            "selected-calls-v1".into(),
            "--features".into(),
            "secret-option-value".into(),
        ])
        .unwrap_err();
        assert_eq!(mixed, "unsupported option in product hub-run create");
        assert!(!mixed.contains("secret-option-value"));

        let unknown = parse_product_run_create_options(vec![
            "--profile".into(),
            "selected-calls-v1".into(),
            "--unknown-private-token".into(),
            "argv-secret-sentinel".into(),
        ])
        .unwrap_err();
        assert_eq!(unknown, "unsupported option in product hub-run create");
        assert!(!unknown.contains("argv-secret-sentinel"));

        let unsupported_profile = parse_product_run_create_options(vec![
            "--node-id".into(),
            "node-exact-01".into(),
            "--profile".into(),
            "selected-calls-v2".into(),
            "--target-path".into(),
            "/node/sample".into(),
            "--export".into(),
            "sample_export".into(),
        ])
        .unwrap_err();
        assert_eq!(
            unsupported_profile,
            "unsupported selected-calls profile identity"
        );
    }

    #[test]
    fn product_runtime_parser_requires_explicit_profile() {
        let missing = parse_node_product_runtime_options(vec![
            "--python".into(),
            "/private/python".into(),
            "--bridge".into(),
            "/private/bridge.py".into(),
            "--sensor".into(),
            "/private/sensor.js".into(),
        ])
        .unwrap_err();
        assert!(missing.contains("--profile"));

        let parsed = parse_node_product_runtime_options(vec![
            "--profile".into(),
            "selected-calls-v1".into(),
            "--python".into(),
            "/private/python".into(),
            "--bridge".into(),
            "/private/bridge.py".into(),
            "--sensor".into(),
            "/private/sensor.js".into(),
        ])
        .unwrap();
        assert_eq!(parsed.profile, "selected-calls-v1");
    }

    #[test]
    fn product_runtime_disable_parser_requires_profile_and_bounds_options() {
        let (config, profile) = parse_node_product_runtime_disable_options(vec![
            "--config".into(),
            "node.json".into(),
            "--profile".into(),
            "selected-calls-v1".into(),
        ])
        .unwrap();
        assert_eq!(config.as_deref(), Some("node.json"));
        assert_eq!(profile, "selected-calls-v1");

        let missing =
            parse_node_product_runtime_disable_options(vec!["--config".into(), "node.json".into()])
                .unwrap_err();
        assert!(missing.contains("--profile"));

        let unsupported = parse_node_product_runtime_disable_options(vec![
            "--profile".into(),
            "selected-calls-v1".into(),
            "--python".into(),
            "secret-path-sentinel".into(),
        ])
        .unwrap_err();
        assert_eq!(unsupported, "unknown option --python");
        assert!(!unsupported.contains("secret-path-sentinel"));
    }

    #[test]
    fn product_runtime_show_parser_accepts_only_one_bounded_config_without_echoing_arguments() {
        assert_eq!(
            parse_node_product_runtime_show_config(Vec::new()).unwrap(),
            None
        );
        assert_eq!(
            parse_node_product_runtime_show_config(vec!["--config".into(), "node.json".into()])
                .unwrap()
                .as_deref(),
            Some("node.json")
        );

        let duplicate = parse_node_product_runtime_show_config(vec![
            "--config".into(),
            "node.json".into(),
            "--config".into(),
            "secret-path-sentinel".into(),
        ])
        .unwrap_err();
        assert!(duplicate.contains("at most once"));
        assert!(!duplicate.contains("secret-path-sentinel"));

        let unsupported =
            parse_node_product_runtime_show_config(vec!["secret-path-sentinel".into()])
                .unwrap_err();
        assert_eq!(unsupported, "unsupported node-product-runtime show option");
    }

    #[cfg(unix)]
    fn product_runtime_show_fixture() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-runtime-show-test-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let asset_dir = root.join("assets");
        std::fs::create_dir(&asset_dir).unwrap();
        std::fs::set_permissions(&asset_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bridge = asset_dir.join("bridge.py");
        let sensor = asset_dir.join("sensor.js");
        std::fs::write(
            &bridge,
            include_bytes!("../../../integrations/frida/bridge.py"),
        )
        .unwrap();
        std::fs::write(
            &sensor,
            include_bytes!("../../../integrations/frida/agent/traceweaver-agent.js"),
        )
        .unwrap();
        std::fs::set_permissions(&bridge, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&sensor, std::fs::Permissions::from_mode(0o600)).unwrap();

        let python = root.join("python");
        std::fs::write(&python, b"test-only executable placeholder").unwrap();
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o700)).unwrap();

        let spool = root.join("spool");
        std::fs::create_dir(&spool).unwrap();
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config_path = root.join("node.json");
        let mut config = tw_hub::identity_config::NodeConfig::for_initialization().unwrap();
        config.platform = Some("linux".into());
        config.architecture = Some("x86_64".into());
        config.spool_directory = Some(spool);
        config.capability_model = Some(tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId(config.node_id.clone()),
            platform: tw_core::NodePlatform::Linux,
            architecture: "x86_64".into(),
            adapters: vec![tw_core::CaptureAdapterKind::Frida],
            capture_capabilities: [
                "calls.selected",
                "modules.lifecycle",
                tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS,
            ]
            .into_iter()
            .map(|name| tw_core::NodeCapability {
                name: name.into(),
                status: tw_core::CapabilityStatus::Available,
                detail: None,
            })
            .collect(),
            environment_capabilities: Vec::new(),
        });
        tw_hub::identity_config::create_node_config(&config_path, &config).unwrap();
        let policy_path = tw_hub::hub_run_control::create_node_product_runtime_policy(
            &config,
            python,
            bridge,
            sensor.clone(),
        )
        .unwrap();
        (root, config_path, sensor, policy_path)
    }

    #[cfg(unix)]
    fn product_runtime_show_tree_snapshot(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut pending = vec![root.to_path_buf()];
        let mut snapshot = Vec::new();
        while let Some(directory) = pending.pop() {
            let mut children = std::fs::read_dir(directory)
                .unwrap()
                .map(Result::unwrap)
                .collect::<Vec<_>>();
            children.sort_by_key(|entry| entry.file_name());
            for entry in children {
                let path = entry.path();
                let relative = path.strip_prefix(root).unwrap().to_path_buf();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    snapshot.push((relative, None));
                    pending.push(path);
                } else if kind.is_file() {
                    snapshot.push((relative, Some(std::fs::read(path).unwrap())));
                }
            }
        }
        snapshot.sort_by(|left, right| left.0.cmp(&right.0));
        snapshot
    }

    #[cfg(unix)]
    #[test]
    fn product_runtime_configure_gives_safe_python_trust_recovery_without_mutation() {
        use std::os::unix::fs::PermissionsExt;

        let (root, config_path, sensor, policy_path) = product_runtime_show_fixture();
        let bridge = root.join("assets/bridge.py");
        let writable_checkout = root.join("writable-checkout");
        std::fs::create_dir(&writable_checkout).unwrap();
        std::fs::set_permissions(&writable_checkout, std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let probe_marker = root.join("unexpected-probe");
        let untrusted_python = writable_checkout.join("python");
        std::fs::write(
            &untrusted_python,
            format!("#!/bin/sh\nprintf invoked > '{}'\n", probe_marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&untrusted_python, std::fs::Permissions::from_mode(0o700))
            .unwrap();

        let before = product_runtime_show_tree_snapshot(&root);
        let error = node_product_runtime(vec![
            "configure".into(),
            "--config".into(),
            config_path.to_string_lossy().into_owned(),
            "--profile".into(),
            "selected-calls-v1".into(),
            "--python".into(),
            untrusted_python.to_string_lossy().into_owned(),
            "--bridge".into(),
            bridge.to_string_lossy().into_owned(),
            "--sensor".into(),
            sensor.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert!(error.contains("select an already trusted absolute interpreter"));
        assert!(error.contains("outside a group/world-writable checkout"));
        assert!(error.contains("preserve its virtual-environment invocation path"));
        assert!(error.contains("Do not change permissions or symlinks"));
        assert!(!error.contains(&root.to_string_lossy().to_string()));
        assert!(!probe_marker.exists());
        assert_eq!(product_runtime_show_tree_snapshot(&root), before);

        let trusted_python = root.join("python");
        std::fs::write(
            &trusted_python,
            format!("#!/bin/sh\nprintf invoked > '{}'\n", probe_marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&trusted_python, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&sensor)
            .unwrap()
            .write_all(b"tampered")
            .unwrap();
        let before_asset_rejection = product_runtime_show_tree_snapshot(&root);
        let asset_error = node_product_runtime(vec![
            "configure".into(),
            "--config".into(),
            config_path.to_string_lossy().into_owned(),
            "--profile".into(),
            "selected-calls-v1".into(),
            "--python".into(),
            trusted_python.to_string_lossy().into_owned(),
            "--bridge".into(),
            bridge.to_string_lossy().into_owned(),
            "--sensor".into(),
            sensor.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert_eq!(
            asset_error,
            "local bridge or Sensor is untrusted or does not match this packaged build"
        );
        assert!(!probe_marker.exists());
        assert_eq!(
            product_runtime_show_tree_snapshot(&root),
            before_asset_rejection
        );
        assert!(policy_path.is_file());

        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_runtime_show_is_read_only_and_redacts_local_paths() {
        let (root, config_path, _sensor, _policy_path) = product_runtime_show_fixture();
        let before = product_runtime_show_tree_snapshot(&root);
        let report = node_product_runtime_show_report(&config_path).unwrap();
        node_product_runtime(vec![
            "show".into(),
            "--config".into(),
            config_path.to_string_lossy().into_owned(),
        ])
        .unwrap();
        let after = product_runtime_show_tree_snapshot(&root);

        assert_eq!(before, after);
        assert!(!report.contains(&root.to_string_lossy().to_string()));
        assert!(report.contains("Protected runtime policy: valid"));
        assert!(report.contains("calls.selected: available"));
        assert!(report.contains("Planning availability: unknown"));
        assert!(report.contains("Execution availability: unknown"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_runtime_disable_preserves_policy_identity_and_unrelated_capabilities() {
        let (root, config_path, _sensor, policy_path) = product_runtime_show_fixture();
        let before = tw_hub::identity_config::load_node_config(&config_path).unwrap();
        let policy_before = std::fs::read(&policy_path).unwrap();
        let tree_before_rejection = product_runtime_show_tree_snapshot(&root);
        let error = node_product_runtime(vec![
            "disable".into(),
            "--config".into(),
            config_path.to_string_lossy().into_owned(),
            "--profile".into(),
            "selected-calls-v2".into(),
        ])
        .unwrap_err();
        assert_eq!(error, "unsupported Node product runtime profile");
        assert_eq!(
            product_runtime_show_tree_snapshot(&root),
            tree_before_rejection
        );

        node_product_runtime(vec![
            "disable".into(),
            "--config".into(),
            config_path.to_string_lossy().into_owned(),
            "--profile".into(),
            "selected-calls-v1".into(),
        ])
        .unwrap();

        let after = tw_hub::identity_config::load_node_config(&config_path).unwrap();
        assert_eq!(after.node_id, before.node_id);
        assert_eq!(after.managed_enrollment, before.managed_enrollment);
        assert_eq!(std::fs::read(&policy_path).unwrap(), policy_before);
        let model = after.capability_model.as_ref().unwrap();
        assert!(model.adapters.contains(&tw_core::CaptureAdapterKind::Frida));
        assert!(model
            .capture_capabilities
            .iter()
            .all(|capability| !matches!(
                capability.name.as_str(),
                "calls.selected" | "modules.lifecycle"
            )));
        assert!(model.capture_capabilities.iter().any(|capability| {
            capability.name == tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS
        }));
        let report = node_product_runtime_show_report(&config_path).unwrap();
        assert!(report.contains("calls.selected: not declared"));
        assert!(report.contains("modules.lifecycle: not declared"));

        let config_after_first_disable = std::fs::read(&config_path).unwrap();
        node_product_runtime(vec![
            "disable".into(),
            "--config".into(),
            config_path.to_string_lossy().into_owned(),
            "--profile".into(),
            "selected-calls-v1".into(),
        ])
        .unwrap();
        assert_eq!(
            std::fs::read(&config_path).unwrap(),
            config_after_first_disable
        );
        assert_eq!(std::fs::read(&policy_path).unwrap(), policy_before);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_runtime_show_reports_missing_state_and_policy_without_creating_them() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-runtime-show-missing-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let missing_state = root.join("missing").join("spool");
        let config_path = root.join("node.json");
        let mut config = tw_hub::identity_config::NodeConfig::for_initialization().unwrap();
        config.platform = Some("linux".into());
        config.architecture = Some("x86_64".into());
        config.spool_directory = Some(missing_state.clone());
        tw_hub::identity_config::create_node_config(&config_path, &config).unwrap();

        let error = node_product_runtime_show_report(&config_path).unwrap_err();
        assert!(error.contains("state directory is missing"));
        assert!(!root.join("missing").exists());

        std::fs::create_dir_all(&missing_state).unwrap();
        std::fs::set_permissions(root.join("missing"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::set_permissions(&missing_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = node_product_runtime_show_report(&config_path).unwrap_err();
        assert!(error.contains("policy is missing; run node-product-runtime configure first"));
        assert_eq!(std::fs::read_dir(&missing_state).unwrap().count(), 0);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn product_runtime_show_redacts_malformed_node_config_details() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-runtime-show-config-redaction-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let config_path = root.join("node.json");
        let malformed = [
            (
                br#"{"schema_version":"secret-value-sentinel"}"#.as_slice(),
                "secret-value-sentinel",
            ),
            (
                br#"{"schema_version":1,"node_id":"node-a","hidden-path-sentinel":true}"#
                    .as_slice(),
                "hidden-path-sentinel",
            ),
        ];

        for (contents, sentinel) in malformed {
            std::fs::write(&config_path, contents).unwrap();
            let raw_load_error =
                tw_hub::identity_config::load_node_config(&config_path).unwrap_err();
            assert!(raw_load_error.contains(sentinel));
            let error = node_product_runtime_show_report(&config_path).unwrap_err();
            assert_eq!(
                error,
                "Node configuration is invalid or cannot be read; inspect its format, permissions, and supported schema"
            );
            assert!(!error.contains(sentinel));
            assert!(!error.contains(&root.to_string_lossy().to_string()));
        }

        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_runtime_show_refuses_malformed_policy_without_path_output() {
        let (root, config_path, _sensor, policy_path) = product_runtime_show_fixture();
        std::fs::write(&policy_path, b"{broken").unwrap();

        let error = node_product_runtime_show_report(&config_path).unwrap_err();
        assert!(error.contains("restore the protected policy from a trusted backup"));
        assert!(error.contains("do not hand-edit protected state"));
        assert!(!error.contains(&root.to_string_lossy().to_string()));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_runtime_show_refuses_stale_assets_without_exposing_paths() {
        let (root, config_path, sensor, policy_path) = product_runtime_show_fixture();
        let policy_before = std::fs::read(&policy_path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&sensor)
            .unwrap()
            .write_all(b"tampered")
            .unwrap();

        let error = node_product_runtime_show_report(&config_path).unwrap_err();
        assert!(error.contains("inspect or restore trusted local interpreter/assets"));
        assert!(!error.contains(&root.to_string_lossy().to_string()));
        assert_eq!(std::fs::read(&policy_path).unwrap(), policy_before);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn product_runtime_declaration_changes_only_selected_profile_capabilities() {
        let mut config = tw_hub::identity_config::NodeConfig::for_initialization().unwrap();
        config.platform = Some("linux".into());
        config.architecture = Some("x86_64".into());
        config.capability_model = Some(tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId(config.node_id.clone()),
            platform: tw_core::NodePlatform::Linux,
            architecture: "x86_64".into(),
            adapters: vec![tw_core::CaptureAdapterKind::Local],
            capture_capabilities: vec![
                tw_core::NodeCapability {
                    name: "capture".into(),
                    status: tw_core::CapabilityStatus::Unsupported,
                    detail: Some("existing declaration".into()),
                },
                tw_core::NodeCapability {
                    name: "calls.selected".into(),
                    status: tw_core::CapabilityStatus::Unavailable,
                    detail: Some("prior local observation".into()),
                },
                tw_core::NodeCapability {
                    name: tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS.into(),
                    status: tw_core::CapabilityStatus::Unsupported,
                    detail: Some("prior behavioral result".into()),
                },
            ],
            environment_capabilities: Vec::new(),
        });

        declare_selected_calls_product_capabilities(
            &mut config,
            tw_core::CapabilityStatus::Available,
        )
        .unwrap();
        let model = config.capability_model.unwrap();
        assert!(model.adapters.contains(&tw_core::CaptureAdapterKind::Frida));
        assert_eq!(
            model
                .capture_capabilities
                .iter()
                .find(|item| item.name == "capture")
                .unwrap()
                .detail
                .as_deref(),
            Some("existing declaration")
        );
        for name in ["calls.selected", "modules.lifecycle"] {
            let capability = model
                .capture_capabilities
                .iter()
                .find(|item| item.name == name)
                .unwrap();
            assert_eq!(capability.status, tw_core::CapabilityStatus::Available);
            assert!(capability
                .detail
                .as_deref()
                .unwrap()
                .contains("explicitly configured"));
        }
        let terminal_status = model
            .capture_capabilities
            .iter()
            .find(|capability| {
                capability.name == tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS
            })
            .unwrap();
        assert_eq!(terminal_status.status, tw_core::CapabilityStatus::Available);
        assert!(terminal_status
            .detail
            .as_deref()
            .unwrap()
            .contains("behavioral PIDFD_GET_INFO"));
        assert_eq!(model.capture_capabilities.len(), 4);
    }

    #[test]
    fn product_run_parser_enforces_argv_count_and_framed_byte_bounds() {
        let mut too_many = vec![
            "--profile".into(),
            "selected-calls-v1".into(),
            "--node-id".into(),
            "node-exact-01".into(),
            "--target-path".into(),
            "/node/sample".into(),
            "--export".into(),
            "sample_export".into(),
        ];
        for _ in 0..=tw_core::capture_profile::MAX_PRODUCT_ARGUMENTS {
            too_many.push("--arg".into());
            too_many.push(String::new());
        }
        assert!(parse_product_run_create_options(too_many)
            .unwrap_err()
            .contains("count"));

        let too_wide = vec![
            "--profile".into(),
            "selected-calls-v1".into(),
            "--node-id".into(),
            "node-exact-01".into(),
            "--target-path".into(),
            "/node/sample".into(),
            "--export".into(),
            "sample_export".into(),
            "--arg".into(),
            "x".repeat(1025),
        ];
        assert!(parse_product_run_create_options(too_wide)
            .unwrap_err()
            .contains("literal argument exceeds"));

        let too_much_framing = vec![
            "--profile".into(),
            "selected-calls-v1".into(),
            "--node-id".into(),
            "node-exact-01".into(),
            "--target-path".into(),
            "/node/sample".into(),
            "--export".into(),
            "sample_export".into(),
            "--arg".into(),
            "x".repeat(1024),
            "--arg".into(),
            "y".repeat(1024),
            "--arg".into(),
            "z".repeat(1024),
            "--arg".into(),
            "w".repeat(1024),
            "--arg".into(),
            "v".repeat(1024),
            "--arg".into(),
            "u".repeat(1024),
            "--arg".into(),
            "t".repeat(1024),
            "--arg".into(),
            "s".repeat(1024),
        ];
        assert!(parse_product_run_create_options(too_much_framing)
            .unwrap_err()
            .contains("bytes"));
    }

    #[test]
    fn product_mode_detection_does_not_treat_legacy_option_values_as_flags() {
        assert!(!is_product_run_create(&[
            "--config".into(),
            "--profile".into(),
            "--features".into(),
            "calls.selected".into(),
        ]));
        assert!(is_product_run_create(&[
            "--profile".into(),
            "selected-calls-v1".into(),
            "--features".into(),
            "calls.selected".into(),
        ]));
    }

    #[test]
    fn show_compact_format_parser_accepts_exact_token() {
        let options = parse_run_show_options(vec![
            "--config".into(),
            "hub.json".into(),
            "--id".into(),
            "run-review".into(),
            "--format".into(),
            "json-compact".into(),
        ])
        .unwrap();
        assert_eq!(options.config.as_deref(), Some("hub.json"));
        assert_eq!(options.run_id, "run-review");
        assert_eq!(options.format, "json-compact");
    }

    fn next_step_review(
        control_state: tw_hub::HubRunState,
        publication_state: tw_hub::hub_run_control::PublicationReviewState,
    ) -> tw_hub::hub_run_control::HubRunReview {
        use tw_hub::hub_run_control::{PublicationReview, RunPlanningReview};
        let capture_request = serde_json::from_value(serde_json::json!({
            "profile_name": "selected-calls-v1",
            "profile_version": 1,
            "profile_definition_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "abi": "sysv64-u64-u32",
            "node_local_path": "/untrusted/path",
            "export_name": "untrusted-export",
            "argv_count": 1,
            "argv_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "requested_capabilities": ["calls.selected"],
            "requested_limits": {
                "string_bytes": 4096,
                "memory_bytes": 1024,
                "stack_frames": 16,
                "timeout_seconds": 60
            }
        }))
        .expect("bounded guidance request fixture is valid");
        tw_hub::hub_run_control::HubRunReview {
            schema_version: 1,
            run_id: "run-guidance".into(),
            node_id: "node-guidance".into(),
            target_id: "target-guidance".into(),
            assignment_fingerprint: "a".repeat(64),
            capture_request: Some(capture_request),
            product_planning_identity: None,
            execution_authorized: false,
            requested_capabilities: vec!["calls.selected".into()],
            requested_limits: tw_core::CapturePlanLimits {
                string_bytes: 4096,
                memory_bytes: 1024,
                stack_frames: 16,
                timeout_seconds: 60,
            },
            planning: RunPlanningReview::Unavailable,
            control_state,
            outcome: None,
            completeness: None,
            publication: PublicationReview {
                state: publication_state,
                completed: None,
                content_identity: None,
            },
        }
    }

    #[test]
    fn next_step_guidance_covers_product_control_states_conservatively() {
        use tw_hub::hub_run_control::PublicationReviewState as Pub;
        use tw_hub::HubRunState as State;

        let cases = [
            (State::Created, "Owner: assign this Run to its selected Node."),
            (State::Assigned, "Node: review and submit the Run plan with node-run-control."),
            (State::CaptureStarting, "Wait for Node progress, then review the Run again; cancel explicitly if needed."),
            (State::Capturing, "Wait for Node progress, then review the Run again; cancel explicitly if needed."),
            (State::DeliveryPending, "Node: verify current Run ownership before resuming retained delivery; then review again."),
            (State::CancelRequested, "Wait for Node cancellation and owned cleanup confirmation, then review again."),
            (State::CaptureEnded, "Terminal outcome is unavailable; inspect retained Run history before taking action."),
            (State::CaptureFailed, "Terminal outcome is unavailable; inspect retained Run history before taking action."),
            (State::CaptureInterrupted, "Terminal outcome is unavailable; inspect retained Run history before taking action."),
            (State::Cancelled, "Terminal outcome is unavailable; inspect retained Run history before taking action."),
            (State::Rejected, "Owner: review the rejection and resolve its reported cause (request or Node prerequisite) before creating a new Run."),
        ];
        for (state, expected) in cases {
            assert_eq!(
                product_run_next_step_guidance(&next_step_review(state, Pub::NoReceipt)),
                expected,
                "{state:?}"
            );
        }
    }

    #[test]
    fn next_step_guidance_distinguishes_planning_authorization_and_publication() {
        use tw_hub::hub_run_control::{PublicationReviewState as Pub, RunPlanningReview};
        use tw_hub::HubRunState as State;

        let mut review = next_step_review(State::Accepted, Pub::NoReceipt);
        assert_eq!(
            product_run_next_step_guidance(&review),
            "Node: submit the Run plan with node-run-control, then review the result."
        );
        review.planning = RunPlanningReview::Rejected {
            reason: tw_hub::hub_run_control::RejectionReason::InvalidAssignment,
        };
        assert_eq!(
            product_run_next_step_guidance(&review),
            "Owner: review the rejection and resolve its reported cause (request or Node prerequisite) before creating a new Run."
        );
        review.planning = RunPlanningReview::Accepted {
            node_capture_capabilities: vec![],
            plan: Box::new(tw_core::EffectiveCapturePlan {
                requested_capabilities: vec![],
                enabled_capabilities: vec![],
                unavailable_capabilities: vec![],
                string_bytes: 4096,
                memory_bytes: 1024,
                stack_frames: 16,
                timeout_seconds: 60,
                capture_truth: None,
            }),
        };
        assert!(product_run_next_step_guidance(&review).contains("explicitly authorize execution"));
        review.execution_authorized = true;
        assert!(product_run_next_step_guidance(&review)
            .contains("execute the explicitly authorized Run"));

        for (publication, expected) in [
            (Pub::ServiceUnavailable, "Publication status is unavailable"),
            (Pub::NotInspected, "Publication status is unavailable"),
            (Pub::Prepared, "review the prepared publication"),
            (Pub::Published, "Publication is recorded"),
        ] {
            review.control_state = State::CaptureEnded;
            review.publication.state = publication;
            assert!(
                product_run_next_step_guidance(&review).contains(expected),
                "{publication:?}"
            );
        }
        review.publication.state = Pub::NoReceipt;
        review.control_state = State::CaptureEnded;
        review.outcome = Some(tw_hub::hub_run_control::CaptureOutcomeReview {
            outcome: tw_hub::hub_run_control::CaptureOutcome::Succeeded,
            classification: tw_hub::hub_run_control::CaptureFailureClass::None,
            source: tw_hub::hub_run_control::CaptureFailureSource::NodeAdapter,
            accepted_evidence: true,
            backend_ready: true,
            final_sequence: Some(1),
            delivery_drained: true,
            cleanup_confirmed: true,
        });
        assert!(product_run_next_step_guidance(&review).contains("finalize if eligible"));
    }

    #[test]
    fn next_step_guidance_uses_fixed_legacy_and_unexpected_state_fallbacks() {
        use tw_hub::hub_run_control::PublicationReviewState as Pub;
        use tw_hub::HubRunState as State;

        let mut review = next_step_review(State::Active, Pub::NoReceipt);
        for state in [State::Active, State::Completed, State::Aborted] {
            review.control_state = state;
            assert_eq!(
                product_run_next_step_guidance(&review),
                "Legacy or unexpected Run state: inspect retained history and choose the matching workflow.",
                "{state:?}"
            );
        }
        review.capture_request = None;
        assert_eq!(
            product_run_next_step_guidance(&review),
            "Legacy Run: inspect its history and use the matching legacy workflow."
        );
        assert!(!product_run_next_step_guidance(&review).contains("/untrusted/path"));
        assert!(!product_run_next_step_guidance(&review).contains("untrusted-export"));
    }

    #[test]
    fn show_compact_format_round_trips_full_review() {
        use tw_hub::hub_run_control::{
            CaptureFailureClass, CaptureFailureSource, CaptureOutcome, CaptureOutcomeReview,
            HubRunReview, PublicationReview, PublicationReviewState, RunPlanningReview,
        };
        let limits = tw_core::CapturePlanLimits {
            string_bytes: 4096,
            memory_bytes: 1024,
            stack_frames: 16,
            timeout_seconds: 600,
        };
        let plan = tw_core::EffectiveCapturePlan {
            requested_capabilities: vec!["modules.lifecycle".into()],
            enabled_capabilities: vec!["modules.lifecycle".into()],
            unavailable_capabilities: vec![],
            string_bytes: limits.string_bytes,
            memory_bytes: limits.memory_bytes,
            stack_frames: limits.stack_frames,
            timeout_seconds: limits.timeout_seconds,
            capture_truth: Some(tw_core::CapturePlanTruth {
                schema_version: tw_core::CAPTURE_PLAN_TRUTH_VERSION,
                adapter_kind: tw_core::CaptureAdapterKind::Frida,
                adapter_version: "frida-adapter-v1".into(),
                collector_version: "sensor-v1".into(),
                collector_sha256: "a".repeat(64),
                node_platform: tw_core::NodePlatform::Linux,
                node_architecture: "x86_64".into(),
                target_platform: Some(tw_core::NodePlatform::Linux),
                target_architecture: Some("x86_64".into()),
                target_sha256: Some("b".repeat(64)),
                runtime_version: Some("17.17.0".into()),
                target_mode: tw_core::CaptureTargetMode::Spawn,
                budget_profile: tw_core::CaptureBudgetProfile::BoundedObservationV1,
                requested_limits: limits.clone(),
                effective_limits: limits.clone(),
                features: vec![tw_core::CaptureFeatureTruth {
                    name: "modules.lifecycle".into(),
                    requested: true,
                    sensor_supported: true,
                    available: true,
                    enabled: true,
                    reason: None,
                }],
                layers: [
                    tw_core::CapturePlanLayer::Node,
                    tw_core::CapturePlanLayer::Adapter,
                    tw_core::CapturePlanLayer::Interpreter,
                    tw_core::CapturePlanLayer::Runtime,
                    tw_core::CapturePlanLayer::AdapterAsset,
                    tw_core::CapturePlanLayer::CollectorAsset,
                    tw_core::CapturePlanLayer::Target,
                    tw_core::CapturePlanLayer::Sensor,
                ]
                .into_iter()
                .map(|layer| tw_core::CaptureLayerTruth {
                    layer,
                    available: true,
                    reason: None,
                })
                .collect(),
                node_capability_requirements: vec![],
                sensor_activation_configurable: true,
                runtime_hook_readiness_established: false,
                execution_ready: false,
                reasons: vec![],
            }),
        };
        plan.validate().unwrap();
        let review = HubRunReview {
            schema_version: 1,
            run_id: "run-review".into(),
            node_id: "node-review".into(),
            target_id: "dynamic_loading_linux_x86_64".into(),
            assignment_fingerprint: "c".repeat(64),
            capture_request: None,
            product_planning_identity: None,
            execution_authorized: false,
            requested_capabilities: plan.requested_capabilities.clone(),
            requested_limits: limits,
            planning: RunPlanningReview::Accepted {
                node_capture_capabilities: vec![tw_core::NodeCapability {
                    name: "modules.lifecycle".into(),
                    status: tw_core::CapabilityStatus::Available,
                    detail: Some("Module lifecycle observations".into()),
                }],
                plan: Box::new(plan),
            },
            control_state: tw_hub::HubRunState::Cancelled,
            outcome: Some(CaptureOutcomeReview {
                outcome: CaptureOutcome::Cancelled,
                classification: CaptureFailureClass::Cancellation,
                source: CaptureFailureSource::Cancellation,
                accepted_evidence: true,
                backend_ready: true,
                final_sequence: Some(10),
                delivery_drained: true,
                cleanup_confirmed: true,
            }),
            completeness: Some(false),
            publication: PublicationReview {
                state: PublicationReviewState::Published,
                completed: Some(false),
                content_identity: Some(tw_core::BundleContentIdentity {
                    algorithm: "sha256".into(),
                    digest: "d".repeat(64),
                }),
            },
        };
        let pretty = safe_run_review_json(&review).unwrap();
        let compact = safe_compact_run_review_json(&review).unwrap();
        assert_eq!(
            serde_json::from_str::<HubRunReview>(&pretty).unwrap(),
            review
        );
        assert_eq!(
            serde_json::from_str::<HubRunReview>(&compact).unwrap(),
            review
        );
        assert!(!compact.contains('\n'));
        let stdout = format!("{compact}\n");
        assert_eq!(stdout.lines().count(), 1);
        assert!(stdout.ends_with('\n'));
    }

    #[test]
    fn show_parser_rejects_secret_like_unknown_flags_without_echoing_them() {
        let error = parse_run_show_options(vec![
            "--id".into(),
            "run-01".into(),
            "--operator-token-secret".into(),
            "do-not-echo-this".into(),
        ])
        .unwrap_err();
        assert_eq!(error, "unsupported option in hub-run show");
        assert!(!error.contains("operator-token-secret"));
        assert!(!error.contains("do-not-echo-this"));
    }

    #[test]
    fn show_parser_is_bounded_and_terminal_text_escapes_controls_and_bidi() {
        let parsed = parse_run_show_options(vec![
            "--config".into(),
            "hub.json".into(),
            "--id".into(),
            "run-01".into(),
            "--format".into(),
            "json".into(),
        ])
        .unwrap();
        assert_eq!(parsed.config.as_deref(), Some("hub.json"));
        assert_eq!(parsed.run_id, "run-01");
        assert_eq!(parsed.format, "json");
        assert_eq!(
            escape_terminal_text("path\n\u{001b}[31m\u{202e}x"),
            "path\\u{a}\\u{1b}[31m\\u{202e}x"
        );
    }

    #[test]
    fn invitation_bundle_success_path_escapes_terminal_controls_and_bidi() {
        let path = Path::new("/tmp/invitation\n\u{001b}[31m\u{202e}.json");
        let output = render_invitation_bundle_saved(path);
        assert_eq!(
            output,
            "Invitation bundle saved at /tmp/invitation\\u{a}\\u{1b}[31m\\u{202e}.json"
        );
        assert!(!output.contains('\n'));
        assert!(!output.contains('\u{001b}'));
        assert!(!output.contains('\u{202e}'));
    }

    #[cfg(unix)]
    #[test]
    fn replayed_delivery_pending_run_is_interrupted_not_ended() {
        assert!(
            tw_hub::managed_capture::should_mark_capture_interrupted_after_replay(
                tw_hub::HubRunState::DeliveryPending
            )
        );
        assert!(
            tw_hub::managed_capture::should_mark_capture_interrupted_after_replay(
                tw_hub::HubRunState::CaptureStarting
            )
        );
        assert!(
            tw_hub::managed_capture::should_mark_capture_interrupted_after_replay(
                tw_hub::HubRunState::Capturing
            )
        );
        assert!(
            !tw_hub::managed_capture::should_mark_capture_interrupted_after_replay(
                tw_hub::HubRunState::CaptureEnded
            )
        );
        assert!(
            !tw_hub::managed_capture::should_mark_capture_interrupted_after_replay(
                tw_hub::HubRunState::CaptureFailed
            )
        );
    }

    #[test]
    fn hub_enroll_cli_bounds_arguments_and_keeps_codes_out_of_safe_views() {
        let (operation, mut values) = parse_hub_enroll_arguments(vec![
            "create".into(),
            "--config".into(),
            "hub.json".into(),
            "--name".into(),
            "lab-node".into(),
        ])
        .unwrap();
        assert_eq!(operation, "create");
        assert_eq!(
            optional_once(&mut values, "--config").unwrap().as_deref(),
            Some("hub.json")
        );
        assert_eq!(
            optional_once(&mut values, "--name").unwrap().as_deref(),
            Some("lab-node")
        );
        no_remaining_options(values).unwrap();

        let (operation, mut values) = parse_hub_enroll_arguments(vec![
            "approve".into(),
            "--id".into(),
            "inv-0123456789abcdef0123456789abcdef".into(),
            "--request-id".into(),
            "req-0123456789abcdef0123456789abcdef".into(),
            "--public-key-sha256".into(),
            "a".repeat(64),
        ])
        .unwrap();
        assert_eq!(operation, "approve");
        assert_eq!(
            required_once(&mut values, "--request-id").unwrap(),
            "req-0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            required_once(&mut values, "--public-key-sha256").unwrap(),
            "a".repeat(64)
        );
        assert!(parse_hub_enroll_arguments(vec![
            "reject".into(),
            "--id".into(),
            "inv-0123456789abcdef0123456789abcdef".into(),
            "--request-id".into(),
            "req-0123456789abcdef0123456789abcdef".into(),
            "--public-key-sha256".into(),
            "A".repeat(64),
        ])
        .is_ok());
        let secret = "qwertyuiopasdfghjklzxcvbnm1234567890ABCDE";
        let error =
            parse_hub_enroll_arguments(vec!["create".into(), "--code".into(), secret.into()])
                .err()
                .unwrap();
        assert!(!error.contains(secret));
        let error = parse_hub_enroll_arguments(vec!["show".into(), secret.into()])
            .err()
            .unwrap();
        assert!(!error.contains(secret));
        assert_eq!(error, "unsupported hub-enroll argument");
        assert!(parse_hub_enroll_arguments(vec![
            "create".into(),
            "--name".into(),
            "x".repeat(4097),
        ])
        .is_err());

        let invitation = tw_hub::enrollment_invitation::CreatedInvitation {
            invitation_id: "inv-0123456789abcdef0123456789abcdef".into(),
            code: zeroize::Zeroizing::new(secret.to_owned()),
            created_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_000_600,
            bootstrap: tw_hub::enrollment_invitation::HubBootstrapView {
                hub_id: "hub-0123456789abcdef0123456789abcdef".into(),
                endpoint: "https://127.0.0.1:7443".into(),
                expected_tls_server_name: "127.0.0.1".into(),
                ca_certificate_sha256: "a".repeat(64),
                server_spki_sha256: "b".repeat(64),
            },
        };
        let create_output = render_created_invitation(&invitation, Some("lab-node"));
        assert_eq!(create_output.matches(secret).count(), 1);
        assert!(create_output.contains("Hub CA certificate SHA-256"));
        assert!(create_output.contains("Expected TLS server name"));
        assert!(create_output.contains("operator-authenticated channel"));

        let view = tw_hub::enrollment_invitation::InvitationView {
            invitation_id: invitation.invitation_id.clone(),
            created_at_unix: invitation.created_at_unix,
            expires_at_unix: invitation.expires_at_unix,
            state: tw_hub::enrollment_invitation::InvitationState::Created,
            display_name: Some("lab-node".into()),
            pending: None,
            approval: None,
            rejected_at_unix: None,
        };
        let list_or_show_output = render_invitation_view(&view);
        assert!(!list_or_show_output.contains(secret));
        assert!(!format!("{view:?}").contains(secret));

        let hostile_view = tw_hub::enrollment_invitation::InvitationView {
            display_name: Some("lab\u{1b}[31m\nlabel".into()),
            pending: Some(tw_hub::enrollment_invitation::PendingEnrollmentView {
                request_id: "req-0123456789abcdef0123456789abcdef".into(),
                protocol_version: 1,
                requested_alias: "node\u{202e}txt\u{200b}\u{2028}".into(),
                csr_sha256: "c".repeat(64),
                public_key_sha256: "d".repeat(64),
                first_presented_at_unix: 1_700_000_001,
                approval_deadline_unix: 1_700_000_601,
            }),
            ..view
        };
        let safe_terminal_output = render_invitation_view(&hostile_view);
        assert!(!safe_terminal_output.contains('\u{1b}'));
        assert!(!safe_terminal_output.contains('\u{202e}'));
        assert!(!safe_terminal_output.contains('\u{200b}'));
        assert!(!safe_terminal_output.contains('\u{2028}'));
        assert!(safe_terminal_output.contains("\\u{1b}"));
        assert!(safe_terminal_output.contains("\\u{202e}"));
        assert!(safe_terminal_output.contains("\\u{200b}"));
        assert!(safe_terminal_output.contains("\\u{2028}"));
        assert!(safe_terminal_output.contains("\\u{a}label"));
    }

    #[test]
    fn hub_init_cli_parses_bounded_identity_and_rejects_invalid_options() {
        let config =
            std::env::temp_dir().join(format!("tw-hub-init-cli-{}-hub.json", std::process::id()));
        let path = config.to_string_lossy().into_owned();
        let loopback = parse_hub_init_options(vec!["--config".into(), path.clone()]).unwrap();
        assert_eq!(loopback.init.config_path, config);
        assert_eq!(loopback.init.listen_address.to_string(), "127.0.0.1:7443");
        assert!(loopback.init.dns_sans.is_empty());
        assert!(loopback.init.enrollment_listen_address.is_none());
        let enrollment = parse_hub_init_options(vec![
            "--config".into(),
            path.clone(),
            "--enrollment-listen".into(),
            "127.0.0.1:7444".into(),
        ])
        .unwrap();
        assert_eq!(
            enrollment
                .init
                .enrollment_listen_address
                .unwrap()
                .to_string(),
            "127.0.0.1:7444"
        );
        assert!(parse_hub_init_options(vec![
            "--config".into(),
            path.clone(),
            "--enrollment-listen".into(),
            "not-an-address".into()
        ])
        .is_err());
        assert!(loopback.init.ip_sans.is_empty());
        assert!(loopback.ca_passphrase_file.is_none());
        let with_file = parse_hub_init_options(vec![
            "--config".into(),
            path.clone(),
            "--ca-passphrase-file".into(),
            "ca-passphrase.txt".into(),
        ])
        .unwrap();
        assert_eq!(
            with_file.ca_passphrase_file.as_deref(),
            Some(Path::new("ca-passphrase.txt"))
        );

        let remote = vec![
            "--config".into(),
            path.clone(),
            "--listen".into(),
            "192.0.2.5:7443".into(),
            "--dns-san".into(),
            "hub.example.test".into(),
            "--ip-san".into(),
            "192.0.2.5".into(),
        ];
        let parsed = parse_hub_init_options(remote).unwrap();
        assert_eq!(parsed.init.dns_sans, vec!["hub.example.test"]);
        assert_eq!(parsed.init.ip_sans[0].to_string(), "192.0.2.5");

        assert!(parse_hub_init_options(vec![
            "--config".into(),
            path.clone(),
            "--listen".into(),
            "192.0.2.5:7443".into(),
        ])
        .is_err());
        assert!(parse_hub_init_options(vec![
            "--config".into(),
            path.clone(),
            "--dns-san".into(),
            "*.example.test".into(),
        ])
        .is_err());
        assert!(parse_hub_init_options(vec![
            "--config".into(),
            path.clone(),
            "--ip-san".into(),
            "not-an-ip".into(),
        ])
        .is_err());
        assert!(parse_hub_init_options(vec![
            "--config".into(),
            path.clone(),
            "--config".into(),
            path,
        ])
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn hub_init_rejects_long_analyst_socket_before_passphrase_read_or_writes() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("tw-hub-long-socket-{nonce}"));
        let parent = root.join("x".repeat(100));
        let config = parent.join("hub.json");
        let error = hub_init(vec![
            "--config".into(),
            config.to_string_lossy().into_owned(),
            "--ca-passphrase-file".into(),
            parent
                .join("absent-passphrase")
                .to_string_lossy()
                .into_owned(),
        ])
        .unwrap_err();
        assert_eq!(
            error,
            "Hub analyst socket path exceeds the Unix-domain limit; choose a shorter --config path"
        );
        assert!(!parent.exists());
        assert!(!parent.join("hub-pki").exists());
        assert!(!config.exists());
    }
    #[test]
    fn hub_init_passphrase_file_is_bounded_and_not_reported() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-hub-passphrase-cli-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let file = root.join("ca-passphrase");
        fs::write(&file, b"test-secret-passphrase\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            read_ca_passphrase_file(&file).unwrap().as_str(),
            "test-secret-passphrase"
        );
        fs::write(&file, vec![b'x'; 1025]).unwrap();
        let error = read_ca_passphrase_file(&file).unwrap_err();
        assert!(!error.contains("test-secret-passphrase"));
        assert!(error.contains("1024"));
        let mut prefix_with_extra = vec![b'x'; 1024];
        prefix_with_extra.extend_from_slice(b"\r\nextra");
        fs::write(&file, prefix_with_extra).unwrap();
        assert!(read_ca_passphrase_file(&file).is_err());
        fs::write(&file, vec![b'x'; 1024]).unwrap();
        assert_eq!(read_ca_passphrase_file(&file).unwrap().len(), 1024);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            fs::write(&file, b"test-secret-passphrase").unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_ca_passphrase_file(&file).is_err());
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            let link = root.join("linked-passphrase");
            symlink(&file, &link).unwrap();
            assert!(read_ca_passphrase_file(&link).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_config_is_inspected_before_mtls_startup() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-hub-managed-startup-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("hub.json");
        let options = tw_hub::managed_pki::HubInitOptions::loopback(config_path.clone());
        tw_hub::managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap();
        let mut args = BTreeMap::from([(
            "--config".to_owned(),
            vec![config_path.to_string_lossy().into_owned()],
        )]);
        let config = load_hub_configuration(&mut args).unwrap().unwrap();
        assert!(args.is_empty());
        let server_key = config.server_private_key.unwrap();
        fs::write(server_key.as_path(), b"invalid private key").unwrap();
        let mut args = BTreeMap::from([(
            "--config".to_owned(),
            vec![config_path.to_string_lossy().into_owned()],
        )]);
        assert!(load_hub_configuration(&mut args).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn manual_m6_config_keeps_static_trust_configuration() {
        let root = std::env::temp_dir().join(format!("tw-m6-config-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("hub.json");
        let mut config = tw_hub::identity_config::HubConfig::for_initialization().unwrap();
        config.listen_address = Some("127.0.0.1:50051".into());
        config.trust_registry = Some(root.join("trust-registry.json"));
        tw_hub::identity_config::create_hub_config(&config_path, &config).unwrap();
        let mut args = BTreeMap::new();
        args.insert(
            "--config".to_owned(),
            vec![config_path.to_string_lossy().into_owned()],
        );
        let loaded = load_hub_configuration(&mut args).unwrap().unwrap();
        assert!(!has_managed_pki_state(&loaded));
        assert_eq!(loaded.trust_registry, config.trust_registry);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn manual_m6_mtls_cli_keeps_static_node_bindings() {
        let root = std::env::temp_dir().join(format!("tw-m6-mtls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("hub.json");
        let options = tw_hub::managed_pki::HubInitOptions::loopback(config_path.clone());
        tw_hub::managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap();
        let mut config = tw_hub::identity_config::load_hub_config(&config_path).unwrap();
        config.managed_ca_private_key = None;
        config.managed_ca_private_key_sha256 = None;
        config.managed_server_spki_sha256 = None;
        tw_hub::identity_config::save_hub_config(&config_path, &config).unwrap();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = probe.local_addr().unwrap();
        let error = mtls_serve(
            Some(address.to_string()),
            vec![
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
                "--node-binding".into(),
                format!("node-legacy={}", "a".repeat(64)),
            ],
        )
        .await
        .unwrap_err();
        assert!(!error.to_string().contains("managed"));
        drop(probe);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn managed_mtls_cli_rejects_tls_and_listen_overrides() {
        let root = std::env::temp_dir().join(format!("tw-managed-override-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("hub.json");
        let options = tw_hub::managed_pki::HubInitOptions::loopback(config_path.clone());
        tw_hub::managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap();
        let tls_error = mtls_serve(
            None,
            vec![
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
                "--server-cert".into(),
                "replacement.pem".into(),
            ],
        )
        .await
        .unwrap_err();
        assert!(tls_error.to_string().contains("TLS identity is fixed"));
        let address_error = mtls_serve(
            Some("127.0.0.1:7444".into()),
            vec![
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
            ],
        )
        .await
        .unwrap_err();
        assert!(address_error.to_string().contains("address is fixed"));
        fs::remove_dir_all(root).unwrap();
    }

    fn delivery_options(root: &std::path::Path, mode: &str) -> Vec<String> {
        let ca = root.join("ca.pem");
        let certificate = root.join("node.pem");
        let key = root.join("node.key");
        std::fs::write(&ca, b"test-ca").unwrap();
        std::fs::write(&certificate, b"test-certificate").unwrap();
        std::fs::write(&key, b"test-private-key").unwrap();
        vec![
            "--hub-ca".into(),
            ca.to_string_lossy().into_owned(),
            "--node-cert".into(),
            certificate.to_string_lossy().into_owned(),
            "--node-key".into(),
            key.to_string_lossy().into_owned(),
            "--server-name".into(),
            "localhost".into(),
            "--node-id".into(),
            "node-validation".into(),
            "--node-version".into(),
            "test".into(),
            "--platform".into(),
            "linux".into(),
            "--architecture".into(),
            "x64".into(),
            "--run-id".into(),
            "run-validation".into(),
            "--node-session-id".into(),
            "session-validation".into(),
            "--spool-dir".into(),
            root.join("spool").to_string_lossy().into_owned(),
            "--mode".into(),
            mode.into(),
        ]
    }

    #[test]
    fn option_parser_rejects_missing_unknown_and_duplicate_required_values() {
        assert!(option_values(vec!["--unexpected".into(), "value".into()], &["--known"]).is_err());
        assert!(option_values(vec!["--known".into()], &["--known"]).is_err());
        let mut values = option_values(
            vec![
                "--known".into(),
                "one".into(),
                "--known".into(),
                "two".into(),
            ],
            &["--known"],
        )
        .unwrap();
        assert!(required_once(&mut values, "--known").is_err());
    }

    #[test]
    fn bounded_file_rejects_empty_and_oversized_input() {
        let root = std::env::temp_dir().join(format!("tw-mtls-options-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let empty = root.join("empty.pem");
        std::fs::write(&empty, []).unwrap();
        assert!(bounded_file(empty.to_str().unwrap()).is_err());
        let oversized = root.join("large.pem");
        std::fs::write(&oversized, vec![0u8; MAX_TLS_PEM_FILE_BYTES + 1]).unwrap();
        assert!(bounded_file(oversized.to_str().unwrap()).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn delivery_validation_config_and_bounded_synthetic_spool_are_deterministic() {
        let root =
            std::env::temp_dir().join(format!("tw-node-delivery-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let arguments = NodeDeliveryArguments::parse(
            "https://localhost:7443".into(),
            delivery_options(&root, "stage"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(arguments.mode, DeliveryValidationMode::Stage);
        let mut spool = open_validation_spool(&arguments).unwrap();
        stage_validation_deliveries(&mut spool, &arguments).unwrap();
        assert_eq!(spool.entries().len(), 3);
        assert_eq!(
            spool
                .entries()
                .iter()
                .map(|entry| entry.stream_sequence)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(spool.entries().iter().all(|entry| {
            entry.collector_message.len() <= tw_hub::MAX_ADAPTER_LINE_BYTES
                && entry.payload_sha256 == tw_core::sha256_hex(&entry.collector_message)
        }));
        assert!(stage_validation_deliveries(&mut spool, &arguments).is_err());
        drop(spool);
        let reopened = open_validation_spool(&arguments).unwrap();
        assert_eq!(reopened.entries().len(), 3);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn delivery_validation_rejects_non_https_and_invalid_mode() {
        let root = std::env::temp_dir().join(format!(
            "tw-node-delivery-cli-invalid-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(NodeDeliveryArguments::parse(
            "http://localhost:7443".into(),
            delivery_options(&root, "stage"),
            None,
            None,
        )
        .is_err());
        assert!(NodeDeliveryArguments::parse(
            "https://localhost:7443".into(),
            delivery_options(&root, "unexpected"),
            None,
            None,
        )
        .is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn configured_node_options_apply_cli_over_persisted_precedence() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("tw-node-config-cli-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let hub_ca = root.join("persisted-ca.pem");
        let certificate = root.join("persisted-node.pem");
        let private_key = root.join("persisted-node.key");
        let cli_ca = root.join("cli-ca.pem");
        for path in [&hub_ca, &certificate, &private_key, &cli_ca] {
            std::fs::write(path, b"fixture").unwrap();
        }
        let mut config = tw_hub::identity_config::NodeConfig::for_initialization().unwrap();
        config.hub_endpoint = Some("https://stored.example:7443".into());
        config.hub_ca = Some(tw_hub::identity_config::CredentialFileRef::new(hub_ca).unwrap());
        config.node_certificate =
            Some(tw_hub::identity_config::CredentialFileRef::new(certificate).unwrap());
        config.node_private_key =
            Some(tw_hub::identity_config::CredentialFileRef::new(private_key).unwrap());
        config.expected_server_name = Some("stored.example".into());
        config.node_version = Some("persisted-version".into());
        config.platform = Some("persisted-platform".into());
        config.architecture = Some("persisted-architecture".into());
        let config_path = root.join("node.json");
        config.spool_directory = Some(root.join("config-spool"));
        tw_hub::identity_config::create_node_config(&config_path, &config).unwrap();
        assert!(resolve_node_identity(Some("node-replacement".into()), Some(&config)).is_err());
        assert_eq!(
            resolve_node_identity(Some("node-manual".into()), None).unwrap(),
            "node-manual"
        );
        let mismatch = configured_node_options(
            None,
            vec![
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
                "--node-id".into(),
                "node-replacement".into(),
                "--run-id".into(),
                "run-validation".into(),
                "--node-session-id".into(),
                "session-validation".into(),
                "--mode".into(),
                "stage".into(),
            ],
            true,
        );
        assert!(mismatch.is_err());
        assert!(!root.join("config-spool").exists());

        let configured = configured_node_options(
            Some("https://cli.example:8443".into()),
            vec![
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
                "--hub-ca".into(),
                cli_ca.to_string_lossy().into_owned(),
                "--node-id".into(),
                config.node_id.clone(),
                "--node-version".into(),
                "cli-version".into(),
            ],
            false,
        )
        .unwrap();
        assert_eq!(configured.endpoint, "https://cli.example:8443");
        let values = option_values(
            configured.options,
            &[
                "--hub-ca",
                "--node-cert",
                "--node-key",
                "--server-name",
                "--node-id",
                "--node-version",
                "--platform",
                "--architecture",
            ],
        )
        .unwrap();
        assert_eq!(values["--node-id"][0], config.node_id);
        assert_eq!(values["--node-version"][0], "cli-version");
        assert_eq!(values["--server-name"][0], "stored.example");
        assert_eq!(PathBuf::from(&values["--hub-ca"][0]), cli_ca);
        assert_eq!(values["--platform"][0], "persisted-platform");
        let (positional, rest) = split_optional_positional(vec!["--config".into(), "x".into()]);
        assert_eq!(positional, None);
        assert_eq!(rest, vec!["--config", "x"]);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn managed_node_cli_identity_overrides_are_rejected_before_credential_use() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "tw-managed-node-cli-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = tw_hub::identity_config::NodeConfig::for_initialization().unwrap();
        config.hub_endpoint = Some("https://hub.example:7443".into());
        config.hub_ca =
            Some(tw_hub::identity_config::CredentialFileRef::new(root.join("ca.pem")).unwrap());
        config.node_certificate = Some(
            tw_hub::identity_config::CredentialFileRef::new(root.join("node-cert.pem")).unwrap(),
        );
        config.node_private_key = Some(
            tw_hub::identity_config::CredentialFileRef::new(root.join("node-key.pem")).unwrap(),
        );
        config.expected_server_name = Some("hub.example".into());
        config.node_version = Some("0.1.0".into());
        config.platform = Some("linux".into());
        config.architecture = Some(std::env::consts::ARCH.into());
        config.managed_enrollment = Some(tw_hub::identity_config::ManagedNodeMetadata {
            schema_version: 1,
            hub_id: format!("hub-{}", "0".repeat(32)),
            invitation_id: format!("inv-{}", "0".repeat(32)),
            request_id: format!("req-{}", "0".repeat(32)),
            public_key_sha256: "0".repeat(64),
            node_certificate_sha256: "0".repeat(64),
            hub_ca_sha256: "0".repeat(64),
            hub_server_spki_sha256: "0".repeat(64),
        });
        config.capability_model = Some(tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId(config.node_id.clone()),
            platform: tw_core::NodePlatform::Linux,
            architecture: std::env::consts::ARCH.into(),
            adapters: vec![tw_core::CaptureAdapterKind::Local],
            capture_capabilities: vec![tw_core::NodeCapability {
                name: "capture".into(),
                status: tw_core::CapabilityStatus::Unsupported,
                detail: Some("CLI override regression fixture".into()),
            }],
            environment_capabilities: Vec::new(),
        });
        let config_path = root.join("node.json");
        tw_hub::identity_config::create_node_config(&config_path, &config).unwrap();

        let rejected = configured_node_options(
            Some("https://attacker.example:7443".into()),
            vec![
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
                "--node-id".into(),
                config.node_id.clone(),
            ],
            false,
        )
        .err()
        .expect("managed identity override is rejected");
        assert!(rejected.contains("cannot be overridden"));
        let credential_override = configured_node_options(
            None,
            vec![
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
                "--node-key".into(),
                root.join("replacement.key").to_string_lossy().into_owned(),
            ],
            false,
        )
        .err()
        .expect("managed credential override is rejected");
        assert!(credential_override.contains("cannot be overridden"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn node_join_cli_requires_explicit_normal_service_endpoint() {
        assert!(node_join_complete(vec![
            "--config".into(),
            "/tmp/traceweaver-missing-node.json".into(),
        ])
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn bounded_file_rejects_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("tw-mtls-fifo-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let fifo = root.join("credentials.fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(bounded_file_path(&fifo)
            .unwrap_err()
            .contains("regular file"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn managed_capture_preflight_rejects_writable_or_linked_assets() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-managed-capture-asset-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let asset = root.join("fixture-target");
        std::fs::write(&asset, b"benign fixture").unwrap();
        std::fs::set_permissions(&asset, std::fs::Permissions::from_mode(0o600)).unwrap();
        validate_trusted_capture_asset(&asset).unwrap();

        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_trusted_capture_asset(&asset)
            .unwrap_err()
            .contains("parent is writable by group or other"));
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        std::fs::set_permissions(&asset, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(validate_trusted_capture_asset(&asset)
            .unwrap_err()
            .contains("writable by group or other"));
        std::fs::set_permissions(&asset, std::fs::Permissions::from_mode(0o600)).unwrap();

        let linked = root.join("linked-target");
        symlink(&asset, &linked).unwrap();
        assert!(validate_trusted_capture_asset(&linked)
            .unwrap_err()
            .contains("regular files"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
