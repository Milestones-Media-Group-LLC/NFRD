#![forbid(unsafe_code)]

use crate::cli_args::Command;
use crate::cli_io::{SkillRunRequest, read_bounded_cli_bytes, run_skill_command};
use crate::cli_types::{
    GraphKind, ScanEncoding, ScanKind, extract_context, resolve_projected, status,
};
#[cfg(feature = "mcp")]
use crate::mcp;
use nfrd_core::security::{MAX_SCAN_BYTES, Report, Verdict, scan_target};
use nfrd_core::{
    Query, Registry, TokenBudget, WorkspaceFact, bounded_index, get_projected, prime_projected,
};
use std::path::Path;

fn dispatch_projected_read(
    command: &Command,
    registry: &Registry,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let output = match command {
        Command::Get {
            id,
            section,
            format,
            budget,
            max_tokens,
            tier,
        } => {
            get_projected(
                registry,
                id,
                section.as_deref(),
                (*format).into(),
                TokenBudget::new(*budget, *max_tokens),
                (*tier).map(Into::into),
            )?
            .text
        }
        Command::Resolve {
            ids,
            format,
            budget,
            max_tokens,
            tier,
        } => {
            resolve_projected(
                registry,
                ids,
                *format,
                TokenBudget::new(*budget, *max_tokens),
                (*tier).map(Into::into),
            )?
            .text
        }
        _ => return Ok(None),
    };
    Ok(Some(output))
}

fn dispatch_query_command(
    command: &Command,
    registry: &Registry,
    facts: &[WorkspaceFact],
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(output) = dispatch_projected_read(command, registry)? {
        return Ok(Some(output));
    }
    let output = match command {
        Command::Prime {
            budget,
            max_tokens,
            tier,
        } => {
            prime_projected(
                registry,
                facts,
                TokenBudget::new(*budget, *max_tokens),
                (*tier).map(Into::into),
            )?
            .text
        }
        Command::Search {
            query,
            limit,
            budget,
        } => bounded_index(
            registry.search(Query {
                text: query,
                limit: *limit,
            })?,
            *budget,
        )?,
        Command::Links { id, mode, budget } => registry.links_mode(id, (*mode).into(), *budget)?,
        _ => return Ok(None),
    };
    Ok(Some(output))
}

struct RunEmit<'a> {
    id: &'a str,
    prepared: Option<&'a str>,
    out: &'a str,
    gates: (Option<crate::cli_types::FailOnArg>, bool),
    baseline_opts: (Option<&'a Path>, Option<&'a Path>, f64),
}

fn run_baseline_and_emit(
    registry: &Registry,
    emit: RunEmit<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (fail_on, require_complete) = emit.gates;
    let (out, regressed) = run_baseline_stage(
        registry,
        emit.id,
        emit.prepared,
        emit.out,
        emit.baseline_opts,
    )?;
    print!("{out}");
    if crate::cli_types::check_output_gates(&out, fail_on, require_complete) || regressed {
        std::process::exit(2);
    }
    Ok(())
}

fn dispatch_run_command(
    command: Command,
    registry: &Registry,
    #[cfg(feature = "design")] ux_defaults: Option<&crate::ux_defaults_cli::ResolvedUxDefaults>,
) -> Result<Option<Command>, Box<dyn std::error::Error>> {
    let Command::Run(run) = command else {
        return Ok(Some(command));
    };
    let req = SkillRunRequest {
        id: &run.id,
        input: run.input,
        stdin: run.stdin,
        files: &run.files,
        dirs: &run.dirs,
        changed_since: run.changed_since.as_deref(),
        lang: run.lang.as_deref(),
        tone: run.tone,
        format: run.format,
        matrix_spec: run.matrix_spec.as_deref(),
        preset: run.preset.as_deref(),
        scope: run.scope,
        curve: run.curve.as_deref(),
        curve_file: run.curve_file.as_deref(),
        #[cfg(feature = "design")]
        ux_defaults,
    };
    let (out, prepared) = run_skill_command(registry, req)?;
    let (wb, bl) = (run.write_baseline.as_deref(), run.baseline.as_deref());
    let emit = RunEmit {
        id: &run.id,
        prepared: prepared.as_deref(),
        out: &out,
        gates: (run.fail_on, run.require_complete),
        baseline_opts: (wb, bl, run.baseline_tolerance),
    };
    run_baseline_and_emit(registry, emit)?;
    Ok(None)
}

fn run_scan_command(
    target: ScanKind,
    format: ScanEncoding,
    file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(file, MAX_SCAN_BYTES)?;
    let report = if bytes.len() > MAX_SCAN_BYTES {
        Report {
            verdict: Verdict::Incomplete,
            coverage: "incomplete: input limit exceeded; no safety guarantee",
            findings: vec![],
        }
    } else if let Ok(text) = std::str::from_utf8(&bytes) {
        scan_target(target.into(), text)
    } else {
        Report {
            verdict: Verdict::Incomplete,
            coverage: "incomplete: invalid utf-8 input; no safety guarantee",
            findings: vec![],
        }
    };
    print!("{}", report.render(format.into()));
    if !report.passes_seed_gate() {
        std::process::exit(2);
    }
    Ok(())
}

fn run_extract_command(
    kind: GraphKind,
    budget: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(None, MAX_SCAN_BYTES)?;
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(nfrd_core::graph::extract::ExtractError::InputLimit.into());
    }
    Ok(extract_context(kind, std::str::from_utf8(&bytes)?, budget)?)
}

fn run_baseline_stage(
    registry: &Registry,
    id: &str,
    prepared: Option<&str>,
    out: &str,
    opts: (Option<&std::path::Path>, Option<&std::path::Path>, f64),
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let (write_baseline, baseline, tolerance) = opts;
    if write_baseline.is_none() && baseline.is_none() {
        return Ok((out.to_string(), false));
    }
    #[cfg(feature = "design")]
    {
        let Some(prep) = prepared else {
            return Err("--baseline and --write-baseline require single-file/stdin input".into());
        };
        crate::baseline_cli::apply_run_baselines(
            registry,
            id,
            prep,
            out,
            crate::baseline_cli::BaselineHooks {
                write_baseline,
                baseline,
                tolerance,
                json_output: false,
            },
        )
    }
    #[cfg(not(feature = "design"))]
    {
        let _ = (registry, id, prepared, tolerance);
        Err("--baseline and --write-baseline require rebuilding with --features design".into())
    }
}

pub(crate) struct RuntimeDispatchCtx<'a> {
    pub(crate) registry: Registry,
    pub(crate) facts: Vec<WorkspaceFact>,
    pub(crate) upstream_status: String,
    #[cfg(feature = "design")]
    pub(crate) ux_defaults: Option<&'a crate::ux_defaults_cli::ResolvedUxDefaults>,
    #[cfg(not(feature = "design"))]
    pub(crate) _marker: std::marker::PhantomData<&'a ()>,
}

pub(crate) fn dispatch_runtime_command(
    command: Command,
    ctx: RuntimeDispatchCtx<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let RuntimeDispatchCtx {
        registry,
        facts,
        upstream_status,
        #[cfg(feature = "design")]
        ux_defaults,
        ..
    } = ctx;
    if let Some(output) = dispatch_query_command(&command, &registry, &facts)? {
        print!("{output}");
        return Ok(());
    }
    let Some(command) = dispatch_run_command(
        command,
        &registry,
        #[cfg(feature = "design")]
        ux_defaults,
    )?
    else {
        return Ok(());
    };
    let output = match command {
        Command::Scan {
            target,
            format,
            file,
        } => return run_scan_command(target, format, file.as_deref()),
        Command::Extract { kind, budget } => run_extract_command(kind, budget)?,
        Command::Audit => format!(
            "catalog: passed seed gate\nruleset: {}\ncoverage: lexical and graph checks; no safety guarantee\n",
            nfrd_core::security::RULESET_VERSION
        ),
        Command::Status => format!("{}{upstream_status}", status(&registry)),
        #[cfg(feature = "mcp")]
        Command::Serve { stdio: _ } => {
            return tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(mcp::serve(registry, facts, upstream_status));
        }
        _ => unreachable!(),
    };
    print!("{output}");
    Ok(())
}
