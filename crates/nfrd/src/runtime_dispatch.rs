#![forbid(unsafe_code)]

use crate::cli_args::Command;
use crate::cli_io::{SkillRunRequest, run_extract_command, run_scan_command, run_skill_command};
use crate::cli_types::{resolve_projected, status};
#[cfg(feature = "mcp")]
use crate::mcp;
use nfrd_core::{
    Query, Registry, TokenBudget, WorkspaceFact, bounded_index, get_projected, prime_projected,
};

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

fn dispatch_run_command(
    command: Command,
    registry: &Registry,
) -> Result<Option<Command>, Box<dyn std::error::Error>> {
    let Command::Run {
        id,
        input,
        stdin,
        files,
        dirs,
        changed_since,
        lang,
        tone,
        format,
        matrix_spec,
        preset,
        fail_on,
        require_complete,
        scope,
    } = command
    else {
        return Ok(Some(command));
    };
    let out = run_skill_command(
        registry,
        SkillRunRequest {
            id: &id,
            input,
            stdin,
            files: &files,
            dirs: &dirs,
            changed_since: changed_since.as_deref(),
            lang: lang.as_deref(),
            tone,
            format,
            matrix_spec: matrix_spec.as_deref(),
            preset: preset.as_deref(),
            scope,
        },
    )?;
    print!("{out}");
    if crate::cli_types::check_output_gates(&out, fail_on, require_complete) {
        std::process::exit(2);
    }
    Ok(None)
}

pub(crate) fn dispatch_runtime_command(
    command: Command,
    registry: Registry,
    facts: Vec<WorkspaceFact>,
    upstream_status: String,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(output) = dispatch_query_command(&command, &registry, &facts)? {
        print!("{output}");
        return Ok(());
    }
    let Some(command) = dispatch_run_command(command, &registry)? else {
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
