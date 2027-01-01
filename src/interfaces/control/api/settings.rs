//! Saved settings and log files.

use super::super::Control;
use super::super::http::{Pref, read};
use crate::logging;
use anyhow::{Context, Result, ensure};
use axum::extract::Request;
use serde_json::{Value, json};
use std::sync::Arc;

pub(super) async fn log_retention(c: &Arc<Control>, req: Request) -> Result<Value> {
    // GET -> current retention; POST {maxFileMib?, maxFiles?}
    // validates and stores app_settings log-max-file-mib /
    // log-max-files. Applies from the next session/app start
    // (read at logger init); a live session keeps its limits.
    let log_dir = c.log_dir()?;
    if req.method() == axum::http::Method::GET {
        return Ok(log_retention_json(logging::LogRetention::for_log_dir(
            &log_dir,
        )));
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Retention {
        max_file_mib: Option<u64>,
        max_files: Option<usize>,
    }
    let request = read::<Retention>(req).await?;
    ensure!(
        request.max_file_mib.is_some() || request.max_files.is_some(),
        "provide maxFileMib and/or maxFiles"
    );
    let current = logging::LogRetention::for_log_dir(&log_dir);
    let updated = logging::LogRetention::validate(
        request.max_file_mib.unwrap_or(current.max_file_mib),
        request.max_files.unwrap_or(current.max_files),
    )?;
    updated.save_for_log_dir(&log_dir)?;
    Ok(log_retention_json(updated))
}

pub(super) async fn prefs(c: &Arc<Control>, req: Request) -> Result<Value> {
    // GET returns the full preferences object; POST {key,value}
    // sets one allowlisted key and returns the full object.
    if req.method() == axum::http::Method::GET {
        return crate::runtime::lock_poison_tolerant(&c.store)
            .as_ref()
            .context("profiles unavailable")?
            .prefs();
    }
    let pref = read::<Pref>(req).await?;
    crate::runtime::lock_poison_tolerant(&c.store)
        .as_mut()
        .context("profiles unavailable")?
        .set_pref(&pref.key, &pref.value)
}

fn log_retention_json(retention: logging::LogRetention) -> Value {
    json!({
        "maxFileMib": retention.max_file_mib,
        "maxFiles": retention.max_files,
        "maxFileBytes": retention.max_file_bytes(),
        "defaults": {"maxFileMib": 2, "maxFiles": logging::MAX_FILES},
        "ranges": {
            "maxFileMib": [logging::LogRetention::MIN_FILE_MIB, logging::LogRetention::MAX_FILE_MIB],
            "maxFiles": [logging::LogRetention::MIN_FILES, logging::LogRetention::MAX_FILES_LIMIT],
        },
        "appliesOnNextStart": true,
        "note": "Read at logger init; a live session keeps the limits it started with.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn log_retention_shape_states_next_start() {
        let value = log_retention_json(logging::LogRetention::validate(5, 7).unwrap());
        assert_eq!(value["maxFileMib"], 5);
        assert_eq!(value["maxFiles"], 7);
        assert_eq!(value["appliesOnNextStart"], true);
    }
}
