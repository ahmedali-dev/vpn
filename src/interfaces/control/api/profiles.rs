//! Saved servers.

use super::super::Control;
use super::super::http::read;
use super::super::http::{BulkImport, Favorite, Id, Import, RecordResult, Server, Share, Sni};
use super::{ok, store};
use crate::sharing;
use crate::store::Profile;
use anyhow::{Context, Result};
use axum::extract::Request;
use serde_json::{Value, json};
use std::sync::Arc;

/// Requests that read or change the list of saved servers.
pub(super) async fn api(c: &Arc<Control>, path: &str, req: Request) -> Result<Value> {
    match path {
        "/api/profiles" => value(store(c, |store| store.list())?),
        "/api/profiles/save" => {
            let profile = read::<Profile>(req).await?;
            value(store(c, |store| store.save(profile))?)
        }
        "/api/profiles/last" => {
            let id = store(c, |store| store.last_profile_id())?;
            Ok(json!({"id": id}))
        }
        "/api/profiles/remember" => {
            let p = read::<Id>(req).await?;
            store(c, |store| store.set_last_profile_id(p.id))?;
            ok()
        }
        "/api/profiles/favorite" => {
            let p = read::<Favorite>(req).await?;
            value(store(c, |store| store.set_favorite(p.id, p.favorite))?)
        }
        "/api/profiles/sni" => {
            let change = read::<Sni>(req).await?;
            value(store(c, |store| {
                let mut profile = store.get(change.id)?;
                profile.args = crate::features::profiles::service::with_public_name(
                    &profile.args,
                    &change.sni,
                )?;
                store.save(profile)
            })?)
        }
        "/api/profiles/delete" => {
            let p = read::<Id>(req).await?;
            store(c, |store| store.delete(p.id))?;
            ok()
        }
        "/api/profiles/share" => {
            let p = read::<Share>(req).await?;
            let profile = store(c, |store| store.get(p.id))?;
            Ok(json!({"code": sharing::encode(profile, &p.password)?}))
        }
        "/api/profiles/import-shared" => {
            let p = read::<Import>(req).await?;
            let mut profile = sharing::decode(&p.code, &p.password)?;
            profile.session_only = p.session_only;
            value(store(c, |store| store.import(profile))?)
        }
        "/api/profiles/bulk-import" => bulk_import(c, req).await,
        "/api/profiles/record-result" => {
            // Real outcomes count in the quality score.
            let p = read::<RecordResult>(req).await?;
            store(c, |store| {
                if p.success {
                    store.record_connection_success(p.id)
                } else {
                    store.record_connection_failure(p.id)
                }
            })?;
            ok()
        }
        "/api/profiles/legacy" => store(c, |store| {
            Ok(json!({"count": store.legacy_count()?, "pending": store.has_legacy_store()?}))
        }),
        "/api/profiles/clear-legacy" => {
            let removed = store(c, |store| store.clear_legacy())?;
            Ok(json!({"removed": removed}))
        }
        "/api/trust/forget" => {
            let server = read::<Server>(req).await?;
            let forgotten = store(c, |store| store.forget_host_key(&server.host, server.port))?;
            Ok(json!({"forgotten": forgotten}))
        }
        _ => anyhow::bail!("unknown control endpoint"),
    }
}

fn value(data: impl serde::Serialize) -> Result<Value> {
    Ok(serde_json::to_value(data)?)
}

async fn bulk_import(c: &Arc<Control>, req: Request) -> Result<Value> {
    // Paste-only bulk import (subscription URLs are never fetched;
    // see profiles::service). Returns the per-link report
    // {imported:[names], invalid:[{line,error}], duplicates:n}.
    let request = read::<BulkImport>(req).await?;
    let lines = crate::features::profiles::service::parse_bulk_import(&request.text)?;
    let mut store_guard = crate::runtime::lock_poison_tolerant(&c.store);
    let store = store_guard.as_mut().context("profiles unavailable")?;
    let mut seen: std::collections::HashSet<_> = store
        .list()?
        .iter()
        .map(crate::features::profiles::service::dedupe_key)
        .collect();
    let mut imported = Vec::new();
    let mut invalid = Vec::new();
    let mut duplicates = 0usize;
    for line in lines {
        match line.result {
            Err(error) => invalid.push(json!({
                "line": line.line,
                "error": error.to_string(),
            })),
            Ok(mut draft) => {
                draft.session_only = request.session_only;
                let key = crate::features::profiles::service::dedupe_key(&draft);
                if !seen.insert(key) {
                    duplicates += 1;
                    continue;
                }
                match store.import(draft) {
                    Ok(saved) => imported.push(saved.name),
                    Err(error) => invalid.push(json!({
                        "line": line.line,
                        "error": error.to_string(),
                    })),
                }
            }
        }
    }
    Ok(json!({
        "imported": imported,
        "invalid": invalid,
        "duplicates": duplicates,
    }))
}
