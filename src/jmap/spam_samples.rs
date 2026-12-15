//! The account's own spam training samples (`x:SpamTrainingSample`,
//! capability `urn:stalwart:jmap`, Stalwart 1.2+).
//!
//! Checked against Stalwart 1.3.0, whose handlers match 1.2.4 here (`crates/jmap/src/registry/mapping/spam_sample.rs`,
//! `registry/src/schema/structs.rs`, `crates/common/src/auth/permissions.rs`):
//! - Properties: `from` and `subject` (filled in by the server), `blobId`,
//!   `isSpam`, `accountId`, `expiresAt` and `deleteAfterUse`.
//! - A plain user's `/get`, `/query` and `/set` only reach the user's own
//!   samples; users may get, query and destroy them by default (creating
//!   needs `sysSpamTrainingSampleCreate`).
//! - Credentials with the `impersonate` permission (admins) reach every
//!   account's samples: an unfiltered `/query` returns all of them and
//!   `/get` and `/set` accept them. So every query here filters on the own
//!   `accountId`, falling back to an unfiltered query only when the server
//!   answers `unsupportedFilter` (plain users may not filter), and nothing is
//!   destroyed whose `accountId` names another account.
//! - `/query` sorts only by `id` and filters only by `accountId` (admins and
//!   tenant admins).
//! - Samples are kept until `expiresAt`. The classifier is rebuilt from the
//!   stored samples on the next training run, so destroying them is how an
//!   account's training is undone.

use crate::error::AppError;
use crate::jmap::JmapClient;
use crate::jmap::masked_email::STALWART_JMAP;
use crate::jmap::raw::{SetResponse, parse_args};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const GET: &str = "x:SpamTrainingSample/get";
const QUERY: &str = "x:SpamTrainingSample/query";
const SET: &str = "x:SpamTrainingSample/set";
/// Ids destroyed per `/set` request when removing every sample.
pub const DESTROY_BATCH: usize = 250;
/// Upper bound on `/query` + `/set` rounds for one "destroy all"
/// (`MAX_DESTROY_ROUNDS * DESTROY_BATCH` = 50,000 samples per call), so a
/// server that keeps reporting samples cannot keep the tool looping.
pub const MAX_DESTROY_ROUNDS: usize = 200;
/// Properties requested by `/get`; the blob id is left out.
const GET_PROPERTIES: [&str; 6] = ["id", "isSpam", "from", "subject", "expiresAt", "accountId"];
/// Failure reason for a sample that belongs to another account.
const FOREIGN_SAMPLE: &str = "belongs to another account; not destroyed";

/// One sample, without its blob id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpamSample {
    pub id: String,
    /// Owner of the sample; only used to keep other accounts' samples out.
    #[serde(default, skip_serializing)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub is_spam: Option<bool>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// A page of samples.
#[derive(Debug, Clone, Serialize)]
pub struct SpamSamplePage {
    /// All samples of the account, when the server reports it.
    pub total: Option<u64>,
    pub position: u64,
    pub samples: Vec<SpamSample>,
}

/// Outcome of destroying samples.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DestroyResult {
    pub destroyed: usize,
    /// Id and reason per sample that was not destroyed.
    pub failed: Vec<(String, String)>,
    /// True when no sample is left to destroy: for "destroy all", the last
    /// query came back empty. False when samples remain, because some could
    /// not be destroyed or the round cap ([`MAX_DESTROY_ROUNDS`]) was hit;
    /// calling again continues.
    pub complete: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QueryResponse {
    ids: Vec<String>,
    #[serde(default)]
    position: u64,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GetResponse {
    list: Vec<SpamSample>,
}

/// With `own_only`, the query is limited to `account_id`'s samples; without,
/// the server decides (own samples for plain users, all for admins).
pub fn query_args(account_id: &str, position: u64, limit: usize, own_only: bool) -> Value {
    let mut args = json!({
        "accountId": account_id,
        "sort": [{ "property": "id", "isAscending": true }],
        "position": position,
        "limit": limit,
        "calculateTotal": true,
    });
    if own_only {
        args["filter"] = json!({ "accountId": account_id });
    }
    args
}

pub fn get_args(account_id: &str, ids: &[String]) -> Value {
    json!({ "accountId": account_id, "ids": ids, "properties": GET_PROPERTIES })
}

/// The server refused the `accountId` filter, as it does for plain users.
fn is_unsupported_filter(err: &AppError) -> bool {
    matches!(err, AppError::Rejected(reason) if reason.contains("unsupportedFilter"))
}

/// Split `ids` into those that may be destroyed and those whose sample names
/// another owner. Ids missing from `samples` or without an owner are kept;
/// the server reports them itself.
pub fn split_foreign(
    own_account: &str,
    ids: &[String],
    samples: &[SpamSample],
) -> (Vec<String>, Vec<String>) {
    ids.iter().cloned().partition(|id| {
        samples
            .iter()
            .find(|s| s.id == *id)
            .and_then(|s| s.account_id.as_deref())
            .is_none_or(|owner| owner == own_account)
    })
}

pub fn destroy_args(account_id: &str, ids: &[String]) -> Value {
    json!({ "accountId": account_id, "destroy": ids })
}

fn parse_query(response: Value) -> Result<QueryResponse, AppError> {
    parse_args(QUERY, response)
}

fn parse_list(response: Value) -> Result<Vec<SpamSample>, AppError> {
    Ok(parse_args::<GetResponse>(GET, response)?.list)
}

/// Count destroyed ids and collect per-id failures.
pub fn parse_destroyed(response: Value, ids: &[String]) -> Result<DestroyResult, AppError> {
    let set: SetResponse = parse_args(SET, response)?;
    let mut result = DestroyResult::default();
    for id in ids {
        match set.destroyed_one(SET, id) {
            Ok(()) => result.destroyed += 1,
            Err(e) => result.failed.push((id.clone(), e.to_string())),
        }
    }
    Ok(result)
}

impl JmapClient {
    /// One `/query` page limited to the own account. `own_only` starts true
    /// and is cleared once the server refuses the `accountId` filter, so
    /// later pages skip the failing attempt.
    async fn query_own_samples(
        &self,
        own_only: &mut bool,
        position: u64,
        limit: usize,
    ) -> Result<QueryResponse, AppError> {
        let raw = self.raw()?;
        if *own_only {
            match raw
                .call(
                    &[STALWART_JMAP],
                    QUERY,
                    query_args(raw.account_id(), position, limit, true),
                )
                .await
            {
                Ok(response) => return parse_query(response),
                Err(e) if is_unsupported_filter(&e) => *own_only = false,
                Err(e) => return Err(e),
            }
        }
        parse_query(
            raw.call(
                &[STALWART_JMAP],
                QUERY,
                query_args(raw.account_id(), position, limit, false),
            )
            .await?,
        )
    }

    async fn get_samples(&self, ids: &[String]) -> Result<Vec<SpamSample>, AppError> {
        let raw = self.raw()?;
        parse_list(
            raw.call(&[STALWART_JMAP], GET, get_args(raw.account_id(), ids))
                .await?,
        )
    }

    /// Destroy one batch, skipping samples of other accounts.
    async fn destroy_own_batch(&self, ids: &[String]) -> Result<DestroyResult, AppError> {
        let raw = self.raw()?;
        let samples = self.get_samples(ids).await?;
        let (own, foreign) = split_foreign(raw.account_id(), ids, &samples);
        let mut result = if own.is_empty() {
            DestroyResult::default()
        } else {
            parse_destroyed(
                raw.call(&[STALWART_JMAP], SET, destroy_args(raw.account_id(), &own))
                    .await?,
                &own,
            )?
        };
        result.failed.extend(
            foreign
                .into_iter()
                .map(|id| (id, FOREIGN_SAMPLE.to_string())),
        );
        Ok(result)
    }

    /// One page of the account's own training samples, ordered by id.
    pub async fn list_spam_samples(
        &self,
        position: u64,
        limit: usize,
    ) -> Result<SpamSamplePage, AppError> {
        let query = self.query_own_samples(&mut true, position, limit).await?;
        let samples = if query.ids.is_empty() {
            Vec::new()
        } else {
            let own = self.raw()?.account_id().to_string();
            let mut list = self.get_samples(&query.ids).await?;
            list.retain(|s| s.account_id.as_deref().is_none_or(|owner| owner == own));
            // Keep the query's order.
            list.sort_by_key(|s| query.ids.iter().position(|id| *id == s.id));
            list
        };
        Ok(SpamSamplePage {
            total: query.total,
            position: query.position,
            samples,
        })
    }

    /// Destroy the given samples in batches of [`DESTROY_BATCH`]. Samples of
    /// other accounts are reported as failed, not destroyed.
    pub async fn destroy_spam_samples(&self, ids: &[String]) -> Result<DestroyResult, AppError> {
        let mut result = DestroyResult::default();
        for batch in ids.chunks(DESTROY_BATCH) {
            let part = self.destroy_own_batch(batch).await?;
            result.destroyed += part.destroyed;
            result.failed.extend(part.failed);
        }
        result.complete = result.failed.is_empty();
        Ok(result)
    }

    /// Destroy every training sample of the own account. Stops when the
    /// query comes back empty (`complete`), when a round destroys nothing
    /// (only failures remain) or after [`MAX_DESTROY_ROUNDS`] rounds.
    pub async fn destroy_all_spam_samples(&self) -> Result<DestroyResult, AppError> {
        let mut result = DestroyResult::default();
        let mut own_only = true;
        let mut position = 0;
        for _ in 0..MAX_DESTROY_ROUNDS {
            let query = self
                .query_own_samples(&mut own_only, position, DESTROY_BATCH)
                .await?;
            if query.ids.is_empty() {
                result.complete = true;
                break;
            }
            let part = self.destroy_own_batch(&query.ids).await?;
            // Samples that could not be destroyed (or belong to another
            // account) stay in the result set; page past them.
            position += part.failed.len() as u64;
            let progressed = part.destroyed > 0;
            result.destroyed += part.destroyed;
            result.failed.extend(part.failed);
            if !progressed {
                break;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_request_filters_on_the_own_account() {
        assert_eq!(
            query_args("a1", 50, 25, true),
            json!({
                "accountId": "a1",
                "filter": {"accountId": "a1"},
                "sort": [{"property": "id", "isAscending": true}],
                "position": 50,
                "limit": 25,
                "calculateTotal": true
            })
        );
    }

    #[test]
    fn fallback_query_request_has_no_filter() {
        assert_eq!(
            query_args("a1", 0, 250, false),
            json!({
                "accountId": "a1",
                "sort": [{"property": "id", "isAscending": true}],
                "position": 0,
                "limit": 250,
                "calculateTotal": true
            })
        );
    }

    #[test]
    fn only_unsupported_filter_triggers_the_fallback() {
        // Stalwart 1.2.4 refuses the accountId filter for plain users
        // (registry/query.rs extract_filters: JmapEvent::UnsupportedFilter).
        let envelope = |kind: &str| {
            json!({"methodResponses": [["error", {"type": kind,
                "description": "Filter on property accountId is not supported or invalid"}, "c0"]],
                "sessionState": "s"})
        };
        let refused =
            crate::jmap::raw::parse_response(QUERY, envelope("unsupportedFilter")).expect_err("e");
        assert!(is_unsupported_filter(&refused), "{refused}");

        let forbidden =
            crate::jmap::raw::parse_response(QUERY, envelope("forbidden")).expect_err("e");
        assert!(!is_unsupported_filter(&forbidden), "{forbidden}");
        let transport = AppError::JmapRequest("unsupportedFilter in transit".into());
        assert!(!is_unsupported_filter(&transport));
    }

    #[test]
    fn get_request_asks_for_the_owner() {
        let ids = ["s1".to_string()];
        assert_eq!(
            get_args("a1", &ids),
            json!({"accountId": "a1", "ids": ["s1"],
                "properties": ["id", "isSpam", "from", "subject", "expiresAt", "accountId"]})
        );
    }

    #[test]
    fn samples_of_other_accounts_are_not_destroyed() {
        let sample = |id: &str, owner: Option<&str>| SpamSample {
            id: id.into(),
            account_id: owner.map(Into::into),
            is_spam: None,
            from: None,
            subject: None,
            expires_at: None,
        };
        let samples = [
            sample("s1", Some("a1")),
            sample("s2", Some("b7")),
            sample("s3", None),
        ];
        let ids: Vec<String> = ["s1", "s2", "s3", "s4"].map(String::from).to_vec();
        let (own, foreign) = split_foreign("a1", &ids, &samples);
        assert_eq!(own, ["s1", "s3", "s4"]);
        assert_eq!(foreign, ["s2"]);
    }

    #[test]
    fn destroy_request() {
        let ids = ["s1".to_string(), "s2".to_string()];
        assert_eq!(
            destroy_args("a1", &ids),
            json!({"accountId": "a1", "destroy": ["s1", "s2"]})
        );
    }

    #[test]
    fn parses_query_and_get_responses() {
        let query = parse_query(json!({"accountId": "a1", "queryState": "q1",
            "canCalculateChanges": false, "position": 0, "ids": ["s1", "s2"], "total": 2}))
        .expect("query");
        assert_eq!(query.ids, ["s1", "s2"]);
        assert_eq!(query.total, Some(2));

        let no_total =
            parse_query(json!({"accountId": "a1", "ids": []})).expect("query without total");
        assert_eq!(no_total.total, None);

        // Property names from Stalwart 1.2.4 (registry SpamTrainingSample).
        let list = parse_list(json!({"accountId": "a1", "state": "s", "list": [
            {"id": "s1", "isSpam": true, "from": "promo@example.com",
             "subject": "Win", "expiresAt": "2027-06-01T00:00:00Z",
             "blobId": "b1", "accountId": "a1", "deleteAfterUse": false}
        ], "notFound": []}))
        .expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].is_spam, Some(true));
        assert_eq!(list[0].from.as_deref(), Some("promo@example.com"));
        assert_eq!(list[0].expires_at.as_deref(), Some("2027-06-01T00:00:00Z"));
        assert_eq!(list[0].account_id.as_deref(), Some("a1"));
        let out = serde_json::to_value(&list[0]).expect("json");
        assert!(out.get("blobId").is_none(), "{out}");
        assert!(out.get("accountId").is_none(), "{out}");
    }

    #[test]
    fn destroy_outcomes() {
        let ids = ["s1".to_string(), "s2".to_string(), "s3".to_string()];
        let response = json!({"accountId": "a1", "destroyed": ["s1", "s3"],
            "notDestroyed": {"s2": {"type": "forbidden", "description": "no"}}});
        let result = parse_destroyed(response, &ids).expect("destroyed");
        assert_eq!(result.destroyed, 2);
        assert_eq!(result.failed.len(), 1);
        assert_eq!(result.failed[0].0, "s2");
        assert!(result.failed[0].1.contains("forbidden"));
    }
}
