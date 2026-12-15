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
//! - `accountId` is stripped from `/get` for credentials without
//!   `impersonate`, including tenant admins, who still reach their tenant's
//!   samples. So an explicit id without an owner is destroyed only when the
//!   filtered query returns it, or when the server refuses that filter.
//! - `/query` sorts only by `id` and filters only by `accountId` (admins and
//!   tenant admins).
//! - Samples are kept until `expiresAt`. The classifier is rebuilt from the
//!   stored samples on the next training run, so destroying them is how an
//!   account's training is undone.

use crate::error::AppError;
use crate::jmap::JmapClient;
use crate::jmap::masked_email::STALWART_JMAP;
use crate::jmap::raw::{RawJmap, SetResponse, parse_args};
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
/// Failure reason for a sample without a reported owner that the account's own
/// (filtered) query did not return.
const UNCONFIRMED_SAMPLE: &str =
    "not found among the account's own samples, ownership not confirmed; not destroyed";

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
    /// True when nothing failed and, for "destroy all", the last query came
    /// back empty. False when samples may remain, because some could not be
    /// destroyed or the round cap ([`MAX_DESTROY_ROUNDS`]) was hit; calling
    /// again continues.
    pub complete: bool,
}

impl DestroyResult {
    fn refuse(&mut self, ids: Vec<String>, reason: &str) {
        self.failed
            .extend(ids.into_iter().map(|id| (id, reason.to_string())));
    }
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
/// Only the method error's own type counts, not a mention in its description.
fn is_unsupported_filter(err: &AppError) -> bool {
    matches!(err, AppError::Rejected(reason) if reason
        .strip_prefix(QUERY)
        .and_then(|rest| rest.strip_prefix(": "))
        .is_some_and(|rest| rest.starts_with("unsupportedFilter")))
}

/// Ids split by what `/get` says about the owner of their sample.
#[derive(Debug, Default, PartialEq, Eq)]
struct OwnerSplit {
    /// The sample names the own account.
    own: Vec<String>,
    /// The sample names another account.
    foreign: Vec<String>,
    /// The sample names no owner, or `/get` did not return it. Stalwart strips
    /// `accountId` for credentials without `impersonate`, tenant admins
    /// included, so this is no proof that the sample is the account's own.
    unverified: Vec<String>,
}

fn split_by_owner(own_account: &str, ids: &[String], samples: &[SpamSample]) -> OwnerSplit {
    let mut split = OwnerSplit::default();
    for id in ids {
        let owner = samples
            .iter()
            .find(|s| s.id == *id)
            .and_then(|s| s.account_id.as_deref());
        match owner {
            Some(owner) if owner == own_account => split.own.push(id.clone()),
            Some(_) => split.foreign.push(id.clone()),
            None => split.unverified.push(id.clone()),
        }
    }
    split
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

/// Outcome of one `/set` request.
#[derive(Debug, Default, PartialEq, Eq)]
struct BatchOutcome {
    destroyed: usize,
    /// Id and reason per sample the server has no (longer) record of.
    not_found: Vec<(String, String)>,
    /// Id and reason per sample that was refused for any other cause.
    failed: Vec<(String, String)>,
}

/// Count destroyed ids and collect per-id failures.
fn parse_destroyed(response: Value, ids: &[String]) -> Result<BatchOutcome, AppError> {
    let set: SetResponse = parse_args(SET, response)?;
    let mut outcome = BatchOutcome::default();
    for id in ids {
        let Err(e) = set.destroyed_one(SET, id) else {
            outcome.destroyed += 1;
            continue;
        };
        let not_found = set
            .not_destroyed
            .as_ref()
            .and_then(|m| m.get(id))
            .and_then(|err| err.get("type"))
            .is_some_and(|kind| kind == "notFound");
        let entry = (id.clone(), e.to_string());
        if not_found {
            outcome.not_found.push(entry);
        } else {
            outcome.failed.push(entry);
        }
    }
    Ok(outcome)
}

/// The JMAP calls the functions below need; a fake stands in for the server
/// in tests.
trait SampleApi {
    fn account_id(&self) -> &str;
    fn call(
        &self,
        method: &'static str,
        args: Value,
    ) -> impl Future<Output = Result<Value, AppError>> + Send;
}

impl SampleApi for RawJmap {
    fn account_id(&self) -> &str {
        RawJmap::account_id(self)
    }

    async fn call(&self, method: &'static str, args: Value) -> Result<Value, AppError> {
        RawJmap::call(self, &[STALWART_JMAP], method, args).await
    }
}

/// One `/query` page limited to the own account. `own_only` starts true
/// and is cleared once the server refuses the `accountId` filter, so
/// later pages skip the failing attempt.
async fn query_own_samples(
    api: &impl SampleApi,
    own_only: &mut bool,
    position: u64,
    limit: usize,
) -> Result<QueryResponse, AppError> {
    let account = api.account_id();
    if *own_only {
        match api
            .call(QUERY, query_args(account, position, limit, true))
            .await
        {
            Ok(response) => return parse_query(response),
            Err(e) if is_unsupported_filter(&e) => *own_only = false,
            Err(e) => return Err(e),
        }
    }
    parse_query(
        api.call(QUERY, query_args(account, position, limit, false))
            .await?,
    )
}

async fn get_samples(api: &impl SampleApi, ids: &[String]) -> Result<Vec<SpamSample>, AppError> {
    parse_list(api.call(GET, get_args(api.account_id(), ids)).await?)
}

async fn destroy_batch(api: &impl SampleApi, ids: &[String]) -> Result<BatchOutcome, AppError> {
    if ids.is_empty() {
        return Ok(BatchOutcome::default());
    }
    parse_destroyed(
        api.call(SET, destroy_args(api.account_id(), ids)).await?,
        ids,
    )
}

/// Split `ids` (no owner known) into those that may be destroyed and those
/// that may not. With an admin credential the server accepts the `accountId`
/// filter, and only ids that the filtered query returns are the account's own;
/// an id not seen before the query ends or [`MAX_DESTROY_ROUNDS`] pages are
/// read is refused. When the server refuses the filter (a plain user), it
/// enforces ownership itself and every id may be sent. Any other error is
/// returned, so nothing is destroyed on an unclear answer.
async fn confirm_own(
    api: &impl SampleApi,
    ids: Vec<String>,
) -> Result<(Vec<String>, Vec<String>), AppError> {
    let mut own = Vec::new();
    let mut unconfirmed = ids;
    let mut position = 0;
    for _ in 0..MAX_DESTROY_ROUNDS {
        if unconfirmed.is_empty() {
            break;
        }
        let args = query_args(api.account_id(), position, DESTROY_BATCH, true);
        let page = match api.call(QUERY, args).await {
            Ok(response) => parse_query(response)?,
            Err(e) if position == 0 && is_unsupported_filter(&e) => {
                return Ok((unconfirmed, Vec::new()));
            }
            Err(e) => return Err(e),
        };
        if page.ids.is_empty() {
            break;
        }
        // The server may return fewer ids than asked for.
        position += page.ids.len() as u64;
        let (found, rest): (Vec<_>, Vec<_>) = unconfirmed
            .into_iter()
            .partition(|id| page.ids.contains(id));
        own.extend(found);
        unconfirmed = rest;
    }
    Ok((own, unconfirmed))
}

/// Destroy explicit ids. Ownership of all of them is settled before the first
/// one is destroyed.
async fn destroy_ids(api: &impl SampleApi, ids: &[String]) -> Result<DestroyResult, AppError> {
    let mut own = Vec::new();
    let mut unverified = Vec::new();
    let mut result = DestroyResult::default();
    for batch in ids.chunks(DESTROY_BATCH) {
        let samples = get_samples(api, batch).await?;
        let split = split_by_owner(api.account_id(), batch, &samples);
        own.extend(split.own);
        unverified.extend(split.unverified);
        result.refuse(split.foreign, FOREIGN_SAMPLE);
    }
    let (confirmed, unconfirmed) = confirm_own(api, unverified).await?;
    own.extend(confirmed);
    result.refuse(unconfirmed, UNCONFIRMED_SAMPLE);
    for batch in own.chunks(DESTROY_BATCH) {
        let part = destroy_batch(api, batch).await?;
        result.destroyed += part.destroyed;
        result.failed.extend(part.failed);
        result.failed.extend(part.not_found);
    }
    result.complete = result.failed.is_empty();
    Ok(result)
}

async fn destroy_all(api: &impl SampleApi) -> Result<DestroyResult, AppError> {
    let mut result = DestroyResult::default();
    let mut own_only = true;
    for _ in 0..MAX_DESTROY_ROUNDS {
        // Samples that could not be destroyed (or belong to another account)
        // stay in the result set; page past them. Vanished samples do not.
        let position = result.failed.len() as u64;
        let query = query_own_samples(api, &mut own_only, position, DESTROY_BATCH).await?;
        if query.ids.is_empty() {
            result.complete = result.failed.is_empty();
            break;
        }
        let samples = get_samples(api, &query.ids).await?;
        let split = split_by_owner(api.account_id(), &query.ids, &samples);
        result.refuse(split.foreign, FOREIGN_SAMPLE);
        // Without an owner they are still the account's own: the filtered
        // query returned them, or the server limits a plain user to them.
        let mut own = split.own;
        own.extend(split.unverified);
        let part = destroy_batch(api, &own).await?;
        result.destroyed += part.destroyed;
        result.failed.extend(part.failed);
        if part.destroyed == 0 && part.not_found.is_empty() {
            break;
        }
    }
    Ok(result)
}

impl JmapClient {
    /// One page of the account's own training samples, ordered by id.
    pub async fn list_spam_samples(
        &self,
        position: u64,
        limit: usize,
    ) -> Result<SpamSamplePage, AppError> {
        let raw = self.raw()?;
        let query = query_own_samples(&raw, &mut true, position, limit).await?;
        let samples = if query.ids.is_empty() {
            Vec::new()
        } else {
            let own = raw.account_id();
            let mut list = get_samples(&raw, &query.ids).await?;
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
    /// other accounts, and samples without a reported owner that an admin
    /// credential cannot confirm as the account's own, are reported as failed,
    /// not destroyed.
    pub async fn destroy_spam_samples(&self, ids: &[String]) -> Result<DestroyResult, AppError> {
        destroy_ids(&self.raw()?, ids).await
    }

    /// Destroy every training sample of the own account. Stops when the
    /// query comes back empty, when a round yields only failures or after
    /// [`MAX_DESTROY_ROUNDS`] rounds. A sample that vanished between query and
    /// destroy is neither destroyed nor failed.
    pub async fn destroy_all_spam_samples(&self) -> Result<DestroyResult, AppError> {
        destroy_all(&self.raw()?).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        let mentioned = AppError::Rejected(format!("{QUERY}: forbidden: not unsupportedFilter"));
        assert!(!is_unsupported_filter(&mentioned));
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
    fn samples_are_split_by_reported_owner() {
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
        let split = split_by_owner("a1", &ids, &samples);
        assert_eq!(split.own, ["s1"]);
        assert_eq!(split.foreign, ["s2"]);
        assert_eq!(split.unverified, ["s3", "s4"]);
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
        let ids = ["s1", "s2", "s3", "s4"].map(String::from);
        let response = json!({"accountId": "a1", "destroyed": ["s1", "s3"],
            "notDestroyed": {"s2": {"type": "forbidden", "description": "no"},
                "s4": {"type": "notFound"}}});
        let result = parse_destroyed(response, &ids).expect("destroyed");
        assert_eq!(result.destroyed, 2);
        assert_eq!(result.failed.len(), 1);
        assert_eq!(result.failed[0].0, "s2");
        assert!(result.failed[0].1.contains("forbidden"));
        assert_eq!(result.not_found.len(), 1);
        assert_eq!(result.not_found[0].0, "s4");
    }

    /// How the fake server answers a `/query` with an `accountId` filter.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Filter {
        Accepted,
        Refused(&'static str),
    }

    /// Stand-in for a server that never reports owners, as Stalwart does for
    /// credentials without `impersonate`.
    #[derive(Debug)]
    struct FakeApi {
        filter: Filter,
        /// Id and owner per stored sample, ordered by id.
        samples: Mutex<Vec<(String, &'static str)>>,
        /// Largest page the server returns, whatever the client asks for.
        max_page: usize,
        /// Ids removed by someone else just before the first destroy.
        vanishing: Vec<&'static str>,
        /// Ids the server refuses to destroy.
        refused: Vec<&'static str>,
        /// Ids the server keeps listing but reports as `notFound`.
        ghosts: Vec<&'static str>,
        queries: AtomicUsize,
        /// Ids sent in `/set` requests.
        sent: Mutex<Vec<String>>,
    }

    impl FakeApi {
        fn new(filter: Filter, samples: &[(&str, &'static str)]) -> Self {
            Self {
                filter,
                samples: Mutex::new(samples.iter().map(|(id, o)| (id.to_string(), *o)).collect()),
                max_page: 1000,
                vanishing: Vec::new(),
                refused: Vec::new(),
                ghosts: Vec::new(),
                queries: AtomicUsize::new(0),
                sent: Mutex::new(Vec::new()),
            }
        }

        fn left(&self) -> Vec<String> {
            let samples = self.samples.lock().expect("lock");
            samples.iter().map(|(id, _)| id.clone()).collect()
        }

        fn sent(&self) -> Vec<String> {
            self.sent.lock().expect("lock").clone()
        }

        fn answer(&self, method: &str, args: &Value) -> Result<Value, AppError> {
            let mut samples = self.samples.lock().expect("lock");
            match method {
                QUERY => {
                    self.queries.fetch_add(1, Ordering::Relaxed);
                    let owner = args["filter"]["accountId"].as_str();
                    if let (Some(_), Filter::Refused(kind)) = (owner, self.filter) {
                        return Err(AppError::Rejected(format!("{QUERY}: {kind}")));
                    }
                    let position = args["position"].as_u64().expect("position") as usize;
                    let limit = args["limit"].as_u64().expect("limit") as usize;
                    let ids: Vec<&String> = samples
                        .iter()
                        .filter(|(_, o)| owner.is_none_or(|owner| owner == *o))
                        .map(|(id, _)| id)
                        .skip(position)
                        .take(limit.min(self.max_page))
                        .collect();
                    Ok(json!({"ids": ids, "position": position}))
                }
                GET => {
                    let list: Vec<Value> = samples
                        .iter()
                        .filter(|(id, _)| strings(&args["ids"]).contains(id))
                        .map(|(id, _)| json!({"id": id}))
                        .collect();
                    Ok(json!({"list": list}))
                }
                SET => {
                    if self.sent().is_empty() {
                        samples.retain(|(id, _)| !self.vanishing.contains(&id.as_str()));
                    }
                    let mut destroyed = Vec::new();
                    let mut not_destroyed = serde_json::Map::new();
                    for id in strings(&args["destroy"]) {
                        let known = samples.iter().any(|(s, _)| *s == id);
                        if !known || self.ghosts.contains(&id.as_str()) {
                            not_destroyed.insert(id.clone(), json!({"type": "notFound"}));
                        } else if self.refused.contains(&id.as_str()) {
                            not_destroyed.insert(id.clone(), json!({"type": "forbidden"}));
                        } else {
                            samples.retain(|(s, _)| *s != id);
                            destroyed.push(id.clone());
                        }
                        self.sent.lock().expect("lock").push(id);
                    }
                    Ok(json!({"destroyed": destroyed, "notDestroyed": not_destroyed}))
                }
                other => panic!("unexpected method {other}"),
            }
        }
    }

    impl SampleApi for FakeApi {
        fn account_id(&self) -> &str {
            "a1"
        }

        async fn call(&self, method: &'static str, args: Value) -> Result<Value, AppError> {
            self.answer(method, &args)
        }
    }

    fn strings(value: &Value) -> Vec<String> {
        serde_json::from_value(value.clone()).expect("ids")
    }

    fn ids(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|id| id.to_string()).collect()
    }

    #[tokio::test]
    async fn admin_does_not_destroy_a_foreign_ownerless_sample() {
        let api = FakeApi::new(Filter::Accepted, &[("s1", "a1"), ("s2", "b7")]);
        let result = destroy_ids(&api, &ids(&["s2"])).await.expect("result");
        assert_eq!(result.destroyed, 0);
        assert_eq!(
            result.failed,
            [("s2".to_string(), UNCONFIRMED_SAMPLE.to_string())]
        );
        assert!(!result.complete);
        assert!(api.sent().is_empty());
        assert_eq!(api.left(), ["s1", "s2"]);
    }

    #[tokio::test]
    async fn admin_destroys_an_own_ownerless_sample() {
        let mut api = FakeApi::new(
            Filter::Accepted,
            &[("s1", "a1"), ("s2", "b7"), ("s3", "a1"), ("s4", "a1")],
        );
        // The proof may sit on a later page when the server caps the page size.
        api.max_page = 1;
        let result = destroy_ids(&api, &ids(&["s4"])).await.expect("result");
        assert_eq!(result.destroyed, 1);
        assert!(result.failed.is_empty());
        assert!(result.complete);
        assert_eq!(api.left(), ["s1", "s2", "s3"]);
    }

    #[tokio::test]
    async fn cut_off_own_query_is_no_proof_of_ownership() {
        let names: Vec<String> = (0..=MAX_DESTROY_ROUNDS)
            .map(|i| format!("s{i:04}"))
            .collect();
        let samples: Vec<(&str, &'static str)> = names.iter().map(|n| (n.as_str(), "a1")).collect();
        let mut api = FakeApi::new(Filter::Accepted, &samples);
        api.max_page = 1;
        let last = &names[MAX_DESTROY_ROUNDS..];
        let result = destroy_ids(&api, last).await.expect("result");
        assert_eq!(result.destroyed, 0);
        assert_eq!(result.failed.len(), 1);
        assert!(api.sent().is_empty());
        assert_eq!(api.queries.load(Ordering::Relaxed), MAX_DESTROY_ROUNDS);
    }

    #[tokio::test]
    async fn plain_user_leaves_ownership_to_the_server() {
        let api = FakeApi::new(Filter::Refused("unsupportedFilter"), &[("s1", "a1")]);
        let result = destroy_ids(&api, &ids(&["s1", "s9"]))
            .await
            .expect("result");
        assert_eq!(api.sent(), ["s1", "s9"]);
        assert_eq!(result.destroyed, 1);
        // An explicitly named id that does not exist is still reported.
        assert_eq!(result.failed.len(), 1);
        assert!(result.failed[0].1.contains("notFound"), "{result:?}");
    }

    #[tokio::test]
    async fn other_ownership_query_errors_destroy_nothing() {
        let api = FakeApi::new(Filter::Refused("forbidden"), &[("s1", "a1")]);
        let err = destroy_ids(&api, &ids(&["s1"])).await.expect_err("closed");
        assert!(err.to_string().contains("forbidden"), "{err}");
        assert!(api.sent().is_empty());
    }

    #[tokio::test]
    async fn destroy_all_does_not_skip_after_a_vanished_sample() {
        let mut api = FakeApi::new(
            Filter::Accepted,
            &[("s1", "a1"), ("s2", "a1"), ("s3", "a1")],
        );
        api.max_page = 2;
        api.vanishing = vec!["s1"];
        let result = destroy_all(&api).await.expect("result");
        assert_eq!(result.destroyed, 2);
        assert!(result.failed.is_empty(), "{result:?}");
        assert!(result.complete);
        assert!(api.left().is_empty());
    }

    #[tokio::test]
    async fn destroy_all_is_not_complete_when_a_sample_failed() {
        let mut api = FakeApi::new(Filter::Accepted, &[("s1", "a1"), ("s2", "a1")]);
        api.refused = vec!["s1"];
        let result = destroy_all(&api).await.expect("result");
        assert_eq!(result.destroyed, 1);
        assert_eq!(result.failed.len(), 1);
        assert!(!result.complete);
    }

    #[tokio::test]
    async fn destroy_all_stops_at_the_round_cap() {
        let mut api = FakeApi::new(Filter::Accepted, &[("s1", "a1")]);
        api.ghosts = vec!["s1"];
        let result = destroy_all(&api).await.expect("result");
        assert!(!result.complete);
        assert_eq!(api.queries.load(Ordering::Relaxed), MAX_DESTROY_ROUNDS);
    }
}
