//! Per-account safe and blocked sender lists (`x:SafeSender`,
//! `x:BlockedSender`, capability `urn:stalwart:jmap`, Stalwart 1.2+).
//!
//! Checked against Stalwart 1.3.0, whose handlers match 1.2.4 here (`crates/jmap/src/registry/mapping/sender_list.rs`,
//! `crates/email/src/sieve/rules/mod.rs`, `registry/src/schema/structs.rs`):
//! - Both objects have one property, `address`: either `local@domain` or a
//!   whole domain written as `@domain.tld`. No wildcards. The server trims and
//!   lowercases it, and refuses an invalid entry with `invalidProperties`.
//! - Ids are derived from the entry text, so they are stable.
//! - `/set` creates and destroys only; an update is always refused.
//! - A duplicate is `alreadyExists`, too many entries `overQuota`.
//! - The lists live in the account's server-managed Sieve script (`managed`)
//!   and users hold the get/create/destroy/query permissions by default.

use crate::error::AppError;
use crate::jmap::JmapClient;
use crate::jmap::masked_email::STALWART_JMAP;
use crate::jmap::raw::{SetResponse, parse_args};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const CREATE_ID: &str = "k0";

/// Which of the two sender lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderList {
    /// Mail from these senders is trusted by the spam filter.
    Safe,
    /// Mail from these senders is treated as spam.
    Blocked,
}

impl SenderList {
    /// Parse the tool argument `safe` or `blocked` (case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("safe") {
            Some(Self::Safe)
        } else if value.eq_ignore_ascii_case("blocked") {
            Some(Self::Blocked)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Blocked => "blocked",
        }
    }

    pub fn get_method(self) -> &'static str {
        match self {
            Self::Safe => "x:SafeSender/get",
            Self::Blocked => "x:BlockedSender/get",
        }
    }

    pub fn set_method(self) -> &'static str {
        match self {
            Self::Safe => "x:SafeSender/set",
            Self::Blocked => "x:BlockedSender/set",
        }
    }
}

/// One list entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderEntry {
    pub id: String,
    /// `local@domain`, or `@domain.tld` for a whole domain.
    #[serde(default)]
    pub address: Option<String>,
}

/// Outcome of removing entries by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoveResult {
    pub removed: Vec<String>,
    /// Id and server reason per entry that was not removed.
    pub failed: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
struct GetResponse {
    list: Vec<SenderEntry>,
}

pub fn get_args(account_id: &str) -> Value {
    json!({ "accountId": account_id, "ids": null })
}

pub fn create_args(account_id: &str, address: &str) -> Value {
    json!({ "accountId": account_id, "create": { CREATE_ID: { "address": address } } })
}

pub fn destroy_args(account_id: &str, ids: &[String]) -> Value {
    json!({ "accountId": account_id, "destroy": ids })
}

/// Client-side check of an entry before any network call, mirroring the
/// server's rules: `local@domain` or `@domain`, a dot in the domain, no
/// whitespace, control characters or wildcards. The server has the last word.
pub fn validate_address(address: &str) -> Result<String, String> {
    let address = address.trim().to_ascii_lowercase();
    const HINT: &str = "use an email address or a domain written as @example.org";
    if address.is_empty() || address.len() > 255 {
        return Err(format!("invalid sender entry: {HINT}"));
    }
    if address
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '*' | '?'))
    {
        return Err(format!(
            "invalid sender entry: no spaces or wildcards; {HINT}"
        ));
    }
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Err(format!("invalid sender entry: {HINT}"));
    };
    if local.contains('@')
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(format!("invalid sender entry: {HINT}"));
    }
    Ok(address)
}

fn parse_list(list: SenderList, response: Value) -> Result<Vec<SenderEntry>, AppError> {
    Ok(parse_args::<GetResponse>(list.get_method(), response)?.list)
}

/// The entry created by [`create_args`].
pub fn parse_created(list: SenderList, response: Value) -> Result<SenderEntry, AppError> {
    let method = list.set_method();
    let mut set: SetResponse = parse_args(method, response)?;
    let created = set.created_one(method, CREATE_ID)?;
    parse_args(method, created)
}

/// Split a destroy answer into removed ids and per-id failures.
pub fn parse_removed(
    list: SenderList,
    response: Value,
    ids: &[String],
) -> Result<RemoveResult, AppError> {
    let method = list.set_method();
    let set: SetResponse = parse_args(method, response)?;
    let mut result = RemoveResult {
        removed: Vec::new(),
        failed: Vec::new(),
    };
    for id in ids {
        match set.destroyed_one(method, id) {
            Ok(()) => result.removed.push(id.clone()),
            Err(e) => result.failed.push((id.clone(), e.to_string())),
        }
    }
    Ok(result)
}

impl JmapClient {
    /// Every entry of one sender list.
    pub async fn list_senders(&self, list: SenderList) -> Result<Vec<SenderEntry>, AppError> {
        let raw = self.raw()?;
        let response = raw
            .call(
                &[STALWART_JMAP],
                list.get_method(),
                get_args(raw.account_id()),
            )
            .await?;
        parse_list(list, response)
    }

    /// Add one entry; `address` must already be checked by [`validate_address`].
    /// Returns the stored entry (with the server's id).
    pub async fn add_sender(
        &self,
        list: SenderList,
        address: &str,
    ) -> Result<SenderEntry, AppError> {
        let raw = self.raw()?;
        let response = raw
            .call(
                &[STALWART_JMAP],
                list.set_method(),
                create_args(raw.account_id(), address),
            )
            .await?;
        let mut entry = parse_created(list, response)?;
        entry.address.get_or_insert_with(|| address.to_string());
        Ok(entry)
    }

    /// Remove entries by id in one request.
    pub async fn remove_senders(
        &self,
        list: SenderList,
        ids: &[String],
    ) -> Result<RemoveResult, AppError> {
        let raw = self.raw()?;
        let response = raw
            .call(
                &[STALWART_JMAP],
                list.set_method(),
                destroy_args(raw.account_id(), ids),
            )
            .await?;
        parse_removed(list, response, ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_names_and_methods() {
        assert_eq!(SenderList::parse("safe"), Some(SenderList::Safe));
        assert_eq!(SenderList::parse("Blocked"), Some(SenderList::Blocked));
        assert_eq!(SenderList::parse("allow"), None);
        assert_eq!(SenderList::Safe.get_method(), "x:SafeSender/get");
        assert_eq!(SenderList::Safe.set_method(), "x:SafeSender/set");
        assert_eq!(SenderList::Blocked.get_method(), "x:BlockedSender/get");
        assert_eq!(SenderList::Blocked.set_method(), "x:BlockedSender/set");
    }

    #[test]
    fn requests() {
        assert_eq!(get_args("a1"), json!({"accountId": "a1", "ids": null}));
        assert_eq!(
            create_args("a1", "@example.org"),
            json!({"accountId": "a1", "create": {"k0": {"address": "@example.org"}}})
        );
        let ids = ["e1".to_string(), "e2".to_string()];
        assert_eq!(
            destroy_args("a1", &ids),
            json!({"accountId": "a1", "destroy": ["e1", "e2"]})
        );
    }

    #[test]
    fn address_validation() {
        assert_eq!(
            validate_address("  Bob@Example.ORG ").as_deref(),
            Ok("bob@example.org")
        );
        assert_eq!(validate_address("@rsrc.biz").as_deref(), Ok("@rsrc.biz"));
        for bad in [
            "",
            "example.org",
            "bob@",
            "@",
            "@localhost",
            "@.org",
            "@example.org.",
            "a@b@example.org",
            "*@example.org",
            "@*.example.org",
            "bob @example.org",
            "bob@exa\nmple.org",
        ] {
            assert!(validate_address(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parses_get_response() {
        // Shape from Stalwart 1.2.4: `{id, address}` per entry.
        let response = json!({"accountId": "a1", "state": "s1", "list": [
            {"id": "e1", "address": "@rsrc.biz"},
            {"id": "e2", "address": "bob@example.org"}
        ], "notFound": []});
        let list = parse_list(SenderList::Safe, response).expect("list");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].address.as_deref(), Some("@rsrc.biz"));
        assert_eq!(list[1].id, "e2");
    }

    #[test]
    fn create_outcomes() {
        let ok = json!({"accountId": "a1", "created": {"k0": {"id": "e9"}}});
        let entry = parse_created(SenderList::Blocked, ok).expect("created");
        assert_eq!(entry.id, "e9");
        assert_eq!(entry.address, None);

        let dup = json!({"accountId": "a1", "notCreated": {"k0": {
            "type": "alreadyExists", "existingId": "e1"
        }}});
        let err = parse_created(SenderList::Safe, dup).expect_err("duplicate");
        assert!(matches!(err, AppError::Rejected(_)));
        assert!(err.to_string().contains("alreadyExists"), "{err}");
    }

    #[test]
    fn remove_outcomes_are_reported_per_id() {
        let response = json!({"accountId": "a1", "destroyed": ["e1"],
            "notDestroyed": {"e2": {"type": "notFound"}}});
        let ids = ["e1".to_string(), "e2".to_string()];
        let result = parse_removed(SenderList::Safe, response, &ids).expect("removed");
        assert_eq!(result.removed, ["e1"]);
        assert_eq!(result.failed.len(), 1);
        assert_eq!(result.failed[0].0, "e2");
        assert!(result.failed[0].1.contains("notFound"));
    }
}
