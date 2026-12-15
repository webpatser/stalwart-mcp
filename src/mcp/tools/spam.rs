//! Spam filter tools for Stalwart 1.2+: the per-account safe and blocked
//! sender lists, and the account's own training samples. Every change is
//! behind `capabilities.spam_training`; reads are not.

use crate::jmap::sender_list::{SenderList, validate_address};
use crate::mcp::StalwartMcp;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::{ErrorData, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Most ids one `spam_sender_remove` call accepts.
pub const MAX_SENDER_IDS: usize = 100;
/// Most ids one `spam_samples_destroy` call accepts.
pub const MAX_SAMPLE_IDS: usize = 1000;
/// Default and largest page of `spam_samples_list`.
pub const DEFAULT_SAMPLE_PAGE: usize = 50;
pub const MAX_SAMPLE_PAGE: usize = 200;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SenderListArgs {
    /// Account name to use. Omit for the default account.
    pub account: Option<String>,
    /// Which list: "safe" or "blocked"
    pub list: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SenderAddArgs {
    /// Account name to use. Omit for the default account.
    pub account: Option<String>,
    /// Which list: "safe" or "blocked"
    pub list: String,
    /// An email address ("news@example.org") or a whole domain written as "@example.org". No wildcards.
    pub address: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SenderRemoveArgs {
    /// Account name to use. Omit for the default account.
    pub account: Option<String>,
    /// Which list: "safe" or "blocked"
    pub list: String,
    /// IDs of the entries to remove (from spam_sender_list), at most 100
    pub ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SamplesListArgs {
    /// Account name to use. Omit for the default account.
    pub account: Option<String>,
    /// Zero-based position of the first sample (default 0)
    #[serde(default)]
    pub position: u64,
    /// Samples per page (default 50, at most 200)
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SamplesDestroyArgs {
    /// Account name to use. Omit for the default account.
    pub account: Option<String>,
    /// IDs of the samples to destroy (from spam_samples_list), at most 1000. Give either 'ids' or 'all', not both.
    pub ids: Option<Vec<String>>,
    /// Destroy every training sample of the account. Must be set explicitly to true; there is no undo.
    #[serde(default)]
    pub all: bool,
}

/// What `spam_samples_destroy` removes.
#[derive(Debug, PartialEq, Eq)]
enum DestroyTarget<'a> {
    Ids(&'a [String]),
    All,
}

fn parse_list(value: &str) -> Result<SenderList, ErrorData> {
    SenderList::parse(value).ok_or_else(|| {
        ErrorData::invalid_params(format!("Unknown list '{value}'. Use: safe, blocked"), None)
    })
}

fn check_spam_changes(enabled: bool) -> Result<(), ErrorData> {
    if enabled {
        Ok(())
    } else {
        Err(ErrorData::invalid_request(
            "Spam filter changes are disabled. Enable 'capabilities.spam_training = true' in config.",
            None,
        ))
    }
}

/// Non-empty, at most `max`, no empty id.
fn check_ids(ids: &[String], max: usize) -> Result<(), ErrorData> {
    if ids.is_empty() {
        return Err(ErrorData::invalid_params("No IDs provided", None));
    }
    if ids.len() > max {
        return Err(ErrorData::invalid_params(
            format!("At most {max} IDs per call"),
            None,
        ));
    }
    if ids.iter().any(|id| id.trim().is_empty()) {
        return Err(ErrorData::invalid_params("IDs must not be empty", None));
    }
    Ok(())
}

/// Exactly one of explicit ids or `all: true`.
fn destroy_target(args: &SamplesDestroyArgs) -> Result<DestroyTarget<'_>, ErrorData> {
    match (&args.ids, args.all) {
        (Some(_), true) => Err(ErrorData::invalid_params(
            "Give either 'ids' or 'all: true', not both",
            None,
        )),
        (Some(ids), false) => {
            check_ids(ids, MAX_SAMPLE_IDS)?;
            Ok(DestroyTarget::Ids(ids))
        }
        (None, true) => Ok(DestroyTarget::All),
        (None, false) => Err(ErrorData::invalid_params(
            "Nothing to destroy: give 'ids', or 'all: true' to destroy every training sample of the account",
            None,
        )),
    }
}

fn sample_limit(limit: Option<usize>) -> usize {
    limit
        .unwrap_or(DEFAULT_SAMPLE_PAGE)
        .clamp(1, MAX_SAMPLE_PAGE)
}

fn json_result(value: &impl Serialize) -> Result<CallToolResult, ErrorData> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
}

#[tool_router(router = spam_tool_router)]
impl StalwartMcp {
    pub(crate) fn create_spam_tool_router() -> ToolRouter<Self> {
        Self::spam_tool_router()
    }

    #[tool(
        description = "List the account's safe or blocked sender list (Stalwart 1.2+). The spam filter trusts mail from safe senders and treats mail from blocked senders as spam. Entries are an address or a whole domain written as '@example.org'."
    )]
    pub async fn spam_sender_list(
        &self,
        Parameters(args): Parameters<SenderListArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.rate_limiters.check("spam_sender_list")?;
        let list = parse_list(&args.list)?;
        tracing::info!(event = "spam_sender_list", account = ?args.account, list = list.as_str(), "Tool called");

        let client = self
            .accounts
            .get(args.account.as_deref())
            .map_err(ErrorData::from)?;
        let entries = client.list_senders(list).await.map_err(ErrorData::from)?;
        json_result(&entries)
    }

    #[tool(
        description = "Add an address or a whole domain ('@example.org') to the account's safe or blocked sender list (Stalwart 1.2+). A safe sender is the direct fix for a legitimate sender whose mail keeps landing in Junk; a blocked sender's mail is treated as spam. Only do this when the user asks. Returns the stored entry. Requires 'spam_training' capability enabled in config."
    )]
    pub async fn spam_sender_add(
        &self,
        Parameters(args): Parameters<SenderAddArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.rate_limiters.check("spam_sender_add")?;
        check_spam_changes(self.capabilities.spam_training)?;
        let list = parse_list(&args.list)?;
        let address =
            validate_address(&args.address).map_err(|e| ErrorData::invalid_params(e, None))?;
        tracing::info!(event = "spam_sender_add", account = ?args.account, list = list.as_str(), "Adding sender list entry");

        let client = self
            .accounts
            .get(args.account.as_deref())
            .map_err(ErrorData::from)?;
        let entry = client
            .add_sender(list, &address)
            .await
            .map_err(ErrorData::from)?;
        json_result(&entry)
    }

    #[tool(
        description = "Remove entries from the account's safe or blocked sender list by ID (from spam_sender_list; Stalwart 1.2+). Returns the removed IDs and, per ID, why it was not removed. Requires 'spam_training' capability enabled in config."
    )]
    pub async fn spam_sender_remove(
        &self,
        Parameters(args): Parameters<SenderRemoveArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.rate_limiters.check("spam_sender_remove")?;
        check_spam_changes(self.capabilities.spam_training)?;
        let list = parse_list(&args.list)?;
        check_ids(&args.ids, MAX_SENDER_IDS)?;
        tracing::info!(event = "spam_sender_remove", account = ?args.account, list = list.as_str(), count = args.ids.len(), "Removing sender list entries");

        let client = self
            .accounts
            .get(args.account.as_deref())
            .map_err(ErrorData::from)?;
        let result = client
            .remove_senders(list, &args.ids)
            .await
            .map_err(ErrorData::from)?;
        json_result(&result)
    }

    #[tool(
        description = "List the account's own spam training samples (Stalwart 1.2+): ID, whether it was trained as spam or ham, sender, subject and expiry. Paged by 'position' and 'limit'; 'total' is the number of samples. The classifier is rebuilt from these samples, so they show what the account has taught it."
    )]
    pub async fn spam_samples_list(
        &self,
        Parameters(args): Parameters<SamplesListArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.rate_limiters.check("spam_samples_list")?;
        let limit = sample_limit(args.limit);
        tracing::info!(event = "spam_samples_list", account = ?args.account, position = args.position, limit, "Tool called");

        let client = self
            .accounts
            .get(args.account.as_deref())
            .map_err(ErrorData::from)?;
        let page = client
            .list_spam_samples(args.position, limit)
            .await
            .map_err(ErrorData::from)?;
        json_result(&page)
    }

    #[tool(
        description = "Destroy the account's own spam training samples (Stalwart 1.2+), either the given 'ids' (from spam_samples_list) or, with 'all: true', every sample of the account. This undoes the account's training: the classifier is rebuilt from the remaining samples on its next training run (until enough samples exist again only the rule-based filter scores mail). Cannot be undone; only do this when the user explicitly asks. Returns the number destroyed, per ID why a sample was not (samples of other accounts, and samples that cannot be confirmed as the account's own, are never destroyed), and 'complete': false when any sample failed or samples remain, for example because one 'all' call stops after 50,000 samples; call again to continue. Requires 'spam_training' capability enabled in config."
    )]
    pub async fn spam_samples_destroy(
        &self,
        Parameters(args): Parameters<SamplesDestroyArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.rate_limiters.check("spam_samples_destroy")?;
        check_spam_changes(self.capabilities.spam_training)?;
        let target = destroy_target(&args)?;
        tracing::info!(event = "spam_samples_destroy", account = ?args.account, all = args.all, count = args.ids.as_ref().map(Vec::len), "Destroying spam training samples");

        let client = self
            .accounts
            .get(args.account.as_deref())
            .map_err(ErrorData::from)?;
        let result = match target {
            DestroyTarget::Ids(ids) => client.destroy_spam_samples(ids).await,
            DestroyTarget::All => client.destroy_all_spam_samples().await,
        }
        .map_err(ErrorData::from)?;
        json_result(&result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn destroy_args(json: &str) -> SamplesDestroyArgs {
        serde_json::from_str(json).expect("args")
    }

    #[test]
    fn list_names_are_checked() {
        assert_eq!(parse_list("safe").expect("safe"), SenderList::Safe);
        assert_eq!(parse_list("BLOCKED").expect("blocked"), SenderList::Blocked);
        let err = parse_list("allow").expect_err("unknown");
        assert!(err.message.contains("safe, blocked"), "{err:?}");
    }

    #[test]
    fn changes_need_the_spam_training_capability() {
        let err = check_spam_changes(false).expect_err("gated");
        assert!(
            err.message.contains("capabilities.spam_training = true"),
            "{err:?}"
        );
        assert!(check_spam_changes(true).is_ok());
    }

    #[test]
    fn id_lists_are_bounded() {
        assert!(check_ids(&[], 5).is_err());
        assert!(check_ids(&["a".into()], 5).is_ok());
        assert!(check_ids(&[" ".into()], 5).is_err());
        let many: Vec<String> = (0..6).map(|i| i.to_string()).collect();
        let err = check_ids(&many, 5).expect_err("too many");
        assert!(err.message.contains("At most 5"), "{err:?}");
    }

    #[test]
    fn destroy_needs_explicit_ids_or_all() {
        let none = destroy_args("{}");
        assert!(!none.all);
        let err = destroy_target(&none).expect_err("nothing");
        assert!(err.message.contains("all: true"), "{err:?}");

        let both = destroy_args(r#"{"ids": ["s1"], "all": true}"#);
        assert!(destroy_target(&both).is_err());

        let empty = destroy_args(r#"{"ids": []}"#);
        assert!(destroy_target(&empty).is_err());

        let all_false = destroy_args(r#"{"all": false}"#);
        assert!(destroy_target(&all_false).is_err());

        let ids = destroy_args(r#"{"ids": ["s1", "s2"]}"#);
        assert_eq!(
            destroy_target(&ids).expect("ids"),
            DestroyTarget::Ids(&["s1".to_string(), "s2".to_string()])
        );
        let all = destroy_args(r#"{"all": true}"#);
        assert_eq!(destroy_target(&all).expect("all"), DestroyTarget::All);
    }

    #[test]
    fn sample_page_size_is_clamped() {
        assert_eq!(sample_limit(None), DEFAULT_SAMPLE_PAGE);
        assert_eq!(sample_limit(Some(0)), 1);
        assert_eq!(sample_limit(Some(10_000)), MAX_SAMPLE_PAGE);
    }

    #[test]
    fn destroy_schema_does_not_require_all() {
        let schema =
            serde_json::to_value(schemars::schema_for!(SamplesDestroyArgs)).expect("schema");
        let required = schema["required"].as_array().cloned().unwrap_or_default();
        assert!(!required.iter().any(|r| r == "all"), "{schema}");
        assert!(!required.iter().any(|r| r == "ids"), "{schema}");
    }

    #[test]
    fn spam_tools_are_registered_with_the_mail_tools() {
        let router = StalwartMcp::create_tool_router();
        let names: Vec<String> = router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        for name in [
            "spam_train",
            "spam_sender_list",
            "spam_sender_add",
            "spam_sender_remove",
            "spam_samples_list",
            "spam_samples_destroy",
        ] {
            assert!(names.iter().any(|n| n == name), "{name} missing");
        }
    }
}
