pub mod account;
pub mod contacts;
pub mod mail;
pub mod masked_email;
pub mod raw;
pub mod sender_list;
pub mod sieve;
pub mod spam_filter;
pub mod spam_samples;
pub mod thread;

use crate::config::{AccountConfig, AuthMethod};
use crate::error::AppError;
use crate::secret::Secret;
use jmap_client::client::{Client, Credentials};
use reqwest::header::{AUTHORIZATION, HeaderMap};
use reqwest::redirect::Policy;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use raw::RawJmap;
use spam_filter::SpamFilterClient;

pub struct JmapClient {
    client: Client,
    /// Shared by [`Self::raw`] and [`Self::spam_filter`]; carries the credentials.
    api_http: reqwest::Client,
    account_id: String,
    username: String,
    /// Sending identity configured on the account, if any.
    from: Option<String>,
}

/// A copy of jmap-client's default headers with the Authorization value marked
/// sensitive, so it is never printed by `Debug`.
pub(crate) fn api_headers(headers: &HeaderMap) -> HeaderMap {
    let mut headers = headers.clone();
    if let Some(value) = headers.get_mut(AUTHORIZATION) {
        value.set_sensitive(true);
    }
    headers
}

/// HTTP client for JMAP API posts. Redirects are never followed, so a 307 or
/// 308 cannot re-post a JMAP body (with its credentials) to another host.
pub(crate) fn api_http_client(headers: HeaderMap) -> Result<reqwest::Client, AppError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(Policy::none())
        .default_headers(headers)
        .build()
        .map_err(|e| AppError::JmapConnection(format!("Failed to build JMAP HTTP client: {e}")))
}

/// Longest part of a server-sent username shown in a warning.
const MAX_SHOWN_USERNAME_CHARS: usize = 200;

/// The warning for a bearer token that belongs to another user than the
/// configured `username`. Not an error: an alias or login name can differ
/// legitimately. With Basic the username is part of the login, so it is not
/// compared; an empty session username means the server names no user.
///
/// The session username is untrusted: it is capped, and `{:?}` escapes control
/// characters.
fn username_mismatch(config: &AccountConfig, session_username: &str) -> Option<String> {
    if config.auth_method != AuthMethod::Bearer
        || session_username.is_empty()
        || session_username.to_lowercase() == config.username.to_lowercase()
    {
        return None;
    }
    let shown: String = session_username
        .chars()
        .take(MAX_SHOWN_USERNAME_CHARS)
        .collect();
    Some(format!(
        "Account '{}': the bearer token belongs to {shown:?}, but the configured username is {:?}; \
         check that this is the intended mailbox",
        config.name, config.username
    ))
}

impl JmapClient {
    /// Resolve the account's password or bearer token (environment variable or
    /// `password_command`) and connect.
    pub async fn connect(config: &AccountConfig) -> Result<Self, AppError> {
        let password = config.resolve_password().await?;
        Self::connect_with_password(config, &password).await
    }

    /// Connect with a password or bearer token the caller already holds (for example one typed
    /// in by `account add`, verified before it is stored anywhere).
    pub async fn connect_with_password(
        config: &AccountConfig,
        password: &Secret,
    ) -> Result<Self, AppError> {
        let url_parsed = url::Url::parse(&config.url)
            .map_err(|e| AppError::JmapConnection(format!("Invalid URL: {e}")))?;
        let host = url_parsed
            .host_str()
            .ok_or_else(|| AppError::JmapConnection("No host in URL".into()))?
            .to_string();

        let credentials = match config.auth_method {
            AuthMethod::Basic => Credentials::basic(&config.username, password.expose()),
            AuthMethod::Bearer => {
                let token = password.expose();
                // jmap-client unwraps HeaderValue construction. Reject malformed
                // input here without ever including the secret in the error.
                if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(AppError::Config("Invalid JMAP bearer token".into()));
                }
                Credentials::bearer(token)
            }
        };
        let client = Client::new()
            .credentials(credentials)
            .follow_redirects([host])
            .connect(&config.url)
            .await
            .map_err(|e| AppError::JmapConnection(e.to_string()))?;

        let account_id = client.default_account_id().to_string();
        let username = client.session().username().to_string();
        let api_http = api_http_client(api_headers(client.headers()))?;

        tracing::info!(
            name = %config.name,
            url = %crate::redact::shown_url(&config.url),
            account_id = %account_id,
            "Connected to Stalwart via JMAP"
        );
        if let Some(warning) = username_mismatch(config, &username) {
            tracing::warn!("{warning}");
        }

        Ok(Self {
            client,
            api_http,
            account_id,
            username,
            from: config.from.clone(),
        })
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    /// The configured sending identity email, or the session username when
    /// the account sets no `from`.
    pub fn preferred_sender(&self) -> &str {
        self.from.as_deref().unwrap_or(&self.username)
    }

    /// Build a Stalwart spam-filter client that shares this account's JMAP
    /// endpoint and its Basic or Bearer credentials. Used by the `spam_train`
    /// tool to call `x:SpamTrainingSample/set` (Stalwart 1.1+).
    ///
    /// Shares the HTTP client built at connect time (no redirects followed).
    pub fn spam_filter(&self) -> Result<SpamFilterClient, AppError> {
        Ok(SpamFilterClient {
            http: self.api_http.clone(),
            api_url: self.client.session().api_url().to_string(),
            account_id: self.account_id.clone(),
        })
    }

    /// Build an untyped JMAP caller that shares this account's API URL and
    /// its Basic or Bearer credentials. Used for masked email, vacation
    /// response, quota and identity calls. Shares the HTTP client built at
    /// connect time (no redirects followed).
    pub fn raw(&self) -> Result<RawJmap, AppError> {
        Ok(RawJmap::new(
            self.api_http.clone(),
            self.client.session().api_url().to_string(),
            self.account_id.clone(),
        ))
    }

    /// Start an EventSource stream for real-time change notifications.
    /// Uses our own reqwest client with HTTP/1.1 forced, because jmap-client's
    /// built-in event_source() may use HTTP/2 which doesn't stream SSE correctly
    /// with some servers.
    pub async fn event_source(
        &self,
        ping_interval: u32,
    ) -> Result<
        impl futures::Stream<Item = jmap_client::Result<jmap_client::event_source::PushNotification>>
        + Unpin,
        AppError,
    > {
        use jmap_client::core::session::URLPart;
        use jmap_client::event_source::parser::EventParser;
        use reqwest::header::{ACCEPT, HeaderValue};

        // Build the EventSource URL from the JMAP session
        let mut url = String::new();
        for part in self.client.event_source_url() {
            match part {
                URLPart::Value(value) => url.push_str(value),
                URLPart::Parameter(param) => match param {
                    jmap_client::event_source::URLParameter::Types => {
                        url.push_str("Email,Mailbox,EmailDelivery");
                    }
                    jmap_client::event_source::URLParameter::CloseAfter => {
                        url.push_str("no");
                    }
                    jmap_client::event_source::URLParameter::Ping => {
                        url.push_str(&ping_interval.to_string());
                    }
                },
            }
        }

        // Build HTTP/1.1-only client: critical for SSE streaming
        let headers = api_headers(self.client.headers());
        let http_client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(30))
            .http1_only()
            .default_headers(headers)
            .build()
            .map_err(|e| AppError::JmapConnection(format!("Failed to build HTTP client: {e}")))?;

        let response = http_client
            .get(&url)
            .header(ACCEPT, HeaderValue::from_static("text/event-stream"))
            .send()
            .await
            .map_err(|e| AppError::JmapConnection(format!("EventSource request failed: {e}")))?;

        if !response.status().is_success() {
            return Err(AppError::JmapConnection(format!(
                "EventSource returned HTTP {}",
                response.status()
            )));
        }

        tracing::debug!(url = %url, "EventSource SSE connection established");

        let mut stream = response.bytes_stream();
        let mut parser = EventParser::default();

        Ok(Box::pin(async_stream::stream! {
            loop {
                if let Some(notification) = parser.filter_notification() {
                    yield notification;
                    continue;
                }
                if let Some(result) = futures::StreamExt::next(&mut stream).await {
                    match result {
                        Ok(bytes) => {
                            parser.push_bytes(bytes.to_vec());
                            continue;
                        }
                        Err(err) => {
                            yield Err(err.into());
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
        }))
    }
}

pub struct AccountManager {
    accounts: HashMap<String, Arc<JmapClient>>,
    default: String,
}

impl AccountManager {
    pub async fn connect_all(
        configs: &[AccountConfig],
        default_account: Option<&str>,
    ) -> Result<Self, AppError> {
        if configs.is_empty() {
            return Err(AppError::Config("No accounts configured".into()));
        }

        // Concurrently, so slow password commands (a Touch ID prompt) and slow
        // servers do not add up across accounts.
        let results = futures::future::join_all(
            configs
                .iter()
                .map(|config| async move { (config, JmapClient::connect(config).await) }),
        )
        .await;

        let mut accounts = HashMap::new();
        let mut first_connected = None;
        for (config, result) in results {
            match result {
                Ok(client) => {
                    first_connected.get_or_insert_with(|| config.name.clone());
                    accounts.insert(config.name.clone(), Arc::new(client));
                }
                Err(e) => {
                    tracing::warn!(
                        account = %config.name,
                        error = %e,
                        "Skipping account, connection failed"
                    );
                }
            }
        }

        // The configured default if it connected, else the first account (in
        // config order) that did.
        let default = default_account
            .filter(|name| accounts.contains_key(*name))
            .map(String::from)
            .or(first_connected)
            .ok_or_else(|| AppError::Config("No accounts could be connected".into()))?;

        Ok(Self { accounts, default })
    }

    /// Get a client by account name. Returns an error if the account doesn't exist.
    /// This enforces account isolation: only accounts configured at startup are accessible,
    /// and each request is validated against the known account list.
    pub fn get(&self, name: Option<&str>) -> Result<&Arc<JmapClient>, AppError> {
        let name = name.unwrap_or(&self.default);
        self.accounts
            .get(name)
            .ok_or_else(|| AppError::NotFound(format!("Account '{}' not found", name)))
    }

    pub fn list(&self) -> Vec<(&str, &Arc<JmapClient>)> {
        self.accounts
            .iter()
            .map(|(name, client)| (name.as_str(), client))
            .collect()
    }

    pub fn default_name(&self) -> &str {
        &self.default
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(auth_method: AuthMethod) -> AccountConfig {
        AccountConfig {
            name: "work".into(),
            url: "https://mail.example.com".into(),
            username: "user@example.com".into(),
            auth_method,
            from: None,
            password_env: None,
            password_command: None,
        }
    }

    #[test]
    fn only_a_bearer_token_of_another_user_warns() {
        let bearer = account(AuthMethod::Bearer);
        let warning = username_mismatch(&bearer, "other@example.com").expect("warns");
        for part in ["'work'", "\"other@example.com\"", "\"user@example.com\""] {
            assert!(warning.contains(part), "'{part}' missing: {warning}");
        }
        for same in ["user@example.com", "User@EXAMPLE.com", ""] {
            assert_eq!(username_mismatch(&bearer, same), None, "{same:?}");
        }
        let basic = account(AuthMethod::Basic);
        assert_eq!(username_mismatch(&basic, "other@example.com"), None);
    }

    #[test]
    fn a_session_username_is_escaped_and_capped() {
        let hostile = format!("x\n\u{1b}[31m\u{202e}{}", "y".repeat(5000));
        let warning = username_mismatch(&account(AuthMethod::Bearer), &hostile).expect("warns");
        assert!(
            !warning.contains(['\n', '\u{1b}', '\u{202e}']),
            "{warning:?}"
        );
        assert!(warning.chars().count() < 500, "{warning}");
    }
}
