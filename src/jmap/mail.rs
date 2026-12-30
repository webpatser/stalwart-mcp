use crate::error::AppError;
use crate::jmap::JmapClient;
use crate::jmap::raw::parse_args;
use jmap_client::core::query::Filter;
use jmap_client::core::response::{
    EmailSetResponse, EmailSubmissionSetResponse, TaggedMethodResponse,
};
use jmap_client::core::set::SetObject;
use jmap_client::email;
use jmap_client::email::search_snippet::SearchSnippet;
use jmap_client::identity::Identity;
use jmap_client::mailbox;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Serialize)]
pub struct MailboxInfo {
    pub id: String,
    pub name: String,
    pub role: String,
    pub total_emails: usize,
    pub unread_emails: usize,
    pub parent_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EmailSummary {
    pub id: String,
    pub subject: Option<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub received_at: Option<i64>,
    pub is_unread: bool,
    pub is_flagged: bool,
    pub preview: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EmailDetail {
    pub id: String,
    pub subject: Option<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub received_at: Option<i64>,
    pub is_unread: bool,
    pub is_flagged: bool,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    pub attachments: Vec<AttachmentInfo>,
    /// The message's `X-Spam-*` headers in message order (topmost first), so a
    /// junk verdict can be explained. Stalwart 1.2 adds `X-Spam-Status`
    /// (delivery verdict), `X-Spam-Result` (rule tags with scores),
    /// `X-Spam-Score` and, when its AI classifier runs, `X-Spam-AI`, but only
    /// in some cases, and it does not strip incoming ones. Any of these,
    /// the topmost included, may have been written by the sender.
    pub spam_headers: Vec<SpamHeader>,
    /// Why `spam_headers` could not be read; the message itself is complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spam_headers_error: Option<String>,
}

/// One raw message header, with folded lines joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamHeader {
    pub name: String,
    pub value: String,
}

/// Case-insensitive name prefix of the headers in [`EmailDetail::spam_headers`].
const SPAM_HEADER_PREFIX: &str = "x-spam-";
/// Most spam headers returned per message; a sender can add any number.
const MAX_SPAM_HEADERS: usize = 16;
/// Longest spam header value returned, in bytes (`X-Spam-Result` lists every rule hit).
const MAX_SPAM_HEADER_BYTES: usize = 8 * 1024;
/// Longest spam header name returned, in bytes; the server's own are far shorter.
const MAX_SPAM_HEADER_NAME_BYTES: usize = 128;
const JMAP_MAIL: &str = "urn:ietf:params:jmap:mail";
const EMAIL_GET: &str = "Email/get";

/// `Email/get` for the full raw header list (RFC 8621 section 4.1.3,
/// `headers`). jmap-client 0.4 does not model that property on `Email`.
pub fn headers_args(account_id: &str, email_id: &str) -> Value {
    json!({ "accountId": account_id, "ids": [email_id], "properties": ["id", "headers"] })
}

#[derive(Debug, Deserialize)]
struct HeadersGetResponse {
    list: Vec<HeadersEmail>,
}

#[derive(Debug, Deserialize)]
struct HeadersEmail {
    #[serde(default)]
    headers: Vec<SpamHeader>,
}

/// The `X-Spam-*` headers of the single email in an [`headers_args`] answer.
/// An email the server did not list has none.
pub fn parse_spam_headers(response: Value) -> Result<Vec<SpamHeader>, AppError> {
    let response: HeadersGetResponse = parse_args(EMAIL_GET, response)?;
    let headers = response
        .list
        .into_iter()
        .next()
        .map(|email| email.headers)
        .unwrap_or_default();
    Ok(headers
        .into_iter()
        .filter(|h| {
            h.name
                .get(..SPAM_HEADER_PREFIX.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(SPAM_HEADER_PREFIX))
        })
        .take(MAX_SPAM_HEADERS)
        .map(|h| SpamHeader {
            name: truncated(h.name, MAX_SPAM_HEADER_NAME_BYTES),
            value: unfold(&h.value),
        })
        .collect())
}

/// Join folded header lines, trim, and cap at [`MAX_SPAM_HEADER_BYTES`] on a
/// character boundary.
fn unfold(value: &str) -> String {
    let joined = value
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    truncated(joined, MAX_SPAM_HEADER_BYTES)
}

/// Cut `text` to at most `max` bytes, on a character boundary.
fn truncated(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

#[derive(Debug, Serialize)]
pub struct AttachmentInfo {
    pub name: Option<String>,
    pub content_type: Option<String>,
    pub size: usize,
}

#[derive(Debug, Default)]
pub struct SearchFilters<'a> {
    pub text: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub subject: Option<&'a str>,
    pub mailbox_id: Option<&'a str>,
    pub after: Option<i64>,
    pub before: Option<i64>,
    pub has_attachment: Option<bool>,
    pub limit: usize,
}

#[derive(Debug, Default)]
pub struct ComposeEmail<'a> {
    /// Preferred sending identity (email or plain login). An exact
    /// case-insensitive email match wins; without one, the first identity is
    /// used only when the account configures no `from`.
    pub from: &'a str,
    pub to: &'a [String],
    pub cc: &'a [String],
    pub subject: &'a str,
    pub body: &'a str,
    /// Optional HTML body, sent as multipart/alternative with `body` as the
    /// plain text fallback. `None` keeps the plain-text-only payload.
    pub html_body: Option<&'a str>,
    pub in_reply_to: Option<&'a str>,
    pub references: Option<&'a str>,
}

/// Maximum size of an optional HTML body, in bytes. The tool layer checks it
/// first (as `html`); `validate_html_body` keeps it for direct library callers.
pub(crate) const MAX_HTML_BODY_BYTES: usize = 256 * 1024;

/// HTML elements that never have content or a closing tag.
const HTML_VOID_ELEMENTS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Elements whose content is text until their own closing tag.
const HTML_RAW_TEXT_ELEMENTS: &[&str] = &["script", "style", "textarea", "title"];

/// Validate an optional HTML body before any JMAP request. The plain text body
/// must remain a non-empty fallback, and the HTML must be a well-formed
/// fragment with at least one element and no disallowed control characters.
pub(crate) fn validate_html_body(plain: &str, html: &str) -> Result<(), String> {
    if plain.trim().is_empty() {
        return Err("HTML body requires a non-empty plain text fallback body".into());
    }
    if html.trim().is_empty() {
        return Err("HTML body must not be empty or whitespace only".into());
    }
    if html.len() > MAX_HTML_BODY_BYTES {
        return Err(format!(
            "HTML body is too large ({} bytes); maximum is {MAX_HTML_BODY_BYTES} bytes",
            html.len()
        ));
    }
    if html
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err("HTML body contains disallowed control characters".into());
    }
    validate_html_fragment(html)
}

/// Structural validation of a well-formed HTML fragment: balanced tags, void
/// and self-closing elements, matching closing tags, closed comments and
/// quoted attributes, and valid tag/attribute syntax.
fn validate_html_fragment(html: &str) -> Result<(), String> {
    let bytes = html.as_bytes();
    let mut stack: Vec<String> = Vec::new();
    let mut has_element = false;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        if html[i..].starts_with("<!--") {
            let Some(end) = html[i + 4..].find("-->") else {
                return Err("Unclosed HTML comment".into());
            };
            i += 4 + end + 3;
            continue;
        }

        if bytes.len().saturating_sub(i) >= 9 && bytes[i..i + 9].eq_ignore_ascii_case(b"<!doctype")
        {
            let after = i + 9;
            if after < bytes.len() && !matches!(bytes[after], b' ' | b'\t' | b'\r' | b'\n' | b'>') {
                return Err("Malformed HTML doctype".into());
            }
            let Some(end) = bytes[after..].iter().position(|&b| b == b'>') else {
                return Err("Unclosed HTML doctype".into());
            };
            i = after + end + 1;
            continue;
        }

        if bytes[i..].starts_with(b"<!") {
            return Err("Unsupported HTML declaration".into());
        }

        if bytes[i..].starts_with(b"</") {
            let (name, pos) = html_tag_name(bytes, i + 2, "closing tag")?;
            let pos = skip_html_ws(bytes, pos);
            if pos >= bytes.len() || bytes[pos] != b'>' {
                return Err(format!("Malformed closing tag </{name}>"));
            }
            let lower = name.to_ascii_lowercase();
            match stack.pop() {
                Some(open) if open == lower => {}
                Some(open) => {
                    return Err(format!(
                        "Mismatched closing tag </{name}>; expected </{open}>"
                    ));
                }
                None => return Err(format!("Unexpected closing tag </{name}>")),
            }
            i = pos + 1;
            continue;
        }

        let (name, pos) = html_tag_name(bytes, i + 1, "start tag")?;
        let lower = name.to_ascii_lowercase();
        let (self_closing, end) = html_tag_attributes(bytes, pos, &name)?;
        has_element = true;
        i = end;

        if self_closing || HTML_VOID_ELEMENTS.contains(&lower.as_str()) {
            continue;
        }
        if HTML_RAW_TEXT_ELEMENTS.contains(&lower.as_str()) {
            let Some(close_end) = html_raw_text_end(bytes, i, &lower) else {
                return Err(format!("Unclosed <{name}> element"));
            };
            i = close_end;
            continue;
        }
        stack.push(lower);
    }

    if let Some(open) = stack.last() {
        return Err(format!("Unclosed <{open}> element"));
    }
    if !has_element {
        return Err("HTML body must contain at least one element".into());
    }
    Ok(())
}

fn skip_html_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    pos
}

fn html_tag_name(bytes: &[u8], start: usize, kind: &str) -> Result<(String, usize), String> {
    if start >= bytes.len() || !bytes[start].is_ascii_alphabetic() {
        return Err(format!("Malformed HTML {kind}"));
    }
    let mut pos = start + 1;
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b':' | b'_' | b'.'))
    {
        pos += 1;
    }
    let name =
        std::str::from_utf8(&bytes[start..pos]).map_err(|_| format!("Malformed HTML {kind}"))?;
    Ok((name.to_string(), pos))
}

fn is_html_attr_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b':')
}

fn is_html_attr_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
}

/// Parse attributes after a start tag name. Returns `(self_closing, end)`.
fn html_tag_attributes(bytes: &[u8], mut pos: usize, tag: &str) -> Result<(bool, usize), String> {
    loop {
        let ws_start = pos;
        pos = skip_html_ws(bytes, pos);
        let had_ws = pos > ws_start;
        if pos >= bytes.len() {
            return Err(format!("Unclosed <{tag}> tag"));
        }
        match bytes[pos] {
            b'>' => return Ok((false, pos + 1)),
            b'/' => {
                if bytes.get(pos + 1) == Some(&b'>') {
                    return Ok((true, pos + 2));
                }
                return Err(format!("Malformed self-closing <{tag}> tag"));
            }
            _ => {}
        }
        if !had_ws {
            return Err(format!("Malformed attributes in <{tag}> tag"));
        }
        if !is_html_attr_start(bytes[pos]) {
            return Err(format!("Malformed attribute in <{tag}> tag"));
        }
        pos += 1;
        while pos < bytes.len() && is_html_attr_char(bytes[pos]) {
            pos += 1;
        }
        let after_name = pos;
        let after_ws = skip_html_ws(bytes, pos);
        if after_ws < bytes.len() && bytes[after_ws] == b'=' {
            pos = skip_html_ws(bytes, after_ws + 1);
            if pos >= bytes.len() {
                return Err(format!("Unclosed attribute value in <{tag}> tag"));
            }
            match bytes[pos] {
                b'"' | b'\'' => {
                    let quote = bytes[pos];
                    pos += 1;
                    while pos < bytes.len() && bytes[pos] != quote {
                        pos += 1;
                    }
                    if pos >= bytes.len() {
                        return Err(format!("Unclosed quoted attribute in <{tag}> tag"));
                    }
                    pos += 1;
                    if pos < bytes.len()
                        && !matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
                    {
                        return Err(format!("Malformed attribute in <{tag}> tag"));
                    }
                    if pos < bytes.len() && bytes[pos] == b'/' && bytes.get(pos + 1) != Some(&b'>')
                    {
                        return Err(format!("Malformed self-closing <{tag}> tag"));
                    }
                }
                b'>' => return Err(format!("Missing attribute value in <{tag}> tag")),
                _ => {
                    let value_start = pos;
                    while pos < bytes.len()
                        && !matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n' | b'>')
                    {
                        if matches!(bytes[pos], b'"' | b'\'' | b'<' | b'=' | b'`') {
                            return Err(format!("Malformed attribute value in <{tag}> tag"));
                        }
                        pos += 1;
                    }
                    if pos == value_start {
                        return Err(format!("Missing attribute value in <{tag}> tag"));
                    }
                }
            }
        } else if after_name < bytes.len()
            && !matches!(
                bytes[after_name],
                b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'
            )
        {
            return Err(format!("Malformed attribute in <{tag}> tag"));
        }
    }
}

/// Position just after the matching raw-text closing tag, if present.
fn html_raw_text_end(bytes: &[u8], mut pos: usize, name_lower: &str) -> Option<usize> {
    let name = name_lower.as_bytes();
    let close_len = 2 + name.len();
    while pos + close_len <= bytes.len() {
        if bytes[pos] == b'<' && bytes[pos + 1] == b'/' {
            let candidate = &bytes[pos + 2..pos + close_len];
            if candidate.eq_ignore_ascii_case(name) {
                let mut after = pos + close_len;
                if after < bytes.len()
                    && matches!(bytes[after], b' ' | b'\t' | b'\r' | b'\n' | b'>')
                {
                    after = skip_html_ws(bytes, after);
                    if after < bytes.len() && bytes[after] == b'>' {
                        return Some(after + 1);
                    }
                }
            }
        }
        pos += 1;
    }
    None
}

/// Attach the plain text body, and when present the HTML alternative, to an
/// `Email/set` create. Without HTML the payload is unchanged from plain text.
fn set_email_bodies(email: &mut email::Email<jmap_client::Set>, compose: &ComposeEmail<'_>) {
    email.body_value("1".to_string(), compose.body);
    if let Some(html) = compose.html_body {
        email
            .body_value("2".to_string(), html)
            .text_body(
                email::EmailBodyPart::new()
                    .part_id("1")
                    .content_type("text/plain"),
            )
            .html_body(
                email::EmailBodyPart::new()
                    .part_id("2")
                    .content_type("text/html"),
            );
    } else {
        email.text_body(email::EmailBodyPart::new().part_id("1"));
    }
}

impl JmapClient {
    pub async fn list_mailboxes(&self) -> Result<Vec<MailboxInfo>, AppError> {
        let mut request = self.client.build();
        request
            .get_mailbox()
            .account_id(&self.account_id)
            .properties([
                mailbox::Property::Id,
                mailbox::Property::Name,
                mailbox::Property::Role,
                mailbox::Property::TotalEmails,
                mailbox::Property::UnreadEmails,
                mailbox::Property::ParentId,
            ]);

        let response = request
            .send_get_mailbox()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let mailboxes = response
            .list()
            .iter()
            .map(|mb| MailboxInfo {
                id: mb.id().unwrap_or_default().to_string(),
                name: mb.name().unwrap_or_default().to_string(),
                role: format!("{:?}", mb.role()),
                total_emails: mb.total_emails(),
                unread_emails: mb.unread_emails(),
                parent_id: mb.parent_id().map(|s| s.to_string()),
            })
            .collect();

        Ok(mailboxes)
    }

    pub async fn list_recent_emails(
        &self,
        mailbox_id: Option<&str>,
        limit: usize,
        unread_only: bool,
        after: Option<i64>,
        before: Option<i64>,
        position: Option<i32>,
    ) -> Result<Vec<EmailSummary>, AppError> {
        // Step 1: Query for email IDs
        let mut request = self.client.build();

        let query = request
            .query_email()
            .account_id(&self.account_id)
            .sort([email::query::Comparator::received_at().descending()])
            .limit(limit);

        if let Some(pos) = position {
            query.position(pos);
        }

        let mut filters: Vec<email::query::Filter> = Vec::new();
        if let Some(mb_id) = mailbox_id {
            filters.push(email::query::Filter::in_mailbox(mb_id));
        }
        if unread_only {
            filters.push(email::query::Filter::not_keyword("$seen"));
        }
        if let Some(ts) = after {
            filters.push(email::query::Filter::after(ts));
        }
        if let Some(ts) = before {
            filters.push(email::query::Filter::before(ts));
        }

        if !filters.is_empty() {
            query.filter(Filter::and(filters));
        }

        let query_response = request
            .send_query_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let ids: Vec<&str> = query_response.ids().iter().map(|s| s.as_str()).collect();
        if ids.is_empty() {
            return Ok(vec![]);
        }

        // Step 2: Fetch email details for those IDs
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids(ids.iter().copied())
            .properties([
                email::Property::Id,
                email::Property::Subject,
                email::Property::From,
                email::Property::To,
                email::Property::ReceivedAt,
                email::Property::Keywords,
                email::Property::Preview,
            ]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let emails = response.list().iter().map(email_to_summary).collect();

        Ok(emails)
    }

    pub async fn search_emails(
        &self,
        search: &SearchFilters<'_>,
    ) -> Result<Vec<EmailSummary>, AppError> {
        let mut request = self.client.build();

        let q = request
            .query_email()
            .account_id(&self.account_id)
            .sort([email::query::Comparator::received_at().descending()])
            .limit(search.limit);

        if let Some(filter) = build_search_filter(search) {
            q.filter(filter);
        }

        let query_response = request
            .send_query_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let ids: Vec<&str> = query_response.ids().iter().map(|s| s.as_str()).collect();
        if ids.is_empty() {
            return Ok(vec![]);
        }

        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids(ids.iter().copied())
            .properties([
                email::Property::Id,
                email::Property::Subject,
                email::Property::From,
                email::Property::To,
                email::Property::ReceivedAt,
                email::Property::Keywords,
                email::Property::Preview,
            ]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let emails = response.list().iter().map(email_to_summary).collect();

        Ok(emails)
    }

    /// [`Self::search_emails`], then `SearchSnippet/get` (RFC 8621 section 5)
    /// with the same filter for the returned ids. Matches in the snippets are
    /// wrapped in `<mark>` tags by the server and kept as returned.
    pub async fn search_emails_with_snippets(
        &self,
        search: &SearchFilters<'_>,
    ) -> Result<Vec<SnippetEmail>, AppError> {
        let emails = self.search_emails(search).await?;
        if emails.is_empty() {
            return Ok(Vec::new());
        }
        let mut request = self.client.build();
        let snippet_request = request
            .get_search_snippet()
            .email_ids(emails.iter().map(|e| e.id.as_str()));
        // Stalwart 1.1.1 only reads text, subject and body conditions for
        // snippets (crates/jmap/src/email/snippet.rs); other conditions
        // (sender, mailbox, dates) select emails but have nothing to highlight.
        let highlight = SearchFilters {
            text: search.text,
            subject: search.subject,
            ..Default::default()
        };
        if let Some(filter) = build_search_filter(&highlight) {
            snippet_request.filter(filter);
        }
        let response = request
            .send_get_search_snippet()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        Ok(attach_snippets(emails, response.list()))
    }

    /// Set or unset a keyword on an email
    pub async fn set_email_keyword(
        &self,
        email_id: &str,
        keyword: &str,
        set: bool,
    ) -> Result<(), AppError> {
        let mut request = self.client.build();
        request
            .set_email()
            .account_id(&self.account_id)
            .update(email_id)
            .keyword(keyword, set);

        let mut response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_one(&mut response, email_id)
    }

    /// Move an email to a different mailbox
    pub async fn move_email(
        &self,
        email_id: &str,
        target_mailbox_id: &str,
    ) -> Result<(), AppError> {
        let mut request = self.client.build();
        request
            .set_email()
            .account_id(&self.account_id)
            .update(email_id)
            .mailbox_ids([target_mailbox_id]);

        let mut response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_one(&mut response, email_id)
    }

    /// Bulk: set keyword + move to mailbox for multiple emails in one JMAP request
    pub async fn bulk_keyword_and_move(
        &self,
        email_ids: &[String],
        keyword: &str,
        keyword_set: bool,
        target_mailbox_id: &str,
    ) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set = request.set_email().account_id(&self.account_id);

        for id in email_ids {
            set.update(id)
                .keyword(keyword, keyword_set)
                .mailbox_ids([target_mailbox_id]);
        }

        let response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_count(&response)
    }

    /// Bulk: set a keyword on multiple emails in one JMAP request (no move)
    pub async fn bulk_keyword(
        &self,
        email_ids: &[String],
        keyword: &str,
        set: bool,
    ) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set_req = request.set_email().account_id(&self.account_id);

        for id in email_ids {
            set_req.update(id).keyword(keyword, set);
        }

        let response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_count(&response)
    }

    /// Bulk: permanently destroy multiple emails in one JMAP request
    pub async fn bulk_destroy(&self, email_ids: &[String]) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set = request.set_email().account_id(&self.account_id);

        set.destroy(email_ids);

        let mut response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        destroyed_count(&mut response)
    }

    /// Bulk: move multiple emails to the Trash mailbox in one JMAP request.
    /// Trash is resolved by its `trash` role, falling back to a folder named
    /// "Trash". Fails with `NotFound` when neither exists; it never destroys.
    /// Returns the number of emails the server actually moved.
    pub async fn bulk_move_to_trash(&self, email_ids: &[String]) -> Result<usize, AppError> {
        let trash_id = self
            .resolve_special_mailbox("Trash")
            .await?
            .ok_or_else(|| {
                AppError::NotFound(
                    "Trash mailbox not found (no mailbox with role 'trash' or named 'Trash'); \
                 nothing was deleted"
                        .into(),
                )
            })?;
        self.bulk_move(email_ids, &trash_id).await
    }

    /// Bulk: move multiple emails to one mailbox in one JMAP request.
    /// Returns the number of emails the server reported as updated.
    pub async fn bulk_move(
        &self,
        email_ids: &[String],
        target_mailbox_id: &str,
    ) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set = request.set_email().account_id(&self.account_id);

        for id in email_ids {
            set.update(id).mailbox_ids([target_mailbox_id]);
        }

        let response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_count(&response)
    }

    /// The identity to send as, from `Identity/get`. An exact case-insensitive
    /// email match always wins. When the account configures `from`, a missing
    /// match fails; otherwise (no configured `from`) it falls back to the
    /// first identity, matching the legacy behavior.
    async fn sender(&self, preferred: &str) -> Result<Sender, AppError> {
        let mut request = self.client.build();
        request.get_identity();
        let identity_response = request
            .send_get_identity()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        sender_from(identity_response.list(), preferred, self.from.is_some())
    }

    /// Create a draft in Drafts and return its server id. Its From header is
    /// the address of the identity `send_email` would use for `compose.from`.
    /// With `compose.html_body` set, the draft is multipart/alternative with
    /// the plain body as text fallback; the HTML is validated before any JMAP
    /// request is made.
    pub async fn create_draft(&self, compose: &ComposeEmail<'_>) -> Result<String, AppError> {
        if let Some(html) = compose.html_body {
            validate_html_body(compose.body, html).map_err(AppError::InvalidParams)?;
        }
        let sender = self.sender(compose.from).await?;

        // Find the Drafts mailbox
        let drafts_id = self
            .resolve_special_mailbox("Drafts")
            .await?
            .ok_or_else(|| AppError::NotFound("Drafts mailbox not found".into()))?;

        let mut request = self.client.build();
        let email = request.set_email().account_id(&self.account_id).create();

        email
            .mailbox_ids([&drafts_id])
            .keywords(["$draft", "$seen"])
            .from([sender.address])
            .to(compose.to.iter().map(|a| a.as_str()))
            .subject(compose.subject);
        set_email_bodies(email, compose);

        if !compose.cc.is_empty() {
            email.cc(compose.cc.iter().map(|a| a.as_str()));
        }
        if let Some(irt) = compose.in_reply_to {
            email.in_reply_to([irt]);
        }
        if let Some(refs) = compose.references {
            email.references([refs]);
        }
        let create_id = creation_id(email.create_id())?;

        let mut response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        created_email_id(&mut response, &create_id)
    }

    /// Send an email via EmailSubmission and return the server id of the copy
    /// stored in Sent (no `$draft` keyword). It is sent as the identity
    /// selected from `compose.from`: an exact case-insensitive match always
    /// wins; a missing match fails when the account configures `from`, and
    /// otherwise falls back to the first identity. That identity's address
    /// becomes the From header. Identity selection happens before any mailbox
    /// lookup or `Email/set`. If the submission is rejected, the stored copy
    /// is destroyed again.
    pub async fn send_email(&self, compose: &ComposeEmail<'_>) -> Result<String, AppError> {
        if let Some(html) = compose.html_body {
            validate_html_body(compose.body, html).map_err(AppError::InvalidParams)?;
        }
        let sender = self.sender(compose.from).await?;

        // Find the Sent mailbox
        let sent_id = self
            .resolve_special_mailbox("Sent")
            .await?
            .ok_or_else(|| AppError::NotFound("Sent mailbox not found".into()))?;

        let mut request = self.client.build();

        // Create the email in Sent. The From header is the identity's address:
        // the server matches the submission's sender against the identity, and
        // `compose.from` may be a plain login name.
        let email = request.set_email().account_id(&self.account_id).create();
        email
            .mailbox_ids([&sent_id])
            .keywords(["$seen"])
            .from([sender.address])
            .to(compose.to.iter().map(|a| a.as_str()))
            .subject(compose.subject);
        set_email_bodies(email, compose);

        if !compose.cc.is_empty() {
            email.cc(compose.cc.iter().map(|a| a.as_str()));
        }
        if let Some(irt) = compose.in_reply_to {
            email.in_reply_to([irt]);
        }
        if let Some(refs) = compose.references {
            email.references([refs]);
        }
        let email_create_id = creation_id(email.create_id())?;

        // Create submission referencing the created email by its creation id
        let submission = request
            .set_email_submission()
            .account_id(&self.account_id)
            .create();

        submission
            .identity_id(sender.identity_id)
            .email_id(format!("#{email_create_id}"));
        let submission_create_id = creation_id(submission.create_id())?;

        // Both method responses are needed: Email/set carries the email id,
        // EmailSubmission/set says whether it was actually submitted.
        // (send_set_email_submission would parse both as EmailSubmission/set.)
        let response = request
            .send()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        let (email_id, submitted) = split_send_responses(
            response.unwrap_method_responses(),
            &email_create_id,
            &submission_create_id,
        );
        let email_id = email_id?;

        if let Err(e) = submitted {
            // The copy in Sent was stored but never submitted: remove it.
            return Err(
                match self.bulk_destroy(std::slice::from_ref(&email_id)).await {
                    Ok(_) => e,
                    Err(cleanup) => AppError::JmapRequest(format!(
                        "{e}; the unsent copy {email_id} could not be removed from Sent: {cleanup}"
                    )),
                },
            );
        }

        Ok(email_id)
    }

    /// Get the Message-ID header of an email (for reply threading)
    pub async fn get_message_id(&self, email_id: &str) -> Result<Option<String>, AppError> {
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids([email_id])
            .properties([email::Property::MessageId]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        Ok(response
            .list()
            .first()
            .and_then(|e| e.message_id())
            .and_then(|ids| ids.first())
            .map(|s| s.to_string()))
    }

    pub async fn get_email(&self, email_id: &str) -> Result<EmailDetail, AppError> {
        let mut request = self.client.build();

        request
            .get_email()
            .account_id(&self.account_id)
            .ids([email_id])
            .properties([
                email::Property::Id,
                email::Property::Subject,
                email::Property::From,
                email::Property::To,
                email::Property::Cc,
                email::Property::ReceivedAt,
                email::Property::Keywords,
                email::Property::BodyValues,
                email::Property::TextBody,
                email::Property::HtmlBody,
                email::Property::Attachments,
            ])
            .arguments()
            .fetch_all_body_values(true);

        let (response, spam_headers) =
            tokio::join!(request.send_get_email(), self.get_spam_headers(email_id));
        let response = response.map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let email = response.list().first().ok_or_else(|| {
            tracing::debug!(email_id = %email_id, "Email not found");
            AppError::NotFound("Email not found".into())
        })?;

        let mut detail = email_to_detail(email);
        apply_spam_headers(&mut detail, spam_headers);
        Ok(detail)
    }

    /// The `X-Spam-*` headers of one email (see [`EmailDetail::spam_headers`]).
    pub async fn get_spam_headers(&self, email_id: &str) -> Result<Vec<SpamHeader>, AppError> {
        let raw = self.raw()?;
        let response = raw
            .call(
                &[JMAP_MAIL],
                EMAIL_GET,
                headers_args(raw.account_id(), email_id),
            )
            .await?;
        parse_spam_headers(response)
    }

    /// Download raw RFC 5322 email bytes by email ID (via blob download)
    pub async fn get_email_raw(&self, email_id: &str) -> Result<Vec<u8>, AppError> {
        // First get the blob ID for this email
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids([email_id])
            .properties([email::Property::BlobId]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let blob_id = response
            .list()
            .first()
            .and_then(|e| e.blob_id())
            .ok_or_else(|| AppError::NotFound(format!("Email {email_id} not found")))?
            .to_string();

        // Download the raw email via JMAP blob download
        self.client
            .download(&blob_id)
            .await
            .map_err(|e| AppError::JmapRequest(format!("Blob download failed: {e}")))
    }

    /// Prefer the standard role so localized or renamed folders work too.
    async fn resolve_special_mailbox(&self, role: &str) -> Result<Option<String>, AppError> {
        let mailboxes = self.list_mailboxes().await?;
        Ok(special_mailbox_id(&mailboxes, role).map(str::to_owned))
    }

    /// Fetch blob IDs for a batch of email IDs in a single Email/get call.
    /// Returns (email_id, blob_id) pairs in the order returned by the server.
    /// Emails that can't be resolved are silently omitted from the result.
    pub async fn get_email_blob_ids(
        &self,
        email_ids: &[String],
    ) -> Result<Vec<(String, String)>, AppError> {
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids(email_ids.iter().map(String::as_str))
            .properties([email::Property::Id, email::Property::BlobId]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        Ok(response
            .list()
            .iter()
            .filter_map(|e| {
                let id = e.id()?.to_string();
                let blob = e.blob_id()?.to_string();
                Some((id, blob))
            })
            .collect())
    }

    /// Resolve a folder argument (name, role or mailbox ID) to a mailbox ID.
    ///
    /// Stalwart 1.2 rejects an `inMailbox` filter whose value is not a valid
    /// id with `invalidArguments`, so an unknown folder is reported here with
    /// the known names instead of being passed through as an id. For tools
    /// with the read scope; others use [`Self::resolve_folder_unlisted`].
    pub async fn resolve_folder(&self, folder: &str) -> Result<String, AppError> {
        folder_id(&self.list_mailboxes().await?, folder, true)
    }

    /// [`Self::resolve_folder`] for tools without the read scope: the error
    /// does not list the account's folders.
    pub async fn resolve_folder_unlisted(&self, folder: &str) -> Result<String, AppError> {
        folder_id(&self.list_mailboxes().await?, folder, false)
    }

    /// Resolve a mailbox by its JMAP role (e.g. "Inbox", "Junk", "Trash") to its ID
    pub async fn resolve_mailbox_by_role(&self, role: &str) -> Result<Option<String>, AppError> {
        let mailboxes = self.list_mailboxes().await?;
        Ok(mailboxes
            .into_iter()
            .find(|mb| mb.role.eq_ignore_ascii_case(role))
            .map(|mb| mb.id))
    }
}

/// The id of `folder`, or an error that names the known folders only when
/// `list_known` is set.
fn folder_id(
    mailboxes: &[MailboxInfo],
    folder: &str,
    list_known: bool,
) -> Result<String, AppError> {
    find_folder(mailboxes, folder).ok_or_else(|| AppError::UnknownFolder {
        folder: folder.to_string(),
        known: list_known.then(|| mailboxes.iter().map(|mb| mb.name.clone()).collect()),
    })
}

/// Match a folder argument against the mailboxes: exact id first, then the
/// name (case-insensitive), then the JMAP role ("Junk" finds "Junk Mail").
/// `role` is the `Debug` form of the role, "None" for mailboxes without one.
fn find_folder(mailboxes: &[MailboxInfo], folder: &str) -> Option<String> {
    let folder = folder.trim();
    mailboxes
        .iter()
        .find(|mb| mb.id == folder)
        .or_else(|| {
            mailboxes
                .iter()
                .find(|mb| mb.name.eq_ignore_ascii_case(folder))
        })
        .or_else(|| {
            mailboxes
                .iter()
                .find(|mb| mb.role != "None" && mb.role.eq_ignore_ascii_case(folder))
        })
        .map(|mb| mb.id.clone())
}

/// The `Email/query` filter for `search`: none, a single condition, or an AND.
fn build_search_filter(search: &SearchFilters<'_>) -> Option<Filter<email::query::Filter>> {
    let mut filters: Vec<email::query::Filter> = Vec::new();
    if let Some(text) = search.text {
        filters.push(email::query::Filter::text(text));
    }
    if let Some(from) = search.from {
        filters.push(email::query::Filter::from(from));
    }
    if let Some(to) = search.to {
        filters.push(email::query::Filter::to(to));
    }
    if let Some(subject) = search.subject {
        filters.push(email::query::Filter::subject(subject));
    }
    if let Some(mb_id) = search.mailbox_id {
        filters.push(email::query::Filter::in_mailbox(mb_id));
    }
    if let Some(ts) = search.after {
        filters.push(email::query::Filter::after(ts));
    }
    if let Some(ts) = search.before {
        filters.push(email::query::Filter::before(ts));
    }
    if let Some(true) = search.has_attachment {
        filters.push(email::query::Filter::has_attachment(true));
    }
    match filters.len() {
        0 => None,
        1 => filters.into_iter().next().map(Filter::from),
        _ => Some(Filter::and(filters)),
    }
}

/// Highlighted excerpts of one search result; `<mark>` tags kept as returned.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Snippet {
    pub subject: Option<String>,
    pub preview: Option<String>,
}

/// A search result with its snippet (`None` when the server returned none).
#[derive(Debug, Serialize)]
pub struct SnippetEmail {
    #[serde(flatten)]
    pub email: EmailSummary,
    pub snippet: Option<Snippet>,
}

/// Pair each email with the snippet of the same id, keeping the email order.
fn attach_snippets(emails: Vec<EmailSummary>, snippets: &[SearchSnippet]) -> Vec<SnippetEmail> {
    emails
        .into_iter()
        .map(|email| {
            let snippet = snippets
                .iter()
                .find(|s| s.email_id() == email.id)
                .map(|s| Snippet {
                    subject: s.subject().map(str::to_string),
                    preview: s.preview().map(str::to_string),
                });
            SnippetEmail { email, snippet }
        })
        .collect()
}

pub(crate) fn email_to_summary(e: &email::Email) -> EmailSummary {
    let keywords = e.keywords();
    EmailSummary {
        id: e.id().unwrap_or_default().to_string(),
        subject: e.subject().map(|s| s.to_string()),
        from: extract_addresses(e.from()),
        to: extract_addresses(e.to()),
        received_at: e.received_at(),
        is_unread: !keywords.contains(&"$seen"),
        is_flagged: keywords.contains(&"$flagged"),
        preview: e.preview().map(|s| s.to_string()),
    }
}

fn email_to_detail(e: &email::Email) -> EmailDetail {
    let keywords = e.keywords();

    let text_body = e
        .text_body()
        .and_then(|parts| parts.first())
        .and_then(|part| part.part_id())
        .and_then(|id| e.body_value(id))
        .map(|bv| bv.value().to_string());

    let html_body = e
        .html_body()
        .and_then(|parts| parts.first())
        .and_then(|part| part.part_id())
        .and_then(|id| e.body_value(id))
        .map(|bv| bv.value().to_string());

    let attachments = e
        .attachments()
        .unwrap_or_default()
        .iter()
        .map(|part| AttachmentInfo {
            name: part.name().map(|s| s.to_string()),
            content_type: part.content_type().map(|s| s.to_string()),
            size: part.size(),
        })
        .collect();

    EmailDetail {
        id: e.id().unwrap_or_default().to_string(),
        subject: e.subject().map(|s| s.to_string()),
        from: extract_addresses(e.from()),
        to: extract_addresses(e.to()),
        cc: extract_addresses(e.cc()),
        received_at: e.received_at(),
        is_unread: !keywords.contains(&"$seen"),
        is_flagged: keywords.contains(&"$flagged"),
        text_body,
        html_body,
        attachments,
        spam_headers: Vec::new(),
        spam_headers_error: None,
    }
}

/// Fill in the spam headers. They come from a second request, so failing to
/// read them is logged and reported in the detail, never fatal for the message.
/// Only a server refusal is reported with its reason; other errors can carry
/// the internal JMAP URL, so their detail stays in the log.
fn apply_spam_headers(detail: &mut EmailDetail, headers: Result<Vec<SpamHeader>, AppError>) {
    match headers {
        Ok(headers) => detail.spam_headers = headers,
        Err(e) => {
            tracing::warn!(email_id = %detail.id, error = %e, "Could not read spam headers");
            detail.spam_headers = Vec::new();
            detail.spam_headers_error = Some(match e {
                AppError::Rejected(_) => e.to_string(),
                _ => "Upstream request failed".to_string(),
            });
        }
    }
}

fn extract_addresses(addrs: Option<&[email::EmailAddress]>) -> Vec<String> {
    addrs
        .unwrap_or_default()
        .iter()
        .map(|a| match a.name() {
            Some(name) => format!("{name} <{}>", a.email()),
            None => a.email().to_string(),
        })
        .collect()
}

fn special_mailbox_id<'a>(mailboxes: &'a [MailboxInfo], role: &str) -> Option<&'a str> {
    mailboxes
        .iter()
        .find(|mb| mb.role.eq_ignore_ascii_case(role))
        .or_else(|| {
            mailboxes
                .iter()
                .find(|mb| mb.name.eq_ignore_ascii_case(role))
        })
        .map(|mb| mb.id.as_str())
}

fn creation_id(create_id: Option<String>) -> Result<String, AppError> {
    create_id.ok_or_else(|| AppError::JmapRequest("create request has no creation id".into()))
}

fn set_error(e: jmap_client::Error) -> AppError {
    AppError::JmapRequest(e.to_string())
}

/// Server-assigned id of an email created under `create_id`. The keys of the
/// `created` map are the client's creation ids (`c0`), not email ids.
fn created_email_id(response: &mut EmailSetResponse, create_id: &str) -> Result<String, AppError> {
    let id = response.created(create_id).map_err(set_error)?.take_id();
    non_empty_id(id, "Email/set")
}

/// Server-assigned id of an email submission created under `create_id`.
fn created_submission_id(
    response: &mut EmailSubmissionSetResponse,
    create_id: &str,
) -> Result<String, AppError> {
    let id = response.created(create_id).map_err(set_error)?.take_id();
    non_empty_id(id, "EmailSubmission/set")
}

/// A sending identity from `Identity/get`, reduced to what `send_email` needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SendingIdentity<'a> {
    id: &'a str,
    email: &'a str,
    name: Option<&'a str>,
}

impl SendingIdentity<'_> {
    /// The From address: the identity's email, with its display name if set.
    fn sender_address(&self) -> email::EmailAddress {
        match self.name.filter(|n| !n.trim().is_empty()) {
            Some(name) => (name, self.email).into(),
            None => self.email.into(),
        }
    }
}

/// The identity to send as. An exact case-insensitive email match always wins.
/// When `require_exact` is true (the account configures `from`), no match
/// returns None. Otherwise (no configured `from`) a missing match falls back
/// to the first identity, keeping the legacy behavior for email-like and plain
/// login usernames.
fn pick_identity<'a>(
    identities: &[SendingIdentity<'a>],
    preferred: &str,
    require_exact: bool,
) -> Option<SendingIdentity<'a>> {
    let exact = identities
        .iter()
        .find(|i| i.email.eq_ignore_ascii_case(preferred));
    if require_exact {
        exact.copied()
    } else {
        exact.or_else(|| identities.first()).copied()
    }
}

/// Who a draft or a sent email comes from.
#[derive(Debug)]
struct Sender {
    identity_id: String,
    address: email::EmailAddress,
}

/// The sender for `preferred` from an `Identity/get` list (see `pick_identity`).
/// `require_exact` is true when the account configures `from`. Identities
/// without an id or email are skipped.
fn sender_from(
    identities: &[Identity],
    preferred: &str,
    require_exact: bool,
) -> Result<Sender, AppError> {
    let identities: Vec<SendingIdentity<'_>> = identities
        .iter()
        .filter_map(|i| {
            Some(SendingIdentity {
                id: i.id()?,
                email: i.email()?,
                name: i.name(),
            })
        })
        .collect();
    let identity = pick_identity(&identities, preferred, require_exact).ok_or_else(|| {
        if require_exact {
            // A local configuration mismatch, so the client sees the address.
            AppError::Refused(format!(
                "from address '{preferred}' matches none of the account's sending identities (see identity_list)"
            ))
        } else {
            AppError::JmapRequest("No identity found for sending".into())
        }
    })?;
    Ok(Sender {
        identity_id: identity.id.to_string(),
        address: identity.sender_address(),
    })
}

/// Split the `[Email/set, EmailSubmission/set]` responses of a send into the
/// created email id and the created submission id.
fn split_send_responses(
    responses: Vec<TaggedMethodResponse>,
    email_create_id: &str,
    submission_create_id: &str,
) -> (Result<String, AppError>, Result<String, AppError>) {
    let mut responses = responses.into_iter();
    let email_id = responses
        .next()
        .ok_or_else(|| AppError::JmapRequest("Email/set returned no response".into()))
        .and_then(|r| r.unwrap_set_email().map_err(set_error))
        .and_then(|mut r| created_email_id(&mut r, email_create_id));
    let submitted = responses
        .next()
        .ok_or_else(|| AppError::JmapRequest("EmailSubmission/set returned no response".into()))
        .and_then(|r| r.unwrap_set_email_submission().map_err(set_error))
        .and_then(|mut r| created_submission_id(&mut r, submission_create_id));
    (email_id, submitted)
}

fn non_empty_id(id: String, method: &str) -> Result<String, AppError> {
    if id.is_empty() {
        Err(AppError::JmapRequest(format!(
            "{method} created the object but returned no id"
        )))
    } else {
        Ok(id)
    }
}

/// Fail when the server rejected the update of `id` (`notUpdated`).
fn updated_one(response: &mut EmailSetResponse, id: &str) -> Result<(), AppError> {
    response.updated(id).map(|_| ()).map_err(set_error)
}

/// Number of emails updated; an error when none were and the server reported why.
fn updated_count(response: &EmailSetResponse) -> Result<usize, AppError> {
    let count = response.updated_ids().map_or(0, Iterator::count);
    if count == 0 {
        response.unwrap_update_errors().map_err(set_error)?;
    }
    Ok(count)
}

/// Number of emails destroyed; an error when none were and the server reported why.
fn destroyed_count(response: &mut EmailSetResponse) -> Result<usize, AppError> {
    let count = response.destroyed_ids().map_or(0, Iterator::count);
    if count == 0 {
        let rejected = response
            .not_destroyed_ids()
            .and_then(|mut ids| ids.next().cloned());
        if let Some(id) = rejected {
            response.destroyed(&id).map_err(|e| {
                AppError::JmapRequest(format!("Email/set destroy of {id} failed: {e}"))
            })?;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod set_response_tests {
    use super::*;

    fn email_set(json: &str) -> EmailSetResponse {
        serde_json::from_str(json).expect("valid Email/set response")
    }

    #[test]
    fn created_email_id_is_the_server_id_not_the_creation_id() {
        let mut response = email_set(
            r#"{"accountId":"a","newState":"s1",
                "created":{"c0":{"id":"oueaaadvb","blobId":"b1","threadId":"t1","size":120}}}"#,
        );
        assert_eq!(
            created_email_id(&mut response, "c0").expect("created"),
            "oueaaadvb"
        );
    }

    #[test]
    fn created_email_id_reports_not_created() {
        let mut response = email_set(
            r#"{"accountId":"a","newState":"s1","created":null,
                "notCreated":{"c0":{"type":"invalidProperties","description":"bad from"}}}"#,
        );
        let err = created_email_id(&mut response, "c0").expect_err("not created");
        assert!(err.to_string().contains("bad from"), "{err}");
    }

    #[test]
    fn created_email_id_rejects_missing_id() {
        let mut response = email_set(r#"{"accountId":"a","newState":"s1","created":{"c0":{}}}"#);
        assert!(created_email_id(&mut response, "c0").is_err());
    }

    #[test]
    fn created_submission_id_is_the_server_id() {
        let mut response: EmailSubmissionSetResponse = serde_json::from_str(
            r#"{"accountId":"a","newState":"s1","created":{"c0":{"id":"sub-7"}}}"#,
        )
        .expect("valid EmailSubmission/set response");
        assert_eq!(
            created_submission_id(&mut response, "c0").expect("created"),
            "sub-7"
        );
    }

    fn send_responses(json: &str) -> Vec<TaggedMethodResponse> {
        serde_json::from_str::<jmap_client::core::response::Response<TaggedMethodResponse>>(json)
            .expect("valid JMAP response")
            .unwrap_method_responses()
    }

    const SENT: &str = r#"{"sessionState":"x","methodResponses":[
        ["Email/set",{"accountId":"a","newState":"s1",
            "created":{"c0":{"id":"m42","blobId":"b1","threadId":"t1","size":120}}},"s0"],
        ["EmailSubmission/set",{"accountId":"a","newState":"s2",
            "created":{"c0":{"id":"sub-7"}}},"s1"]]}"#;

    #[test]
    fn send_returns_the_email_id_not_the_submission_id() {
        let (email_id, submitted) = split_send_responses(send_responses(SENT), "c0", "c0");
        assert_eq!(email_id.expect("email"), "m42");
        assert_eq!(submitted.expect("submission"), "sub-7");
    }

    #[test]
    fn send_surfaces_a_rejected_submission() {
        let json = r#"{"sessionState":"x","methodResponses":[
            ["Email/set",{"accountId":"a","newState":"s1",
                "created":{"c0":{"id":"m42","blobId":"b1","threadId":"t1","size":120}}},"s0"],
            ["EmailSubmission/set",{"accountId":"a","newState":"s2","created":null,
                "notCreated":{"c0":{"type":"forbidden","description":"sender mismatch"}}},"s1"]]}"#;
        let (email_id, submitted) = split_send_responses(send_responses(json), "c0", "c0");
        assert_eq!(email_id.expect("email"), "m42");
        let err = submitted.expect_err("rejected");
        assert!(err.to_string().contains("sender mismatch"), "{err}");
    }

    #[test]
    fn send_surfaces_a_rejected_email_and_missing_responses() {
        let json = r#"{"sessionState":"x","methodResponses":[
            ["Email/set",{"accountId":"a","newState":"s1","created":null,
                "notCreated":{"c0":{"type":"invalidProperties","description":"bad from"}}},"s0"],
            ["error",{"type":"invalidArguments","description":"unresolved #c0"},"s1"]]}"#;
        let (email_id, submitted) = split_send_responses(send_responses(json), "c0", "c0");
        assert!(
            email_id
                .expect_err("rejected")
                .to_string()
                .contains("bad from")
        );
        assert!(submitted.is_err());

        let (email_id, submitted) = split_send_responses(Vec::new(), "c0", "c0");
        assert!(email_id.is_err() && submitted.is_err());
    }

    const ALICE: SendingIdentity<'static> = SendingIdentity {
        id: "i1",
        email: "alice@example.com",
        name: Some("Alice"),
    };
    const SALES: SendingIdentity<'static> = SendingIdentity {
        id: "i2",
        email: "sales@example.com",
        name: Some(" "),
    };

    #[test]
    fn identity_email_match_is_exact_and_case_insensitive() {
        let ids = [ALICE, SALES];
        assert_eq!(pick_identity(&ids, "Sales@Example.com", true), Some(SALES));
        assert_eq!(pick_identity(&ids, "ALICE@EXAMPLE.COM", true), Some(ALICE));
    }

    #[test]
    fn identity_email_without_match_fails_closed_when_required() {
        let ids = [ALICE, SALES];
        assert_eq!(pick_identity(&ids, "missing@example.invalid", true), None);
        assert_eq!(pick_identity(&ids, "alice", true), None);
        assert_eq!(pick_identity(&[], "missing@example.invalid", true), None);
    }

    #[test]
    fn identity_legacy_email_match_wins_over_first() {
        let ids = [ALICE, SALES];
        assert_eq!(pick_identity(&ids, "SALES@example.com", false), Some(SALES));
    }

    #[test]
    fn identity_legacy_email_without_match_falls_back_to_first() {
        let ids = [ALICE, SALES];
        assert_eq!(
            pick_identity(&ids, "missing@example.invalid", false),
            Some(ALICE)
        );
        assert_eq!(pick_identity(&[], "missing@example.invalid", false), None);
    }

    #[test]
    fn identity_legacy_plain_login_keeps_first_fallback() {
        let ids = [ALICE, SALES];
        // A plain login name matches no identity: fall back to the first.
        assert_eq!(pick_identity(&ids, "alice", false), Some(ALICE));
        assert_eq!(pick_identity(&[], "alice", false), None);
    }

    #[test]
    fn sender_address_is_the_identity_email() {
        let json = |a: email::EmailAddress| serde_json::to_value(a).expect("serializable");
        assert_eq!(
            json(ALICE.sender_address()),
            serde_json::json!({"name": "Alice", "email": "alice@example.com"})
        );
        assert_eq!(
            json(SALES.sender_address())["email"],
            serde_json::json!("sales@example.com")
        );
        assert!(json(SALES.sender_address())["name"].is_null());
    }

    #[test]
    fn sender_from_identity_get_uses_the_identity_address() {
        let identities: Vec<Identity> = serde_json::from_str(
            r#"[{"id":"i0","name":"No email"},
                {"id":"i1","name":"Alice","email":"alice@example.com"},
                {"id":"i2","name":"","email":"sales@example.com"}]"#,
        )
        .expect("valid Identity/get list");
        let json = |a: email::EmailAddress| serde_json::to_value(a).expect("serializable");

        // Legacy fallback (no configured from): a plain login name uses first.
        let sender = sender_from(&identities, "alice", false).expect("sender");
        assert_eq!(sender.identity_id, "i1");
        assert_eq!(
            json(sender.address),
            serde_json::json!({"name": "Alice", "email": "alice@example.com"})
        );

        let sender = sender_from(&identities, "SALES@example.com", true).expect("sender");
        assert_eq!(sender.identity_id, "i2");
        assert_eq!(
            json(sender.address)["email"],
            serde_json::json!("sales@example.com")
        );

        // Legacy fallback also applies to an email-like name with no match.
        let sender =
            sender_from(&identities, "missing@example.invalid", false).expect("legacy fallback");
        assert_eq!(sender.identity_id, "i1");
        let err = sender_from(&identities, "missing@example.invalid", true)
            .expect_err("no exact identity");
        assert!(
            matches!(&err, AppError::Refused(msg) if msg == "from address 'missing@example.invalid' matches none of the account's sending identities (see identity_list)"),
            "{err:?}"
        );
        assert!(matches!(
            sender_from(&identities, "alice", true),
            Err(AppError::Refused(_))
        ));
        assert!(sender_from(&[], "alice", false).is_err());
    }

    #[test]
    fn creation_id_is_required() {
        assert_eq!(creation_id(Some("c0".into())).expect("id"), "c0");
        assert!(creation_id(None).is_err());
    }

    const REJECTED: &str = r#"{"accountId":"a","newState":"s1",
        "notUpdated":{"m1":{"type":"notFound"}},
        "notDestroyed":{"m1":{"type":"notFound","description":"no such email"}}}"#;

    const ACCEPTED: &str = r#"{"accountId":"a","newState":"s1",
        "updated":{"m1":null,"m2":null},"destroyed":["m3"]}"#;

    #[test]
    fn update_and_destroy_surface_server_rejections() {
        assert!(updated_one(&mut email_set(REJECTED), "m1").is_err());
        assert!(updated_count(&email_set(REJECTED)).is_err());
        let err = destroyed_count(&mut email_set(REJECTED)).expect_err("rejected");
        assert!(err.to_string().contains("m1"), "{err}");
    }

    #[test]
    fn update_and_destroy_count_what_the_server_accepted() {
        assert!(updated_one(&mut email_set(ACCEPTED), "m1").is_ok());
        assert_eq!(updated_count(&email_set(ACCEPTED)).expect("count"), 2);
        assert_eq!(destroyed_count(&mut email_set(ACCEPTED)).expect("count"), 1);
    }
}

#[cfg(test)]
mod snippet_tests {
    use super::*;
    use serde_json::json;

    fn summary(id: &str) -> EmailSummary {
        EmailSummary {
            id: id.into(),
            subject: Some("Plans".into()),
            from: vec![],
            to: vec![],
            received_at: Some(1_700_000_000),
            is_unread: true,
            is_flagged: false,
            preview: Some("Lunch plans".into()),
        }
    }

    fn snippets() -> Vec<SearchSnippet> {
        serde_json::from_value(json!([
            {"emailId": "m1", "subject": "<mark>Plans</mark>", "preview": "Lunch <mark>plans</mark>"},
            {"emailId": "m3", "subject": null, "preview": null}
        ]))
        .expect("snippets")
    }

    #[test]
    fn snippets_attach_by_email_id_and_keep_marks() {
        let out = attach_snippets(
            vec![summary("m1"), summary("m2"), summary("m3")],
            &snippets(),
        );
        assert_eq!(
            out[0].snippet,
            Some(Snippet {
                subject: Some("<mark>Plans</mark>".into()),
                preview: Some("Lunch <mark>plans</mark>".into()),
            })
        );
        assert_eq!(out[1].snippet, None, "no snippet returned for m2");
        assert_eq!(
            out[2].snippet,
            Some(Snippet {
                subject: None,
                preview: None
            })
        );
        let ids: Vec<&str> = out.iter().map(|e| e.email.id.as_str()).collect();
        assert_eq!(ids, ["m1", "m2", "m3"]);
    }

    #[test]
    fn snippet_result_flattens_the_summary() {
        let out = attach_snippets(vec![summary("m1")], &snippets());
        let value = serde_json::to_value(&out).expect("json");
        assert_eq!(value[0]["id"], "m1");
        assert_eq!(value[0]["subject"], "Plans");
        assert_eq!(value[0]["snippet"]["preview"], "Lunch <mark>plans</mark>");
    }

    #[test]
    fn summary_output_without_snippets_is_unchanged() {
        let value = serde_json::to_value(summary("m1")).expect("json");
        assert!(value.get("snippet").is_none());
        assert_eq!(value.as_object().map(|o| o.len()), Some(8));
    }

    #[test]
    fn filter_shapes() {
        let none = SearchFilters::default();
        assert!(build_search_filter(&none).is_none());
        let one = SearchFilters {
            text: Some("plans"),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(build_search_filter(&one)).expect("json"),
            json!({"text": "plans"})
        );
    }
}

#[cfg(test)]
mod spam_header_tests {
    use super::*;

    #[test]
    fn headers_request_asks_for_the_raw_header_list() {
        assert_eq!(
            headers_args("a1", "m1"),
            json!({"accountId": "a1", "ids": ["m1"], "properties": ["id", "headers"]})
        );
    }

    #[test]
    fn only_spam_headers_are_kept_in_order_and_unfolded() {
        // Header shapes from Stalwart 1.2.4 (crates/spam-filter/src/analysis/score.rs,
        // crates/email/src/message/ingest.rs).
        let response = json!({"accountId": "a1", "state": "s1", "list": [{"id": "m1", "headers": [
            {"name": "X-Spam-Status", "value": " Yes"},
            {"name": "Received", "value": " from mx.example.com"},
            {"name": "X-Spam-Result", "value": " DMARC_POLICY_REJECT (5.00),\r\n\tRCVD_IN_DNSBL (3.10)"},
            {"name": "x-spam-score", "value": " spam, score=8.10"},
            {"name": "X-Spammy", "value": " not a spam header"},
            {"name": "Subject", "value": " hello"}
        ]}], "notFound": []});
        let headers = parse_spam_headers(response).expect("headers");
        assert_eq!(
            headers,
            vec![
                SpamHeader {
                    name: "X-Spam-Status".into(),
                    value: "Yes".into()
                },
                SpamHeader {
                    name: "X-Spam-Result".into(),
                    value: "DMARC_POLICY_REJECT (5.00), RCVD_IN_DNSBL (3.10)".into()
                },
                SpamHeader {
                    name: "x-spam-score".into(),
                    value: "spam, score=8.10".into()
                },
            ]
        );
    }

    fn bare_detail() -> EmailDetail {
        EmailDetail {
            id: "m1".into(),
            subject: None,
            from: Vec::new(),
            to: Vec::new(),
            cc: Vec::new(),
            received_at: None,
            is_unread: false,
            is_flagged: false,
            text_body: None,
            html_body: None,
            attachments: Vec::new(),
            spam_headers: Vec::new(),
            spam_headers_error: None,
        }
    }

    #[test]
    fn spam_header_failure_does_not_fail_the_message() {
        let mut detail = bare_detail();
        apply_spam_headers(
            &mut detail,
            Err(AppError::JmapRequest(
                "Email/get request failed: timeout for url (http://10.0.0.1:8080/jmap)".into(),
            )),
        );
        assert!(detail.spam_headers.is_empty());
        assert_eq!(
            detail.spam_headers_error.as_deref(),
            Some("Upstream request failed")
        );
        let out = serde_json::to_value(&detail).expect("json");
        assert!(out.get("spam_headers_error").is_some(), "{out}");

        let mut refused = bare_detail();
        apply_spam_headers(
            &mut refused,
            Err(AppError::Rejected("Email/get: forbidden".into())),
        );
        let error = refused.spam_headers_error.as_deref().expect("error");
        assert!(error.contains("Email/get: forbidden"), "{error}");

        let mut ok = bare_detail();
        let header = SpamHeader {
            name: "X-Spam-Status".into(),
            value: "No".into(),
        };
        apply_spam_headers(&mut ok, Ok(vec![header.clone()]));
        assert_eq!(ok.spam_headers, vec![header]);
        let out = serde_json::to_value(&ok).expect("json");
        assert!(out.get("spam_headers_error").is_none(), "{out}");
    }

    #[test]
    fn missing_email_or_headers_yield_none() {
        let empty = json!({"accountId": "a1", "list": [], "notFound": ["m1"]});
        assert!(parse_spam_headers(empty).expect("empty").is_empty());
        let no_headers = json!({"accountId": "a1", "list": [{"id": "m1"}]});
        assert!(parse_spam_headers(no_headers).expect("none").is_empty());
    }

    #[test]
    fn spam_headers_are_capped_in_count_and_size() {
        let many: Vec<Value> = (0..40)
            .map(|i| json!({"name": "X-Spam-Status", "value": format!("{i}")}))
            .collect();
        let response = json!({"list": [{"id": "m1", "headers": many}]});
        assert_eq!(
            parse_spam_headers(response).expect("many").len(),
            MAX_SPAM_HEADERS
        );

        let long = unfold(&"é".repeat(MAX_SPAM_HEADER_BYTES));
        assert!(long.len() <= MAX_SPAM_HEADER_BYTES);
        assert!(long.len() > MAX_SPAM_HEADER_BYTES - 2);
    }

    #[test]
    fn spam_header_names_are_capped() {
        let name = format!("X-Spam-{}", "é".repeat(MAX_SPAM_HEADER_NAME_BYTES));
        let response = json!({"list": [{"id": "m1", "headers": [{"name": name, "value": "1"}]}]});
        let headers = parse_spam_headers(response).expect("headers");
        assert_eq!(headers.len(), 1);
        assert!(headers[0].name.starts_with("X-Spam-"));
        assert!(headers[0].name.len() <= MAX_SPAM_HEADER_NAME_BYTES);
        assert!(headers[0].name.len() > MAX_SPAM_HEADER_NAME_BYTES - 2);
    }
}

#[cfg(test)]
mod special_mailbox_tests {
    use super::*;

    fn mailbox(id: &str, name: &str, role: &str) -> MailboxInfo {
        MailboxInfo {
            id: id.into(),
            name: name.into(),
            role: role.into(),
            total_emails: 0,
            unread_emails: 0,
            parent_id: None,
        }
    }

    #[test]
    fn folder_matches_id_then_name_then_role() {
        let mailboxes = vec![
            mailbox("a", "Inbox", "Inbox"),
            mailbox("c", "Junk Mail", "Junk"),
            mailbox("d", "Archive", "None"),
        ];
        assert_eq!(find_folder(&mailboxes, "c").as_deref(), Some("c"));
        assert_eq!(find_folder(&mailboxes, "junk mail").as_deref(), Some("c"));
        // Stalwart names the junk folder "Junk Mail"; "Junk" must find it by role.
        assert_eq!(find_folder(&mailboxes, "Junk").as_deref(), Some("c"));
        assert_eq!(find_folder(&mailboxes, " INBOX ").as_deref(), Some("a"));
        // No role is not a role.
        assert_eq!(find_folder(&mailboxes, "None"), None);
        // Unknown names are not passed through as ids.
        assert_eq!(find_folder(&mailboxes, "Spam"), None);

        let named = vec![mailbox("x", "Junk", "None"), mailbox("y", "Spam", "Junk")];
        assert_eq!(find_folder(&named, "junk").as_deref(), Some("x"));
    }

    #[test]
    fn unknown_folder_lists_known_folders_only_when_asked() {
        let mailboxes = [
            mailbox("a", "Inbox", "Inbox"),
            mailbox("p", "Private", "None"),
        ];
        assert_eq!(folder_id(&mailboxes, "inbox", false).expect("known"), "a");

        let message = |list_known| {
            let err = folder_id(&mailboxes, "Spam", list_known).expect_err("unknown");
            rmcp::ErrorData::from(err).message.to_string()
        };
        assert_eq!(message(false), "Unknown folder 'Spam'");
        assert_eq!(
            message(true),
            "Unknown folder 'Spam'. Known folders: Inbox, Private"
        );
    }

    #[test]
    fn role_precedes_name_for_drafts_and_sent() {
        for role in ["Drafts", "Sent"] {
            let mailboxes = vec![
                mailbox("name", role, "None"),
                mailbox("role", "Localized folder", &role.to_lowercase()),
            ];
            assert_eq!(special_mailbox_id(&mailboxes, role), Some("role"));
            assert_eq!(
                special_mailbox_id(&mailboxes[..1], &role.to_lowercase()),
                Some("name")
            );
            assert_eq!(special_mailbox_id(&[], role), None);
        }
    }

    #[test]
    fn trash_resolves_by_role_then_name() {
        let mailboxes = vec![
            mailbox("inbox", "Inbox", "inbox"),
            mailbox("named", "Trash", "None"),
            mailbox("role", "Prullenbak", "trash"),
        ];
        assert_eq!(special_mailbox_id(&mailboxes, "Trash"), Some("role"));
        assert_eq!(special_mailbox_id(&mailboxes[..2], "Trash"), Some("named"));
        assert_eq!(special_mailbox_id(&mailboxes[..1], "Trash"), None);
    }

    #[test]
    fn updated_count_reports_only_accepted_moves() {
        let response: EmailSetResponse = serde_json::from_str(
            r#"{"accountId":"a","newState":"s1","updated":{"m1":null},
                "notUpdated":{"m2":{"type":"notFound"}}}"#,
        )
        .expect("valid Email/set response");
        assert_eq!(updated_count(&response).expect("count"), 1);

        let response: EmailSetResponse = serde_json::from_str(
            r#"{"accountId":"a","newState":"s1","updated":null,
                "notUpdated":{"m2":{"type":"notFound","description":"gone"}}}"#,
        )
        .expect("valid Email/set response");
        assert!(updated_count(&response).is_err());
    }
}

#[cfg(test)]
mod optional_html_validation_tests {
    use super::*;

    #[test]
    fn html_validation_accepts_well_formed_fragments() {
        for html in [
            "<p>Body</p>",
            "<div><p>One</p><p>Two<br>Three</p></div>",
            "<p><img src=\"https://example.invalid/image.png\" alt=\"x\"><hr /></p>",
            "<div data-kind='a' hidden><span class=note>Text</span></div>",
            "<!-- note --><p title=\"a > b\">Body</p>",
            "<p>Text &amp; more</p>",
            "<section><custom-tag/></section>",
            "<style>.a > .b { color: red; }</style><p>Body</p>",
            "<script>if (a < b) { x = \"</not-script>\"; }</script><p>Body</p>",
            "<!DOCTYPE html><html><body><p>Body</p></body></html>",
            "<p\n class=\"x\"\n>Body</p >",
            "<p></p>",
            "<p>a\tb\nc\rd</p>",
        ] {
            validate_html_body("Plain fallback", html)
                .unwrap_or_else(|e| panic!("valid fragment rejected {html:?}: {e}"));
        }
    }

    #[test]
    fn html_validation_rejects_structural_problems() {
        for html in [
            "",
            "   \n\t",
            "plain text only",
            "<!-- comment only -->",
            "<!DOCTYPE html>",
            "<p>",
            "</p>",
            "<p></div>",
            "<p><b>text</p></b>",
            "<div><span></span>",
            "<!-- unclosed",
            "<p title=\"unclosed>text</p>",
            "<p title='unclosed>text</p>",
            "<p title=>text</p>",
            "<p title=unquoted\"quote>text</p>",
            "<p title=\"x\"class=\"y\">text</p>",
            "<p / >text</p>",
            "<p <span>text</p>",
            "text < 3 <p>ok</p>",
            "<>",
            "< p>text</p>",
            "<p>text</p attr>",
            "<p>text</p",
            "<br></br>",
            "<p attr==\"x\">text</p>",
            "<p a=`b`>text</p>",
            "<p a='b'c='d'>text</p>",
            "<?xml version=\"1.0\"?><p>x</p>",
            "<![CDATA[x]]><p>x</p>",
            "<style>.a { color: red; }</style",
        ] {
            assert!(
                validate_html_body("Plain fallback", html).is_err(),
                "malformed fragment accepted: {html:?}"
            );
        }
    }

    #[test]
    fn html_validation_requires_plain_text_fallback() {
        let html = "<p>Body</p>";
        assert!(validate_html_body("", html).is_err());
        assert!(validate_html_body("   \n\t", html).is_err());
        assert!(validate_html_body("Plain fallback", html).is_ok());
        // Without HTML the plain body is not constrained here.
        assert!(validate_html_body("", "<p>Body</p>").is_err());
    }

    #[test]
    fn html_validation_enforces_size_and_controls() {
        let at_limit = format!("<p>{}</p>", "a".repeat(MAX_HTML_BODY_BYTES - 7));
        assert_eq!(at_limit.len(), MAX_HTML_BODY_BYTES);
        assert!(validate_html_body("Plain fallback", &at_limit).is_ok());

        let over_limit = format!("<p>{}</p>", "a".repeat(MAX_HTML_BODY_BYTES - 6));
        assert!(over_limit.len() > MAX_HTML_BODY_BYTES);
        let err = validate_html_body("Plain fallback", &over_limit).expect_err("oversized");
        assert!(err.contains("too large"), "{err}");

        for control in ['\0', '\u{1}', '\u{1b}', '\u{7f}'] {
            let html = format!("<p>a{control}b</p>");
            let err = validate_html_body("Plain fallback", &html).expect_err("control");
            assert!(err.contains("control characters"), "{err}");
        }
    }
}

#[cfg(test)]
mod optional_html_fixture_tests {
    use super::*;
    use crate::config::AccountConfig;
    use crate::jmap::JmapClient;
    use crate::secret::Secret;
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const ACCOUNT_ID: &str = "fixture-account";
    const STATE: &str = "fixture-state";

    /// A loopback-only JMAP stub: serves a session and canned Identity/get,
    /// Mailbox/get, Email/set and EmailSubmission/set responses, and records
    /// every method call it receives. No network beyond 127.0.0.1 is used.
    struct Fixture {
        url: String,
        calls: Arc<Mutex<Vec<(String, Value)>>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl Fixture {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
            listener.set_nonblocking(true).expect("nonblocking fixture");
            let addr = listener.local_addr().expect("fixture addr");
            let calls = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));

            let thread_calls = Arc::clone(&calls);
            let thread_stop = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if let Err(error) = serve_fixture(stream, addr, &thread_calls) {
                                eprintln!("JMAP fixture request failed: {error}");
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                url: format!("http://{addr}"),
                calls,
                stop,
                handle: Some(handle),
            }
        }

        fn calls(&self, method: &str) -> Vec<Value> {
            self.calls
                .lock()
                .expect("fixture calls lock")
                .iter()
                .filter(|(name, _)| name == method)
                .map(|(_, args)| args.clone())
                .collect()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve_fixture(
        stream: TcpStream,
        addr: SocketAddr,
        calls: &Arc<Mutex<Vec<(String, Value)>>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Accepted sockets inherit the listener's non-blocking mode on macOS.
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(&stream);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        let mut request_parts = request_line.split_whitespace();
        let method = request_parts.next().unwrap_or_default();
        let path = request_parts.next().unwrap_or_default();

        let mut content_length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse()?;
            }
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body)?;

        let (status, reason, response) = match (method, path) {
            ("GET", "/.well-known/jmap") => (200, "OK", session_json(addr)),
            ("POST", "/api") => {
                let request: Value = serde_json::from_slice(&body)?;
                (200, "OK", jmap_response(&request, calls)?)
            }
            _ => (
                404,
                "Not Found",
                json!({"error": "fixture route not found"}).to_string(),
            ),
        };
        write_http(&stream, status, reason, &response)?;
        Ok(())
    }

    fn jmap_response(
        request: &Value,
        calls: &Arc<Mutex<Vec<(String, Value)>>>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let method_calls = request["methodCalls"]
            .as_array()
            .ok_or("JMAP request has no methodCalls")?;
        let mut method_responses = Vec::new();
        for call in method_calls {
            let method = call[0].as_str().ok_or("method call has no method name")?;
            let args = call[1].clone();
            let call_id = call[2].as_str().unwrap_or_default().to_string();
            calls
                .lock()
                .expect("fixture calls lock")
                .push((method.to_string(), args.clone()));

            let result = match method {
                "Identity/get" => json!({
                    "accountId": ACCOUNT_ID,
                    "state": STATE,
                    "list": [
                        {"id": "identity-sender", "name": "Sender", "email": "sender@example.invalid"}
                    ],
                    "notFound": []
                }),
                "Mailbox/get" => json!({
                    "accountId": ACCOUNT_ID,
                    "state": STATE,
                    "list": [
                        {"id": "mailbox-sent", "name": "Sent", "role": "sent",
                            "totalEmails": 0, "unreadEmails": 0, "parentId": null},
                        {"id": "mailbox-drafts", "name": "Drafts", "role": "drafts",
                            "totalEmails": 0, "unreadEmails": 0, "parentId": null}
                    ],
                    "notFound": []
                }),
                "Email/set" => created_response(
                    json!({
                        "id": "fixture-email-1",
                        "blobId": "fixture-blob-1",
                        "threadId": "fixture-thread-1",
                        "size": 1
                    }),
                    &args,
                ),
                "EmailSubmission/set" => {
                    created_response(json!({"id": "fixture-submission-1"}), &args)
                }
                other => {
                    method_responses.push(json!([
                        "error",
                        {"type": "unknownMethod",
                            "description": format!("fixture does not implement {other}")},
                        call_id
                    ]));
                    continue;
                }
            };
            method_responses.push(json!([method, result, call_id]));
        }
        Ok(json!({
            "sessionState": STATE,
            "methodResponses": method_responses
        })
        .to_string())
    }

    fn created_response(object: Value, args: &Value) -> Value {
        let create_id = args["create"]
            .as_object()
            .and_then(|create| create.keys().next())
            .cloned()
            .unwrap_or_else(|| "c0".into());
        let mut created = serde_json::Map::new();
        created.insert(create_id, object);
        json!({
            "accountId": ACCOUNT_ID,
            "newState": STATE,
            "created": created
        })
    }

    fn session_json(addr: SocketAddr) -> String {
        let base = format!("http://{addr}");
        json!({
            "capabilities": {},
            "accounts": {
                "fixture-account": {
                    "name": "Fixture",
                    "isPersonal": true,
                    "isReadOnly": false,
                    "accountCapabilities": {}
                }
            },
            "primaryAccounts": {"urn:ietf:params:jmap:core": "fixture-account"},
            "username": "test",
            "apiUrl": format!("{base}/api"),
            "downloadUrl": format!("{base}/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
            "uploadUrl": format!("{base}/upload/{{accountId}}/"),
            "eventSourceUrl": format!("{base}/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
            "state": STATE
        })
        .to_string()
    }

    fn write_http(
        mut stream: &TcpStream,
        status: u16,
        reason: &str,
        body: &str,
    ) -> std::io::Result<()> {
        write!(
            stream,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        stream.flush()
    }

    fn fixture_config(url: &str) -> AccountConfig {
        AccountConfig {
            name: "fixture".into(),
            url: url.into(),
            username: "test".into(),
            from: None,
            auth_method: Default::default(),
            password_env: None,
            password_command: None,
        }
    }

    async fn connect_fixture(config: &AccountConfig) -> JmapClient {
        let password = Secret::new("fixture-password".into());
        JmapClient::connect_with_password(config, &password)
            .await
            .expect("connect to local fixture")
    }

    fn fixture_recipients() -> Vec<String> {
        vec!["destinatario@example.invalid".into()]
    }

    fn compose<'a>(
        to: &'a [String],
        body: &'a str,
        html_body: Option<&'a str>,
    ) -> ComposeEmail<'a> {
        ComposeEmail {
            from: "sender@example.invalid",
            to,
            subject: "Synthetic fixture test",
            body,
            html_body,
            ..Default::default()
        }
    }

    fn created_email_args(call: &Value) -> Value {
        call["create"]
            .as_object()
            .expect("Email/set create")
            .values()
            .next()
            .expect("created email args")
            .clone()
    }

    fn assert_text_only_payload(created: &Value, plain: &str) {
        assert!(
            created.get("bodyStructure").is_none(),
            "text-only payload must not have bodyStructure: {created}"
        );
        assert!(
            created.get("htmlBody").is_none(),
            "text-only payload must not have htmlBody: {created}"
        );
        let body_values = created["bodyValues"].as_object().expect("bodyValues");
        assert_eq!(body_values.len(), 1, "{created}");
        assert_eq!(body_values["1"]["value"], json!(plain));
        assert_eq!(created["textBody"], json!([{"partId": "1"}]));
    }

    fn assert_multipart_payload(created: &Value, plain: &str, html: &str) {
        assert!(
            created.get("bodyStructure").is_none(),
            "multipart payload must not have bodyStructure: {created}"
        );
        let body_values = created["bodyValues"].as_object().expect("bodyValues");
        assert_eq!(body_values.len(), 2, "{created}");
        assert_eq!(body_values["1"]["value"], json!(plain));
        assert_eq!(body_values["2"]["value"], json!(html));
        assert_eq!(
            created["textBody"],
            json!([{"partId": "1", "type": "text/plain"}])
        );
        assert_eq!(
            created["htmlBody"],
            json!([{"partId": "2", "type": "text/html"}])
        );
    }

    #[tokio::test]
    async fn jmap_auth_uses_the_selected_scheme() {
        let fixture = Fixture::start();
        let mut config = fixture_config(&fixture.url);
        let basic = connect_fixture(&config).await;
        assert!(
            basic.client.headers()["authorization"]
                .to_str()
                .unwrap()
                .starts_with("Basic ")
        );
        config.auth_method = crate::config::AuthMethod::Bearer;
        let bearer = connect_fixture(&config).await;
        assert_eq!(
            bearer.client.headers()["authorization"],
            "Bearer fixture-password"
        );
        let headers = crate::jmap::api_headers(bearer.client.headers());
        assert!(headers["authorization"].is_sensitive());
        for invalid in ["", "Bearer token", "secret\r\nInjected: value"] {
            let result =
                JmapClient::connect_with_password(&config, &Secret::new(invalid.into())).await;
            assert!(
                matches!(result, Err(crate::error::AppError::Config(msg)) if msg == "Invalid JMAP bearer token")
            );
        }
    }

    #[tokio::test]
    async fn text_only_send_and_draft_keep_the_plain_payload() {
        let fixture = Fixture::start();
        let client = connect_fixture(&fixture_config(&fixture.url)).await;
        let to = fixture_recipients();

        let sent_id = client
            .send_email(&compose(&to, "Plain body", None))
            .await
            .expect("text-only send");
        assert_eq!(sent_id, "fixture-email-1");
        let draft_id = client
            .create_draft(&compose(&to, "Plain draft", None))
            .await
            .expect("text-only draft");
        assert_eq!(draft_id, "fixture-email-1");

        let email_sets = fixture.calls("Email/set");
        assert_eq!(
            email_sets.len(),
            2,
            "one Email/set for send and one for draft"
        );
        let sent = created_email_args(&email_sets[0]);
        assert_text_only_payload(&sent, "Plain body");
        assert_eq!(sent["mailboxIds"], json!({"mailbox-sent": true}));
        assert!(sent["keywords"].get("$draft").is_none());

        let draft = created_email_args(&email_sets[1]);
        assert_text_only_payload(&draft, "Plain draft");
        assert_eq!(draft["mailboxIds"], json!({"mailbox-drafts": true}));
        assert!(draft["keywords"].get("$draft").is_some());

        assert_eq!(fixture.calls("EmailSubmission/set").len(), 1);
    }

    #[tokio::test]
    async fn html_send_produces_multipart_alternative_payload() {
        let fixture = Fixture::start();
        let client = connect_fixture(&fixture_config(&fixture.url)).await;
        let to = fixture_recipients();
        let html = "<p>HTML <a href=\"https://example.invalid/path\">link</a></p>";

        let id = client
            .send_email(&compose(&to, "Plain body", Some(html)))
            .await
            .expect("HTML send");
        assert_eq!(id, "fixture-email-1");

        let email_sets = fixture.calls("Email/set");
        assert_eq!(email_sets.len(), 1);
        let created = created_email_args(&email_sets[0]);
        assert_multipart_payload(&created, "Plain body", html);
        assert_eq!(created["mailboxIds"], json!({"mailbox-sent": true}));

        let submissions = fixture.calls("EmailSubmission/set");
        assert_eq!(submissions.len(), 1);
        let submission = submissions[0]["create"]
            .as_object()
            .expect("EmailSubmission/set create")
            .values()
            .next()
            .expect("created submission args");
        assert_eq!(submission["identityId"], json!("identity-sender"));
    }

    #[tokio::test]
    async fn invalid_html_fails_before_any_jmap_request() {
        let fixture = Fixture::start();
        let client = connect_fixture(&fixture_config(&fixture.url)).await;
        let to = fixture_recipients();
        let oversized = format!("<p>{}</p>", "a".repeat(MAX_HTML_BODY_BYTES));
        let cases = [
            ("Plain fallback".to_string(), String::new()),
            ("Plain fallback".to_string(), "   \t\n".to_string()),
            (
                "Plain fallback".to_string(),
                "plain text without element".to_string(),
            ),
            ("Plain fallback".to_string(), "<p>unclosed".to_string()),
            (
                "Plain fallback".to_string(),
                "<p><b>text</p></b>".to_string(),
            ),
            (
                "Plain fallback".to_string(),
                "<p title=\"unclosed>text</p>".to_string(),
            ),
            ("Plain fallback".to_string(), "<!-- unclosed".to_string()),
            ("Plain fallback".to_string(), "<p>\u{0}</p>".to_string()),
            ("Plain fallback".to_string(), oversized),
            ("   ".to_string(), "<p>Valid fragment</p>".to_string()),
        ];

        for (body, html) in cases {
            let compose = compose(&to, &body, Some(&html));
            let err = client
                .send_email(&compose)
                .await
                .expect_err("invalid HTML must fail send");
            assert!(
                matches!(err, AppError::InvalidParams(_)),
                "unexpected send error: {err:?}"
            );

            let err = client
                .create_draft(&compose)
                .await
                .expect_err("invalid HTML must fail draft");
            assert!(
                matches!(err, AppError::InvalidParams(_)),
                "unexpected draft error: {err:?}"
            );
        }

        assert_eq!(fixture.calls("Email/set").len(), 0, "no Email/set allowed");
        assert_eq!(
            fixture.calls("EmailSubmission/set").len(),
            0,
            "no EmailSubmission/set allowed"
        );
        assert_eq!(fixture.calls("Identity/get").len(), 0);
        assert_eq!(fixture.calls("Mailbox/get").len(), 0);
    }

    #[tokio::test]
    async fn html_draft_produces_multipart_alternative_with_draft_keyword() {
        let fixture = Fixture::start();
        let client = connect_fixture(&fixture_config(&fixture.url)).await;
        let to = fixture_recipients();
        let html = "<div><p>HTML draft</p><br></div>";

        let id = client
            .create_draft(&compose(&to, "Plain draft fallback", Some(html)))
            .await
            .expect("HTML draft");
        assert_eq!(id, "fixture-email-1");

        let email_sets = fixture.calls("Email/set");
        assert_eq!(email_sets.len(), 1);
        let created = created_email_args(&email_sets[0]);
        assert_multipart_payload(&created, "Plain draft fallback", html);
        assert_eq!(created["mailboxIds"], json!({"mailbox-drafts": true}));
        assert!(
            created["keywords"].get("$draft").is_some(),
            "draft payload must keep $draft: {created}"
        );
        assert!(fixture.calls("EmailSubmission/set").is_empty());
    }
}

#[cfg(test)]
mod exact_from_fixture_tests {
    use super::*;
    use crate::config::AccountConfig;
    use crate::jmap::JmapClient;
    use crate::secret::Secret;
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const ACCOUNT_ID: &str = "fixture-account";
    const STATE: &str = "fixture-state";

    /// A loopback-only JMAP stub: serves a session and canned Identity/get,
    /// Mailbox/get, Email/set and EmailSubmission/set responses, and records
    /// every method call it receives. No network beyond 127.0.0.1 is used.
    struct Fixture {
        url: String,
        calls: Arc<Mutex<Vec<(String, Value)>>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl Fixture {
        fn start(username: &str, identities: Value) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
            listener.set_nonblocking(true).expect("nonblocking fixture");
            let addr = listener.local_addr().expect("fixture addr");
            let calls = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));

            let username = username.to_string();
            let thread_calls = Arc::clone(&calls);
            let thread_stop = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if let Err(error) =
                                serve_fixture(stream, addr, &username, &identities, &thread_calls)
                            {
                                eprintln!("JMAP fixture request failed: {error}");
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                url: format!("http://{addr}"),
                calls,
                stop,
                handle: Some(handle),
            }
        }

        fn calls(&self, method: &str) -> Vec<Value> {
            self.calls
                .lock()
                .expect("fixture calls lock")
                .iter()
                .filter(|(name, _)| name == method)
                .map(|(_, args)| args.clone())
                .collect()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve_fixture(
        stream: TcpStream,
        addr: SocketAddr,
        username: &str,
        identities: &Value,
        calls: &Arc<Mutex<Vec<(String, Value)>>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Accepted sockets inherit the listener's non-blocking mode on macOS.
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(&stream);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        let mut request_parts = request_line.split_whitespace();
        let method = request_parts.next().unwrap_or_default();
        let path = request_parts.next().unwrap_or_default();

        let mut content_length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse()?;
            }
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body)?;

        let (status, reason, response) = match (method, path) {
            ("GET", "/.well-known/jmap") => (200, "OK", session_json(addr, username)),
            ("POST", "/api") => {
                let request: Value = serde_json::from_slice(&body)?;
                (200, "OK", jmap_response(&request, identities, calls)?)
            }
            _ => (
                404,
                "Not Found",
                json!({"error": "fixture route not found"}).to_string(),
            ),
        };
        write_http(&stream, status, reason, &response)?;
        Ok(())
    }

    fn jmap_response(
        request: &Value,
        identities: &Value,
        calls: &Arc<Mutex<Vec<(String, Value)>>>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let method_calls = request["methodCalls"]
            .as_array()
            .ok_or("JMAP request has no methodCalls")?;
        let mut method_responses = Vec::new();
        for call in method_calls {
            let method = call[0].as_str().ok_or("method call has no method name")?;
            let args = call[1].clone();
            let call_id = call[2].as_str().unwrap_or_default().to_string();
            calls
                .lock()
                .expect("fixture calls lock")
                .push((method.to_string(), args.clone()));

            let result = match method {
                "Identity/get" => json!({
                    "accountId": ACCOUNT_ID,
                    "state": STATE,
                    "list": identities,
                    "notFound": []
                }),
                "Mailbox/get" => json!({
                    "accountId": ACCOUNT_ID,
                    "state": STATE,
                    "list": [
                        {"id": "mailbox-sent", "name": "Sent", "role": "sent",
                            "totalEmails": 0, "unreadEmails": 0, "parentId": null},
                        {"id": "mailbox-drafts", "name": "Drafts", "role": "drafts",
                            "totalEmails": 0, "unreadEmails": 0, "parentId": null}
                    ],
                    "notFound": []
                }),
                "Email/set" => created_response(
                    json!({
                        "id": "fixture-email-1",
                        "blobId": "fixture-blob-1",
                        "threadId": "fixture-thread-1",
                        "size": 1
                    }),
                    &args,
                ),
                "EmailSubmission/set" => {
                    created_response(json!({"id": "fixture-submission-1"}), &args)
                }
                other => {
                    method_responses.push(json!([
                        "error",
                        {"type": "unknownMethod",
                            "description": format!("fixture does not implement {other}")},
                        call_id
                    ]));
                    continue;
                }
            };
            method_responses.push(json!([method, result, call_id]));
        }
        Ok(json!({
            "sessionState": STATE,
            "methodResponses": method_responses
        })
        .to_string())
    }

    fn created_response(object: Value, args: &Value) -> Value {
        let create_id = args["create"]
            .as_object()
            .and_then(|create| create.keys().next())
            .cloned()
            .unwrap_or_else(|| "c0".into());
        let mut created = serde_json::Map::new();
        created.insert(create_id, object);
        json!({
            "accountId": ACCOUNT_ID,
            "newState": STATE,
            "created": created
        })
    }

    fn session_json(addr: SocketAddr, username: &str) -> String {
        let base = format!("http://{addr}");
        json!({
            "capabilities": {},
            "accounts": {
                "fixture-account": {
                    "name": "Fixture",
                    "isPersonal": true,
                    "isReadOnly": false,
                    "accountCapabilities": {}
                }
            },
            "primaryAccounts": {"urn:ietf:params:jmap:core": "fixture-account"},
            "username": username,
            "apiUrl": format!("{base}/api"),
            "downloadUrl": format!("{base}/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
            "uploadUrl": format!("{base}/upload/{{accountId}}/"),
            "eventSourceUrl": format!("{base}/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
            "state": STATE
        })
        .to_string()
    }

    fn write_http(
        mut stream: &TcpStream,
        status: u16,
        reason: &str,
        body: &str,
    ) -> std::io::Result<()> {
        write!(
            stream,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        stream.flush()
    }

    fn fixture_config(url: &str, username: &str, from: Option<&str>) -> AccountConfig {
        AccountConfig {
            name: "fixture".into(),
            url: url.into(),
            username: username.into(),
            from: from.map(str::to_string),
            auth_method: Default::default(),
            password_env: None,
            password_command: None,
        }
    }

    async fn connect_fixture(config: &AccountConfig) -> JmapClient {
        let password = Secret::new("fixture-password".into());
        JmapClient::connect_with_password(config, &password)
            .await
            .expect("connect to local fixture")
    }

    fn fixture_recipients() -> Vec<String> {
        vec!["destinatario@example.invalid".into()]
    }

    async fn send_via_fixture(client: &JmapClient) -> Result<String, AppError> {
        let to = fixture_recipients();
        let preferred = client.preferred_sender();
        client
            .send_email(&ComposeEmail {
                from: preferred,
                to: &to,
                subject: "Synthetic fixture test",
                body: "Local fixture only; never sent.",
                ..Default::default()
            })
            .await
    }

    fn assert_single_sent_identity(
        fixture: &Fixture,
        expected_from: &str,
        expected_identity_id: &str,
    ) {
        let email_sets = fixture.calls("Email/set");
        assert_eq!(email_sets.len(), 1, "one Email/set expected");
        let created_email = email_sets[0]["create"]
            .as_object()
            .expect("Email/set create")
            .values()
            .next()
            .expect("created email args");
        assert_eq!(
            created_email["from"][0]["email"],
            json!(expected_from),
            "From header"
        );

        let submissions = fixture.calls("EmailSubmission/set");
        assert_eq!(submissions.len(), 1, "one EmailSubmission/set expected");
        let created_submission = submissions[0]["create"]
            .as_object()
            .expect("EmailSubmission/set create")
            .values()
            .next()
            .expect("created submission args");
        assert_eq!(
            created_submission["identityId"],
            json!(expected_identity_id),
            "submission identityId"
        );
    }

    #[tokio::test]
    async fn configured_from_sends_with_the_exact_identity() {
        let fixture = Fixture::start(
            "primary@example.invalid",
            json!([
                {"id": "identity-primary", "name": "Primary", "email": "primary@example.invalid"},
                {"id": "identity-alias", "name": "Alias", "email": "alias@example.invalid"}
            ]),
        );
        let config = fixture_config(
            &fixture.url,
            "primary@example.invalid",
            Some("alias@example.invalid"),
        );
        let client = connect_fixture(&config).await;
        assert_eq!(client.preferred_sender(), "alias@example.invalid");

        let id = send_via_fixture(&client).await.expect("send via fixture");
        assert_eq!(id, "fixture-email-1");
        assert_single_sent_identity(&fixture, "alias@example.invalid", "identity-alias");
    }

    #[tokio::test]
    async fn configured_from_without_matching_identity_fails_before_sets() {
        let fixture = Fixture::start(
            "primary@example.invalid",
            json!([
                {"id": "identity-primary", "name": "Primary", "email": "primary@example.invalid"}
            ]),
        );
        let config = fixture_config(
            &fixture.url,
            "primary@example.invalid",
            Some("alias@example.invalid"),
        );
        let client = connect_fixture(&config).await;

        let result = send_via_fixture(&client).await;
        assert!(result.is_err(), "missing identity must fail: {result:?}");
        assert_eq!(fixture.calls("Email/set").len(), 0, "no Email/set allowed");
        assert_eq!(
            fixture.calls("EmailSubmission/set").len(),
            0,
            "no EmailSubmission/set allowed"
        );
    }

    #[tokio::test]
    async fn unconfigured_from_chooses_matching_username_email_not_first() {
        let fixture = Fixture::start(
            "primary@example.invalid",
            json!([
                {"id": "identity-alias", "name": "Alias", "email": "alias@example.invalid"},
                {"id": "identity-primary", "name": "Primary", "email": "primary@example.invalid"}
            ]),
        );
        let config = fixture_config(&fixture.url, "primary@example.invalid", None);
        let client = connect_fixture(&config).await;
        assert_eq!(client.preferred_sender(), "primary@example.invalid");

        let id = send_via_fixture(&client).await.expect("send via fixture");
        assert_eq!(id, "fixture-email-1");
        assert_single_sent_identity(&fixture, "primary@example.invalid", "identity-primary");
    }

    #[tokio::test]
    async fn unconfigured_from_falls_back_to_first_for_missing_email_username() {
        let fixture = Fixture::start(
            "legacy@example.invalid",
            json!([
                {"id": "identity-primary", "name": "Primary", "email": "primary@example.invalid"}
            ]),
        );
        let config = fixture_config(&fixture.url, "legacy@example.invalid", None);
        let client = connect_fixture(&config).await;
        assert_eq!(client.preferred_sender(), "legacy@example.invalid");

        let id = send_via_fixture(&client)
            .await
            .expect("legacy fallback send");
        assert_eq!(id, "fixture-email-1");
        assert_single_sent_identity(&fixture, "primary@example.invalid", "identity-primary");
    }

    #[tokio::test]
    async fn unconfigured_from_falls_back_to_first_for_plain_login() {
        let fixture = Fixture::start(
            "alice",
            json!([
                {"id": "identity-alias", "name": "Alias", "email": "alias@example.invalid"},
                {"id": "identity-primary", "name": "Primary", "email": "primary@example.invalid"}
            ]),
        );
        let config = fixture_config(&fixture.url, "alice", None);
        let client = connect_fixture(&config).await;
        assert_eq!(client.preferred_sender(), "alice");

        let id = send_via_fixture(&client)
            .await
            .expect("plain login fallback send");
        assert_eq!(id, "fixture-email-1");
        assert_single_sent_identity(&fixture, "alias@example.invalid", "identity-alias");
    }
}
