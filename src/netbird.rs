use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue, RETRY_AFTER};
use reqwest::{Client, Method, Request, Response, Url, redirect};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::Mutex;
use tokio::time::Instant;

const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("invalid NetBird API configuration ({0})")]
    Configuration(&'static str),
    #[error("NetBird API {stage} failed")]
    Transport {
        stage: &'static str,
        ambiguous: bool,
    },
    #[error("NetBird API returned HTTP {code}")]
    Http {
        code: u16,
        ambiguous: bool,
        retry_after: Option<Duration>,
    },
    #[error("NetBird API response was invalid ({0})")]
    InvalidResponse(&'static str, bool),
    #[error("waiting for the NetBird API retry deadline")]
    RetryDeferred { retry_after: Duration },
}

impl ApiError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Http { code, .. } => Some(*code),
            _ => None,
        }
    }

    pub fn is_not_found(&self) -> bool {
        self.status() == Some(404)
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Transport { .. }
                | Self::RetryDeferred { .. }
                | Self::Http {
                    code: 408 | 425 | 429 | 500..=599,
                    ..
                }
        )
    }

    pub fn is_ambiguous_write(&self) -> bool {
        match self {
            Self::Transport { ambiguous, .. } | Self::Http { ambiguous, .. } => *ambiguous,
            Self::InvalidResponse(_, ambiguous) => *ambiguous,
            _ => false,
        }
    }

    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Http { retry_after, .. } => *retry_after,
            Self::RetryDeferred { retry_after, .. } => Some(*retry_after),
            _ => None,
        }
    }
}

#[async_trait]
pub trait NetBirdApi: Send + Sync {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ApiError>;
}

pub struct NetBirdClient {
    client: Client,
    base_url: Url,
    authorization: HeaderValue,
    retry: Mutex<RetryBackoff>,
}

impl NetBirdClient {
    pub fn new(base_url: &str, token: &str) -> Result<Self, ApiError> {
        let base_url = Url::parse(base_url).map_err(|_| ApiError::Configuration("API URL"))?;
        if !matches!(base_url.scheme(), "http" | "https")
            || base_url.host().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(ApiError::Configuration("API URL"));
        }

        let token = token.trim();
        if token.is_empty() || token.bytes().any(|byte| !byte.is_ascii_graphic()) {
            return Err(ApiError::Configuration("API authorization token"));
        }
        let mut authorization = HeaderValue::from_str(&format!("Token {token}"))
            .map_err(|_| ApiError::Configuration("API authorization token"))?;
        authorization.set_sensitive(true);
        // A redirect must never forward the service-account authorization header.
        let client = Client::builder()
            .user_agent(concat!("netbird-watcher/", env!("CARGO_PKG_VERSION")))
            .redirect(redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| ApiError::Configuration("HTTP client"))?;
        Ok(Self {
            client,
            base_url,
            authorization,
            retry: Mutex::default(),
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, ApiError> {
        if !path.starts_with("/api/")
            || path.split('/').any(|part| matches!(part, "." | ".."))
            || path.contains("//")
            || path.bytes().any(|byte| {
                !byte.is_ascii_alphanumeric() && !matches!(byte, b'/' | b'-' | b'_' | b'.')
            })
        {
            return Err(ApiError::Configuration("endpoint path"));
        }
        let mut url = self.base_url.clone();
        let prefix = self.base_url.path().trim_end_matches('/');
        url.set_path(&format!("{prefix}{path}"));
        Ok(url)
    }

    fn build_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Request, ApiError> {
        let endpoint = self.endpoint(path)?;
        let mut request = self
            .client
            .request(method, endpoint)
            .header(AUTHORIZATION, self.authorization.clone());
        if let Some(value) = body {
            request = request.json(&value);
        }
        request
            .build()
            .map_err(|_| ApiError::Configuration("API request"))
    }
}

#[async_trait]
impl NetBirdApi for NetBirdClient {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ApiError> {
        let mutating = !matches!(method, Method::GET | Method::HEAD);
        let request = self.build_request(method, path, body)?;
        self.retry.lock().await.check(Instant::now())?;
        let response = match self.client.execute(request).await {
            Ok(response) => response,
            Err(error) => {
                self.retry.lock().await.defer(Instant::now(), None);
                return Err(ApiError::Transport {
                    stage: if error.is_timeout() {
                        "timeout"
                    } else {
                        "transport"
                    },
                    ambiguous: mutating && !error.is_connect(),
                });
            }
        };
        self.receive(response, mutating).await
    }
}

impl NetBirdClient {
    async fn receive(&self, mut response: Response, mutating: bool) -> Result<Value, ApiError> {
        let status = response.status();
        tracing::debug!(status = status.as_u16(), mutating, "NetBird API response");
        if !status.is_success() {
            let code = status.as_u16();
            let retry_after = if status.is_server_error() || matches!(code, 408 | 425 | 429) {
                let retry_after = parse_retry_after(response.headers(), SystemTime::now());
                let delay = self.retry.lock().await.defer(Instant::now(), retry_after);
                if code == 429 {
                    tracing::warn!(
                        status = code,
                        retry_ms = delay.as_millis(),
                        "NetBird API rate limited the watcher"
                    );
                }
                Some(delay)
            } else {
                None
            };
            return Err(ApiError::Http {
                code,
                ambiguous: mutating
                    && (status.is_redirection() || status.is_server_error() || code == 408),
                retry_after,
            });
        }

        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                        return Err(ApiError::InvalidResponse("response too large", mutating));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    self.retry.lock().await.defer(Instant::now(), None);
                    return Err(ApiError::Transport {
                        stage: "response body",
                        ambiguous: mutating,
                    });
                }
            }
        }

        self.retry.lock().await.succeed();
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).map_err(|_| ApiError::InvalidResponse("JSON", mutating))
    }
}

fn parse_retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?;
    if let Ok(seconds) = value.trim().parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let deadline = httpdate::parse_http_date(value).ok()?;
    Some(deadline.duration_since(now).unwrap_or_default())
}

#[derive(Default)]
struct RetryBackoff {
    deadline: Option<Instant>,
    failures: u32,
}

impl RetryBackoff {
    fn check(&self, now: Instant) -> Result<(), ApiError> {
        if let Some(deadline) = self.deadline
            && deadline > now
        {
            return Err(ApiError::RetryDeferred {
                retry_after: deadline - now,
            });
        }
        Ok(())
    }

    fn defer(&mut self, now: Instant, server_delay: Option<Duration>) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let base = Duration::from_secs(2_u64.pow(self.failures.min(6) - 1));
        let mut random = [0; 2];
        let _ = getrandom::fill(&mut random);
        let jitter = Duration::from_millis(u64::from(u16::from_ne_bytes(random) % 500));
        let delay = server_delay
            .unwrap_or_default()
            .max(base)
            .saturating_add(jitter);
        // Keep the hold active on overflow from a syntactically valid but very large header.
        let deadline = now
            .checked_add(delay)
            .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 60 * 60));
        let deadline = self.deadline.unwrap_or(now).max(deadline);
        self.deadline = Some(deadline);
        deadline - now
    }

    fn succeed(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> NetBirdClient {
        NetBirdClient::new("https://example.test", "mock-secret").unwrap()
    }

    fn mock_response(code: u16, body: &'static str) -> Response {
        axum::http::Response::builder()
            .status(code)
            .body(body)
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn authenticates_and_handles_json() {
        let client = client();
        let request = client
            .build_request(Method::GET, "/api/services", None)
            .unwrap();
        assert_eq!(request.url().as_str(), "https://example.test/api/services");
        assert_eq!(request.headers()[AUTHORIZATION], "Token mock-secret");
        assert!(request.headers()[AUTHORIZATION].is_sensitive());
        let response = mock_response(200, r#"{"id":"123"}"#);
        let value = client.receive(response, false).await.unwrap();
        assert_eq!(value["id"], "123");
    }

    #[tokio::test]
    async fn throttles_globally_and_sanitizes_errors() {
        let client = client();
        let mut response = mock_response(429, "mock-secret");
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("30"));
        let error = client.receive(response, true).await.unwrap_err();
        assert_eq!(error.status(), Some(429));
        assert!(error.is_retryable());
        assert!(!error.is_ambiguous_write());
        assert!(!format!("{error:?} {error}").contains("mock-secret"));
        assert!(error.retry_after().unwrap() >= Duration::from_secs(30));
        let error = client
            .request(Method::DELETE, "/api/services/id", None)
            .await
            .unwrap_err();
        assert!(matches!(error, ApiError::RetryDeferred { .. }));
        assert!(error.is_retryable());
        assert!(!error.is_ambiguous_write());
        assert!(error.retry_after().unwrap() > Duration::ZERO);
    }

    #[tokio::test]
    async fn distinguishes_missing_objects_and_ambiguous_mutations() {
        let client = client();
        let error = client
            .receive(mock_response(404, ""), true)
            .await
            .unwrap_err();
        assert!(error.is_not_found());
        assert!(!error.is_ambiguous_write());
        let error = client
            .receive(mock_response(200, "???"), true)
            .await
            .unwrap_err();
        assert!(error.is_ambiguous_write());
    }

    #[test]
    fn only_a_failure_defers_requests_and_it_respects_the_server_deadline() {
        let mut retry = RetryBackoff::default();
        let now = Instant::now();
        for _ in 0..12 {
            retry.check(now).unwrap();
        }

        let server_delay = Duration::from_secs(120);
        let delay = retry.defer(now, Some(server_delay));
        assert!(delay >= server_delay);
        let earlier = now + Duration::from_secs(10);
        let remaining = retry.defer(earlier, None);
        assert_eq!(remaining, delay - Duration::from_secs(10));
        assert!(retry.check(now + delay - Duration::from_millis(1)).is_err());
        retry.check(now + delay).unwrap();
    }

    #[tokio::test]
    async fn throttling_without_a_valid_retry_after_uses_backoff() {
        let client = client();
        let mut response = mock_response(429, "");
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("invalid"));
        let error = client.receive(response, false).await.unwrap_err();
        assert_eq!(error.status(), Some(429));
        let delay = error.retry_after().unwrap();
        assert!(delay >= Duration::from_secs(1));
        assert!(delay < Duration::from_millis(1500));
    }

    #[test]
    fn parses_http_date_retry_after() {
        let d = httpdate::parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:10 GMT"),
        );
        assert_eq!(
            parse_retry_after(&headers, d),
            Some(Duration::from_secs(10))
        );
    }

    #[test]
    fn rejects_non_api_paths_and_credentials_in_the_base_url() {
        assert!(NetBirdClient::new("https://user:secret@example.com", "token").is_err());
        let client = NetBirdClient::new("https://example.com", "token").unwrap();
        for path in [
            "//evil.test/api/x",
            "/api/../../x",
            "/api/%2e%2e/x",
            "/api/\\evil",
        ] {
            assert!(client.endpoint(path).is_err(), "{path}");
        }
    }
}
