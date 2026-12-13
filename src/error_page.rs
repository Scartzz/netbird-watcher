use std::{net::Ipv4Addr, sync::Arc};

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::Response,
};
use ring::digest::{self, Digest};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub(crate) const ERROR_PAGE_KEY_HEADER: &str = "x-netbird-watcher-error-key";
pub(crate) const ERROR_PAGE_HEADER: &str = "x-netbird-watcher-error";
const PAGE: &str = include_str!("error_page.html");

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorPage {
    Starting,
    Unhealthy,
    Unavailable,
    BackendProvisioningFailed,
    BackendChanged,
}

impl ErrorPage {
    pub fn code(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Unhealthy => "unhealthy",
            Self::Unavailable => "unavailable",
            Self::BackendProvisioningFailed => "backend_provisioning_failed",
            Self::BackendChanged => "backend_changed",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Starting => "The application is starting. Try again in a few seconds.",
            Self::Unhealthy => "The application is failing its health check. Try again shortly.",
            Self::Unavailable => "The application is temporarily unavailable. Try again shortly.",
            Self::BackendProvisioningFailed => {
                "The Watcher could not configure the route to the application. Try again shortly."
            }
            Self::BackendChanged => {
                "The application's backend could no longer be verified. Try again in a few seconds."
            }
        }
    }

    fn from_header(value: &HeaderValue) -> Option<Self> {
        match value.as_bytes() {
            b"starting" => Some(Self::Starting),
            b"unhealthy" => Some(Self::Unhealthy),
            b"unavailable" => Some(Self::Unavailable),
            b"backend_provisioning_failed" => Some(Self::BackendProvisioningFailed),
            b"backend_changed" => Some(Self::BackendChanged),
            _ => None,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Starting => "Application starting",
            Self::Unhealthy => "Application not ready",
            Self::Unavailable => "Application unavailable",
            Self::BackendProvisioningFailed => "Connection setup failed",
            Self::BackendChanged => "Backend verification failed",
        }
    }

    fn response_status(self) -> StatusCode {
        match self {
            Self::BackendProvisioningFailed => StatusCode::BAD_GATEWAY,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn retry_after(self) -> Option<&'static str> {
        match self {
            Self::Starting | Self::BackendChanged => Some("10"),
            Self::Unhealthy | Self::Unavailable => Some("30"),
            Self::BackendProvisioningFailed => None,
        }
    }

    fn render(self) -> String {
        PAGE.replace("{{title}}", self.title())
            .replace("{{description}}", self.description())
            .replace("{{status}}", self.response_status().as_str())
    }
}

pub(crate) struct ErrorPages {
    pub port: u16,
    pub secret: Arc<str>,
}

impl ErrorPages {
    pub(crate) async fn start(
        secret: String,
        reserved_ports: &[u16],
        cancel: CancellationToken,
    ) -> Result<Self> {
        ensure!(
            secret.len() >= 32 && HeaderValue::from_str(&secret).is_ok(),
            "invalid error page upstream key"
        );
        let listener = loopback_listener(reserved_ports).await?;
        let port = listener.local_addr()?.port();
        let routes = router(&secret);
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, routes)
                .with_graceful_shutdown(cancel.cancelled_owned())
                .await
            {
                tracing::warn!(%error, "error page listener stopped");
            }
        });
        Ok(Self {
            port,
            secret: secret.into(),
        })
    }
}

pub(crate) async fn loopback_listener(reserved_ports: &[u16]) -> Result<TcpListener> {
    let mut reserved = Vec::new();
    loop {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind error page listener")?;
        if !reserved_ports.contains(&listener.local_addr()?.port()) {
            return Ok(listener);
        }
        reserved.push(listener);
    }
}

fn router(secret: &str) -> Router {
    Router::new()
        .fallback(serve_error_page)
        .with_state(digest::digest(&digest::SHA256, secret.as_bytes()))
}

fn one_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).into_iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

async fn serve_error_page(
    State(key_hash): State<Digest>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let page = one_header(&headers, ERROR_PAGE_KEY_HEADER)
        .filter(|key| {
            let presented = digest::digest(&digest::SHA256, key.as_bytes());
            bool::from(presented.as_ref().ct_eq(key_hash.as_ref()))
        })
        .and_then(|_| one_header(&headers, ERROR_PAGE_HEADER))
        .and_then(ErrorPage::from_header);

    page.map_or_else(
        || response(None, &method),
        |page| render_response(page, &method),
    )
}

pub(crate) fn render_response(page: ErrorPage, method: &Method) -> Response {
    response(Some(page), method)
}

fn response(page: Option<ErrorPage>, method: &Method) -> Response {
    let mut response = Response::new(match page {
        Some(page) if *method != Method::HEAD => Body::from(page.render()),
        _ => Body::empty(),
    });
    *response.status_mut() = page.map_or(StatusCode::FORBIDDEN, ErrorPage::response_status);
    let response_headers = response.headers_mut();
    response_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response_headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    response_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response_headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(page) = page {
        response_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        if let Some(retry_after) = page.retry_after() {
            response_headers.insert(header::RETRY_AFTER, HeaderValue::from_static(retry_after));
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, http::Request};
    use tower::ServiceExt;

    use super::*;

    const KEY: &str = "test-key-not-a-runtime-credential";
    const URI: &str = "/path-that-must-not-appear?query=never-reflect-this";

    async fn request(method: Method, headers: &[(&str, &str)]) -> Response {
        let mut request = Request::builder().method(method).uri(URI);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        router(KEY)
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn both_headers_must_be_unique_and_valid() {
        let valid_key = (ERROR_PAGE_KEY_HEADER, KEY);
        let valid_code = (ERROR_PAGE_HEADER, "starting");
        for headers in [
            vec![],
            vec![valid_key],
            vec![valid_code],
            vec![(ERROR_PAGE_KEY_HEADER, "incorrect"), valid_code],
            vec![valid_key, (ERROR_PAGE_HEADER, "not-a-state")],
            vec![valid_key, valid_key, valid_code],
            vec![valid_key, valid_code, valid_code],
        ] {
            let response = request(Method::GET, &headers).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(
                to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn reports_fixed_pages_with_security_headers_and_head_support() {
        for (page, status, retry_after) in [
            (
                ErrorPage::Starting,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("10"),
            ),
            (
                ErrorPage::Unhealthy,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("30"),
            ),
            (
                ErrorPage::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("30"),
            ),
            (
                ErrorPage::BackendProvisioningFailed,
                StatusCode::BAD_GATEWAY,
                None,
            ),
            (
                ErrorPage::BackendChanged,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("10"),
            ),
        ] {
            assert_eq!(serde_json::to_value(page).unwrap(), page.code());
            let headers = [
                (ERROR_PAGE_KEY_HEADER, KEY),
                (ERROR_PAGE_HEADER, page.code()),
            ];
            let response = request(Method::GET, &headers).await;
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/html; charset=utf-8"
            );
            assert_eq!(
                response.headers()[header::X_CONTENT_TYPE_OPTIONS],
                "nosniff"
            );
            assert!(
                response
                    .headers()
                    .contains_key(header::CONTENT_SECURITY_POLICY)
            );
            assert_eq!(
                response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
                retry_after
            );
            let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
            let html = std::str::from_utf8(&bytes).unwrap();
            assert!(html.contains(page.title()));
            assert!(html.contains(page.description()));
            assert!(!html.contains(KEY));
            assert!(!html.contains("path-that-must-not-appear"));
            assert!(!html.contains("never-reflect-this"));

            let head = request(Method::HEAD, &headers).await;
            assert_eq!(head.status(), status);
            assert!(to_bytes(head.into_body(), 8192).await.unwrap().is_empty());
        }
    }
}
