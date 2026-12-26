//! Ошибки API: protobuf `Error` с корректным HTTP-статусом. Внутренние детали
//! (SQL, пути ФС) пишутся в лог, но клиенту не уходят.

use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use prost::Message;
use selfsync_core::{tr, trs};
use selfsync_proto::v1 as pb;
use selfsync_proto::{CONTENT_TYPE_PROTOBUF, PROTO_VERSION};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// `Retry-After`, секунды (для 429).
    pub retry_after: Option<u64>,
    /// Подробность только для журнала (клиенту не уходит): например, сколько байт
    /// пришло при `hash_mismatch`.
    pub detail: Option<String>,
}

/// Код ошибки ответа и подробность — для строки журнала запроса (`api::access`).
#[derive(Clone, Debug)]
pub struct ErrorLog {
    pub code: &'static str,
    pub detail: Option<String>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError {
            status,
            code,
            message: message.into(),
            retry_after: None,
            detail: None,
        }
    }

    /// Подробность для журнала запроса.
    #[must_use]
    pub fn log_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Расширение ответа для журнала запроса.
    pub fn log(&self) -> ErrorLog {
        ErrorLog {
            code: self.code,
            detail: self.detail.clone(),
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn not_found(code: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, trs!("not found", "не найдено"))
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            trs!("a valid token is required", "нужен действующий токен"),
        )
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", message)
    }

    /// Слишком много неудачных попыток: ждать `secs` секунд.
    pub fn too_many(secs: u64) -> Self {
        ApiError {
            retry_after: Some(secs),
            ..Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                tr!(
                    "too many failed attempts, try again in {secs} s",
                    "слишком много неудачных попыток, повторите через {secs} с"
                ),
            )
        }
    }

    /// Внутренняя ошибка: подробности — только в лог.
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "{}", tr!("internal error", "внутренняя ошибка"));
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            trs!("internal server error", "внутренняя ошибка сервера"),
        )
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        ApiError::internal(e)
    }
}

impl From<r2d2::Error> for ApiError {
    fn from(e: r2d2::Error) -> Self {
        ApiError::internal(e)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        ApiError::internal(e)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(d) = e.downcast_ref::<crate::quota::DeviceLimit>() {
            return ApiError::conflict("device_limit", d.to_string());
        }
        ApiError::internal(e)
    }
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(e: tokio::task::JoinError) -> Self {
        ApiError::internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let log = self.log();
        let body = pb::Error {
            code: self.code.to_owned(),
            message: self.message,
            supported_proto: if self.status == StatusCode::UPGRADE_REQUIRED {
                PROTO_VERSION
            } else {
                0
            },
        }
        .encode_to_vec();
        let mut resp = (self.status, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_PROTOBUF),
        );
        if let Some(secs) = self.retry_after {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        resp.extensions_mut().insert(log);
        resp
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_and_detail_reach_the_request_log() {
        let resp = ApiError::bad_request("hash_mismatch", "содержимое не совпадает с хэшем")
            .log_detail("received=5")
            .into_response();
        let log = resp.extensions().get::<ErrorLog>().unwrap();
        assert_eq!(log.code, "hash_mismatch");
        assert_eq!(log.detail.as_deref(), Some("received=5"));
    }
}
