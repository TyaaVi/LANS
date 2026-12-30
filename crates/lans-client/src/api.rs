//! HTTP client for the LANS lobby API.

use std::fmt;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateNetworkRequest {
    pub network_name: String,
    pub node_name: String,
    pub node_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_members: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JoinNetworkRequest {
    pub node_name: String,
    pub node_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MemberInfo {
    pub node_id: String,
    pub name: String,
    pub virtual_ip: String,
    pub is_host: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SessionInfo {
    pub network_id: String,
    pub share_code: String,
    pub network_name: String,
    pub node_id: String,
    pub node_name: String,
    pub token: String,
    pub virtual_ip: String,
    pub is_host: bool,
    pub max_members: u8,
    pub relay: String,
    pub members: Vec<MemberInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetworkInfo {
    pub network_id: String,
    pub share_code: String,
    pub network_name: String,
    pub max_members: u8,
    pub relay: String,
    pub members: Vec<MemberInfo>,
}

#[derive(Debug)]
pub enum LobbyError {
    Http(reqwest::Error),
    Api { status: u16, message: String },
    InvalidResponse(String),
}

impl fmt::Display for LobbyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(err) => write!(f, "lobby request failed: {err}"),
            Self::Api { status, message } => write!(f, "lobby error (HTTP {status}): {message}"),
            Self::InvalidResponse(message) => write!(f, "invalid lobby response: {message}"),
        }
    }
}

impl std::error::Error for LobbyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http(err) => Some(err),
            _ => None,
        }
    }
}

impl From<reqwest::Error> for LobbyError {
    fn from(value: reqwest::Error) -> Self {
        Self::Http(value)
    }
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    error: Option<String>,
}

#[derive(Clone)]
pub struct LobbyClient {
    base_url: String,
    http: reqwest::Client,
}

impl LobbyClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let raw = base_url.into();
        let trimmed = raw.trim();
        let base_url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.trim_end_matches('/').to_owned()
        } else if looks_like_local_host(trimmed) {
            format!("http://{}", trimmed.trim_end_matches('/'))
        } else {
            // A public hostname/domain almost always runs behind Caddy/HTTPS.
            format!("https://{}", trimmed.trim_end_matches('/'))
        };
        Self {
            base_url,
            http: reqwest::Client::new(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn network_url(&self, code: &str) -> String {
        format!("{}/api/v1/networks/{}", self.base_url, code.trim())
    }

    async fn check_error(response: reqwest::Response) -> Result<reqwest::Response, LobbyError> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let text = response.text().await.unwrap_or_default();
        let message = serde_json::from_str::<ErrorBody>(&text)
            .ok()
            .and_then(|body| body.error)
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| {
                if text.is_empty() {
                    status
                        .canonical_reason()
                        .unwrap_or("request failed")
                        .to_owned()
                } else {
                    text
                }
            });
        Err(LobbyError::Api {
            status: status.as_u16(),
            message,
        })
    }

    pub async fn create_network(
        &self,
        request: &CreateNetworkRequest,
    ) -> Result<SessionInfo, LobbyError> {
        let response = self
            .http
            .post(format!("{}/api/v1/networks", self.base_url))
            .json(request)
            .send()
            .await?;
        let response = Self::check_error(response).await?;
        let status = response.status();
        let session = response
            .json::<SessionInfo>()
            .await
            .map_err(|err| LobbyError::InvalidResponse(err.to_string()))?;
        if status != StatusCode::CREATED {
            return Err(LobbyError::InvalidResponse(format!(
                "expected HTTP 201, got {status}"
            )));
        }
        Ok(session)
    }

    pub async fn join_network(
        &self,
        code: &str,
        request: &JoinNetworkRequest,
    ) -> Result<SessionInfo, LobbyError> {
        let response = self
            .http
            .post(format!("{}/join", self.network_url(code)))
            .json(request)
            .send()
            .await?;
        let response = Self::check_error(response).await?;
        response
            .json::<SessionInfo>()
            .await
            .map_err(|err| LobbyError::InvalidResponse(err.to_string()))
    }

    pub async fn get_network(&self, code: &str, token: &str) -> Result<NetworkInfo, LobbyError> {
        let response = self
            .http
            .get(self.network_url(code))
            .bearer_auth(token)
            .send()
            .await?;
        let response = Self::check_error(response).await?;
        response
            .json::<NetworkInfo>()
            .await
            .map_err(|err| LobbyError::InvalidResponse(err.to_string()))
    }

    pub async fn leave_network(&self, code: &str, token: &str) -> Result<(), LobbyError> {
        let response = self
            .http
            .post(format!("{}/leave", self.network_url(code)))
            .bearer_auth(token)
            .send()
            .await?;
        let _ = Self::check_error(response).await?;
        Ok(())
    }

    /// Host-only: remove a member from the network and ban them from rejoining.
    pub async fn kick_member(
        &self,
        code: &str,
        token: &str,
        node_id: &str,
    ) -> Result<(), LobbyError> {
        let response = self
            .http
            .delete(format!(
                "{}/members/{}",
                self.network_url(code),
                node_id.trim()
            ))
            .bearer_auth(token)
            .send()
            .await?;
        let _ = Self::check_error(response).await?;
        Ok(())
    }

    pub async fn health(&self) -> Result<bool, LobbyError> {
        let response = self
            .http
            .get(format!("{}/health", self.base_url))
            .send()
            .await?;
        let response = Self::check_error(response).await?;
        Ok(response.status().is_success())
    }
}

fn looks_like_local_host(value: &str) -> bool {
    let authority = value.split('/').next().unwrap_or(value);
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::Ipv4Addr>().is_ok()
        || host.parse::<std::net::Ipv6Addr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls_are_normalized() {
        assert_eq!(
            LobbyClient::new("http://192.168.1.100:8080/").base_url(),
            "http://192.168.1.100:8080"
        );
        assert_eq!(
            LobbyClient::new("192.168.1.100:8080").base_url(),
            "http://192.168.1.100:8080"
        );
        assert_eq!(
            LobbyClient::new("localhost:8080").base_url(),
            "http://localhost:8080"
        );
        assert_eq!(
            LobbyClient::new("https://vpn.example.com/").base_url(),
            "https://vpn.example.com"
        );
        assert_eq!(
            LobbyClient::new("vpn.example.com").base_url(),
            "https://vpn.example.com"
        );
        assert_eq!(
            LobbyClient::new("vpn.example.com:8443").base_url(),
            "https://vpn.example.com:8443"
        );
    }
}
