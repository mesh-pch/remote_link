//! Vendored account wire models. No source dependency on the server project.
use serde::{Deserialize, Serialize};

pub const API_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    Open,
    InviteOnly,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationSettings {
    pub mode: RegistrationMode,
    pub trial_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    pub desktop: bool,
    pub input: bool,
    pub file_transfer: bool,
    pub lan_access: bool,
}

impl Default for Permissions {
    fn default() -> Self {
        Self {
            desktop: true,
            input: true,
            file_transfer: true,
            lan_access: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: i64,
    /// Stable customer-facing identifier; never an authorization token.
    #[serde(default)]
    pub public_id: String,
    pub username: String,
    pub role: Role,
    pub enabled: bool,
    pub permissions: Permissions,
    pub max_devices: u32,
    #[serde(default)]
    pub service_expires_at: Option<i64>,
    #[serde(default)]
    pub invite_code: String,
    #[serde(default)]
    pub referrer_id: Option<i64>,
    #[serde(default)]
    pub invited_count: u32,
}

/// Contact details are not a verified mailbox, login identity or access grant.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub display_name: String,
    pub contact_email: String,
    pub phone: String,
    pub bio: String,
}

// Deliberately no Debug: credentials must not accidentally enter logs.
/// Customer service data (not private peer-to-peer chat contents).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewTicket {
    pub category: String,
    pub subject: String,
    pub body: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Ticket {
    pub id: String,
    pub account_id: i64,
    pub category: String,
    pub subject: String,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct TicketMessage {
    pub id: String,
    pub author_id: i64,
    pub staff: bool,
    pub body: String,
    pub created_at: i64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advertisement {
    pub enabled: bool,
    pub title: String,
    pub kind: String,
    pub media_url: String,
    pub media_sha256: String,
    pub target_url: String,
    #[serde(default)]
    pub updated_at: i64,
}
impl Default for Advertisement {
    fn default() -> Self {
        Self {
            enabled: false,
            title: "广告位，招租".into(),
            kind: "placeholder".into(),
            media_url: String::new(),
            media_sha256: String::new(),
            target_url: String::new(),
            updated_at: 0,
        }
    }
}

// Deliberately no Debug: credentials must not accidentally enter logs.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub device_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAccount {
    pub username: String,
    pub password: String,
    pub role: Role,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub invite_code: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceSession {
    pub device_id: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub id: String,
    pub name: String,
    pub amount_cents: u32,
    pub max_devices: u32,
    #[serde(default)]
    pub service_days: Option<u32>,
    #[serde(default)]
    pub service_months: Option<u32>,
    #[serde(default = "plan_enabled")]
    pub enabled: bool,
}

fn plan_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Order {
    pub id: String,
    pub account_id: i64,
    pub plan_id: String,
    pub amount_cents: u32,
    pub max_devices: u32,
    pub currency: String,
    pub status: String,
    pub created_at: i64,
    pub paid_at: Option<i64>,
    #[serde(default)]
    pub service_days: Option<u32>,
    #[serde(default)]
    pub service_months: Option<u32>,
}

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub expires_at: i64,
    pub account: Account,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_accounts_have_all_features_enabled_by_default() {
        let p = Permissions::default();
        assert!(p.desktop && p.input && p.file_transfer && p.lan_access);
    }
}
