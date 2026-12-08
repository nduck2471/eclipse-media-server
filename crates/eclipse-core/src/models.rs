use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TagDto {
    pub id: i64,
    pub name: String,
    pub color: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TagWithCountDto {
    pub id: i64,
    pub name: String,
    pub color: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileItem {
    pub rel_path: String,
    pub name: String,
    pub is_dir: bool,
    #[serde(default)]
    pub is_shortcut: bool,
    pub media_type: String,
    pub size: u64,
    pub mtime: f64,
    pub exif_date: Option<String>,
    pub exif_month: Option<String>,
    pub exif_camera: Option<String>,
    pub exif_location: Option<String>,
    pub tags: Vec<TagDto>,
    pub preview_thumbs: Vec<String>,
    pub item_count: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginReq {
    pub password: String,
    #[serde(default)]
    pub otp_code: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PasswordChangeReq {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SystemSettingsReq {
    #[serde(default)]
    pub app_lang: Option<String>,
    #[serde(default)]
    pub app_theme: Option<String>,
    #[serde(default)]
    pub root_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TotpVerifyReq {
    pub code: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FirewallToggleReq {
    pub geo_block_foreign: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReadOnlyToggleReq {
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FeatureToggleReq {
    pub feature: Option<String>,
    pub enabled: Option<bool>,
    pub radar_visitor_ip: Option<bool>,
    pub dual_domain_isolation: Option<bool>,
    pub unlimited_remote_devices: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RenameReq {
    pub rel_path: String,
    pub new_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MoveReq {
    pub source_paths: Vec<String>,
    pub dest_dir: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteReq {
    pub rel_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MkdirReq {
    pub parent_dir: String,
    pub folder_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TagCreateReq {
    pub name: String,
    #[serde(default)]
    pub color: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TagUpdateReq {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileTagAssignReq {
    pub rel_paths: Vec<String>,
    pub tag_ids: Vec<i64>,
}

fn default_tag_batch_mode() -> String {
    "add".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileTagBatchActionReq {
    pub rel_paths: Vec<String>,
    pub tag_ids: Vec<i64>,
    #[serde(default = "default_tag_batch_mode")]
    pub mode: String,
}

fn default_share_hours() -> i64 {
    24
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct ShareCreateReq {
    pub rel_path: String,
    #[serde(default = "default_share_hours")]
    pub hours: i64,
    #[serde(default)]
    pub pin_code: String,
    #[serde(default = "default_true")]
    pub strip_metadata: bool,
    #[serde(default = "default_true")]
    pub hide_filename: bool,
    #[serde(default)]
    pub max_views: i64,
    #[serde(default = "default_true")]
    pub e2ee: bool,
    #[serde(default)]
    pub e2ee_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashItemDto {
    pub id: String,
    pub original_rel_path: String,
    pub trash_filename: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub deleted_at: f64,
    pub days_left: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAccessLogDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub client_ip: String,
    pub device_name: String,
    pub location: String,
    pub user_agent: String,
    pub accessed_at: f64,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareDto {
    pub token: String,
    pub rel_path: String,
    pub expires_at: f64,
    pub created_at: f64,
    pub pin_code: String,
    pub strip_metadata: bool,
    pub hide_filename: bool,
    pub max_views: i64,
    pub view_count: i64,
    pub e2ee: bool,
    pub e2ee_key: String,
    pub share_path: String,
    pub share_url: String,
    pub is_dir: bool,
    pub is_owner_edition: bool,
    pub recent_ips: Vec<ShareAccessLogDto>,
    pub unique_ip_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreeNodeDto {
    pub rel_path: String,
    pub name: String,
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BannedIpDto {
    pub ip: String,
    pub banned_until: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureFlagsDto {
    pub radar_visitor_ip: bool,
    pub dual_domain_isolation: bool,
    pub unlimited_remote_devices: bool,
}

impl Default for FeatureFlagsDto {
    fn default() -> Self {
        Self {
            radar_visitor_ip: true,
            dual_domain_isolation: true,
            unlimited_remote_devices: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemInfoResp {
    pub root_dir: String,
    pub os_platform: String,
    pub app_lang: String,
    pub app_theme: String,
    pub disk_total_gb: f64,
    pub disk_free_gb: f64,
    pub months: Vec<String>,
    pub cameras: Vec<String>,
    pub geo_block_foreign: bool,
    pub banned_ips: Vec<BannedIpDto>,
    pub public_share_domain: String,
    pub admin_private_domain: String,
    pub is_dual_domain_isolated: bool,
    pub active_shares_count: i64,
    pub totp_enabled: bool,
    pub trusted_device_epoch: String,
    pub is_remote_trusted: bool,
    pub read_only_mode: bool,
    pub features: FeatureFlagsDto,
}
