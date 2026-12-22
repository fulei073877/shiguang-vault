use std::{collections::HashMap, sync::LazyLock};

use rocket::{
    Catcher, Route,
    form::Form,
    http::{Cookie, CookieJar, ContentType, MediaType, SameSite, Status},
    request::{FromRequest, Outcome, Request},
    response::{self, Redirect, Responder, Response, content::RawHtml as Html},
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult, JsonResult, Notify,
        core::{log_event, two_factor},
        push_logout_to_relay, unregister_push_device,
    },
    auth::{ClientIp, Secure, decode_admin, encode_jwt, generate_admin_claims},
    config::ConfigBuilder,
    db::{
        ACTIVE_DB_TYPE, DbConn, DbConnType, backup_sqlite,
        models::{
            Attachment, Cipher, Device, EventType, Invitation, Membership, MembershipId, MembershipType, SsoUser,
            OrganizationId, TwoFactor, User, UserId, UserKdfType, custom_roles_enabled,
        },
    },
    error::Error,
    mail,
    sso::FAKE_SSO_IDENTIFIER,
    util::{
        NumberOrString, format_naive_datetime_local, get_display_size,
    },
};

pub fn routes() -> Vec<Route> {
    if !CONFIG.disable_admin_token() && !CONFIG.is_admin_token_set() {
        return routes![admin_disabled];
    }

    routes![
        get_users_json,
        get_user_json,
        get_user_by_mail_json,
        post_admin_login,
        admin_page,
        admin_page_login,
        invite_user,
        create_user,
        logout,
        delete_user,
        delete_sso_user,
        deauth_user,
        disable_user,
        enable_user,
        remove_2fa,
        update_membership_type,
        update_revision_users,
        post_config,
        delete_config,
        backup_db,
        backup_db_download,
        test_smtp,
        users_overview,
        resend_user_invite,
    ]
}

pub fn catchers() -> Vec<Catcher> {
    if !CONFIG.disable_admin_token() && !CONFIG.is_admin_token_set() {
        catchers![]
    } else {
        catchers![admin_login]
    }
}

#[cfg(sqlite)]
static CAN_BACKUP: LazyLock<bool> = LazyLock::new(|| ACTIVE_DB_TYPE.get().is_some_and(|t| *t == DbConnType::Sqlite));
#[cfg(not(sqlite))]
static CAN_BACKUP: LazyLock<bool> = LazyLock::new(|| false);

#[get("/")]
fn admin_disabled() -> (Status, &'static str) {
    (Status::NotFound, "管理后台未启用：请在启动时设置 ADMIN_TOKEN 环境变量。")
}

const COOKIE_NAME: &str = "VW_ADMIN";
const ADMIN_PATH: &str = "/admin";
const DT_FMT: &str = "%Y-%m-%d %H:%M:%S %Z";

const BASE_TEMPLATE: &str = "admin/base";

const ACTING_ADMIN_USER: &str = "vaultwarden-admin-00000-000000000000";
pub const FAKE_ADMIN_UUID: &str = "00000000-0000-0000-0000-000000000000";

fn admin_path() -> String {
    format!("{}{ADMIN_PATH}", CONFIG.domain_path())
}


#[derive(Responder)]
enum AdminResponse {
    #[response(status = 200)]
    Ok(ApiResult<Html<String>>),
    #[response(status = 401)]
    Unauthorized(ApiResult<Html<String>>),
    #[response(status = 429)]
    TooManyRequests(ApiResult<Html<String>>),
}

#[catch(401)]
fn admin_login(request: &Request<'_>) -> ApiResult<Html<String>> {
    if request.format() == Some(&MediaType::JSON) {
        err_code!("未授权", Status::Unauthorized.code);
    }
    // PathBuf 在 Windows 上会用反斜杠拼路径，浏览器把它回传过来会让重定向目标变成非法 URI（500），
    // 所以这里按段用「/」重新拼一遍，保证跨平台都是 URI 形式
    let redirect = request
        .segments::<std::path::PathBuf>(0..)
        .map(|p| p.iter().map(|c| c.to_string_lossy()).collect::<Vec<_>>().join("/"))
        .unwrap_or_default();
    render_admin_login(None, Some(&redirect))
}

fn render_admin_login(msg: Option<&str>, redirect: Option<&str>) -> ApiResult<Html<String>> {
    // If there is an error, show it
    let msg = msg.map(|msg| msg.to_string());
    let json = json!({
        "page_content": "admin/login",
        "error": msg,
        "redirect": redirect,
        "urlpath": CONFIG.domain_path()
    });

    // Return the page
    let text = CONFIG.render_template(BASE_TEMPLATE, &json)?;
    Ok(Html(text))
}

#[derive(FromForm)]
struct LoginForm {
    token: String,
    redirect: Option<String>,
    remember: Option<String>,
}

#[post("/", format = "application/x-www-form-urlencoded", data = "<data>")]
fn post_admin_login(
    data: Form<LoginForm>,
    cookies: &CookieJar<'_>,
    ip: ClientIp,
    secure: Secure,
) -> Result<Redirect, AdminResponse> {
    let data = data.into_inner();
    let redirect = data.redirect;

    if crate::ratelimit::check_limit_admin(&ip.ip).is_err() {
        return Err(AdminResponse::TooManyRequests(render_admin_login(
            Some("请求过于频繁，请稍后再试。"),
            redirect.as_deref(),
        )));
    }

    // If the token is invalid, redirect to login page
    if validate_token(&data.token) {
        // If the token received is valid, generate JWT and save it as a cookie
        let claims = match generate_admin_claims() {
            Ok(claims) => claims,
            Err(e) => return Err(AdminResponse::Ok(render_admin_login(Some(e.message()), redirect.as_deref()))),
        };
        let jwt = encode_jwt(&claims);

        // 勾选「本设备免登录」时保留 30 天，否则按配置的会话时长
        let minutes = if data.remember.is_some() {
            60 * 24 * 30
        } else {
            i64::from(CONFIG.admin_session_lifetime())
        };
        let cookie = Cookie::build((COOKIE_NAME, jwt))
            .path(admin_path())
            .max_age(rocket::time::Duration::minutes(minutes))
            .same_site(SameSite::Strict)
            .http_only(true)
            .secure(secure.https);

        cookies.add(cookie);
        if let Some(redirect) = redirect {
            // 表单里回传的 redirect 可能是 /users/overview，也可能带反斜杠或重复斜杠，
            // 这些都会让 Rocket 判定为非法 URI 而抛 500，这里统一清洗成 /admin/xxx 的形式
            let base = admin_path();
            let base = base.trim_end_matches('/');
            let mut target = format!("{base}/{}", redirect.replace('\\', "/").trim_start_matches('/'));
            while target.contains("//") {
                target = target.replace("//", "/");
            }
            Ok(Redirect::to(target))
        } else {
            Err(AdminResponse::Ok(render_admin_page()))
        }
    } else {
        error!("Invalid admin token. IP: {}", ip.ip);
        Err(AdminResponse::Unauthorized(render_admin_login(
            Some("管理员口令不正确，请重新输入。"),
            redirect.as_deref(),
        )))
    }
}

fn validate_token(token: &str) -> bool {
    match CONFIG.admin_token().as_ref() {
        None => false,
        Some(t) if t.starts_with("$argon2") => {
            use argon2::password_hash::PasswordVerifier;
            match argon2::password_hash::phc::PasswordHash::new(t) {
                Ok(h) => {
                    // NOTE: hash params from `ADMIN_TOKEN` are used instead of what is configured in the `Argon2` instance.
                    argon2::Argon2::default().verify_password(token.trim().as_ref(), &h).is_ok()
                }
                Err(e) => {
                    error!("The configured Argon2 PHC in `ADMIN_TOKEN` is invalid: {e}");
                    false
                }
            }
        }
        Some(t) => crate::crypto::ct_eq(t.trim(), token.trim()),
    }
}

#[derive(Serialize)]
struct AdminTemplateData {
    page_content: String,
    page_data: Option<Value>,
    logged_in: bool,
    urlpath: String,
    sso_enabled: bool,
    custom_roles_enabled: bool,
}

impl AdminTemplateData {
    fn new(page_content: &str, page_data: Value) -> Self {
        Self {
            page_content: String::from(page_content),
            page_data: Some(page_data),
            logged_in: true,
            urlpath: CONFIG.domain_path(),
            sso_enabled: CONFIG.sso_enabled(),
            custom_roles_enabled: custom_roles_enabled(),
        }
    }

    fn render(self) -> Result<String, Error> {
        CONFIG.render_template(BASE_TEMPLATE, &self)
    }
}

fn render_admin_page() -> ApiResult<Html<String>> {
    let settings_json = json!({
        "config": CONFIG.prepare_json(),
        "can_backup": *CAN_BACKUP,
    });
    let text = AdminTemplateData::new("admin/settings", settings_json).render()?;
    Ok(Html(text))
}

#[get("/")]
fn admin_page(_token: AdminToken) -> ApiResult<Html<String>> {
    render_admin_page()
}

#[get("/", rank = 2)]
fn admin_page_login() -> ApiResult<Html<String>> {
    render_admin_login(None, None)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteData {
    email: String,
}

async fn get_user_or_404(user_id: &UserId, conn: &DbConn) -> ApiResult<User> {
    if let Some(user) = User::find_by_uuid(user_id, conn).await {
        Ok(user)
    } else {
        err_code!("用户不存在", Status::NotFound.code);
    }
}

#[post("/invite", format = "application/json", data = "<data>")]
async fn invite_user(data: Json<InviteData>, _token: AdminToken, conn: DbConn) -> JsonResult {
    async fn generate_invite(user: &User, conn: &DbConn) -> EmptyResult {
        if CONFIG.mail_enabled() {
            let org_id: OrganizationId = if CONFIG.sso_enabled() {
                FAKE_SSO_IDENTIFIER.into()
            } else {
                FAKE_ADMIN_UUID.into()
            };
            let member_id: MembershipId = FAKE_ADMIN_UUID.to_owned().into();
            mail::send_invite(user, org_id, member_id, &CONFIG.invitation_org_name(), None).await
        } else {
            let invitation = Invitation::new(&user.email);
            invitation.save(conn).await
        }
    }

    let data: InviteData = data.into_inner();
    let email = data.email.trim().to_lowercase();
    if !email.contains('@') || email.len() < 5 {
        err_code!("邮箱格式不正确", Status::BadRequest.code)
    }
    // 已经有密码的账号没法再邀请，先把这条判掉，免得被下面的邮件配置提示盖住真实原因
    let existing = User::find_by_mail(&email, &conn).await;
    if existing.as_ref().is_some_and(|u| !u.password_hash.is_empty()) {
        err_code!("该邮箱已经注册过了，无需邀请", Status::Conflict.code)
    }

    if !CONFIG.mail_enabled() {
        err_code!(
            "还没有配置邮件服务，邀请邮件发不出去。请先到「设置 → 邮件服务」填好 SMTP 再重试",
            Status::BadRequest.code
        )
    }

    // 邮箱已存在但还没设过密码：说明上一次邀请没走完，直接重发邀请，不要把管理员挡在门外
    if let Some(mut user) = existing {
        generate_invite(&user, &conn).await.map_err(|e| e.with_code(Status::InternalServerError.code))?;
        user.save(&conn).await.map_err(|e| e.with_code(Status::InternalServerError.code))?;
        return Ok(Json(user.to_json(&conn).await));
    }

    let mut user = User::new(&email, None);

    generate_invite(&user, &conn).await.map_err(|e| e.with_code(Status::InternalServerError.code))?;
    user.save(&conn).await.map_err(|e| e.with_code(Status::InternalServerError.code))?;

    Ok(Json(user.to_json(&conn).await))
}

/// 后台直接添加用户：填邮箱 + 初始密码，服务端替客户端算好整套密钥，
/// 用户拿到账号密码就能登录，不需要邮件邀请，也不依赖客户端注册流程。
#[post("/users/create", format = "application/json", data = "<data>")]
async fn create_user(data: Json<CreateUserData>, _token: AdminToken, conn: DbConn) -> JsonResult {
    let data = data.into_inner();
    let email = data.email.trim().to_lowercase();

    if !email.contains('@') || email.len() < 5 {
        err_code!("邮箱格式不正确", Status::BadRequest.code)
    }
    if data.password.chars().count() < 8 {
        err_code!("初始密码至少 8 位", Status::BadRequest.code)
    }
    if User::find_by_mail(&email, &conn).await.is_some() {
        err_code!("该邮箱已存在", Status::Conflict.code)
    }

    let name = data.name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
    let mut user = User::new(&email, name);

    // 与客户端注册时算出来的密钥完全一致：主密码哈希、包裹后的用户密钥、RSA 密钥对
    let iterations = CONFIG.client_kdf_iter().cast_unsigned();
    let keys = crate::crypto::generate_user_keys(&data.password, &user.master_password_salt(), iterations);

    user.client_kdf_type = UserKdfType::Pbkdf2 as i32;
    user.client_kdf_iter = iterations.cast_signed();
    user.client_kdf_memory = None;
    user.client_kdf_parallelism = None;
    user.private_key = Some(keys.private_key.clone());
    user.public_key = Some(keys.public_key.clone());
    // 密码由管理员当面告知，不需要再走邮箱验证
    user.verified_at = Some(chrono::Utc::now().naive_utc());

    user.set_password(&keys.master_password_hash, Some(keys.wrapped_user_key.clone()), true, None, &conn).await?;
    user.save(&conn).await.map_err(|e| e.with_code(Status::InternalServerError.code))?;

    Ok(Json(user.to_json(&conn).await))
}

#[derive(Deserialize)]
struct CreateUserData {
    email: String,
    password: String,
    name: Option<String>,
}

#[post("/test/smtp", format = "application/json", data = "<data>")]
async fn test_smtp(data: Json<InviteData>, _token: AdminToken) -> EmptyResult {
    let data: InviteData = data.into_inner();

    if CONFIG.mail_enabled() {
        mail::send_test(&data.email).await
    } else {
        err!("还没有配置邮件服务，请先到「设置 → 邮件服务」填好 SMTP 再试")
    }
}

#[get("/logout")]
fn logout(cookies: &CookieJar<'_>) -> Redirect {
    cookies.remove(Cookie::build(COOKIE_NAME).path(admin_path()));
    Redirect::to(admin_path())
}

#[get("/users")]
async fn get_users_json(_token: AdminToken, conn: DbConn) -> Json<Value> {
    let users = User::get_all(&conn).await;
    let mut users_json = Vec::with_capacity(users.len());
    for (u, _) in users {
        let mut usr = u.to_json(&conn).await;
        usr["userEnabled"] = json!(u.enabled);
        usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        usr["lastActive"] = match u.last_active(&conn).await {
            Some(dt) => json!(format_naive_datetime_local(&dt, DT_FMT)),
            None => json!(None::<String>),
        };
        users_json.push(usr);
    }

    Json(Value::Array(users_json))
}

#[get("/users/overview")]
async fn users_overview(_token: AdminToken, conn: DbConn) -> ApiResult<Html<String>> {
    let users = User::get_all(&conn).await;

    // Load these counts for all users at once, instead of running these queries for every single user
    let cipher_counts: HashMap<UserId, i64> = Cipher::count_owned_by_all_users(&conn).await.into_iter().collect();
    let attachments: HashMap<UserId, (i64, i64)> = Attachment::count_and_size_by_all_users(&conn)
        .await
        .into_iter()
        .map(|(user_uuid, count, size)| (user_uuid, (count, size)))
        .collect();
    let last_active: HashMap<UserId, chrono::NaiveDateTime> = Device::find_last_active_by_all_users(&conn)
        .await
        .into_iter()
        .filter_map(|(user_uuid, last_active)| Some((user_uuid, last_active?)))
        .collect();

    let mut users_json = Vec::with_capacity(users.len());
    for (u, sso_u) in users {
        let mut usr = u.to_json(&conn).await;
        let (attachment_count, attachment_size) = attachments.get(&u.uuid).copied().unwrap_or_default();
        usr["cipher_count"] = json!(cipher_counts.get(&u.uuid).copied().unwrap_or_default());
        usr["attachment_count"] = json!(attachment_count);
        usr["attachment_size"] = json!(get_display_size(attachment_size));
        usr["user_enabled"] = json!(u.enabled);
        usr["created_at"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        usr["last_active"] = match last_active.get(&u.uuid) {
            Some(dt) => json!(format_naive_datetime_local(dt, DT_FMT)),
            None => json!("从未"),
        };

        usr["sso_identifier"] = json!(sso_u.map_or_default(|u| u.identifier.to_string()));

        // The clients are shown a Manager as a Custom member, but the admin panel tells the two roles apart
        let roles: HashMap<String, i32> = Membership::find_confirmed_by_user(&u.uuid, &conn)
            .await
            .into_iter()
            .map(|member| (member.org_uuid.to_string(), member.atype))
            .collect();
        for org in usr["organizations"].as_array_mut().into_iter().flatten() {
            if let Some(atype) = org["id"].as_str().and_then(|org_id| roles.get(org_id)) {
                org["type"] = json!(atype);
            }
        }

        users_json.push(usr);
    }

    let text = AdminTemplateData::new("admin/users", json!(users_json)).render()?;
    Ok(Html(text))
}

#[get("/users/by-mail/<mail>")]
async fn get_user_by_mail_json(mail: &str, _token: AdminToken, conn: DbConn) -> JsonResult {
    if let Some(u) = User::find_by_mail(mail, &conn).await {
        let mut usr = u.to_json(&conn).await;
        usr["userEnabled"] = json!(u.enabled);
        usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        Ok(Json(usr))
    } else {
        err_code!("用户不存在", Status::NotFound.code);
    }
}

#[get("/users/<user_id>")]
async fn get_user_json(user_id: UserId, _token: AdminToken, conn: DbConn) -> JsonResult {
    let u = get_user_or_404(&user_id, &conn).await?;
    let mut usr = u.to_json(&conn).await;
    usr["userEnabled"] = json!(u.enabled);
    usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
    Ok(Json(usr))
}

#[post("/users/<user_id>/delete", format = "application/json")]
async fn delete_user(user_id: UserId, token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let user = get_user_or_404(&user_id, &conn).await?;

    // Get the membership records and push devices before deleting the actual user
    let memberships = Membership::find_any_state_by_user(&user_id, &conn).await;
    let has_push_device = CONFIG.push_enabled() && Device::check_user_has_push_device(&user_id, &conn).await;
    let res = user.delete(&conn).await;

    if res.is_ok() {
        nt.send_logout(&user, None, &conn).await;
        if has_push_device {
            push_logout_to_relay(&user, None, None);
        }
    }

    for membership in memberships {
        log_event(
            EventType::OrganizationUserDeleted,
            &membership.uuid,
            &membership.org_uuid,
            &ACTING_ADMIN_USER.into(),
            14, // Use UnknownBrowser type
            &token.ip.ip,
            &conn,
        )
        .await;
    }

    res
}

#[delete("/users/<user_id>/sso", format = "application/json")]
async fn delete_sso_user(user_id: UserId, token: AdminToken, conn: DbConn) -> EmptyResult {
    let memberships = Membership::find_any_state_by_user(&user_id, &conn).await;
    let res = SsoUser::delete(&user_id, &conn).await;

    for membership in memberships {
        log_event(
            EventType::OrganizationUserUnlinkedSso,
            &membership.uuid,
            &membership.org_uuid,
            &ACTING_ADMIN_USER.into(),
            14, // Use UnknownBrowser type
            &token.ip.ip,
            &conn,
        )
        .await;
    }

    res
}

#[post("/users/<user_id>/deauth", format = "application/json")]
async fn deauth_user(user_id: UserId, _token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let mut user = get_user_or_404(&user_id, &conn).await?;

    nt.send_logout(&user, None, &conn).await;

    if CONFIG.push_enabled() {
        for device in Device::find_push_devices_by_user(&user.uuid, &conn).await {
            match unregister_push_device(device.push_uuid.as_ref()).await {
                Ok(r) => r,
                Err(e) => error!("Unable to unregister devices from Bitwarden server: {e}"),
            }
        }
    }

    Device::delete_all_by_user(&user.uuid, &conn).await?;
    user.reset_security_stamp(&conn).await?;

    user.save(&conn).await
}

#[post("/users/<user_id>/disable", format = "application/json")]
async fn disable_user(user_id: UserId, _token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let mut user = get_user_or_404(&user_id, &conn).await?;
    user.reset_security_stamp(&conn).await?;
    user.enabled = false;

    let save_result = user.save(&conn).await;

    nt.send_logout(&user, None, &conn).await;

    Device::delete_all_by_user(&user.uuid, &conn).await?;

    save_result
}

#[post("/users/<user_id>/enable", format = "application/json")]
async fn enable_user(user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    let mut user = get_user_or_404(&user_id, &conn).await?;
    user.enabled = true;

    user.save(&conn).await
}

#[post("/users/<user_id>/remove-2fa", format = "application/json")]
async fn remove_2fa(user_id: UserId, token: AdminToken, conn: DbConn) -> EmptyResult {
    let mut user = get_user_or_404(&user_id, &conn).await?;
    TwoFactor::delete_all_by_user(&user.uuid, &conn).await?;
    Device::clear_twofactor_remember_by_user(&user.uuid, &conn).await?;
    two_factor::enforce_2fa_policy(&user, &ACTING_ADMIN_USER.into(), 14, &token.ip.ip, true, &conn).await?;
    user.totp_recover = None;
    user.save(&conn).await
}

#[post("/users/<user_id>/invite/resend", format = "application/json")]
async fn resend_user_invite(user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    if let Some(user) = User::find_by_uuid(&user_id, &conn).await {
        //TODO: replace this with user.status check when it will be available (PR#3397)
        if !user.password_hash.is_empty() {
            err_code!("该用户已经设置过密码，不需要重发邀请", Status::BadRequest.code);
        }

        if CONFIG.mail_enabled() {
            let org_id: OrganizationId = if CONFIG.sso_enabled() {
                FAKE_SSO_IDENTIFIER.into()
            } else {
                FAKE_ADMIN_UUID.into()
            };
            let member_id: MembershipId = FAKE_ADMIN_UUID.to_owned().into();
            mail::send_invite(&user, org_id, member_id, &CONFIG.invitation_org_name(), None).await
        } else {
            Ok(())
        }
    } else {
        err_code!("用户不存在", Status::NotFound.code);
    }
}

#[derive(Debug, Deserialize)]
struct MembershipTypeData {
    user_type: NumberOrString,
    user_uuid: UserId,
    org_uuid: OrganizationId,
}

#[post("/users/org_type", format = "application/json", data = "<data>")]
async fn update_membership_type(data: Json<MembershipTypeData>, token: AdminToken, conn: DbConn) -> EmptyResult {
    let data: MembershipTypeData = data.into_inner();

    let Some(mut member_to_edit) = Membership::find_by_user_and_org(&data.user_uuid, &data.org_uuid, &conn).await
    else {
        err!("该用户不是这个组织的成员")
    };

    let new_type = match MembershipType::from_str(&data.user_type.into_string()) {
        // Unlike the clients, the admin panel tells the Custom and the legacy Manager role apart. Unless Custom roles
        // are enabled, a Custom role is a Manager here as well, but an existing Custom member is kept as one.
        Some(MembershipType::Custom) if !custom_roles_enabled() && !member_to_edit.has_type(MembershipType::Custom) => {
            MembershipType::Manager
        }
        Some(new_type) => new_type,
        None => err!("角色类型无效"),
    };

    // A Manager only becomes a Custom member if that changes nothing they may do. Here they would keep the permissions
    // they are shown with, the admin panel can't give up their access to all collections, so that is refused.
    if new_type == MembershipType::Custom
        && let Some(loss) =
            member_to_edit.custom_role_conversion_loss(&member_to_edit.legacy_manager_permissions(), &conn).await
    {
        err!(loss)
    }

    // The dialog only has the role, so a Manager keeps "Manage all collections"
    let manages_all_collections = member_to_edit.has_type(MembershipType::Manager) && member_to_edit.access_all;
    member_to_edit.change_type(new_type, manages_all_collections, None, &conn).await?;

    log_event(
        EventType::OrganizationUserUpdated,
        &member_to_edit.uuid,
        &data.org_uuid,
        &ACTING_ADMIN_USER.into(),
        14, // Use UnknownBrowser type
        &token.ip.ip,
        &conn,
    )
    .await;

    member_to_edit.save(&conn).await
}

#[post("/users/update_revision", format = "application/json")]
async fn update_revision_users(_token: AdminToken, conn: DbConn) -> EmptyResult {
    User::update_all_revisions(&conn).await
}

#[post("/config", format = "application/json", data = "<data>")]
async fn post_config(data: Json<ConfigBuilder>, _token: AdminToken) -> EmptyResult {
    let data: ConfigBuilder = data.into_inner();
    if let Err(e) = CONFIG.update_config(data, true).await {
        err!(format!("保存配置失败：{e:?}"))
    }
    Ok(())
}

#[post("/config/delete", format = "application/json")]
async fn delete_config(_token: AdminToken) -> EmptyResult {
    if let Err(e) = CONFIG.delete_user_config().await {
        err!(format!("删除配置失败：{e:?}"))
    }
    Ok(())
}

#[post("/config/backup_db", format = "application/json")]
fn backup_db(_token: AdminToken) -> ApiResult<String> {
    if *CAN_BACKUP {
        match backup_sqlite() {
            Ok(f) => Ok(format!("备份成功，文件：{f}")),
            Err(e) => err!(format!("备份失败：{e}")),
        }
    } else {
        err!("当前数据库不支持备份（仅 SQLite 可用）");
    }
}

/// 备份文件下载：把内存中的快照作为附件返回给浏览器。
struct BackupFile(Response<'static>);

impl<'r> Responder<'r, 'static> for BackupFile {
    fn respond_to(self, _: &'r Request<'_>) -> response::Result<'static> {
        Ok(self.0)
    }
}

/// 生成一份 SQLite 快照并直接下载到访问者本机。
#[get("/config/backup_db/download")]
async fn backup_db_download(_token: AdminToken) -> Result<BackupFile, Error> {
    if !*CAN_BACKUP {
        err!("当前数据库不支持备份（仅 SQLite 可用）");
    }
    let path = backup_sqlite()?;
    let data = std::fs::read(&path)?;
    let len = data.len();
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    let name = format!("shiguang-vault-{stamp}.sqlite3");
    let response = Response::build()
        .header(ContentType::new("application", "x-sqlite3"))
        .raw_header("Content-Disposition", format!("attachment; filename=\"{name}\""))
        .raw_header("Cache-Control", "no-store")
        .sized_body(len, std::io::Cursor::new(data))
        .finalize();
    Ok(BackupFile(response))
}

pub struct AdminToken {
    ip: ClientIp,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AdminToken {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Outcome::Success(ip) = ClientIp::from_request(request).await else {
            err_handler!("Error getting Client IP")
        };

        if !CONFIG.disable_admin_token() {
            let cookies = request.cookies();

            let access_token = if let Some(cookie) = cookies.get(COOKIE_NAME) {
                cookie.value()
            } else {
                let requested_page = request.segments::<std::path::PathBuf>(0..).unwrap_or_default();
                // When the requested page is empty, it is `/admin`, in that case, Forward, so it will render the login page
                // Else, return a 401 failure, which will be caught
                if requested_page.is_empty() {
                    return Outcome::Forward(Status::Unauthorized);
                }
                return Outcome::Error((Status::Unauthorized, "Unauthorized"));
            };

            if decode_admin(access_token).is_err() {
                // Remove admin cookie
                cookies.remove(Cookie::build(COOKIE_NAME).path(admin_path()));
                error!("Invalid or expired admin JWT. IP: {}.", ip.ip);
                return Outcome::Error((Status::Unauthorized, "Session expired"));
            }
        }

        Outcome::Success(Self {
            ip,
        })
    }
}
