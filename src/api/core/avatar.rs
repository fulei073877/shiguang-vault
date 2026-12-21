//! 拾光密码库：用户头像上传与读取
//!
//! 头像是本项目新增的自有功能（上游仅支持 gravatar / 字母图标）。
//! 数据以原始字节存进 `user_avatars` 表，通过 `/api/avatars/<user_uuid>` 读取。

use diesel::{
    RunQueryDsl, QueryableByName,
    sql_query,
    sql_types::{Binary, Text},
};
use rocket::{
    Data, Route,
    data::ToByteUnit,
    http::ContentType,
    response::status::BadRequest,
};
use serde_json::Value;

use crate::{
    api::EmptyResult,
    auth::Headers,
    db::{DbConn, models::UserId},
};

const MAX_AVATAR_BYTES: u64 = 3 * 1024 * 1024; // 3 MB

pub fn routes() -> Vec<Route> {
    routes![post_avatar_image, get_avatar_image]
}

async fn ensure_table(conn: &DbConn) -> Result<(), crate::error::Error> {
    conn.run(|c| {
        sql_query(
            "CREATE TABLE IF NOT EXISTS user_avatars (\
                 user_uuid TEXT NOT NULL PRIMARY KEY,\
                 mime TEXT NOT NULL,\
                 data BLOB NOT NULL,\
                 updated_at INTEGER NOT NULL DEFAULT 0\
             )",
        )
        .execute(c)
        .map(|_| ())
        .map_err(|e| crate::error::Error::from(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::Unknown,
            Box::new(e.to_string()),
        )))
    })
    .await
}

/// 上传当前登录用户的头像（原始图片字节）
#[post("/accounts/avatar-image", data = "<data>")]
async fn post_avatar_image(
    headers: Headers,
    content_type: &ContentType,
    data: Data<'_>,
    conn: DbConn,
) -> Result<rocket::serde::json::Json<Value>, BadRequest<&'static str>> {
    let mime = content_type.to_string();
    let allowed = mime.starts_with("image/png")
        || mime.starts_with("image/jpeg")
        || mime.starts_with("image/webp")
        || mime.starts_with("image/gif");
    if !allowed {
        return Err(BadRequest("仅支持 PNG / JPEG / WebP / GIF 图片"));
    }

    let bytes = match data.open(MAX_AVATAR_BYTES.bytes()).into_bytes().await {
        Ok(b) if b.is_complete() => b.into_inner(),
        _ => return Err(BadRequest("图片过大，请控制在 3MB 以内")),
    };
    if bytes.is_empty() {
        return Err(BadRequest("图片内容为空"));
    }

    if ensure_table(&conn).await.is_err() {
        return Err(BadRequest("头像存储初始化失败"));
    }

    let uuid = headers.user.uuid.clone();
    let stored_mime = mime.split(';').next().unwrap_or("image/png").to_string();
    let now = chrono::Utc::now().timestamp();
    let payload = bytes.clone();

    let res = conn
        .run(move |c| {
            sql_query(
                "INSERT INTO user_avatars (user_uuid, mime, data, updated_at) VALUES (?, ?, ?, ?) \
                 ON CONFLICT(user_uuid) DO UPDATE SET mime = excluded.mime, data = excluded.data, updated_at = excluded.updated_at",
            )
            .bind::<Text, _>(uuid)
            .bind::<Text, _>(stored_mime)
            .bind::<Binary, _>(payload)
            .bind::<diesel::sql_types::BigInt, _>(now)
            .execute(c)
        })
        .await;

    match res {
        Ok(_) => Ok(rocket::serde::json::Json(serde_json::json!({
            "ok": true,
            "size": bytes.len(),
        }))),
        Err(_) => Err(BadRequest("头像保存失败")),
    }
}

#[derive(QueryableByName)]
struct AvatarRow {
    #[diesel(sql_type = Text)]
    mime: String,
    #[diesel(sql_type = Binary)]
    data: Vec<u8>,
}

/// 读取某个用户的头像（头像本身不含敏感信息，按 uuid 公开读取）
#[get("/avatars/<user_id>")]
async fn get_avatar_image(user_id: UserId, conn: DbConn) -> Option<(ContentType, Vec<u8>)> {
    ensure_table(&conn).await.ok()?;
    let uuid = user_id.to_string();

    let row: AvatarRow = conn
        .run(move |c| {
            sql_query("SELECT mime, data FROM user_avatars WHERE user_uuid = ?")
                .bind::<Text, _>(uuid)
                .get_result::<AvatarRow>(c)
                .ok()
        })
        .await?;

    let ct = ContentType::parse_flexible(&row.mime).unwrap_or(ContentType::PNG);
    Some((ct, row.data))
}

#[allow(dead_code)]
fn _assert_empty(_: EmptyResult) {}
