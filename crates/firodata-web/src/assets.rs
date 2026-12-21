//! Embedded static assets (`public/`) with SHA-256 content-hash cache busting.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

use axum::body::{Body, Bytes};
use axum::extract::Path;
use axum::http::{HeaderValue, Response, StatusCode, header};
use rust_embed::Embed;
use sha2::{Digest, Sha256};

/// Embeds `/public` directly into the `firodata` binary.
#[derive(Embed)]
#[folder = "../../public"]
pub struct PublicAssets;

fn version_map() -> &'static HashMap<String, String> {
    static MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for path in PublicAssets::iter() {
            if let Some(file) = PublicAssets::get(path.as_ref()) {
                let hash = Sha256::digest(file.data.as_ref());
                let short = hex::encode(&hash[..5]);
                m.insert(path.into_owned(), short);
            }
        }
        m
    })
}

/// Returns `/public/<path>?v=<sha256[:10]>` for aggressive immutable browser caching.
pub fn asset_url(path: &str) -> String {
    let trimmed = path.trim_start_matches('/');
    match version_map().get(trimmed) {
        Some(v) => format!("/public/{trimmed}?v={v}"),
        None => format!("/public/{trimmed}"),
    }
}

/// Axum handler serving embedded static assets from `/public/{*path}`.
pub async fn serve_asset(Path(path): Path<String>) -> Response<Body> {
    let trimmed = path.trim_start_matches('/');
    let Some(file) = PublicAssets::get(trimmed) else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("asset not found"))
            .expect("valid 404 response");
    };

    let mime = mime_guess::from_path(trimmed).first_or_octet_stream();
    let body = match file.data {
        Cow::Borrowed(slice) => Body::from(Bytes::from_static(slice)),
        Cow::Owned(vec) => Body::from(vec),
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_str(mime.as_ref())
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
        )
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        )
        .body(body)
        .expect("valid asset response")
}
