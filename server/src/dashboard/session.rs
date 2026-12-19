use super::{constant_time_eq, csrf_check, http1, DashboardAuth, CSRF_HEADER};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use std::{
    sync::{Arc, Mutex, RwLock, Weak},
    time::{Duration, Instant},
};

type Owner = Weak<RwLock<Option<(String, String)>>>;
struct Session {
    owner: Owner,
    token: String,
    until: Instant,
}

static SESSIONS: Mutex<Vec<Session>> = Mutex::new(Vec::new());
const TTL: u64 = 8 * 3600;

pub(crate) fn invalidate(auth: &DashboardAuth) {
    let owner = Arc::downgrade(auth);
    SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|s| !s.owner.ptr_eq(&owner));
}

#[derive(serde::Deserialize)]
struct Login {
    password: String,
    username: Option<String>,
}

pub(super) enum Access {
    Allow,
    Login,
    Deny,
    Forbidden,
    Unavailable,
    Cookie(String),
}

pub(super) fn check(req: &http1::Request, auth: &DashboardAuth, scheme: &str) -> Access {
    let Ok(credentials) = auth.read() else {
        return Access::Unavailable;
    };
    let login = req.path == "/api/session/login";
    let logout = req.path == "/api/session/logout";
    let secure = scheme == "https";
    let (name, flags) = if secure {
        ("__Host-frpx_session", "; Secure")
    } else {
        ("frpx_session", "")
    };
    if (login || logout)
        && (req.method != "POST"
            || req.header(CSRF_HEADER).as_deref() != Some("1")
            || csrf_check(req, scheme).is_err())
    {
        return Access::Forbidden;
    }
    let Some((username, password)) = credentials.as_ref() else {
        return if login || logout {
            Access::Forbidden
        } else {
            Access::Allow
        };
    };
    if password.is_empty() {
        return Access::Unavailable;
    }
    let owner = Arc::downgrade(auth);
    let cookie = |token: &str, ttl: u64| {
        Access::Cookie(format!(
            "{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl}{flags}"
        ))
    };
    let headers = req.headers_all("cookie");
    let mut values = headers
        .iter()
        .flat_map(|h| h.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter_map(|(k, v)| (k == name).then_some(v));
    let token = values.next().unwrap_or("");
    if values.next().is_some() {
        return Access::Deny;
    }
    let now = Instant::now();
    let mut sessions = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    sessions.retain(|s| s.until > now && s.owner.strong_count() > 0);
    let current = sessions
        .iter()
        .position(|s| s.owner.ptr_eq(&owner) && constant_time_eq(&s.token, token));
    if logout {
        if let Some(i) = current {
            sessions.swap_remove(i);
        }
        return cookie("", 0);
    }
    if login {
        let Ok(form) = serde_json::from_str::<Login>(&req.body) else {
            return Access::Deny;
        };
        if !constant_time_eq(&form.password, password)
            || form
                .username
                .as_ref()
                .is_some_and(|u| !constant_time_eq(u, username))
        {
            return Access::Deny;
        }
        let mut bytes = [0u8; 32];
        if OsRng.try_fill_bytes(&mut bytes).is_err() {
            return Access::Unavailable;
        }
        if let Some(i) = current {
            sessions.swap_remove(i);
        }
        if sessions.len() >= 256 {
            sessions.remove(0);
        }
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let response = cookie(&token, TTL);
        sessions.push(Session {
            owner,
            token,
            until: now + Duration::from_secs(TTL),
        });
        return response;
    }
    if current.is_some() {
        Access::Allow
    } else if req.method == "GET" && matches!(req.path.as_str(), "/" | "/static/") {
        Access::Login
    } else {
        Access::Deny
    }
}
