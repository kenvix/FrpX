use std::{net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub async fn dashboard_request(addr: SocketAddr, request: &str) -> String {
    let mut stream = None;
    for _ in 0..100 {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let mut stream = stream.expect("面板端口一直连不上");
    stream.write_all(request.as_bytes()).await.expect("写请求");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("读取面板响应超时")
        .expect("读取面板响应");
    String::from_utf8_lossy(&response).into_owned()
}

pub async fn dashboard_login(addr: SocketAddr, username: &str, password: &str) -> String {
    let body = serde_json::json!({"username": username, "password": password}).to_string();
    let request = format!(
        "POST /api/session/login HTTP/1.1\r\nHost: {addr}\r\nX-Nfrp-Csrf: 1\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let response = dashboard_request(addr, &request).await;
    let (head, _) = response.split_once("\r\n\r\n").expect("响应头");
    assert!(head.starts_with("HTTP/1.1 200"), "登录失败：{head}");
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, value)| value.trim().split(';').next().expect("Cookie").to_string())
        .expect("登录响应缺少 Set-Cookie")
}
