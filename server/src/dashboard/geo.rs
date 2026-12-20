use maxminddb::{geoip2, Reader};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, SocketAddr},
    sync::OnceLock,
};

static CITY: OnceLock<Option<Reader<memmap2::Mmap>>> = OnceLock::new();

fn open_city(path: std::ffi::OsString) -> anyhow::Result<Reader<memmap2::Mmap>> {
    let file = std::fs::File::open(path)?;
    // SAFETY: the configured MMDB is immutable while mapped. Install updates by rename.
    let map = unsafe { memmap2::Mmap::map(&file)? };
    Ok(Reader::from_source(map)?)
}

pub(crate) fn annotate(items: &mut [Value]) {
    let Some(db) = CITY.get_or_init(|| {
        let path = std::env::var_os("FRPX_GEOIP_DB")?;
        match open_city(path) {
            Ok(db) => Some(db),
            Err(error) => {
                tracing::warn!(%error,"无法读取 GeoIP 城市数据库");
                None
            }
        }
    }) else {
        return;
    };
    for item in items {
        let Some(address) = item["clientIP"].as_str() else {
            continue;
        };
        let Ok(ip) = address
            .parse::<IpAddr>()
            .or_else(|_| address.parse::<SocketAddr>().map(|a| a.ip()))
        else {
            continue;
        };
        let Ok(lookup) = db.lookup(ip.to_canonical()) else {
            continue;
        };
        // 0.27 起 `lookup` 只返回延迟解码句柄；解码失败与查无记录都跳过。
        let Ok(Some(city)) = lookup.decode::<geoip2::City>() else {
            continue;
        };
        let zh_or_en = |names: &geoip2::Names<'_>| {
            names
                .simplified_chinese
                .or(names.english)
                .map(str::to_owned)
        };
        let region = [
            zh_or_en(&city.country.names),
            city.subdivisions
                .first()
                .and_then(|subdivision| zh_or_en(&subdivision.names)),
            zh_or_en(&city.city.names),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        item["region"] = json!(region);
        if let (Some(lat), Some(lon)) = (city.location.latitude, city.location.longitude) {
            item["coordinates"] = json!([lon, lat]);
        }
    }
}
