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
        let Ok(city) = db.lookup::<geoip2::City>(ip.to_canonical()) else {
            continue;
        };
        let region = [
            city.country.and_then(|a| a.names),
            city.subdivisions
                .and_then(|v| v.into_iter().next())
                .and_then(|a| a.names),
            city.city.and_then(|a| a.names),
        ]
        .into_iter()
        .flatten()
        .filter_map(|names| names.get("zh-CN").or_else(|| names.get("en")).copied())
        .collect::<Vec<_>>()
        .join(" · ");
        item["region"] = json!(region);
        if let Some(loc) = city.location {
            if let (Some(lat), Some(lon)) = (loc.latitude, loc.longitude) {
                item["coordinates"] = json!([lon, lat]);
            }
        }
    }
}
