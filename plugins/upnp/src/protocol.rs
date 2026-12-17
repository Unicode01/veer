//! Pure SSDP (239.255.255.250:1900), UPnP IGD XML description, SCPD and
//! SOAP HTTP/XML protocol parsing and serialization.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub const SSDP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;

pub const URN_IGD_V1: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
pub const URN_WAN_DEV_V1: &str = "urn:schemas-upnp-org:device:WANDevice:1";
pub const URN_WAN_CONN_DEV_V1: &str = "urn:schemas-upnp-org:device:WANConnectionDevice:1";
pub const URN_WAN_IP_CONN_V1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
pub const URN_WAN_IP_CONN_V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
pub const URN_WAN_CFG_V1: &str = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1";

pub const MAX_HTTP_REQUEST_BYTES: usize = 16 * 1024;

// Standard UPnP IGD SOAP error codes.
pub const ERR_INVALID_ACTION: u16 = 401;
pub const ERR_INVALID_ARGS: u16 = 402;
pub const ERR_ACTION_FAILED: u16 = 501;
pub const ERR_NO_SUCH_ENTRY: u16 = 714;
pub const ERR_CONFLICT_MAPPING: u16 = 718;
pub const ERR_ONLY_WILDCARD_REMOTE: u16 = 726;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MSearchRequest {
    pub st: String,
    pub mx: u32,
}

/// Parses an SSDP `M-SEARCH * HTTP/1.1` UDP datagram.
pub fn parse_msearch(datagram: &[u8]) -> Option<MSearchRequest> {
    let text = std::str::from_utf8(datagram).ok()?;
    let mut lines = text.split("\r\n").flat_map(|s| s.split('\n'));
    let first = lines.next()?.trim();
    if !first.starts_with("M-SEARCH ") {
        return None;
    }
    let mut man_ok = false;
    let mut st = String::new();
    let mut mx = 1u32;
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = val.trim();
        match key.as_str() {
            "man" => {
                if val.eq_ignore_ascii_case("\"ssdp:discover\"") || val.eq_ignore_ascii_case("ssdp:discover") {
                    man_ok = true;
                }
            }
            "st" => st = val.to_string(),
            "mx" => {
                if let Ok(n) = val.parse::<u32>() {
                    mx = n.clamp(1, 5);
                }
            }
            _ => {}
        }
    }
    if !man_ok || st.is_empty() {
        return None;
    }
    Some(MSearchRequest { st, mx })
}

/// Returns `(ST/NT, USN)` pairs to advertise or answer for a given SSDP `ST`.
pub fn advertise_targets(udn: &str) -> Vec<(String, String)> {
    let uuid = format!("uuid:{udn}");
    vec![
        ("upnp:rootdevice".to_string(), format!("{uuid}::upnp:rootdevice")),
        (uuid.clone(), uuid.clone()),
        (URN_IGD_V1.to_string(), format!("{uuid}::{URN_IGD_V1}")),
        (URN_WAN_DEV_V1.to_string(), format!("{uuid}::{URN_WAN_DEV_V1}")),
        (URN_WAN_CONN_DEV_V1.to_string(), format!("{uuid}::{URN_WAN_CONN_DEV_V1}")),
        (URN_WAN_IP_CONN_V1.to_string(), format!("{uuid}::{URN_WAN_IP_CONN_V1}")),
        (URN_WAN_CFG_V1.to_string(), format!("{uuid}::{URN_WAN_CFG_V1}")),
    ]
}

pub fn matching_targets(st: &str, udn: &str) -> Vec<(String, String)> {
    let all = advertise_targets(udn);
    if st.eq_ignore_ascii_case("ssdp:all") {
        return all;
    }
    // Accept IGDv2 search targets by answering with our IGDv1 service/device target.
    let normalized = match st {
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2" => URN_IGD_V1,
        "urn:schemas-upnp-org:device:WANDevice:2" => URN_WAN_DEV_V1,
        "urn:schemas-upnp-org:device:WANConnectionDevice:2" => URN_WAN_CONN_DEV_V1,
        URN_WAN_IP_CONN_V2 => URN_WAN_IP_CONN_V1,
        other => other,
    };
    all.into_iter().filter(|(target, _)| target.eq_ignore_ascii_case(normalized)).collect()
}

pub fn format_msearch_response(location: &str, st: &str, usn: &str, max_age: u32) -> String {
    format!(
        "HTTP/1.1 200 OK\r\n\
         CACHE-CONTROL: max-age={max_age}\r\n\
         EXT:\r\n\
         LOCATION: {location}\r\n\
         SERVER: Veer/1.0 UPnP/1.1 Veer-IGD/0.1\r\n\
         ST: {st}\r\n\
         USN: {usn}\r\n\r\n"
    )
}

pub fn format_notify_alive(location: &str, nt: &str, usn: &str, max_age: u32) -> String {
    format!(
        "NOTIFY * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         CACHE-CONTROL: max-age={max_age}\r\n\
         LOCATION: {location}\r\n\
         NT: {nt}\r\n\
         NTS: ssdp:alive\r\n\
         SERVER: Veer/1.0 UPnP/1.1 Veer-IGD/0.1\r\n\
         USN: {usn}\r\n\r\n"
    )
}

pub fn format_notify_byebye(nt: &str, usn: &str) -> String {
    format!(
        "NOTIFY * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         NT: {nt}\r\n\
         NTS: ssdp:byebye\r\n\
         USN: {usn}\r\n\r\n"
    )
}

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub fn render_root_desc_xml(friendly_name: &str, udn: &str, lan_ip: Ipv4Addr, http_port: u16) -> String {
    let name = xml_escape(friendly_name);
    let u = xml_escape(udn);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
         <root xmlns=\"urn:schemas-upnp-org:device-1-0\">\
         <specVersion><major>1</major><minor>0</minor></specVersion>\
         <URLBase>http://{lan_ip}:{http_port}/</URLBase>\
         <device>\
         <deviceType>{URN_IGD_V1}</deviceType>\
         <friendlyName>{name}</friendlyName>\
         <manufacturer>Veer</manufacturer>\
         <modelName>Veer Router IGD</modelName>\
         <modelNumber>0.1.0</modelNumber>\
         <UDN>uuid:{u}</UDN>\
         <deviceList>\
         <device>\
         <deviceType>{URN_WAN_DEV_V1}</deviceType>\
         <friendlyName>{name} WAN</friendlyName>\
         <manufacturer>Veer</manufacturer>\
         <modelName>WANDevice</modelName>\
         <UDN>uuid:{u}-wan</UDN>\
         <serviceList>\
         <service>\
         <serviceType>{URN_WAN_CFG_V1}</serviceType>\
         <serviceId>urn:upnp-org:serviceId:WANCommonIFC1</serviceId>\
         <SCPDURL>/WANCfg.xml</SCPDURL>\
         <controlURL>/ctl/WANCfg</controlURL>\
         <eventSubURL>/evt/WANCfg</eventSubURL>\
         </service>\
         </serviceList>\
         <deviceList>\
         <device>\
         <deviceType>{URN_WAN_CONN_DEV_V1}</deviceType>\
         <friendlyName>{name} WAN Connection</friendlyName>\
         <manufacturer>Veer</manufacturer>\
         <modelName>WANConnectionDevice</modelName>\
         <UDN>uuid:{u}-wanconn</UDN>\
         <serviceList>\
         <service>\
         <serviceType>{URN_WAN_IP_CONN_V1}</serviceType>\
         <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>\
         <SCPDURL>/WANIPCn.xml</SCPDURL>\
         <controlURL>/ctl/IPConn</controlURL>\
         <eventSubURL>/evt/IPConn</eventSubURL>\
         </service>\
         </serviceList>\
         </device>\
         </deviceList>\
         </device>\
         </deviceList>\
         </device>\
         </root>"
    )
}

pub fn render_wan_ip_scpd_xml() -> &'static str {
    concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
        "<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\">",
        "<specVersion><major>1</major><minor>0</minor></specVersion>",
        "<actionList>",
        "<action><name>GetConnectionTypeInfo</name><argumentList>",
        "<argument><name>NewConnectionType</name><direction>out</direction><relatedStateVariable>ConnectionType</relatedStateVariable></argument>",
        "<argument><name>NewPossibleConnectionTypes</name><direction>out</direction><relatedStateVariable>PossibleConnectionTypes</relatedStateVariable></argument>",
        "</argumentList></action>",
        "<action><name>GetStatusInfo</name><argumentList>",
        "<argument><name>NewConnectionStatus</name><direction>out</direction><relatedStateVariable>ConnectionStatus</relatedStateVariable></argument>",
        "<argument><name>NewLastConnectionError</name><direction>out</direction><relatedStateVariable>LastConnectionError</relatedStateVariable></argument>",
        "<argument><name>NewUptime</name><direction>out</direction><relatedStateVariable>Uptime</relatedStateVariable></argument>",
        "</argumentList></action>",
        "<action><name>GetNATRSIPStatus</name><argumentList>",
        "<argument><name>NewRSIPAvailable</name><direction>out</direction><relatedStateVariable>RSIPAvailable</relatedStateVariable></argument>",
        "<argument><name>NewNATEnabled</name><direction>out</direction><relatedStateVariable>NATEnabled</relatedStateVariable></argument>",
        "</argumentList></action>",
        "<action><name>GetExternalIPAddress</name><argumentList>",
        "<argument><name>NewExternalIPAddress</name><direction>out</direction><relatedStateVariable>ExternalIPAddress</relatedStateVariable></argument>",
        "</argumentList></action>",
        "<action><name>GetGenericPortMappingEntry</name><argumentList>",
        "<argument><name>NewPortMappingIndex</name><direction>in</direction><relatedStateVariable>PortMappingNumberOfEntries</relatedStateVariable></argument>",
        "<argument><name>NewRemoteHost</name><direction>out</direction><relatedStateVariable>RemoteHost</relatedStateVariable></argument>",
        "<argument><name>NewExternalPort</name><direction>out</direction><relatedStateVariable>ExternalPort</relatedStateVariable></argument>",
        "<argument><name>NewProtocol</name><direction>out</direction><relatedStateVariable>PortMappingProtocol</relatedStateVariable></argument>",
        "<argument><name>NewInternalPort</name><direction>out</direction><relatedStateVariable>InternalPort</relatedStateVariable></argument>",
        "<argument><name>NewInternalClient</name><direction>out</direction><relatedStateVariable>InternalClient</relatedStateVariable></argument>",
        "<argument><name>NewEnabled</name><direction>out</direction><relatedStateVariable>PortMappingEnabled</relatedStateVariable></argument>",
        "<argument><name>NewPortMappingDescription</name><direction>out</direction><relatedStateVariable>PortMappingDescription</relatedStateVariable></argument>",
        "<argument><name>NewLeaseDuration</name><direction>out</direction><relatedStateVariable>PortMappingLeaseDuration</relatedStateVariable></argument>",
        "</argumentList></action>",
        "<action><name>GetSpecificPortMappingEntry</name><argumentList>",
        "<argument><name>NewRemoteHost</name><direction>in</direction><relatedStateVariable>RemoteHost</relatedStateVariable></argument>",
        "<argument><name>NewExternalPort</name><direction>in</direction><relatedStateVariable>ExternalPort</relatedStateVariable></argument>",
        "<argument><name>NewProtocol</name><direction>in</direction><relatedStateVariable>PortMappingProtocol</relatedStateVariable></argument>",
        "<argument><name>NewInternalPort</name><direction>out</direction><relatedStateVariable>InternalPort</relatedStateVariable></argument>",
        "<argument><name>NewInternalClient</name><direction>out</direction><relatedStateVariable>InternalClient</relatedStateVariable></argument>",
        "<argument><name>NewEnabled</name><direction>out</direction><relatedStateVariable>PortMappingEnabled</relatedStateVariable></argument>",
        "<argument><name>NewPortMappingDescription</name><direction>out</direction><relatedStateVariable>PortMappingDescription</relatedStateVariable></argument>",
        "<argument><name>NewLeaseDuration</name><direction>out</direction><relatedStateVariable>PortMappingLeaseDuration</relatedStateVariable></argument>",
        "</argumentList></action>",
        "<action><name>AddPortMapping</name><argumentList>",
        "<argument><name>NewRemoteHost</name><direction>in</direction><relatedStateVariable>RemoteHost</relatedStateVariable></argument>",
        "<argument><name>NewExternalPort</name><direction>in</direction><relatedStateVariable>ExternalPort</relatedStateVariable></argument>",
        "<argument><name>NewProtocol</name><direction>in</direction><relatedStateVariable>PortMappingProtocol</relatedStateVariable></argument>",
        "<argument><name>NewInternalPort</name><direction>in</direction><relatedStateVariable>InternalPort</relatedStateVariable></argument>",
        "<argument><name>NewInternalClient</name><direction>in</direction><relatedStateVariable>InternalClient</relatedStateVariable></argument>",
        "<argument><name>NewEnabled</name><direction>in</direction><relatedStateVariable>PortMappingEnabled</relatedStateVariable></argument>",
        "<argument><name>NewPortMappingDescription</name><direction>in</direction><relatedStateVariable>PortMappingDescription</relatedStateVariable></argument>",
        "<argument><name>NewLeaseDuration</name><direction>in</direction><relatedStateVariable>PortMappingLeaseDuration</relatedStateVariable></argument>",
        "</argumentList></action>",
        "<action><name>DeletePortMapping</name><argumentList>",
        "<argument><name>NewRemoteHost</name><direction>in</direction><relatedStateVariable>RemoteHost</relatedStateVariable></argument>",
        "<argument><name>NewExternalPort</name><direction>in</direction><relatedStateVariable>ExternalPort</relatedStateVariable></argument>",
        "<argument><name>NewProtocol</name><direction>in</direction><relatedStateVariable>PortMappingProtocol</relatedStateVariable></argument>",
        "</argumentList></action>",
        "</actionList>",
        "<serviceStateTable>",
        "<stateVariable sendEvents=\"no\"><name>ConnectionType</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>PossibleConnectionTypes</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"yes\"><name>ConnectionStatus</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>LastConnectionError</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>Uptime</name><dataType>ui4</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>RSIPAvailable</name><dataType>boolean</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>NATEnabled</name><dataType>boolean</dataType></stateVariable>",
        "<stateVariable sendEvents=\"yes\"><name>ExternalIPAddress</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"yes\"><name>PortMappingNumberOfEntries</name><dataType>ui2</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>PortMappingEnabled</name><dataType>boolean</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>PortMappingLeaseDuration</name><dataType>ui4</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>RemoteHost</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>ExternalPort</name><dataType>ui2</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>InternalPort</name><dataType>ui2</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>PortMappingProtocol</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>InternalClient</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>PortMappingDescription</name><dataType>string</dataType></stateVariable>",
        "</serviceStateTable>",
        "</scpd>"
    )
}

pub fn render_wan_cfg_scpd_xml() -> &'static str {
    concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
        "<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\">",
        "<specVersion><major>1</major><minor>0</minor></specVersion>",
        "<actionList>",
        "<action><name>GetCommonLinkProperties</name><argumentList>",
        "<argument><name>NewWANAccessType</name><direction>out</direction><relatedStateVariable>WANAccessType</relatedStateVariable></argument>",
        "<argument><name>NewLayer1UpstreamMaxBitRate</name><direction>out</direction><relatedStateVariable>Layer1UpstreamMaxBitRate</relatedStateVariable></argument>",
        "<argument><name>NewLayer1DownstreamMaxBitRate</name><direction>out</direction><relatedStateVariable>Layer1DownstreamMaxBitRate</relatedStateVariable></argument>",
        "<argument><name>NewPhysicalLinkStatus</name><direction>out</direction><relatedStateVariable>PhysicalLinkStatus</relatedStateVariable></argument>",
        "</argumentList></action>",
        "</actionList>",
        "<serviceStateTable>",
        "<stateVariable sendEvents=\"no\"><name>WANAccessType</name><dataType>string</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>Layer1UpstreamMaxBitRate</name><dataType>ui4</dataType></stateVariable>",
        "<stateVariable sendEvents=\"no\"><name>Layer1DownstreamMaxBitRate</name><dataType>ui4</dataType></stateVariable>",
        "<stateVariable sendEvents=\"yes\"><name>PhysicalLinkStatus</name><dataType>string</dataType></stateVariable>",
        "</serviceStateTable>",
        "</scpd>"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HttpParse {
    Incomplete,
    Invalid,
    Complete(HttpRequest),
}

pub fn parse_http_request(buf: &[u8]) -> HttpParse {
    if buf.len() > MAX_HTTP_REQUEST_BYTES {
        return HttpParse::Invalid;
    }
    let Some(header_end) = find_header_end(buf) else {
        return HttpParse::Incomplete;
    };
    let head = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => return HttpParse::Invalid,
    };
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return HttpParse::Invalid;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(raw_path), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return HttpParse::Invalid;
    };
    if !version.starts_with("HTTP/1.") {
        return HttpParse::Invalid;
    }
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return HttpParse::Invalid;
        };
        headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
    }
    let content_len: usize = match headers.get("content-length") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n <= MAX_HTTP_REQUEST_BYTES => n,
            _ => return HttpParse::Invalid,
        },
        None => 0,
    };
    let body_start = header_end + 4;
    if buf.len() < body_start + content_len {
        return HttpParse::Incomplete;
    }
    let body = String::from_utf8_lossy(&buf[body_start..body_start + content_len]).into_owned();
    HttpParse::Complete(HttpRequest {
        method: method.to_ascii_uppercase(),
        path,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parses a `SOAPAction` header such as `"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"`.
pub fn parse_soap_action(header: &str) -> Option<(String, String)> {
    let stripped = header.trim().trim_matches('"');
    let (service, action) = stripped.split_once('#')?;
    if service.is_empty() || action.is_empty() {
        return None;
    }
    Some((service.to_string(), action.to_string()))
}

/// Extracts the inner text of an XML element `<[prefix:]tag ...>value</[prefix:]tag>`.
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let target_lower = tag.to_ascii_lowercase();
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let Some(open_rel) = xml[i..].find('<') else {
            break;
        };
        let open = i + open_rel;
        let Some(close_rel) = xml[open..].find('>') else {
            break;
        };
        let close = open + close_rel;
        let inside = xml[open + 1..close].trim();
        i = close + 1;
        if inside.is_empty() || inside.starts_with('/') || inside.starts_with('?') || inside.starts_with('!') {
            continue;
        }
        let self_closing = inside.ends_with('/');
        let name_part = inside.split_whitespace().next().unwrap_or("").trim_end_matches('/');
        let local_name = name_part.rsplit_once(':').map(|(_, l)| l).unwrap_or(name_part);
        if !local_name.eq_ignore_ascii_case(&target_lower) {
            continue;
        }
        if self_closing {
            return Some(String::new());
        }
        // Find matching closing tag </[prefix:]tag>
        let mut j = i;
        while j < bytes.len() {
            let end_open_rel = xml[j..].find("</")?;
            let end_open = j + end_open_rel;
            let end_close_rel = xml[end_open..].find('>')?;
            let end_close = end_open + end_close_rel;
            let end_name = xml[end_open + 2..end_close].trim();
            let end_local = end_name.rsplit_once(':').map(|(_, l)| l).unwrap_or(end_name);
            if end_local.eq_ignore_ascii_case(&target_lower) {
                return Some(xml_unescape(xml[i..end_open].trim()));
            }
            j = end_close + 1;
        }
        return None;
    }
    None
}

pub fn render_soap_response(service_urn: &str, action: &str, fields: &[(&str, String)]) -> String {
    let mut inner = String::new();
    for (k, v) in fields {
        inner.push('<');
        inner.push_str(k);
        inner.push('>');
        inner.push_str(&xml_escape(v));
        inner.push_str("</");
        inner.push_str(k);
        inner.push('>');
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action}Response xmlns:u=\"{service_urn}\">{inner}</u:{action}Response></s:Body>\
         </s:Envelope>"
    )
}

pub fn render_soap_fault(code: u16, description: &str) -> String {
    let desc = xml_escape(description);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>\
         <detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\
         <errorCode>{code}</errorCode><errorDescription>{desc}</errorDescription>\
         </UPnPError></detail></s:Fault></s:Body>\
         </s:Envelope>"
    )
}

pub fn format_http_response(status: &str, content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Server: Veer/1.0 UPnP/1.1 Veer-IGD/0.1\r\n\
         EXT:\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}
