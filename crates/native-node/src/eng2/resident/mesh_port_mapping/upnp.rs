//! UPnP IGD fallback confined to the selected local router.

use std::{
    io::Read,
    net::{Ipv4Addr, UdpSocket},
    time::{Duration, Instant},
};
use url::{Host, Url};
use xml::reader::{EventReader, XmlEvent};

const SSDP: (Ipv4Addr, u16) = (Ipv4Addr::new(239, 255, 255, 250), 1900);
const MAX_XML: u64 = 64 * 1024;
const TIMEOUT: Duration = Duration::from_millis(1200);
const SERVICE_TYPES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

pub(super) struct Gateway {
    endpoint: Url,
    service: &'static str,
    owner: String,
}

impl Gateway {
    pub(super) fn discover(router: Ipv4Addr, client: Ipv4Addr, nonce: &[u8; 12]) -> Option<Self> {
        if !router.is_private() || !client.is_private() {
            return None;
        }
        let socket = UdpSocket::bind((client, 0)).ok()?;
        socket.set_multicast_ttl_v4(1).ok()?;
        socket.set_write_timeout(Some(TIMEOUT)).ok()?;
        for version in [1, 2] {
            let request = format!(
                "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:{version}\r\n\r\n"
            );
            socket.send_to(request.as_bytes(), SSDP).ok()?;
        }
        let mut packet = [0; 8192];
        let deadline = Instant::now() + TIMEOUT;
        let mut descriptions = 0;
        for _ in 0..16 {
            let remaining = deadline.checked_duration_since(Instant::now())?;
            socket
                .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
                .ok()?;
            let (length, sender) = socket.recv_from(&mut packet).ok()?;
            if sender.ip() != router || length == packet.len() {
                continue;
            }
            if let Some(location) = location(&packet[..length], router) {
                if let Some(gateway) = Self::from_location(location, router, nonce) {
                    return Some(gateway);
                }
                descriptions += 1;
                if descriptions == 2 {
                    break;
                }
            }
        }
        None
    }

    fn from_location(location: Url, router: Ipv4Addr, nonce: &[u8; 12]) -> Option<Self> {
        let reply = attohttpc::get(location.as_str())
            .timeout(TIMEOUT)
            .max_headers(32)
            .follow_redirects(false)
            .proxy_settings(attohttpc::ProxySettings::builder().build())
            .send()
            .ok()?;
        if !reply.is_success() {
            return None;
        }
        let data = body(reply)?;
        let mut service_type = None;
        let mut control_url = None;
        for (depth, name, value) in scalar_fields(&data)? {
            if name == "serviceType" {
                service_type = SERVICE_TYPES
                    .into_iter()
                    .find(|&kind| kind == value)
                    .map(|kind| (depth, kind));
            } else if name == "controlURL" {
                control_url = location
                    .join(&value)
                    .ok()
                    .filter(|url| same_router(url, router))
                    .map(|url| (depth, url));
            } else if name == "service" {
                if let (Some((kind_depth, service)), Some((url_depth, endpoint))) =
                    (service_type.take(), control_url.take())
                    && kind_depth == depth + 1
                    && url_depth == depth + 1
                {
                    return Some(Self {
                        endpoint,
                        service,
                        owner: format!("SIWORLD-{}", crate::local::hex(nonce)),
                    });
                }
            }
        }
        None
    }

    fn soap(&self, method: &str, parameters: &str) -> Option<(bool, Vec<Field>)> {
        let message = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{method} xmlns:u=\"{}\">{parameters}</u:{method}></s:Body></s:Envelope>",
            self.service
        );
        let reply = attohttpc::post(self.endpoint.as_str())
            .timeout(TIMEOUT)
            .max_headers(32)
            .follow_redirects(false)
            .proxy_settings(attohttpc::ProxySettings::builder().build())
            .header("content-type", "text/xml; charset=\"utf-8\"")
            .header("soapaction", format!("\"{}#{method}\"", self.service))
            .text(message)
            .send()
            .ok()?;
        let success = reply.is_success();
        let fields = scalar_fields(&body(reply)?)?;
        Some((success, fields))
    }

    fn specific(&self, port: u16) -> Option<Option<Vec<Field>>> {
        let (success, fields) = self.soap("GetSpecificPortMappingEntry", &mapping_key(port))?;
        if success {
            Some(Some(fields))
        } else if field(&fields, "errorCode") == Some("714") {
            Some(None)
        } else {
            None
        }
    }

    fn owns(&self, fields: &[Field], client: Ipv4Addr, port: u16) -> bool {
        field(fields, "NewPortMappingDescription") == Some(self.owner.as_str())
            && field(fields, "NewInternalClient").and_then(|value| value.parse().ok())
                == Some(client)
            && field(fields, "NewInternalPort").and_then(|value| value.parse().ok()) == Some(port)
    }

    pub(super) fn map(
        &self,
        client: Ipv4Addr,
        port: u16,
        lifetime: u32,
    ) -> Option<(Ipv4Addr, u32)> {
        if let Some(fields) = self.specific(port)?
            && !self.owns(&fields, client, port)
        {
            return None;
        }
        let (success, fields) = self.soap("GetExternalIPAddress", "")?;
        let external: Ipv4Addr = field(&fields, "NewExternalIPAddress")?.parse().ok()?;
        if !success || external.is_unspecified() || external.is_multicast() {
            return None;
        }
        let parameters = format!(
            "{}<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{lifetime}</NewLeaseDuration>",
            mapping_key(port),
            self.owner
        );
        let result = (|| {
            if !self.soap("AddPortMapping", &parameters)?.0 {
                return None;
            }
            let fields = self.specific(port)??;
            if !self.owns(&fields, client, port) || field(&fields, "NewEnabled") != Some("1") {
                return None;
            }
            let duration: u32 = field(&fields, "NewLeaseDuration")?.parse().ok()?;
            (duration > 0).then_some((external, duration.min(lifetime)))
        })();
        if result.is_none() {
            self.remove(client, port);
        }
        result
    }

    pub(super) fn remove(&self, client: Ipv4Addr, port: u16) {
        if self
            .specific(port)
            .flatten()
            .is_some_and(|fields| self.owns(&fields, client, port))
        {
            let _ = self.soap("DeletePortMapping", &mapping_key(port));
        }
    }
}

fn mapping_key(port: u16) -> String {
    format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol>"
    )
}

fn same_router(url: &Url, router: Ipv4Addr) -> bool {
    url.scheme() == "http"
        && url.host() == Some(Host::Ipv4(router))
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn location(bytes: &[u8], router: Ipv4Addr) -> Option<Url> {
    let mut lines = std::str::from_utf8(bytes).ok()?.lines();
    if !lines.next()?.starts_with("HTTP/1.1 200 ") {
        return None;
    }
    let mut values = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("location")
                .then_some(value.trim())
        });
    let url = Url::parse(values.next()?).ok()?;
    (values.next().is_none() && same_router(&url, router)).then_some(url)
}

fn body(reply: attohttpc::Response) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    reply
        .split()
        .2
        .take(MAX_XML + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() as u64 > MAX_XML || !body.is_ascii() && std::str::from_utf8(&body).is_err() {
        return None;
    }
    Some(body)
}

type Field = (usize, String, String);

fn scalar_fields(data: &[u8]) -> Option<Vec<Field>> {
    // IGD responses have no need for DTDs. Reject them before parsing.
    if std::str::from_utf8(data).ok()?.contains("<!DOCTYPE") {
        return None;
    }
    let mut fields = Vec::new();
    let mut stack: Vec<(String, Option<String>)> = Vec::new();
    for item in EventReader::new(data) {
        match item.ok()? {
            XmlEvent::StartElement { name, .. } => {
                if stack.len() >= 32 {
                    return None;
                }
                if let Some((_, text)) = stack.last_mut() {
                    *text = None;
                }
                stack.push((name.local_name, Some(String::new())));
            }
            XmlEvent::Characters(text) | XmlEvent::CData(text) => {
                if let Some((_, Some(value))) = stack.last_mut() {
                    value.push_str(&text);
                }
            }
            XmlEvent::EndElement { .. } => {
                let (name, value) = stack.pop()?;
                if let Some(value) = value {
                    fields.push((stack.len(), name, value.trim().to_owned()));
                } else if name == "service" {
                    fields.push((stack.len(), name, String::new()));
                }
            }
            _ => {}
        }
    }
    Some(fields)
}

fn field<'a>(fields: &'a [Field], name: &str) -> Option<&'a str> {
    let mut values = fields.iter().filter(|(_, key, _)| key == name);
    let value = values.next()?.2.as_str();
    values.next().is_none().then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    const OWNER: &str = "SIWORLD-111111111111111111111111";
    const MISSING: &str = "<Fault><errorCode>714</errorCode></Fault>";
    const WAN_IP: &str =
        "<response><NewExternalIPAddress>192.168.9.1</NewExternalIPAddress></response>";
    const OK: &str = "<response/>";

    fn fake_gateway(
        replies: Vec<(&'static str, &'static str, String)>,
    ) -> (Url, thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let location = Url::parse(&format!(
            "http://{}/root.xml",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = thread::spawn(move || {
            for (expected, status, body) in replies {
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err)
                            if err.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => {
                            panic!("UPnP fixture failed to accept a request: {}", err.kind())
                        }
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                stream.set_write_timeout(Some(TIMEOUT)).unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                let mut request = String::new();
                let mut content_length = 0;
                loop {
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = value.trim().parse::<usize>().unwrap();
                    }
                    request.push_str(&line);
                    line.clear();
                }
                let mut payload = vec![0; content_length];
                reader.read_exact(&mut payload).unwrap();
                assert!(request.contains(expected));
                if expected.contains("#AddPortMapping") {
                    let payload = std::str::from_utf8(&payload).unwrap();
                    assert!(payload.contains(
                        "<NewExternalPort>8243</NewExternalPort><NewProtocol>TCP</NewProtocol>"
                    ));
                    assert!(payload.contains("<NewInternalClient>192.168.1.2</NewInternalClient>"));
                    assert!(payload.contains("<NewLeaseDuration>600</NewLeaseDuration>"));
                    assert!(payload.contains(OWNER));
                }
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        (location, server)
    }

    fn description(control: &str) -> String {
        format!(
            "<root><device><serviceList><service><serviceType>{}</serviceType><controlURL>{control}</controlURL></service></serviceList></device></root>",
            SERVICE_TYPES[0]
        )
    }

    fn entry(owner: &str, duration: u32) -> String {
        format!(
            "<response><NewInternalPort>8243</NewInternalPort><NewInternalClient>192.168.1.2</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{owner}</NewPortMappingDescription><NewLeaseDuration>{duration}</NewLeaseDuration></response>"
        )
    }

    #[test]
    fn upnp_verifies_renews_and_deletes_its_own_finite_tcp_lease() {
        let (location, server) = fake_gateway(vec![
            ("GET /root.xml", "200 OK", description("/control")),
            ("#GetSpecificPortMappingEntry", "500 Error", MISSING.into()),
            ("#GetExternalIPAddress", "200 OK", WAN_IP.into()),
            ("#AddPortMapping", "200 OK", OK.into()),
            ("#GetSpecificPortMappingEntry", "200 OK", entry(OWNER, 400)),
            ("#GetSpecificPortMappingEntry", "200 OK", entry(OWNER, 400)),
            ("#GetExternalIPAddress", "200 OK", WAN_IP.into()),
            ("#AddPortMapping", "200 OK", OK.into()),
            ("#GetSpecificPortMappingEntry", "200 OK", entry(OWNER, 500)),
            ("#GetSpecificPortMappingEntry", "200 OK", entry(OWNER, 500)),
            ("#DeletePortMapping", "200 OK", OK.into()),
        ]);
        let gateway = Gateway::from_location(location, Ipv4Addr::LOCALHOST, &[0x11; 12]).unwrap();
        let client = Ipv4Addr::new(192, 168, 1, 2);
        assert_eq!(
            gateway.map(client, 8243, 600),
            Some((Ipv4Addr::new(192, 168, 9, 1), 400))
        );
        assert_eq!(
            gateway.map(client, 8243, 600),
            Some((Ipv4Addr::new(192, 168, 9, 1), 500))
        );
        gateway.remove(client, 8243);
        server.join().unwrap();
    }

    #[test]
    fn upnp_preserves_other_mappings_and_removes_its_own_permanent_reply() {
        let (location, server) = fake_gateway(vec![
            ("GET /root.xml", "200 OK", description("/control")),
            (
                "#GetSpecificPortMappingEntry",
                "200 OK",
                entry("other owner", 400),
            ),
            (
                "#GetSpecificPortMappingEntry",
                "200 OK",
                entry("other owner", 400),
            ),
            ("#GetSpecificPortMappingEntry", "500 Error", MISSING.into()),
            ("#GetExternalIPAddress", "200 OK", WAN_IP.into()),
            ("#AddPortMapping", "200 OK", OK.into()),
            ("#GetSpecificPortMappingEntry", "200 OK", entry(OWNER, 0)),
            ("#GetSpecificPortMappingEntry", "200 OK", entry(OWNER, 0)),
            ("#DeletePortMapping", "200 OK", OK.into()),
        ]);
        let gateway = Gateway::from_location(location, Ipv4Addr::LOCALHOST, &[0x11; 12]).unwrap();
        let client = Ipv4Addr::new(192, 168, 1, 2);
        assert_eq!(gateway.map(client, 8243, 600), None);
        gateway.remove(client, 8243);
        assert_eq!(gateway.map(client, 8243, 600), None);
        server.join().unwrap();
    }

    #[test]
    fn upnp_accepts_only_a_single_local_gateway_location_and_control_url() {
        let (local, server) = fake_gateway(vec![(
            "GET /root.xml",
            "200 OK",
            description("//192.168.1.44/control"),
        )]);
        let router = Ipv4Addr::LOCALHOST;
        let reply = format!("HTTP/1.1 200 OK\r\nLocation: {local}\r\n\r\n");
        assert_eq!(location(reply.as_bytes(), router), Some(local.clone()));
        let duplicate =
            format!("HTTP/1.1 200 OK\r\nLocation: {local}\r\nLocation: {local}\r\n\r\n");
        assert!(location(duplicate.as_bytes(), router).is_none());
        assert!(
            location(
                b"HTTP/1.1 200 OK\r\nLocation: http://gateway.local/root.xml\r\n\r\n",
                router
            )
            .is_none()
        );
        assert!(Gateway::from_location(local, router, &[0x11; 12]).is_none());
        server.join().unwrap();
    }
}
