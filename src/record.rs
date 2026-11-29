//! Rekaman sesi paket ke file teks `.ntfrec` dan pembacanya.
//!
//! Formatnya sengaja sederhana supaya bisa dibaca manusia:
//!
//! ```text
//! # netflow-record 1
//! # iface eth0
//! # filter tcp port 22
//! 0.412\t443\tin\t1200\t93.184.216.34:40000\t192.168.1.10:443
//! ```
//!
//! Baris paket memakai TAB: waktu relatif detik, port, arah, byte, sumber, tujuan.
//! Endpoint ditulis `ip:port`, IPv6 memakai `[ip]:port`, dan `-` untuk `None`.

use std::{
    fmt,
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Write},
    net::SocketAddr,
    path::Path,
    time::Instant,
};

use crate::model::{Dir, Endpoint, PacketEvent};

/// Penanda versi format rekaman di baris pertama.
pub const MAGIC: &str = "# netflow-record";
/// Versi format yang ditulis dan didukung.
pub const VERSION: u32 = 1;

/// Header rekaman: versi, interface, dan filter yang dipakai saat merekam.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    pub version: u32,
    pub iface: String,
    pub filter: Option<String>,
}

/// Hasil membaca satu file rekaman.
#[derive(Clone, Debug)]
pub struct Recording {
    /// Header asli file. Pemutaran ulang hanya butuh daftar paket, tapi header
    /// tetap disimpan supaya pemanggil dan test bisa memeriksa iface/filter.
    #[allow(dead_code)]
    pub header: RecordHeader,
    pub packets: Vec<(f64, PacketEvent)>,
}

/// Error membaca rekaman. Kalau menyangkut satu baris, nomornya ikut disimpan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordError {
    line: Option<usize>,
    message: String,
}

impl RecordError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            line: None,
            message: message.into(),
        }
    }

    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            message: message.into(),
        }
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "baris {line}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for RecordError {}

/// Penulis rekaman. Waktu dihitung relatif dari saat `Recorder` dibuat.
pub struct Recorder {
    out: BufWriter<File>,
    start: Instant,
}

impl Recorder {
    /// Buat file baru dan tulis header `# netflow-record`, iface, serta filter.
    pub fn create(path: impl AsRef<Path>, iface: &str, filter: Option<&str>) -> io::Result<Self> {
        let file = File::create(path)?;
        let mut out = BufWriter::new(file);
        writeln!(out, "{MAGIC} {VERSION}")?;
        writeln!(out, "# iface {}", one_line(iface))?;
        match filter.map(str::trim).filter(|text| !text.is_empty()) {
            Some(filter) => writeln!(out, "# filter {}", one_line(filter))?,
            None => writeln!(out, "# filter -")?,
        }
        out.flush()?;
        Ok(Self {
            out,
            start: Instant::now(),
        })
    }

    /// Tulis satu paket dengan waktu relatif terhadap awal rekaman.
    pub fn record(&mut self, event: &PacketEvent) -> io::Result<()> {
        let stamp = self.start.elapsed().as_secs_f64();
        self.record_at(stamp, event)
    }

    /// Tulis satu paket dengan waktu relatif yang sudah ditentukan (untuk test).
    pub fn record_at(&mut self, stamp: f64, event: &PacketEvent) -> io::Result<()> {
        writeln!(
            self.out,
            "{stamp:.3}\t{}\t{}\t{}\t{}\t{}",
            event.port,
            dir_label(event.dir),
            event.bytes,
            format_endpoint(event.src),
            format_endpoint(event.dst),
        )
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Baca file rekaman beserta header dan semua paketnya.
pub fn read(path: impl AsRef<Path>) -> Result<Recording, RecordError> {
    let path = path.as_ref();
    let file = File::open(path)
        .map_err(|err| RecordError::new(format!("gagal membuka {}: {err}", path.display())))?;
    read_from(BufReader::new(file))
}

/// Baca rekaman dari reader apa pun. Dipisah supaya mudah diuji.
pub fn read_from<R: BufRead>(reader: R) -> Result<Recording, RecordError> {
    let mut header: Option<RecordHeader> = None;
    let mut packets = Vec::new();

    for (index, line) in reader.lines().enumerate() {
        let number = index + 1;
        let line = line.map_err(|err| RecordError::at(number, format!("gagal membaca: {err}")))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            parse_header_comment(comment.trim(), number, &mut header)?;
            continue;
        }
        if header.is_none() {
            return Err(RecordError::at(
                number,
                format!("baris paket muncul sebelum header '{MAGIC}'"),
            ));
        }
        packets.push(parse_packet(trimmed, number)?);
    }

    let header =
        header.ok_or_else(|| RecordError::new(format!("header '{MAGIC}' tidak ditemukan")))?;
    Ok(Recording { header, packets })
}

/// Parse komentar header. Komentar lain diabaikan supaya file tetap toleran.
fn parse_header_comment(
    comment: &str,
    line: usize,
    header: &mut Option<RecordHeader>,
) -> Result<(), RecordError> {
    if let Some(version) = comment.strip_prefix("netflow-record") {
        let version = version.trim();
        let version: u32 = version.parse().map_err(|_| {
            RecordError::at(line, format!("versi rekaman tidak valid: '{version}'"))
        })?;
        if version != VERSION {
            return Err(RecordError::at(
                line,
                format!("versi rekaman {version} tidak didukung (hanya {VERSION})"),
            ));
        }
        *header = Some(RecordHeader {
            version,
            iface: "-".to_string(),
            filter: None,
        });
        return Ok(());
    }

    let Some((key, value)) = comment.split_once(char::is_whitespace) else {
        return Ok(());
    };
    let Some(header) = header.as_mut() else {
        return Ok(());
    };
    match key {
        "iface" => header.iface = value.trim().to_string(),
        "filter" => {
            let value = value.trim();
            header.filter = if value == "-" {
                None
            } else {
                Some(value.to_string())
            };
        }
        _ => {}
    }
    Ok(())
}

fn parse_packet(line: &str, number: usize) -> Result<(f64, PacketEvent), RecordError> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 6 {
        return Err(RecordError::at(
            number,
            format!("butuh 6 kolom dipisah TAB, dapat {} kolom", fields.len()),
        ));
    }

    let stamp: f64 = fields[0]
        .trim()
        .parse()
        .map_err(|_| RecordError::at(number, format!("waktu tidak valid: '{}'", fields[0])))?;
    if !stamp.is_finite() || stamp < 0.0 {
        return Err(RecordError::at(
            number,
            format!("waktu harus angka >= 0: '{}'", fields[0]),
        ));
    }

    let port: u16 = fields[1]
        .trim()
        .parse()
        .map_err(|_| RecordError::at(number, format!("port tidak valid: '{}'", fields[1])))?;

    let dir = match fields[2].trim() {
        "in" => Dir::In,
        "out" => Dir::Out,
        other => {
            return Err(RecordError::at(
                number,
                format!("arah harus 'in' atau 'out', bukan '{other}'"),
            ))
        }
    };

    let bytes: u32 = fields[3]
        .trim()
        .parse()
        .map_err(|_| RecordError::at(number, format!("byte tidak valid: '{}'", fields[3])))?;

    let src = parse_endpoint(fields[4])
        .map_err(|err| RecordError::at(number, format!("sumber {err}")))?;
    let dst = parse_endpoint(fields[5])
        .map_err(|err| RecordError::at(number, format!("tujuan {err}")))?;

    Ok((
        stamp,
        PacketEvent {
            port,
            dir,
            bytes,
            src,
            dst,
        },
    ))
}

/// Parse endpoint `ip:port`, `[ipv6]:port`, atau `-` untuk `None`.
pub fn parse_endpoint(text: &str) -> Result<Option<Endpoint>, String> {
    let text = text.trim();
    if text == "-" {
        return Ok(None);
    }
    if text.is_empty() {
        return Err("endpoint kosong (pakai ip:port, [ipv6]:port, atau -)".into());
    }
    let addr: SocketAddr = text
        .parse()
        .map_err(|_| format!("endpoint tidak valid: '{text}' (pakai ip:port atau [ipv6]:port)"))?;
    Ok(Some(Endpoint::new(addr.ip(), addr.port())))
}

/// Serialisasi endpoint, kebalikan dari [`parse_endpoint`].
pub fn format_endpoint(endpoint: Option<Endpoint>) -> String {
    match endpoint {
        Some(endpoint) => endpoint.label(),
        None => "-".to_string(),
    }
}

fn dir_label(dir: Dir) -> &'static str {
    match dir {
        Dir::In => "in",
        Dir::Out => "out",
    }
}

/// Jaga header tetap satu baris walau ada karakter aneh dari argumen.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        net::IpAddr,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temp_path(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "netflow-{tag}-{}-{nanos}-{seq}.ntfrec",
            std::process::id()
        ))
    }

    fn packet(
        port: u16,
        dir: Dir,
        bytes: u32,
        src: Option<Endpoint>,
        dst: Option<Endpoint>,
    ) -> PacketEvent {
        PacketEvent {
            port,
            dir,
            bytes,
            src,
            dst,
        }
    }

    fn v4(text: &str, port: u16) -> Endpoint {
        Endpoint::new(text.parse::<IpAddr>().unwrap(), port)
    }

    fn v6(text: &str, port: u16) -> Endpoint {
        Endpoint::new(text.parse::<IpAddr>().unwrap(), port)
    }

    #[test]
    fn roundtrip_writes_and_reads_ipv4_ipv6_and_none() {
        let path = temp_path("roundtrip");
        let ipv4 = packet(
            443,
            Dir::In,
            1200,
            Some(v4("93.184.216.34", 40000)),
            Some(v4("192.168.1.10", 443)),
        );
        let ipv6 = packet(
            53,
            Dir::Out,
            96,
            Some(v6("2001:db8::1", 5353)),
            Some(v6("2001:db8::53", 53)),
        );
        let none = packet(8080, Dir::In, 64, None, None);

        {
            let mut recorder = Recorder::create(&path, "eth0", Some("tcp port 22")).unwrap();
            recorder.record_at(0.412, &ipv4).unwrap();
            recorder.record_at(1.500, &ipv6).unwrap();
            recorder.record_at(2.250, &none).unwrap();
            recorder.flush().unwrap();
        }

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# netflow-record 1\n# iface eth0\n# filter tcp port 22\n"));
        assert!(text.contains("0.412\t443\tin\t1200\t93.184.216.34:40000\t192.168.1.10:443\n"));
        assert!(text.contains("1.500\t53\tout\t96\t[2001:db8::1]:5353\t[2001:db8::53]:53\n"));
        assert!(text.contains("2.250\t8080\tin\t64\t-\t-\n"));

        let recording = read(&path).unwrap();
        assert_eq!(
            recording.header,
            RecordHeader {
                version: VERSION,
                iface: "eth0".into(),
                filter: Some("tcp port 22".into()),
            }
        );
        assert_eq!(recording.packets.len(), 3);

        assert_eq!(recording.packets[0].0, 0.412);
        assert_eq!(recording.packets[0].1.port, 443);
        assert_eq!(recording.packets[0].1.dir, Dir::In);
        assert_eq!(recording.packets[0].1.bytes, 1200);
        assert_eq!(recording.packets[0].1.src, Some(v4("93.184.216.34", 40000)));
        assert_eq!(recording.packets[0].1.dst, Some(v4("192.168.1.10", 443)));

        assert_eq!(recording.packets[1].0, 1.5);
        assert_eq!(recording.packets[1].1.dir, Dir::Out);
        assert_eq!(recording.packets[1].1.src, Some(v6("2001:db8::1", 5353)));
        assert_eq!(recording.packets[1].1.dst, Some(v6("2001:db8::53", 53)));

        assert_eq!(recording.packets[2].0, 2.25);
        assert_eq!(recording.packets[2].1.src, None);
        assert_eq!(recording.packets[2].1.dst, None);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn header_without_filter_reads_as_none() {
        let path = temp_path("header");
        fs::write(
            &path,
            "# netflow-record 1\n# iface wlan0\n# filter -\n\n0.100\t443\tin\t100\t-\t-\n",
        )
        .unwrap();

        let recording = read(&path).unwrap();
        assert_eq!(recording.header.version, VERSION);
        assert_eq!(recording.header.iface, "wlan0");
        assert_eq!(recording.header.filter, None);
        assert_eq!(recording.packets.len(), 1);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn broken_packet_line_reports_line_number() {
        let path = temp_path("broken");
        fs::write(
            &path,
            "# netflow-record 1\n# iface eth0\n# filter -\n0.100\t443\tin\t1200\t93.184.216.34:40000\t192.168.1.10:443\n0.200\tbukan-port\tin\t10\t-\t-\n",
        )
        .unwrap();

        let error = read(&path).unwrap_err();
        assert_eq!(error.line, Some(5));
        assert!(error.to_string().contains("baris 5"));
        assert!(error.to_string().contains("port"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn missing_header_is_an_error() {
        let path = temp_path("no-header");
        fs::write(&path, "0.100\t443\tin\t100\t-\t-\n").unwrap();

        let error = read(&path).unwrap_err();
        assert_eq!(error.line, Some(1));
        assert!(error.to_string().contains("header"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn endpoint_roundtrip_handles_v4_v6_and_none() {
        let ipv4 = v4("1.2.3.4", 80);
        assert_eq!(format_endpoint(Some(ipv4)), "1.2.3.4:80");
        assert_eq!(parse_endpoint("1.2.3.4:80").unwrap(), Some(ipv4));

        let ipv6 = v6("2001:db8::1", 443);
        assert_eq!(format_endpoint(Some(ipv6)), "[2001:db8::1]:443");
        assert_eq!(parse_endpoint("[2001:db8::1]:443").unwrap(), Some(ipv6));

        assert_eq!(format_endpoint(None), "-");
        assert_eq!(parse_endpoint("-").unwrap(), None);
        assert!(parse_endpoint("2001:db8::1:443").is_err());
        assert!(parse_endpoint("").is_err());
    }

    #[test]
    fn recorder_uses_time_relative_to_creation() {
        let path = temp_path("relative");
        let event = packet(22, Dir::In, 64, None, None);

        {
            let mut recorder = Recorder::create(&path, "-", None).unwrap();
            recorder.record(&event).unwrap();
            recorder.flush().unwrap();
        }

        let recording = read(&path).unwrap();
        assert_eq!(recording.header.iface, "-");
        assert_eq!(recording.header.filter, None);
        assert_eq!(recording.packets.len(), 1);
        assert!(recording.packets[0].0 >= 0.0);
        assert!(recording.packets[0].0 < 5.0);

        let _ = fs::remove_file(path);
    }
}
