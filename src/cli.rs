//! Argumen baris perintah `ntf`.

#[derive(Debug, PartialEq)]
pub struct Args {
    pub iface: Option<String>,
    pub filter: Option<String>,
    pub record: Option<String>,
    pub replay: Option<String>,
    /// Pengali kecepatan putar ulang. Default 1.0.
    pub speed: f64,
    pub belajar: bool,
    pub list: bool,
    pub sim: bool,
    pub help: bool,
    pub version: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            iface: None,
            filter: None,
            record: None,
            replay: None,
            speed: 1.0,
            belajar: false,
            list: false,
            sim: false,
            help: false,
            version: false,
        }
    }
}

pub const USAGE: &str = "\
Pemakaian:
  ntf                          simulasi (tanpa root)
  ntf <interface>              tangkap paket sungguhan
  ntf <interface> --filter \"tcp port 22\"
  ntf --record sesi.ntfrec     rekam sesi ke file
  ntf --replay sesi.ntfrec     putar ulang rekaman
  ntf --list                   daftar interface dan alamat IP
  ntf --belajar                mode belajar untuk kelas TKJ

Opsi:
  --filter <bpf>   filter BPF saat menangkap paket
  --record <path>  rekam paket ke file .ntfrec
  --replay <path>  putar ulang file rekaman
  --speed <x>      kecepatan putar ulang, default 1.0
  --sim            paksa mode simulasi
  -h, --help       tampilkan bantuan
  -V, --version    tampilkan versi";

pub const HELP: &str = "\
NetFlow v0.3 — analisis jalur data di port, tampil sebagai selang dan bola.
Oleh Panz-08.

Pemakaian:
  ntf                          simulasi (tanpa root)
  ntf <interface>              tangkap paket sungguhan (butuh izin capture)
  ntf <interface> --filter \"tcp port 22\"
  ntf --record sesi.ntfrec     rekam sesi ke file
  ntf --replay sesi.ntfrec     putar ulang rekaman
  ntf --list                   daftar interface dan alamat IP
  ntf --belajar                tampilkan penjelasan singkat tiap jalur
  ntf --sim                    paksa mode simulasi

Opsi:
  --filter <bpf>   filter BPF, contoh: \"tcp port 22\" atau \"udp port 53\"
  --record <path>  rekam semua paket ke file .ntfrec sambil jalan
  --replay <path>  putar ulang rekaman tanpa menangkap paket
  --speed <x>      pengali kecepatan putar ulang, default 1.0
  --sim            paksa mode simulasi walau interface diberikan
  -h, --help       tampilkan bantuan ini
  -V, --version    tampilkan versi

Contoh:
  ntf eth0
  sudo setcap cap_net_raw,cap_net_admin=eip \"$(command -v ntf)\"
  ntf wlan0 --filter \"tcp or udp\"
  ntf --record latihan.ntfrec
  ntf --replay latihan.ntfrec --speed 2

Tombol di dalam aplikasi:
  ↑/↓ pilih jalur · Spasi jeda · Enter detail · c kontras · s simpan CSV
  ? bantuan · q keluar";

pub fn parse<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut out = Args::default();
    let mut iter = args.into_iter();
    let mut speed_set = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => out.help = true,
            "-V" | "--version" => out.version = true,
            "--list" => out.list = true,
            "--belajar" | "--learn" => out.belajar = true,
            "--sim" | "--simulasi" => out.sim = true,
            "--filter" => {
                out.filter = Some(iter.next().ok_or("--filter butuh argumen BPF")?);
            }
            other if other.starts_with("--filter=") => {
                out.filter = Some(other["--filter=".len()..].to_string());
            }
            "--record" => {
                out.record = Some(path_arg(
                    iter.next().ok_or("--record butuh path")?,
                    "--record",
                )?);
            }
            other if other.starts_with("--record=") => {
                out.record = Some(path_arg(
                    other["--record=".len()..].to_string(),
                    "--record",
                )?);
            }
            "--replay" => {
                out.replay = Some(path_arg(
                    iter.next().ok_or("--replay butuh path")?,
                    "--replay",
                )?);
            }
            other if other.starts_with("--replay=") => {
                out.replay = Some(path_arg(
                    other["--replay=".len()..].to_string(),
                    "--replay",
                )?);
            }
            "--speed" => {
                let raw = iter.next().ok_or("--speed butuh angka")?;
                out.speed = raw
                    .parse()
                    .map_err(|_| format!("--speed bukan angka: {raw}"))?;
                speed_set = true;
            }
            other if other.starts_with("--speed=") => {
                let raw = &other["--speed=".len()..];
                out.speed = raw
                    .parse()
                    .map_err(|_| format!("--speed bukan angka: {raw}"))?;
                speed_set = true;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("opsi tidak dikenal: {other}"));
            }
            other => {
                if out.iface.is_some() {
                    return Err(format!("interface ganda: {other}"));
                }
                out.iface = Some(other.to_string());
            }
        }
    }

    if out.record.is_some() && out.replay.is_some() {
        return Err("--record dan --replay tidak boleh bersamaan".into());
    }
    if speed_set && out.replay.is_none() {
        return Err("--speed hanya valid bersama --replay".into());
    }
    if out.replay.is_some() && out.iface.is_some() {
        return Err("--replay tidak boleh bersama nama interface".into());
    }
    if out.replay.is_some() && out.filter.is_some() {
        return Err("--filter tidak dipakai saat --replay".into());
    }
    if !out.speed.is_finite() || out.speed <= 0.0 {
        return Err(format!(
            "--speed harus angka > 0 dan terhingga, bukan {}",
            out.speed
        ));
    }
    if out.filter.is_some() && out.iface.is_none() && !out.sim && out.replay.is_none() {
        return Err("--filter butuh nama interface".into());
    }
    Ok(out)
}

fn path_arg(raw: String, flag: &str) -> Result<String, String> {
    if raw.is_empty() {
        Err(format!("{flag} butuh path"))
    } else {
        Ok(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Result<Args, String> {
        parse(items.iter().map(|s| s.to_string()))
    }

    #[test]
    fn empty_means_simulation() {
        assert_eq!(args(&[]).unwrap(), Args::default());
    }

    #[test]
    fn parses_interface_and_filter() {
        let parsed = args(&["eth0", "--filter", "tcp port 22"]).unwrap();
        assert_eq!(parsed.iface.as_deref(), Some("eth0"));
        assert_eq!(parsed.filter.as_deref(), Some("tcp port 22"));
    }

    #[test]
    fn parses_equals_filter_and_flags() {
        let parsed = args(&["--belajar", "wlan0", "--filter=udp port 53"]).unwrap();
        assert!(parsed.belajar);
        assert_eq!(parsed.iface.as_deref(), Some("wlan0"));
        assert_eq!(parsed.filter.as_deref(), Some("udp port 53"));
    }

    #[test]
    fn rejects_filter_without_interface() {
        assert!(args(&["--filter", "tcp"]).is_err());
    }

    #[test]
    fn rejects_unknown_option_and_double_interface() {
        assert!(args(&["--nope"]).is_err());
        assert!(args(&["eth0", "wlan0"]).is_err());
    }

    #[test]
    fn parses_record_and_replay_with_speed() {
        let record = args(&["--sim", "--record", "sesi.ntfrec"]).unwrap();
        assert!(record.sim);
        assert_eq!(record.record.as_deref(), Some("sesi.ntfrec"));
        assert_eq!(record.replay, None);
        assert_eq!(record.speed, 1.0);

        let replay = args(&["--replay=sesi.ntfrec", "--speed", "2.5"]).unwrap();
        assert_eq!(replay.replay.as_deref(), Some("sesi.ntfrec"));
        assert_eq!(replay.speed, 2.5);
        assert_eq!(replay.iface, None);
    }

    #[test]
    fn default_speed_is_one() {
        assert_eq!(Args::default().speed, 1.0);
        assert_eq!(args(&["--replay", "x.ntfrec"]).unwrap().speed, 1.0);
    }

    #[test]
    fn rejects_record_with_replay() {
        assert!(args(&["--record", "a.ntfrec", "--replay", "b.ntfrec"]).is_err());
        assert!(args(&["--replay", "b.ntfrec", "--record", "a.ntfrec"]).is_err());
    }

    #[test]
    fn rejects_speed_without_replay() {
        assert!(args(&["--speed", "2"]).is_err());
        assert!(args(&["--record", "a.ntfrec", "--speed=2"]).is_err());
    }

    #[test]
    fn rejects_replay_with_interface() {
        assert!(args(&["eth0", "--replay", "a.ntfrec"]).is_err());
        assert!(args(&["--replay", "a.ntfrec", "eth0"]).is_err());
        assert!(args(&["--replay", "a.ntfrec", "--filter", "tcp"]).is_err());
    }

    #[test]
    fn rejects_invalid_speed() {
        for speed in ["0", "-1", "NaN", "inf", "cepat"] {
            assert!(
                args(&["--replay", "a.ntfrec", "--speed", speed]).is_err(),
                "speed {speed} seharusnya ditolak"
            );
        }
    }

    #[test]
    fn rejects_empty_paths() {
        assert!(args(&["--record="]).is_err());
        assert!(args(&["--replay="]).is_err());
        assert!(args(&["--record"]).is_err());
        assert!(args(&["--replay"]).is_err());
    }
}
