//! Sumber data pemutaran ulang rekaman `.ntfrec`.
//!
//! Paket dikirim mengikuti waktu relatif di file, dibagi `speed`. Saat selesai
//! dikirim satu `SourceEvent::Status` berisi ringkasan; aplikasi tidak keluar
//! otomatis supaya hasilnya masih bisa dilihat.

use std::time::Duration;

use tokio::sync::mpsc;

use crate::model::PacketEvent;

use super::SourceEvent;

pub async fn run(tx: mpsc::Sender<SourceEvent>, packets: Vec<(f64, PacketEvent)>, speed: f64) {
    let speed = if speed.is_finite() && speed > 0.0 {
        speed
    } else {
        1.0
    };
    let total = packets.len();
    let mut previous = 0.0_f64;
    let mut sent = 0usize;

    for (stamp, packet) in packets {
        // File yang timestamp-nya tidak urut tetap aman: jangan tidur negatif.
        let gap = (stamp - previous).max(0.0) / speed;
        previous = previous.max(stamp);
        if gap > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(gap)).await;
        }
        if tx.send(SourceEvent::Packet(packet)).await.is_err() {
            return;
        }
        sent += 1;
    }

    let _ = tx
        .send(SourceEvent::status(
            format!("Pemutaran selesai: {sent}/{total} paket"),
            false,
        ))
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Dir;

    fn packet(port: u16) -> PacketEvent {
        PacketEvent {
            port,
            dir: Dir::In,
            bytes: 10,
            src: None,
            dst: None,
        }
    }

    #[tokio::test]
    async fn replays_packets_then_sends_summary() {
        let (tx, mut rx) = mpsc::channel(8);
        let packets = vec![(0.0, packet(443)), (0.01, packet(53))];
        tokio::spawn(run(tx, packets, 1.0));

        match rx.recv().await.unwrap() {
            SourceEvent::Packet(packet) => assert_eq!(packet.port, 443),
            other => panic!("bukan paket: {other:?}"),
        }
        match rx.recv().await.unwrap() {
            SourceEvent::Packet(packet) => assert_eq!(packet.port, 53),
            other => panic!("bukan paket: {other:?}"),
        }
        match rx.recv().await.unwrap() {
            SourceEvent::Status { text, warn } => {
                assert!(!warn);
                assert!(text.contains("2/2"));
            }
            other => panic!("bukan status: {other:?}"),
        }
    }
}
