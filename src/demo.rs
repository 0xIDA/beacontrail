//! A deterministic capture written only to memory. All addresses are documentation ranges.
use etherparse::PacketBuilder;

pub fn capture() -> Vec<u8> {
    let client = [192, 0, 2, 10];
    let server = [198, 51, 100, 7];
    let mut frames = Vec::new();
    for (i, t) in [0, 59, 120, 179, 240, 299, 360, 420]
        .into_iter()
        .enumerate()
    {
        let port = 49152 + i as u16;
        let seq = 1000 + i as u32;
        let mut syn = Vec::new();
        let mut reply = Vec::new();
        let mut ack = Vec::new();
        let ethernet = || PacketBuilder::ethernet2([2; 6], [4; 6]);
        ethernet()
            .ipv4(client, server, 64)
            .tcp(port, 443, seq, 8192)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        PacketBuilder::ethernet2([4; 6], [2; 6])
            .ipv4(server, client, 64)
            .tcp(443, port, 5000, 8192)
            .syn()
            .ack(seq + 1)
            .write(&mut reply, &[])
            .unwrap();
        ethernet()
            .ipv4(client, server, 64)
            .tcp(port, 443, seq + 1, 8192)
            .ack(5001)
            .write(&mut ack, &[])
            .unwrap();
        frames.extend([
            (t * 1000, syn),
            (t * 1000 + 10, reply),
            (t * 1000 + 20, ack),
        ]);
    }
    for i in 0..20u16 {
        let mut bytes = Vec::new();
        PacketBuilder::ethernet2([6; 6], [8; 6])
            .ipv4([192, 0, 2, 42], [192, 0, 2, 80], 64)
            .tcp(51000 + i, 8000 + i, u32::from(i), 8192)
            .syn()
            .write(&mut bytes, &[])
            .unwrap();
        frames.push((125_000 + u32::from(i) * 400, bytes));
    }
    for i in 0..18u16 {
        let mut bytes = Vec::new();
        let (port, payload): (u16, &[u8]) = if i == 0 {
            (
                53,
                b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x06status\x04test\0\0\x01\0\x01",
            )
        } else {
            (123, &[0; 48])
        };
        PacketBuilder::ethernet2([10; 6], [12; 6])
            .ipv4([192, 0, 2, 35], [203, 0, 113, 9], 64)
            .udp(52000 + i, port)
            .write(&mut bytes, payload)
            .unwrap();
        frames.push((2300 + u32::from(i) * 24123, bytes));
    }
    frames.sort_by_key(|(time, _)| *time);
    let mut file = Vec::new();
    for word in [0xa1b2c3d4u32, 0x00040002, 0, 0, 65535, 1] {
        file.extend(word.to_le_bytes());
    }
    for (ms, bytes) in frames {
        let len = bytes.len() as u32;
        for word in [1_700_000_000 + ms / 1000, ms % 1000 * 1000, len, len] {
            file.extend(word.to_le_bytes());
        }
        file.extend(bytes);
    }
    file
}
