// Minimal static aarch64 ELF writer (one R+X text segment, one R+W data segment, no sections), and a reader for the
// .text section of a relocatable object (the assembler cross-check in `tiru-fuzz selfcheck`).

pub const TEXT_VA: u64 = 0x40_1000;
pub const DATA_VA: u64 = 0x100_0000;

/// file layout: header page, text at file offset 0x1000 (= TEXT_VA - 0x40_0000), data at the next page boundary
pub fn write_exec(text: &[u32], data: &[u8], bss: u64, entry: u64) -> Vec<u8> {
    let text_off = 0x1000u64;
    let text_len = text.len() as u64 * 4;
    let data_off = (text_off + text_len + 0xFFF) & !0xFFF;
    let mut f = vec![0u8; data_off as usize];
    let w16 = |f: &mut Vec<u8>, o: usize, v: u16| f[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |f: &mut Vec<u8>, o: usize, v: u32| f[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let w64 = |f: &mut Vec<u8>, o: usize, v: u64| f[o..o + 8].copy_from_slice(&v.to_le_bytes());
    f[0..4].copy_from_slice(b"\x7fELF");
    f[4] = 2;
    f[5] = 1;
    f[6] = 1; // 64-bit, little endian, version
    w16(&mut f, 16, 2);
    w16(&mut f, 18, 183);
    w32(&mut f, 20, 1);
    w64(&mut f, 24, entry);
    w64(&mut f, 32, 64);
    w64(&mut f, 40, 0);
    w16(&mut f, 52, 64);
    w16(&mut f, 54, 56);
    w16(&mut f, 56, 2);
    w16(&mut f, 58, 64);
    w16(&mut f, 60, 0);
    w16(&mut f, 62, 0);
    let ph = |f: &mut Vec<u8>, k: usize, flags: u32, off: u64, va: u64, fsz: u64, msz: u64| {
        let o = 64 + 56 * k;
        w32(f, o, 1);
        w32(f, o + 4, flags);
        w64(f, o + 8, off);
        w64(f, o + 16, va);
        w64(f, o + 24, va);
        w64(f, o + 32, fsz);
        w64(f, o + 40, msz);
        w64(f, o + 48, 0x1000);
    };
    ph(&mut f, 0, 5, text_off, TEXT_VA, text_len, text_len);
    ph(
        &mut f,
        1,
        6,
        data_off,
        DATA_VA,
        data.len() as u64,
        data.len() as u64 + bss,
    );
    for (k, w) in text.iter().enumerate() {
        let o = text_off as usize + 4 * k;
        f[o..o + 4].copy_from_slice(&w.to_le_bytes())
    }
    f.truncate(data_off as usize);
    f.resize(data_off as usize, 0);
    f.extend_from_slice(data);
    f
}

/// the words of the first .text section of an ELF64 relocatable object
pub fn object_text(d: &[u8]) -> Option<Vec<u32>> {
    let r16 = |o: usize| u16::from_le_bytes(d[o..o + 2].try_into().unwrap()) as usize;
    let r32 = |o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) as usize;
    let r64 = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) as usize;
    if d.len() < 64 || &d[0..4] != b"\x7fELF" {
        return None;
    }
    let shoff = r64(40);
    let shent = r16(58);
    let shnum = r16(60);
    let shstr = r16(62);
    let stro = r64(shoff + shstr * shent + 24);
    for k in 0..shnum {
        let o = shoff + k * shent;
        let mut q = stro + r32(o);
        let mut nm = String::new();
        while d[q] != 0 {
            nm.push(d[q] as char);
            q += 1
        }
        if nm == ".text" {
            let off = r64(o + 24);
            let size = r64(o + 32);
            return Some(
                d[off..off + size]
                    .chunks(4)
                    .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                    .collect(),
            );
        }
    }
    None
}
