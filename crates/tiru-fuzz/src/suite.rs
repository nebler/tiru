// The assembler cross-check of the instruction generator, and the fixed-seed programs the differential suite runs.
use crate::gen::{Fix, GenOpts};
use crate::harness::{build, Case};
use crate::rng::Rng;
use std::path::Path;
use std::process::Command;

pub fn zig() -> Option<String> {
    if let Ok(z) = std::env::var("ZIG") {
        return Some(z);
    }
    if Command::new("zig")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return Some("zig".into());
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let p = format!("{home}/.local/share/zig-0.16.0/zig");
    if Path::new(&p).exists() {
        Some(p)
    } else {
        None
    }
}

/// assemble the text of n generated instructions with LLVM (zig cc) and compare with the generator's encodings
pub fn selfcheck(n: usize, seed: u64) -> i32 {
    let Some(z) = zig() else {
        eprintln!("selfcheck needs zig (set ZIG=...)");
        return 1;
    };
    let mut r = Rng::new(seed);
    let mut items: Vec<(u32, String)> = Vec::new();
    while items.len() < n {
        let c = Case::gen(r.fork(), 32, &[]);
        for ins in &c.seq {
            let off = match ins.fix {
                Fix::None => 0,
                Fix::Br { .. } => 4 * (1 + r.below(8) as i64),
                Fix::Lit { .. } => -4 * (1 + r.below(100) as i64),
            };
            items.push(ins.render(off));
        }
    }
    let dir =
        std::env::temp_dir().join(format!("tiru-fuzz-selfcheck-{}-{seed}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = String::from(".arch armv8.2-a+lse\n.text\n");
    for (_, t) in &items {
        s.push_str(t);
        s.push('\n')
    }
    std::fs::write(dir.join("x.s"), &s).unwrap();
    let o = Command::new(&z)
        .args(["cc", "-target", "aarch64-linux-musl", "-c"])
        .arg(dir.join("x.s"))
        .arg("-o")
        .arg(dir.join("x.o"))
        .output()
        .expect("zig");
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        let mut bad = 0;
        for l in err.lines() {
            if l.contains("error:") {
                bad += 1;
                if bad <= 60 {
                    println!("{l}")
                }
            }
        }
        println!("{bad} lines rejected by the assembler");
        let _ = std::fs::remove_dir_all(&dir);
        return 1;
    }
    let words = crate::elf::object_text(&std::fs::read(dir.join("x.o")).unwrap()).expect(".text");
    let _ = std::fs::remove_dir_all(&dir);
    let mut bad = 0;
    for (k, (w, t)) in items.iter().enumerate() {
        if words.get(k) != Some(w) {
            bad += 1;
            if bad <= 60 {
                println!(
                    "{:08x} generated, {:08x} assembled: {}",
                    w,
                    words.get(k).copied().unwrap_or(0),
                    t
                )
            }
        }
    }
    println!(
        "{} instructions, {} encodings differ from the assembler",
        items.len(),
        bad
    );
    i32::from(bad > 0)
}

/// fixed-seed instruction cases for the suite: 4 ELFs x 64 cases
pub const SUITE_SEED: u64 = 1;
pub fn gen(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let mut r = Rng::new(SUITE_SEED);
    let mut list = Vec::new();
    for b in 0..4 {
        // Keep extended_simd=false for the 4 fixed-seed suite ELFs so their hashes match the
        // committed tests/fuzz/expected.json; flip to true only when re-recording with
        // `node tests/record-native.ts fuzz`.
        let legacy = GenOpts {
            extended_simd: false,
        };
        let cases: Vec<Case> = (0..64)
            .map(|_| {
                let len = 1 + r.below(32) as usize;
                Case::gen_with(r.fork(), len, &[], legacy)
            })
            .collect();
        let p = dir.join(format!("insn{b}.elf"));
        std::fs::write(&p, build(&cases)).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        list.push(format!(
            "{{\"elf\":\"{}\",\"cases\":64,\"seeds\":[{}]}}",
            p.file_name().unwrap().to_string_lossy(),
            cases
                .iter()
                .map(|c| format!("\"{:#x}\"", c.seed))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    // regression sequences (regress.rs)
    let cases: Vec<Case> = crate::regress::INSN
        .iter()
        .map(|(_, seed, ws)| {
            Case::gen(*seed, 0, &[]).with_seq(ws.iter().map(|&w| raw(w)).collect())
        })
        .collect();
    let p = dir.join("regress.elf");
    std::fs::write(&p, build(&cases)).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    list.push(format!(
        "{{\"elf\":\"regress.elf\",\"cases\":{},\"seeds\":[{}],\"names\":[{}]}}",
        cases.len(),
        cases
            .iter()
            .map(|c| format!("\"{:#x}\"", c.seed))
            .collect::<Vec<_>>()
            .join(","),
        crate::regress::INSN
            .iter()
            .map(|r| format!("{:?}", r.0))
            .collect::<Vec<_>>()
            .join(",")
    ));
    // full-size generated programs that found translator bugs without a reduced regression yet, at -O1 only
    for &s in crate::regress::CFG_SEEDS {
        let p = dir.join(format!("seed-{s:016x}.c"));
        std::fs::write(&p, crate::cgen::program(s)).unwrap();
        list.push(format!(
            "{{\"c\":\"{}\",\"seed\":\"{:#x}\",\"levels\":[\"O1\"]}}",
            p.file_name().unwrap().to_string_lossy(),
            s
        ));
    }
    for (k, src) in crate::cgen::suite_programs().iter().enumerate() {
        let p = dir.join(format!("cfg{k}.c"));
        std::fs::write(&p, &src.1).unwrap();
        list.push(format!(
            "{{\"c\":\"{}\",\"seed\":\"{:#x}\"}}",
            p.file_name().unwrap().to_string_lossy(),
            src.0
        ));
    }
    std::fs::write(
        dir.join("programs.json"),
        format!("[\n{}\n]\n", list.join(",\n")),
    )
    .unwrap();
}

/// an instruction given as a raw word (pc-relative offsets already encoded)
pub fn raw(w: u32) -> crate::gen::Insn {
    crate::gen::Insn {
        word: w,
        text: format!(".inst {w:#010x}"),
        fix: crate::gen::Fix::None,
        mem: None,
        class: "raw",
    }
}
