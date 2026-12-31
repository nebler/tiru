// Running guest ELFs: translated (tiru + the Node host, tests/fuzz/run.ts) and natively (arm64 Linux in Docker).
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const IMAGE: &str = "node:24-bookworm-slim";

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}
/// the translator under test: target/release/tiru, or $TIRU_BIN (e.g. an older build, to reduce a fixed bug)
pub fn tiru_bin() -> PathBuf {
    std::env::var("TIRU_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root().join("target/release/tiru"))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    pub code: i32,
    pub out: Vec<u8>,
    pub err: String,
}

fn base(elf: &Path) -> String {
    elf.to_string_lossy().trim_end_matches(".elf").to_string()
}

/// tiru <elf> -o <base>.wasm > <base>.json
pub fn translate(elf: &Path) -> Result<(), String> {
    let b = base(elf);
    let o = Command::new(tiru_bin())
        .arg(elf)
        .arg("-o")
        .arg(format!("{b}.wasm"))
        .output()
        .map_err(|e| format!("running tiru: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "tiru failed on {}: {}",
            elf.display(),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    std::fs::write(format!("{b}.json"), &o.stdout).map_err(|e| e.to_string())
}

/// wait for the runner; kill it when `progress()` (programs finished so far) has not moved for `limit`
fn wait_progress(
    child: &mut std::process::Child,
    limit: Duration,
    progress: impl Fn() -> usize,
) -> bool {
    let mut t0 = Instant::now();
    let mut last = progress();
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            return true;
        }
        let now = progress();
        if now != last {
            last = now;
            t0 = Instant::now()
        }
        if t0.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// run translated programs (already translated) in one Node process; a program that does not finish within
/// `per_prog` (scaled by the number of programs) is reported as a timeout (code -2)
pub fn run_tiru(elfs: &[PathBuf], per_prog: Duration) -> Vec<Outcome> {
    let mut res: Vec<Option<Outcome>> = vec![None; elfs.len()];
    let mut start = 0;
    while start < elfs.len() {
        let rest = &elfs[start..];
        for e in rest {
            let b = base(e);
            let _ = std::fs::remove_file(format!("{b}.tiru"));
            let _ = std::fs::remove_file(format!("{b}.tiru.code"));
        }
        let list =
            std::env::temp_dir().join(format!("tiru-fuzz-list-{}-{}", std::process::id(), start));
        std::fs::write(
            &list,
            rest.iter()
                .map(|e| e.to_string_lossy().to_string() + "\n")
                .collect::<String>(),
        )
        .unwrap();
        let mut child = Command::new("node")
            .arg(root().join("tests/fuzz/run.ts"))
            .arg(&list)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("node");
        let finished = wait_progress(&mut child, per_prog + Duration::from_secs(3), || {
            rest.iter()
                .filter(|e| Path::new(&format!("{}.tiru.code", base(e))).exists())
                .count()
        });
        let _ = std::fs::remove_file(&list);
        let mut k = start;
        while k < elfs.len() {
            let b = base(&elfs[k]);
            let Ok(code) = std::fs::read_to_string(format!("{b}.tiru.code")) else {
                break;
            };
            let (c, err) = code.split_once('\n').unwrap_or((&code, ""));
            res[k] = Some(Outcome {
                code: c.trim().parse().unwrap_or(-1),
                out: std::fs::read(format!("{b}.tiru")).unwrap_or_default(),
                err: err.to_string(),
            });
            k += 1;
        }
        if k < elfs.len() {
            // the program at k hung (or Node died there): record it and continue after it
            res[k] = Some(Outcome {
                code: -2,
                out: Vec::new(),
                err: if finished {
                    "node exited early".into()
                } else {
                    "timeout".into()
                },
            });
            k += 1;
        }
        start = k;
    }
    res.into_iter().map(|o| o.unwrap()).collect()
}

/// run ELFs natively: arm64 Linux in Docker, all of them in one container. ELFs must live in `dir`.
pub fn run_native(
    dir: &Path,
    elfs: &[PathBuf],
    per_prog_secs: u32,
) -> Result<Vec<Outcome>, String> {
    if elfs.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<String> = elfs
        .iter()
        .map(|e| e.file_name().unwrap().to_string_lossy().to_string())
        .collect();
    let mut script = String::from("cd /w || exit 9\n");
    for n in &names {
        script.push_str(&format!(
            "chmod +x '{n}'; timeout {per_prog_secs} './{n}' > '{n}.native' 2> '{n}.native.err'; echo $? > '{n}.native.code'\n"
        ));
    }
    let st = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--platform",
            "linux/arm64",
            "--network",
            "none",
            "-v",
        ])
        .arg(format!("{}:/w", dir.display()))
        .args([IMAGE, "sh", "-c", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("docker: {e}"))?;
    if !st.status.success() {
        return Err(format!(
            "docker run failed: {}",
            String::from_utf8_lossy(&st.stderr)
        ));
    }
    let mut outcomes = Vec::with_capacity(names.len());
    for n in &names {
        let p = dir.join(n);
        let code_path = format!("{}.native.code", p.display());
        let code_str = std::fs::read_to_string(&code_path)
            .map_err(|e| format!("missing native exit code for {n} ({code_path}): {e}"))?;
        let code: i32 = code_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid native exit code for {n} ({code_str:?}): {e}"))?;
        let err =
            std::fs::read_to_string(format!("{}.native.err", p.display())).unwrap_or_default();
        if code == 126 || code == 127 {
            return Err(format!(
                "native execution failed for {n} with exit code {code}: {}",
                err.trim()
            ));
        }
        let out = std::fs::read(format!("{}.native", p.display())).unwrap_or_default();
        outcomes.push(Outcome { code, out, err });
    }
    Ok(outcomes)
}

pub fn docker_ok() -> bool {
    let Ok(info) = Command::new("docker")
        .args(["info", "--format", "{{.Architecture}}"])
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !info.status.success()
        || !matches!(
            String::from_utf8_lossy(&info.stdout).trim(),
            "aarch64" | "arm64"
        )
    {
        return false;
    }
    let Ok(out) = Command::new("docker")
        .args(["image", "inspect", "-f", "{{.Architecture}}", IMAGE])
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    out.status.success()
        && matches!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "arm64" | "aarch64"
        )
}
