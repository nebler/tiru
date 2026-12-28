// Batch client. Closing the socket (including on a fatal signal) cancels the job.
use std::env;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

fn quote(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\0'..='\x1f' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn run() -> io::Result<u8> {
    let mut args = env::args().skip(1);
    let mut program = args.next();
    let mut root = "null".to_owned();
    if program.as_deref() == Some("--root") {
        root = quote(&std::fs::canonicalize(args.next().unwrap_or_default())?.to_string_lossy());
        program = args.next();
    }
    let Some(program) = program else {
        return Err(io::Error::other(
            "usage: tiru-run [--root DIR] ELF [ARGS...]",
        ));
    };
    let cwd = env::current_dir()?;
    let file = if root == "null" {
        cwd.join(&program)
    } else {
        program.clone().into()
    };
    let argv = args.map(|s| quote(&s)).collect::<Vec<_>>().join(",");
    let mut input = Vec::new();
    io::stdin().take((8 << 20) + 1).read_to_end(&mut input)?;
    if input.len() > 8 << 20 {
        return Err(io::Error::other("stdin exceeds 8 MiB"));
    }
    let timeout = env::var("TIRU_TIMEOUT_MS")
        .unwrap_or("30000".into())
        .parse::<u32>()
        .map_err(io::Error::other)?;
    let mut extra = String::new();
    for value in env::var("TIRU_ENV")
        .unwrap_or_default()
        .split(',')
        .filter(|v| !v.is_empty())
    {
        extra.push(',');
        extra.push_str(&quote(value));
    }
    let header = format!(
        r#"{{"program":{},"argv0":{},"args":[{argv}],"cwd":{},"root":{root},"timeoutMs":{timeout},"hostFiles":true,"size":{},"tty":{},"env":["PATH=/bin","HOME=/","TZ=UTC","LC_ALL=C"{extra}]}}"#,
        quote(&file.to_string_lossy()),
        quote(&env::var("TIRU_ARGV0").unwrap_or(program)),
        quote(&cwd.to_string_lossy()),
        input.len(),
        env::var_os("TIRU_TTY").is_some()
    );
    if header.len() > 128 << 10 {
        return Err(io::Error::other("arguments too large"));
    }
    let mut socket =
        UnixStream::connect(env::var_os("TIRU_SOCKET").unwrap_or("out/tiru.sock".into()))?;
    socket.write_all(&(header.len() as u32).to_le_bytes())?;
    socket.write_all(header.as_bytes())?;
    socket.write_all(&input)?;
    let mut read_word = || {
        let mut b = [0; 4];
        socket.read_exact(&mut b)?;
        Ok::<_, io::Error>(u32::from_le_bytes(b))
    };
    let code = read_word()?;
    let out = read_word()? as u64;
    let err = read_word()? as u64;
    if io::copy(&mut (&mut socket).take(out), &mut io::stdout().lock())? != out
        || io::copy(&mut socket.take(err), &mut io::stderr().lock())? != err
    {
        return Err(io::Error::other("incomplete reply"));
    }
    Ok(code as u8)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("tiru-run: {e}");
            ExitCode::from(125)
        }
    }
}
