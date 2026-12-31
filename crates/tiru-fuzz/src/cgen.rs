// Random C programs for control-flow fuzzing (Csmith-style, much smaller). Every program is free of undefined
// behaviour by construction: unsigned arithmetic, masked shift counts, guarded division and float->int conversion,
// bounded loops (constant trip counts or a decrementing fuel counter) and bounded recursion (a depth argument plus a
// global call budget). Features aimed at the translator's control-flow recovery:
//   switch statements (dense -> jump tables, sparse -> compare trees), irreducible loops (two-entry goto loops),
//   computed-goto dispatch (`goto *tbl[i]`, interpreter style), direct, indirect (function-pointer table) and tail
//   calls, recursion, setjmp/longjmp across frames, variadic calls, structs passed and returned by value,
//   double/float arithmetic, local arrays.
// Output: one line per top-level call plus a final checksum; the exit code is the checksum's low bits.
use crate::rng::Rng;
use std::collections::BTreeSet;

// statements get sequential ids; ids in `skip` are generated (same random draws) but left out of the text, which
// lets the reducer delete statements without changing the rest of the program
struct G<'a> {
    r: &'a mut Rng,
    nf: usize,
    cur: usize,
    lab: usize,
    out: String,
    ind: usize,
    has_jmp: bool,
    nest: usize,
    nid: usize,
    skip: &'a BTreeSet<usize>,
    small: bool,
}

const KS: &[&str] = &[
    "0",
    "1",
    "2",
    "3",
    "7",
    "0xff",
    "0x80",
    "0x7fffffff",
    "0x80000000u",
    "0xffffffffu",
    "0x8000000000000000ull",
    "0xffffffffffffffffull",
    "0x7fffffffffffffffull",
    "0x123456789abcdefull",
    "100",
    "0x5555555555555555ull",
    "31",
    "63",
    "64",
];

impl G<'_> {
    fn line(&mut self, s: &str) {
        for _ in 0..self.ind {
            self.out.push_str("  ")
        }
        self.out.push_str(s);
        self.out.push('\n')
    }
    // every constant is 64-bit unsigned: an int literal would make shifts by up to 63 undefined (and int varargs to vsum)
    fn k(&mut self) -> String {
        if self.r.chance(1, 3) {
            format!("{}ull", self.r.next() >> self.r.below(64))
        } else {
            let k = self.r.pick(KS);
            if k.ends_with('l') {
                k.to_string()
            } else {
                format!("{}ull", k.trim_end_matches('u'))
            }
        }
    }
    fn var(&mut self) -> String {
        match self.r.u32(6) {
            0 => "a".into(),
            1 => "b".into(),
            2 => format!("v{}", self.r.u32(4)),
            3 => format!("g[{}]", self.r.u32(8)),
            4 => format!("loc[{}]", self.r.u32(8)),
            _ => format!("v{}", self.r.u32(4)),
        }
    }
    fn e(&mut self, d: u32) -> String {
        if d == 0 || self.r.chance(1, 4) {
            return if self.r.chance(1, 4) {
                self.k()
            } else {
                self.var()
            };
        }
        let (x, y) = (self.e(d - 1), self.e(d - 1));
        match self.r.u32(26) {
            0 => format!("({x} + {y})"),
            1 => format!("({x} - {y})"),
            2 => format!("({x} * {y})"),
            3 => format!("({x} & {y})"),
            4 => format!("({x} | {y})"),
            5 => format!("({x} ^ {y})"),
            6 => format!("({x} << ({y} & 63))"),
            7 => format!("({x} >> ({y} & 63))"),
            8 => format!("(uint64_t)((int64_t){x} >> ({y} & 63))"),
            9 => format!("div_u({x}, {y})"),
            10 => format!("div_s({x}, {y})"),
            11 => format!("mod_u({x}, {y})"),
            12 => format!("(uint64_t)({x} < {y})"),
            13 => format!("(uint64_t)((int64_t){x} <= (int64_t){y})"),
            14 => {
                let c = self.e(d - 1);
                format!("({c} ? {x} : {y})")
            }
            15 => format!("(uint64_t)(uint32_t){x}"),
            16 => format!("(uint64_t)(int32_t){x}"),
            17 => format!("(uint64_t)(int8_t){x}"),
            18 => format!("(uint64_t)(uint16_t)({x} * 3 + {y})"),
            19 => format!("rotl({x}, {y})"),
            20 => format!("(uint64_t)__builtin_popcountll({x})"),
            21 => format!("clz({x})"),
            22 => self.call(x, y),
            23 => self.fpe(x, y),
            24 => format!("vsum({}, {x}, {y}, {})", 3, self.var()),
            _ => format!("mk({x}, {y}).{}", self.r.pick(&["p", "q", "r"])),
        }
    }
    fn fpe(&mut self, x: String, y: String) -> String {
        match self.r.u32(8) {
            0 => format!("d2u((double)(int64_t){x} * 1.5 - (double){y})"),
            1 => format!("(uint64_t)f2i((double)(int64_t){x} / (double)(int64_t)({y} | 1))"),
            2 => format!("(uint64_t)f2i(sqrt(fabs((double)(int64_t){x})))"),
            3 => format!("d2u(__builtin_fma((double)(int32_t){x}, 0.1, (double)(int32_t){y}))"),
            4 => format!("f2u((float)(int32_t){x} * 0.25f + (float)(uint16_t){y})"),
            5 => format!("(uint64_t)f2i(floor((double)(int64_t){x} * 0.001) + ceil((double)(uint32_t){y} / 7.0))"),
            6 => format!("(uint64_t)f2i(fmin((double)(int64_t){x}, (double)(int64_t){y}) - fmax(0.5, (double)(int16_t){x}))"),
            _ => format!("(uint64_t)((double)(int64_t){x} < (double)(int64_t){y} * 0.5)"),
        }
    }
    fn call(&mut self, x: String, y: String) -> String {
        let j = self.r.below(self.nf as u64) as usize;
        match self.r.u32(3) {
            0 => format!("(d ? f{j}({x}, {y}, d - 1) : {x})"),
            1 => format!("(d ? fp[({x}) % {}](({y}), {x}, d - 1) : {y})", self.nf),
            _ => format!("(d ? f{j}({y}, {x}, d - 1) : ({x} ^ {y}))"),
        }
    }
    fn cond(&mut self) -> String {
        let x = self.e(2);
        let y = self.e(1);
        match self.r.u32(4) {
            0 => format!("({x} & 1)"),
            1 => format!("({x} < {y})"),
            2 => format!("((int64_t){x} > (int64_t){y})"),
            _ => format!("({x} == {y})"),
        }
    }
    fn lv(&mut self) -> String {
        match self.r.u32(4) {
            0 => format!("g[{}]", self.r.u32(8)),
            1 => {
                let e = self.e(1);
                format!("loc[({e}) & 7]")
            }
            _ => format!("v{}", self.r.u32(4)),
        }
    }

    fn stmts(&mut self, n: usize) {
        for _ in 0..n {
            self.stmt()
        }
    }
    fn stmt(&mut self) {
        let id = self.nid;
        self.nid += 1;
        let mark = self.out.len();
        self.stmt_inner();
        if self.skip.contains(&id) {
            self.out.truncate(mark)
        }
    }
    fn stmt_inner(&mut self) {
        let deep = self.nest >= if self.small { 2 } else { 3 };
        match if deep { self.r.u32(3) } else { self.r.u32(14) } {
            0 | 1 => {
                let l = self.lv();
                let op = self.r.pick(&["=", "+=", "^=", "-=", "|="]);
                let e = self.e(3);
                self.line(&format!("{l} {op} {e};"))
            }
            2 => {
                let e = self.e(2);
                self.line(&format!("h = mix(h, {e});"))
            }
            3 => {
                let c = self.cond();
                self.line(&format!("if {c} {{"));
                self.block(2);
                if self.r.bool() {
                    self.line("} else {");
                    self.block(2)
                }
                self.line("}")
            }
            4 | 5 => self.switch(),
            6 => {
                let k = self.r.range(1, 9);
                let i = self.lab;
                self.lab += 1;
                self.line(&format!("for (unsigned i{i} = 0; i{i} < {k}; i{i}++) {{"));
                self.ind += 1;
                self.nest += 1;
                let m = self.r.range(1, 3) as usize;
                self.stmts(m);
                if self.r.bool() {
                    let c = self.cond();
                    self.line(&format!("if {c} break;"))
                }
                if self.r.bool() {
                    let c = self.cond();
                    self.line(&format!("if {c} continue;"))
                }
                let v = self.r.u32(4);
                self.line(&format!("v{v} += i{i};"));
                self.stmts(1);
                self.nest -= 1;
                self.ind -= 1;
                self.line("}")
            }
            7 => {
                let k = self.r.range(1, 12);
                let i = self.lab;
                self.lab += 1;
                self.line(&format!("{{ unsigned w{i} = {k}; while (w{i}--) {{"));
                self.ind += 1;
                self.nest += 1;
                let m = self.r.range(1, 3) as usize;
                self.stmts(m);
                let c = self.cond();
                self.line(&format!("if {c} break;"));
                self.nest -= 1;
                self.ind -= 1;
                self.line("} }")
            }
            8 => self.irreducible(),
            9 => self.computed_goto(),
            10 => {
                if self.r.chance(1, 2) && self.cur > 0 {
                    let e = self.e(2);
                    self.line(&format!("if (jdepth > 0 && ({e} & 3) == 0) {{ jval = (int)({e} & 15) + 1; longjmp(jbs[jdepth - 1], jval); }}"))
                } else {
                    let e = self.e(2);
                    self.line(&format!("h = mix(h, {e});"))
                }
            }
            11 => {
                let a = self.e(2);
                let b = self.e(2);
                self.line(&format!(
                    "{{ struct S s = mk({a}, {b}); h = mix(h, take(s)); }}"
                ))
            }
            12 => {
                let e = self.e(2);
                self.line(&format!("h = mix(h, vsum(5, {e}, a, b, h, (uint64_t)d));"))
            }
            _ => {
                let l = self.lv();
                let x = self.e(2);
                let y = self.e(2);
                let c = self.r.below(self.nf as u64);
                self.line(&format!("{l} ^= d ? fp[{c}]({x}, {y}, d - 1) : 0;"))
            }
        }
    }
    fn block(&mut self, n: i64) {
        self.ind += 1;
        self.nest += 1;
        let k = self.r.range(1, n) as usize;
        self.stmts(k);
        self.nest -= 1;
        self.ind -= 1
    }
    fn switch(&mut self) {
        let dense = self.r.chance(2, 3);
        let n = self.r.range(3, 12) as u64;
        let e = self.e(2);
        let modulus = if dense { n + self.r.below(3) } else { 1000 };
        self.line(&format!("switch (({e}) % {modulus}) {{"));
        let mut used = std::collections::BTreeSet::new();
        for k in 0..n {
            let v = if dense { k } else { self.r.below(1000) };
            if !used.insert(v) {
                continue;
            }
            self.line(&format!("case {v}:"));
            self.block(2);
            if self.r.chance(3, 4) {
                self.line("  break;")
            }
        }
        if self.r.bool() {
            self.line("default:");
            self.block(2)
        }
        self.line("}");
    }
    // a loop with two entry blocks: makes the CFG irreducible
    fn irreducible(&mut self) {
        let i = self.lab;
        self.lab += 1;
        let k = self.r.range(1, 9);
        let c0 = self.cond();
        self.line(&format!("{{ unsigned u{i} = {k};"));
        self.line(&format!("if {c0} goto B{i};"));
        self.line(&format!("A{i}:"));
        self.block(2);
        let c1 = self.cond();
        self.line(&format!("if (--u{i} == 0) goto E{i};"));
        self.line(&format!("if {c1} goto B{i};"));
        self.line(&format!("goto A{i};"));
        self.line(&format!("B{i}:"));
        self.block(2);
        self.line(&format!("if (--u{i} == 0) goto E{i};"));
        self.line(&format!("goto A{i};"));
        self.line(&format!("E{i}: ; }}"));
    }
    // interpreter-style dispatch through a table of label addresses
    fn computed_goto(&mut self) {
        let i = self.lab;
        self.lab += 1;
        let m = self.r.range(2, 7);
        let k = self.r.range(2, 20);
        let e = self.e(2);
        let labs: Vec<String> = (0..m).map(|j| format!("&&C{i}_{j}")).collect();
        self.line(&format!(
            "{{ static void *const T{i}[] = {{ {} }};",
            labs.join(", ")
        ));
        self.line(&format!("unsigned u{i} = {k}; uint64_t s{i} = {e};"));
        self.line(&format!("goto *T{i}[s{i} % {m}];"));
        for j in 0..m {
            self.line(&format!("C{i}_{j}:"));
            self.block(2);
            let mul = self.r.next() | 1;
            let v = self.r.u32(4);
            self.line(&format!("  s{i} = s{i} * {mul}ull + {j} + v{v};"));
            self.line(&format!("  if (--u{i} == 0) goto E{i};"));
            let sh = self.r.range(0, 40);
            self.line(&format!("  goto *T{i}[(s{i} >> {sh}) % {m}];"));
        }
        self.line(&format!("E{i}: ; }}"));
    }

    fn func(&mut self, f: usize, attr: &str) {
        self.cur = f;
        self.ind = 0;
        self.nest = 0;
        self.line(&format!(
            "{attr}uint64_t f{f}(uint64_t a, uint64_t b, unsigned d) {{"
        ));
        self.ind = 1;
        self.line("uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };");
        self.line(&format!("if (fuel == 0) return a ^ b ^ {f}; fuel--;"));
        let id = self.nid;
        self.nid += 1;
        let mark = self.out.len();
        if self.r.chance(1, 3) && f > 0 {
            self.has_jmp = true;
            let j = self.r.below(f as u64);
            let x = self.e(2);
            let y = self.e(2);
            self.line("if (jdepth < 8) {");
            self.line("  int k = jdepth++;");
            self.line(&format!(
                "  if (setjmp(jbs[k]) == 0) {{ g[0] ^= f{j}({x}, {y}, d); jdepth = k; }}"
            ));
            self.line("  else { jdepth = k; g[1] += (uint64_t)jval * 0x1234567ull; h ^= (uint64_t)jval; }");
            self.line("}");
        }
        if self.skip.contains(&id) {
            self.out.truncate(mark)
        }
        let n = if self.small {
            self.r.range(2, 5)
        } else {
            self.r.range(3, 9)
        } as usize;
        self.stmts(n);
        match self.r.u32(3) {
            0 => {
                let x = self.e(2);
                let y = self.e(2);
                let j = self.r.below(self.nf as u64);
                self.line(&format!("if (d) return f{j}({x}, {y}, d - 1);"));
                self.line("return h ^ v0 ^ v1 ^ v2 ^ v3 ^ loc[3];")
            } // tail call
            1 => {
                let x = self.e(2);
                self.line(&format!(
                    "if (d) return fp[h % {}]({x}, v1, d - 1);",
                    self.nf
                ));
                self.line("return h + v0 + v1 + v2 + v3 + loc[5];")
            } // indirect tail call
            _ => self.line("return h ^ (v0 + v1) ^ (v2 * v3) ^ loc[1] ^ loc[7];"),
        }
        self.ind = 0;
        self.line("}");
    }
}

const PRELUDE: &str = r#"#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <stdarg.h>
#include <math.h>
static uint64_t g[8] = { 1, 2, 3, 0xdeadbeef, 0x8000000000000000ull, 5, 0xffffffffffffffffull, 7 };
static unsigned long fuel;
static jmp_buf jbs[8];
static volatile int jdepth, jval;
struct S { uint64_t p, q, r; };
static uint64_t mix(uint64_t h, uint64_t v) { h ^= v + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2); return h * 0xff51afd7ed558ccdull; }
static uint64_t div_u(uint64_t x, uint64_t y) { return y ? x / y : x; }
static uint64_t mod_u(uint64_t x, uint64_t y) { return y ? x % y : y; }
static uint64_t div_s(uint64_t x, uint64_t y) { int64_t a = (int64_t)x, b = (int64_t)y; if (b == 0 || (a == INT64_MIN && b == -1)) return x; return (uint64_t)(a / b); }
static uint64_t rotl(uint64_t x, uint64_t s) { s &= 63; return s ? (x << s) | (x >> (64 - s)) : x; }
static uint64_t clz(uint64_t x) { return x ? (uint64_t)__builtin_clzll(x) : 64; }
static uint64_t d2u(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static uint64_t f2u(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static int64_t f2i(double d) { return (d > -9.0e18 && d < 9.0e18) ? (int64_t)d : 0; }
__attribute__((noinline)) static uint64_t vsum(int n, ...) { va_list ap; va_start(ap, n); uint64_t s = 0; for (int i = 0; i < n; i++) s = s * 31 + va_arg(ap, uint64_t); va_end(ap); return s; }
__attribute__((noinline)) static struct S mk(uint64_t x, uint64_t y) { struct S s = { x, y, x * 3 ^ y }; return s; }
__attribute__((noinline)) static uint64_t take(struct S s) { return s.p * 7 + s.q * 13 + s.r; }
"#;

pub fn program(seed: u64) -> String {
    program_with(seed, &BTreeSet::new()).0
}

/// the program with the statements whose ids are in `skip` left out; also returns the number of statement ids
pub fn program_with(seed: u64, skip: &BTreeSet<usize>) -> (String, usize) {
    program_gen(seed, skip, false)
}

/// `small`: fewer functions and statements (the fixed-seed programs of the suite, which compiles them at six levels)
fn program_gen(seed: u64, skip: &BTreeSet<usize>, small: bool) -> (String, usize) {
    let mut r = Rng::new(seed);
    let nf = r.range(2, if small { 4 } else { 7 }) as usize;
    let attrs: Vec<&str> = (0..nf)
        .map(|_| r.pick(&["__attribute__((noinline)) ", "", "static "]))
        .collect();
    let mut g = G {
        r: &mut r,
        nf,
        cur: 0,
        lab: 0,
        out: String::new(),
        ind: 0,
        has_jmp: false,
        nest: 0,
        nid: 0,
        skip,
        small,
    };
    g.out.push_str(PRELUDE);
    for (f, at) in attrs.iter().enumerate() {
        g.out.push_str(&format!(
            "{at}uint64_t f{f}(uint64_t, uint64_t, unsigned);\n"
        ))
    }
    g.out.push_str(&format!(
        "static uint64_t (*const fp[{nf}])(uint64_t, uint64_t, unsigned) = {{ {} }};\n",
        (0..nf)
            .map(|f| format!("f{f}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    for (f, at) in attrs.iter().enumerate() {
        g.func(f, at)
    }
    let (mut out, mut nid) = (std::mem::take(&mut g.out), g.nid);
    out.push_str("int main(void) {\n  uint64_t h = 0;\n");
    let calls = r.range(4, 10);
    for k in 0..calls {
        let f = r.below(nf as u64);
        let a = r.next() >> r.below(64);
        let b = r.next() >> r.below(64);
        let d = r.range(0, 4);
        let fuel = r.range(50, 3000);
        if !skip.contains(&nid) {
            out.push_str(&format!("  fuel = {fuel}; {{ uint64_t x = f{f}({a}ull, {b}ull, {d}); h = mix(h, x); printf(\"{k} %016llx\\n\", (unsigned long long)x); }}\n"))
        }
        nid += 1;
    }
    out.push_str("  for (int i = 0; i < 8; i++) h = mix(h, g[i]);\n  printf(\"g %016llx\\n\", (unsigned long long)h);\n  return (int)(h & 63);\n}\n");
    (out, nid)
}

/// the fixed-seed programs of the differential suite
pub fn suite_programs() -> Vec<(u64, String)> {
    (1..=6u64)
        .map(|s| (s, program_gen(s, &BTreeSet::new(), true).0))
        .collect()
}
