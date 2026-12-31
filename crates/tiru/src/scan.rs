//! The per-instruction pass over the executable segments, and the entry points that follow from it.
use crate::config::Config;
use crate::elf::{is_setjmp, Elf};
use crate::error::Error;
use crate::lift::{lift, Ctl, Em};
use crate::tables::Tables;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// what one instruction word does, as recorded by a trial run of the lifter
#[derive(Clone)]
pub(crate) struct Info {
    /// supported; if not, the word acts as a trap
    pub(crate) ok: bool,
    pub(crate) ctl: Ctl,
    /// registers read before they are written, and registers written (bits as in `lift`)
    pub(crate) uses: u128,
    pub(crate) defs: u128,
    /// conditions tested, and whether the flags are also read in another way
    pub(crate) cond_uses: u16,
    pub(crate) raw: bool,
    /// adr and adrp: the register and the address it is set to
    pub(crate) konst: Option<(u8, u64)>,
    pub(crate) word: u32,
}

impl Info {
    pub(crate) fn decode(a: u64, word: u32) -> Info {
        let mut em = Em::new();
        em.begin_insn();
        match lift(&mut em, a, word) {
            Ok(ctl) => Info {
                ok: true,
                ctl,
                uses: em.uses,
                defs: em.defs,
                cond_uses: em.cond_uses,
                raw: em.raw_flags,
                konst: em.konst,
                word,
            },
            Err(_) => Info::unsupported(word),
        }
    }
    fn unsupported(word: u32) -> Info {
        Info { ok: false, ctl: Ctl::Trap, uses: 0, defs: 0, cond_uses: 0, raw: false, konst: None, word }
    }
}

/// a file and its decoded instruction words
pub(crate) struct Text<'a> {
    pub(crate) elf: Elf<'a>,
    /// the address range of `infos`, which has one entry per word
    pub(crate) lo: u64,
    pub(crate) hi: u64,
    pub(crate) infos: Vec<Info>,
    /// targets of direct calls
    pub(crate) calls: HashSet<u64>,
    /// code words, and the unsupported ones with their number of occurrences
    pub(crate) words: u32,
    pub(crate) bad_words: BTreeMap<u32, u32>,
}

impl<'a> Text<'a> {
    pub(crate) fn scan(elf: Elf<'a>) -> Result<Text<'a>, Error> {
        let (lo, hi) = elf.text_range()?;
        let infos = Vec::with_capacity(((hi - lo) / 4) as usize);
        let mut t = Text { elf, lo, hi, infos, calls: HashSet::new(), words: 0, bad_words: BTreeMap::new() };
        for a in (lo..hi).step_by(4) {
            let word = t.elf.u32at(a).unwrap_or(0) as u32;
            let in_code = t.intext(a);
            // a zero word is padding (or udf #0)
            let info = if word == 0 || !in_code { Info::unsupported(word) } else { Info::decode(a, word) };
            if let Ctl::Call(target) = info.ctl {
                t.calls.insert(target);
            }
            if in_code {
                t.words += 1;
                if !info.ok {
                    *t.bad_words.entry(word).or_insert(0) += 1;
                }
            }
            t.infos.push(info);
        }
        Ok(t)
    }

    /// whether `a` is the address of an instruction word (in an executable section, if there are section headers)
    pub(crate) fn intext(&self, a: u64) -> bool {
        a >= self.lo && a < self.hi && a & 3 == 0 && self.elf.in_code_section(a)
    }
    /// whether `a` is the address of a supported instruction
    pub(crate) fn is_code(&self, a: u64) -> bool {
        self.intext(a) && self.info(a).ok
    }
    pub(crate) fn info(&self, a: u64) -> &Info {
        &self.infos[self.index(a)]
    }
    pub(crate) fn index(&self, a: u64) -> usize {
        ((a - self.lo) / 4) as usize
    }
    pub(crate) fn addr(&self, index: usize) -> u64 {
        self.lo + 4 * index as u64
    }
    /// the indices of the instructions in [start, end)
    pub(crate) fn range(&self, (start, end): (u64, u64)) -> std::ops::Range<usize> {
        let end = self.index(end.clamp(self.lo, self.hi));
        self.index(start.clamp(self.lo, self.hi)).min(end)..end
    }
    /// the addresses of all `br` instructions
    pub(crate) fn indirect_branches(&self) -> impl Iterator<Item = u64> + '_ {
        self.supported().filter(|(_, _, i)| matches!(i.ctl, Ctl::JumpReg(_))).map(|(_, a, _)| a)
    }
    /// supported instructions with their addresses
    fn supported(&self) -> impl Iterator<Item = (usize, u64, &Info)> {
        self.infos.iter().enumerate().filter(|(_, i)| i.ok).map(|(k, i)| (k, self.addr(k), i))
    }

    /// code addresses stored in the data segments: (where, address)
    pub(crate) fn data_pointers(&self) -> Vec<(u64, u64)> {
        if self.elf.has_relocations() {
            return self.elf.relative.iter().copied().filter(|&(_, v)| self.is_code(v)).collect();
        }
        let mut out = Vec::new();
        let mut words = self.elf.read_limit() / 8;
        for s in self.elf.segs.iter().filter(|s| !s.executable()) {
            let mut a = s.vaddr.saturating_add(7) & !7;
            while let Some(v) = self.elf.u64at(a).filter(|_| words > 0) {
                words -= 1;
                if self.is_code(v) {
                    out.push((a, v));
                }
                a += 8;
            }
        }
        out
    }
}

/// functions that do not return, by the names under which a dynamically linked program imports them
const NORETURN_NAMES: &[&str] = &[
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "__stack_chk_fail",
    "__assert_fail",
    "longjmp",
    "siglongjmp",
    "_longjmp",
    "err",
    "errx",
    "verr",
    "verrx",
    "pthread_exit",
    "__cxa_throw",
    "__cxa_rethrow",
    "_Unwind_Resume",
    "_ZSt9terminatev",
    "__fortify_fail",
    "__chk_fail",
    "quick_exit",
    "__libc_fatal",
    "__cxa_bad_cast",
    "__cxa_bad_typeid",
    "_ZSt17__throw_bad_allocv",
    "_ZSt20__throw_length_errorPKc",
    "_ZSt20__throw_out_of_rangePKc",
    "__cxa_pure_virtual",
    "__assert",
    "__stack_chk_fail_local",
];

/// The start of musl's setjmp: the stores of x19..x30 and SP into the jmp_buf at x0. Zig strips the symbol table at
/// -Os/-Oz, and longjmp still needs its continuation.
const SAVE_CONTEXT: [u32; 8] =
    [0xa9005013, 0xa9015815, 0xa9026017, 0xa9036819, 0xa904701b, 0xa905781d, 0x910003e2, 0xf9003402];

/// The entry points known before function discovery, and why control can arrive there. Not changed afterwards.
#[derive(Default)]
pub(crate) struct Seeds {
    pub(crate) entries: BTreeSet<u64>,
    /// entries that something calls or takes the address of (the others are only listed in the unwind tables, or
    /// are continuations)
    pub(crate) true_entries: HashSet<u64>,
    /// entries whose address the program can hold in a register
    pub(crate) taken: HashSet<u64>,
    /// PLT stubs, and those of functions that do not return
    pub(crate) plt: HashSet<u64>,
    pub(crate) noreturn: HashSet<u64>,
    /// calls that end their function (nothing of it follows), so they cannot return
    pub(crate) halt_after: HashSet<u64>,
    /// return address of a call -> the landing pad that handles an exception from it
    pub(crate) pads: HashMap<u64, u64>,
    /// those landing pads
    pub(crate) landing_pads: HashSet<u64>,
    /// entries inside a function's activation: return addresses of setjmp, and landing pads
    pub(crate) continuations: HashSet<u64>,
    pub(crate) counts: SeedCounts,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SeedCounts {
    pub(crate) code_taken: u32,
    pub(crate) data_taken: u32,
    pub(crate) landing_pads: u32,
    pub(crate) fde_unreferenced: u32,
}

impl Seeds {
    pub(crate) fn collect(text: &Text, tables: &Tables, data_pointers: &[(u64, u64)], cfg: &Config) -> Seeds {
        let mut s = Seeds::default();
        if text.intext(text.elf.entry) {
            s.entries.insert(text.elf.entry);
        }
        s.add_code_pointers(text, tables);
        s.add_data_pointers(tables, data_pointers);
        s.add_symbols(text, cfg);
        let mut setjmp: HashSet<u64> = text.elf.setjmp_syms.iter().copied().collect();
        s.find_plt(text, &mut setjmp);
        s.taken = s.entries.iter().copied().collect();
        s.true_entries = s.taken.union(&text.calls).copied().collect();
        s.add_setjmp_returns(text, setjmp);
        s.add_thread_starts(text);
        s.add_landing_pads(text);
        if cfg.fdes {
            s.add_unwind_ranges(text);
        }
        s
    }

    /// addresses computed by adr, or by adrp and an add shortly after it
    fn add_code_pointers(&mut self, text: &Text, tables: &Tables) {
        // the base address of a relative jump table is not a function
        let anchors: HashSet<u64> = tables.sites.values().map(|t| t.anchor_insn).collect();
        for (k, inf) in text.infos.iter().enumerate() {
            let Some((r, v)) = inf.konst else { continue };
            if anchors.contains(&text.addr(k)) {
                continue;
            }
            let mut add = |target: u64| {
                if text.is_code(target) && self.entries.insert(target) {
                    self.counts.code_taken += 1
                }
            };
            if inf.word >> 31 == 0 {
                add(v);
                continue;
            }
            for next in text.infos.iter().skip(k + 1).take(15) {
                let w = next.word;
                if w & 0xFFC0_0000 == 0x9100_0000 && ((w >> 5) & 31) as u8 == r {
                    add(v.wrapping_add(((w >> 10) & 0xFFF).into()));
                }
                if (next.defs >> r) & 1 == 1 {
                    break;
                }
            }
        }
    }

    fn add_data_pointers(&mut self, tables: &Tables, data_pointers: &[(u64, u64)]) {
        let absolute: Vec<(u64, u64)> = tables
            .sites
            .values()
            .filter(|t| t.absolute)
            .map(|t| (t.tbl, t.tbl.saturating_add(8 * t.targets.len() as u64)))
            .collect();
        let in_table = |a: u64| absolute.iter().any(|&(start, end)| a >= start && a < end);
        for &(at, target) in data_pointers {
            if !in_table(at) && !tables.label_targets.contains(&target) && self.entries.insert(target) {
                self.counts.data_taken += 1
            }
        }
    }

    fn add_symbols(&mut self, text: &Text, cfg: &Config) {
        let elf = &text.elf;
        let dynamic: &[u64] = if elf.has_relocations() { &elf.dynfuncs } else { &[] };
        let all: &[u64] = if cfg.syms { &elf.funcsyms } else { &[] };
        let functions = [dynamic, &elf.irel, all].into_iter().flatten().copied();
        self.entries.extend(functions.filter(|&a| text.is_code(a)));
    }

    /// PLT stubs: adrp x16 ; ldr x17, [x16, #off] ; add x16, x16, #off ; br x17
    fn find_plt(&mut self, text: &Text, setjmp: &mut HashSet<u64>) {
        for (k, stub) in text.infos.windows(4).enumerate() {
            let [adrp, ldr, add, br] = [stub[0].word, stub[1].word, stub[2].word, stub[3].word];
            if adrp & 0x9F00_001F != 0x9000_0010
                || ldr & 0xFFC0_03FF != 0xF940_0211
                || add & 0xFFC0_03FF != 0x9100_0210
                || br != 0xD61F_0220
            {
                continue;
            }
            let a = text.addr(k);
            self.plt.insert(a);
            let slot = stub[0].konst.map(|(_, page)| page.wrapping_add(u64::from((ldr >> 10) & 0xFFF) * 8));
            let Some(name) = slot.and_then(|slot| text.elf.jmpslots.get(&slot)) else { continue };
            if NORETURN_NAMES.contains(&name.as_ref()) {
                self.noreturn.insert(a);
            }
            if is_setjmp(name) {
                setjmp.insert(a);
            }
        }
    }

    /// return addresses of setjmp become entry points, so that a longjmp can re-enter there
    fn add_setjmp_returns(&mut self, text: &Text, mut setjmp: HashSet<u64>) {
        for &t in &text.calls {
            let words = || text.infos[text.index(t)..].iter().take(SAVE_CONTEXT.len()).map(|i| i.word);
            if text.intext(t) && words().eq(SAVE_CONTEXT) {
                setjmp.insert(t);
            }
        }
        for (_, a, inf) in text.supported() {
            if matches!(inf.ctl, Ctl::Call(t) if setjmp.contains(&t)) && text.intext(a + 4) {
                self.continuations.insert(a + 4);
                self.entries.insert(a + 4);
            }
        }
    }

    /// the instruction after `svc` with x8 = SYS_clone is where a new thread starts (the host runs threads from there)
    fn add_thread_starts(&mut self, text: &Text) {
        for (k, a, inf) in text.supported() {
            if inf.ctl != Ctl::Svc {
                continue;
            }
            for before in text.infos[k.saturating_sub(8)..k].iter().rev() {
                if !before.ok || before.ctl != Ctl::Next {
                    break;
                }
                if (before.defs >> 8) & 1 == 1 {
                    // mov w8 or x8, #220
                    if before.word & 0x7FFF_FFFF == 0x5280_1B88 && text.intext(a + 4) {
                        self.entries.insert(a + 4);
                    }
                    break;
                }
            }
        }
    }

    /// C++ landing pads (the unwinder branches to them)
    fn add_landing_pads(&mut self, text: &Text) {
        for p in text.elf.landing_pads() {
            if !text.is_code(p.pad) || p.start & 3 != 0 {
                continue;
            }
            if self.entries.insert(p.pad) {
                self.counts.landing_pads += 1
            }
            self.continuations.insert(p.pad);
            self.landing_pads.insert(p.pad);
            for k in text.range((p.start, p.end)) {
                if matches!(text.infos[k].ctl, Ctl::Call(_) | Ctl::CallReg(_)) {
                    self.pads.insert(text.addr(k) + 4, p.pad);
                }
            }
        }
    }

    fn add_unwind_ranges(&mut self, text: &Text) {
        for &(start, _) in &text.elf.fdes {
            if text.is_code(start) {
                self.counts.fde_unreferenced += u32::from(!self.true_entries.contains(&start));
                self.entries.insert(start);
            }
        }
        for (_, a, inf) in text.supported() {
            if matches!(inf.ctl, Ctl::Call(_) | Ctl::CallReg(_)) {
                if let Some((_, end)) = text.elf.fde_of(a) {
                    if a + 4 >= end {
                        self.halt_after.insert(a);
                    }
                }
            }
        }
    }
}
