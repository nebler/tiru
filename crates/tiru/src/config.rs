//! Translation options.
use std::collections::BTreeSet;
use std::time::Duration;

/// loop functions re-enter themselves after this many back-edges (see `reentry`)
pub const REENTRY_PERIOD: i32 = 4096;

/// Everything besides the ELF file that the output depends on. `Config::default()` is what the command line uses
/// without flags.
#[derive(Clone, Debug)]
pub struct Config {
    /// name of the input, only copied to the statistics
    pub file: String,
    /// write the "name" custom section (guest symbols for stack traces)
    pub names: bool,
    /// produce the JSON address map
    pub map: bool,
    /// stop before the function bodies: only the statistics are produced
    pub stats_only: bool,

    /// translate position-independent and dynamically linked files as modules that share one memory, table and
    /// register file and are placed by the loader; if false, every file is linked at its own addresses
    pub pic: bool,
    /// poll the host in loops, for cooperative threads
    pub cooperative: bool,
    /// treat every function symbol as an entry point
    pub syms: bool,
    /// use the unwind tables' function ranges as entry points and as limits for jump-table recovery
    pub fdes: bool,
    /// find functions that never return, so that code after a call to one is not decoded
    pub noreturn: bool,

    /// use tail-call instructions
    pub tailcalls: bool,
    /// translate compare and branch pairs without materialising the condition flags
    pub fuse_flags: bool,
    /// route all jumps through one jump table through one dispatch block
    pub share_tables: bool,
    /// make irreducible regions reducible (otherwise their function becomes one big dispatch loop)
    pub repair_irreducible: bool,
    /// split hot interpreter loops into functions of their own
    pub reentry: bool,
    pub reentry_period: i32,
    /// at direct calls, synchronise only the registers the callee can touch
    pub summaries: bool,
    /// pass the argument and result registers of direct calls as Wasm parameters and results (needs `summaries`)
    pub call_abi: bool,
    /// LD2 with one shuffle per register instead of lane by lane
    pub ld2_shuffle: bool,

    // ablations
    /// keep the register file in linear memory instead of Wasm globals
    pub regmem: bool,
    /// assume that functions follow the standard calling convention
    pub trust_abi: bool,
    /// store registers as late as possible
    pub lazy_flush: bool,
    /// store and reload every register a function uses at every call
    pub eager_flush: bool,
    /// emit every function as a dispatch loop
    pub dispatch: bool,

    // instrumentation
    /// record function entries in a ring buffer in guest memory
    pub fntrace: bool,
    /// count guest calls in an exported global
    pub count_calls: bool,
    /// report every execution of these instruction words to the host
    pub coverage: BTreeSet<u32>,

    pub debug: Debug,
    /// time since some fixed moment, for the phase times in the statistics. The translator itself reads no clock.
    pub clock: fn() -> Duration,
}

/// what to describe in `Artifacts::debug`
#[derive(Clone, Debug, Default)]
pub struct Debug {
    /// the recovered jump tables
    pub tables: bool,
    /// the blocks of the function with this entry address
    pub blocks: Option<u64>,
    /// indirect branches that are not jump tables
    pub branches: bool,
    /// the most frequent reachable instructions that are not supported
    pub unsupported: bool,
    /// functions that stay irreducible, and functions that read temporaries they did not set
    pub irreducible: bool,
    /// loop functions
    pub reentry: bool,
    /// how many functions have a precise call summary
    pub summaries: bool,
    /// Wasm index, entry and block count of every function
    pub functions: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            file: String::new(),
            names: true,
            map: false,
            stats_only: false,
            pic: true,
            cooperative: false,
            syms: false,
            fdes: true,
            noreturn: true,
            tailcalls: true,
            fuse_flags: true,
            share_tables: true,
            repair_irreducible: true,
            reentry: true,
            reentry_period: REENTRY_PERIOD,
            summaries: true,
            call_abi: true,
            ld2_shuffle: true,
            regmem: false,
            trust_abi: false,
            lazy_flush: false,
            eager_flush: false,
            dispatch: false,
            fntrace: false,
            count_calls: false,
            coverage: BTreeSet::new(),
            debug: Debug::default(),
            clock: || Duration::ZERO,
        }
    }
}
