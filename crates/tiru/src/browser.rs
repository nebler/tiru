// One instance per translation. JS fills the input, then copies both outputs
// synchronously during result(), before Rust drops their backing storage.
use std::cell::RefCell;
thread_local! { static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }

extern "C" {
    fn result(wasm: *const u8, size: usize, json: *const u8, len: usize);
}

#[no_mangle]
pub fn input(len: usize) -> *mut u8 {
    INPUT.with_borrow_mut(|bytes| {
        bytes.resize(len, 0);
        bytes.as_mut_ptr()
    })
}

#[no_mangle]
pub fn compile(cooperative: u32) {
    let opts = super::Opts { cooperative: cooperative != 0, ..super::defaults() };
    let (wasm, stats) = super::translate(INPUT.take(), opts, true, false, None, "");
    unsafe { result(wasm.as_ptr(), wasm.len(), stats.as_ptr(), stats.len()) }
}
