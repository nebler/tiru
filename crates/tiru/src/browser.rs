// One instance per translation. JS fills the input, then copies both outputs
// synchronously during result(), before Rust drops their backing storage.
use std::cell::RefCell;
thread_local! { static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }

extern "C" {
    fn result(wasm: *const u8, size: usize, json: *const u8, len: usize);
}

#[no_mangle]
extern "C" fn input(len: usize) -> *mut u8 {
    INPUT.with_borrow_mut(|bytes| {
        bytes.resize(len, 0);
        bytes.as_mut_ptr()
    })
}

#[no_mangle]
extern "C" fn compile(cooperative: u32) {
    let cfg = crate::Config { cooperative: cooperative != 0, ..Default::default() };
    // the page checks the file before it calls; an error it did not foresee traps, which it reports as a failure
    let out = match crate::translate(&INPUT.take(), &cfg) {
        Ok(out) => out,
        Err(e) => panic!("{e}"),
    };
    unsafe { result(out.wasm.as_ptr(), out.wasm.len(), out.stats.as_ptr(), out.stats.len()) }
}
