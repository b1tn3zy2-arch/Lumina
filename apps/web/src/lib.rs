use wasm_bindgen::prelude::*;

fn main() {
    console_error_panic_hook::set_once();
}

#[wasm_bindgen(start)]
pub fn start() {
    main();
}
