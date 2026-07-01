#![allow(unsafe_code)]

use memsec;

pub fn mlock_memory(data: &mut [u8]) {
    if !data.is_empty() {
        unsafe {
            let _ = memsec::mlock(data.as_mut_ptr(), data.len());
        }
    }
}

pub fn munlock_memory(data: &mut [u8]) {
    if !data.is_empty() {
        unsafe {
            let _ = memsec::munlock(data.as_mut_ptr(), data.len());
        }
    }
}
