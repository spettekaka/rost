const SIFIVE_TEST_ADDR: usize = 0x0010_0000;
const FINISHER_FAIL: u32 = 0x3333;
const FINISHER_PASS: u32 = 0x5555;

pub fn exit_qemu(code: u16) -> ! {
    let val = if code == 0 {
        FINISHER_PASS
    } else {
        ((code as u32) << 16) | FINISHER_FAIL
    };
    unsafe { (SIFIVE_TEST_ADDR as *mut u32).write_volatile(val) };
    loop {
        rost_core::arch::riscv::wait();
    }
}

pub trait Testable {
    fn run(&self);
}

impl<T: Fn()> Testable for T {
    fn run(&self) {
        crate::print!("{}...\t", core::any::type_name::<T>());
        self();
        crate::println!("[ok]");
    }
}

pub fn test_runner(tests: &[&dyn Testable]) -> ! {
    crate::println!("Running {} kernel tests", tests.len());
    for test in tests {
        test.run();
    }
    exit_qemu(0);
}

#[panic_handler]
pub fn test_panic_handler(info: &core::panic::PanicInfo) -> ! {
    crate::println!("[failed]\n");
    crate::println!("Error: {}\n", info);
    exit_qemu(1);
}
