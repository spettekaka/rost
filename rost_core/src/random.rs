pub mod chacha20;

pub trait Rng {
    fn next_u8(&mut self) -> u8;

    fn get_random<T: RandomValue>(&mut self) -> T {
        T::random(self)
    }

    fn fill<T: RandomValue>(&mut self, buf: &mut [T]) {
        T::fill_random(self, buf);
    }

    fn fill_slice(&mut self, buf: &mut [u8]) {
        buf.fill_with(|| self.next_u8());
    }

    fn random_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut buffer = [0u8; N];
        self.fill_slice(&mut buffer);
        buffer
    }
}

pub trait RandomValue: Sized {
    fn random<R: Rng + ?Sized>(rng: &mut R) -> Self;

    fn fill_random<R: Rng + ?Sized>(rng: &mut R, buf: &mut [Self]) {
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                buf.as_mut_ptr().cast::<u8>(),
                core::mem::size_of_val(buf),
            )
        };
        rng.fill_slice(bytes);
    }
}

macro_rules! impl_get_random_int {
    ($($t:ty), *) => {$(
        impl RandomValue for $t {
            fn random<R: Rng + ?Sized>(rng: &mut R) -> Self {
                let mut bytes = [0u8; core::mem::size_of::<$t>()];
                rng.fill_slice(&mut bytes);
                <$t>::from_ne_bytes(bytes)
            }
        }
        )*
    };
}

impl_get_random_int!(u16, u32, u64, u128, i16, i32, i64, i128);

impl RandomValue for i8 {
    fn random<R: Rng + ?Sized>(rng: &mut R) -> Self {
        rng.next_u8() as i8
    }

    fn fill_random<R: Rng + ?Sized>(rng: &mut R, buf: &mut [Self]) {
        unsafe {
            let bytes = core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, buf.len());
            rng.fill_slice(bytes);
        }
    }
}
impl RandomValue for u8 {
    fn random<R: Rng + ?Sized>(rng: &mut R) -> Self {
        rng.next_u8()
    }

    fn fill_random<R: Rng + ?Sized>(rng: &mut R, buf: &mut [Self]) {
        rng.fill_slice(buf);
    }
}

impl<T: RandomValue, const N: usize> RandomValue for [T; N] {
    fn random<R: Rng + ?Sized>(rng: &mut R) -> Self {
        core::array::from_fn(|_| T::random(rng))
    }
}

/// Provide cryptographically strong entropy
pub trait KernelCsprng {
    fn seed(&mut self, seed: &[u8; 32]);

    fn reseed(&mut self, seed: &[u8; 32]);

    /// Provides backtracking resistance and forward secrecy
    fn fill_bytes(&mut self, buf: &mut [u8]);
}
