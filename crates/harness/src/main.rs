fn main() {
    println!("{} 0.0.0", env!("CARGO_PKG_NAME"));
}

#[cfg(test)]
mod tests {
    #[test]
    fn trivial() {
        assert_eq!(2 + 2, 4);
    }
}
