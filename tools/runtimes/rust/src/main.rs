fn main() {
    assert_eq!(env!("CENSUS_BUILD"), "ready");
    assert_eq!(census_dep::answer(), census_mac::answer!());
    let workers: Vec<_> = (0..4).map(|_| std::thread::spawn(|| {
        let data = vec![census_mac::answer!(); 4096];
        data.iter().sum::<u64>()
    })).collect();
    assert_eq!(workers.into_iter().map(|w| w.join().unwrap()).sum::<u64>(), 688128);
}
