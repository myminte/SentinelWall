fn main() {
    println!("cargo:rerun-if-changed=assets/sentinelwall.ico");
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/sentinelwall.ico");
        res.set("ProductName", "SentinelWall");
        res.set(
            "FileDescription",
            "SentinelWall - Rust Kernel Firewall & Activity Map",
        );
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres compile warning: {}", e);
        }
    }
}
