pub const CLI_VERSION: &str = match option_env!("CLI_VERSION") {
    Some(v) => v,
    None => "unspecified",
};


#[derive(clap::Parser, Debug)]
#[command(version = CLI_VERSION, about, long_about = None)]
struct Args {
    #[arg(long)]
    pub config_path: std::path::PathBuf,
    #[arg(long)]
    pub target_arch: seccomp::SeccompArch,
    #[arg(long)]
    pub output_path: std::path::PathBuf,
    #[arg(long, action = clap::ArgAction::Set)]
    pub output_overwrite: bool,
}

fn main() {
    let args = <Args as clap::Parser>::parse();
    let conf: seccomp::Seccomp = std::fs::OpenOptions::new()
        .read(true)
        .open(&args.config_path)
        .map_err(|e| {
            format!(
                "Failed to read config {}: {}",
                args.config_path.display(),
                e
            )
        })
        .and_then(|reader| {
            yaml_serde::from_reader(reader).map_err(|e| {
                format!(
                    "Failed to parse yaml config {}: {}",
                    args.config_path.display(),
                    e
                )
            })
        })
        .unwrap();
    let Some(arch_conf) = conf.get_for_arch(args.target_arch) else {
        eprintln!("Arch {:?} is not present in config file", args.target_arch);
        return;
    };
    let program = seccomp::compile(args.target_arch, arch_conf)
        .map_err(|e| format!("Failed to compile filter: {:?}", e))
        .unwrap();
    let mut output_file = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        if args.output_overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        };
        options
            .open(&args.output_path)
            .map_err(|e| {
                format!(
                    "Failed to open output file {}: {}",
                    args.output_path.display(),
                    e
                )
            })
            .unwrap()
    };
    std::io::Write::write_all(&mut output_file, &program)
        .map_err(|e| {
            format!(
                "Failed to write to output file {}: {}",
                args.output_path.display(),
                e
            )
        })
        .unwrap();
}
