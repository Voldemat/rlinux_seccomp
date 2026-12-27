pub mod errno;
pub use seccompiler;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum SeccompArch {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    AARCH64,
    #[serde(rename = "risc64")]
    RISC64,
}

impl SeccompArch {
    pub const fn get_target_arch() -> Self {
        cfg_select! {
            target_arch = "x86_64" => Self::X86_64,
            target_arch = "aarch64" => Self::AARCH64,
            target_arch = "riscv64" => Self::RISC64,
            _ => compile_error!("Target arch is not supported"),
        }
    }
}

impl From<SeccompArch> for seccompiler::TargetArch {
    fn from(value: SeccompArch) -> Self {
        match value {
            SeccompArch::X86_64 => Self::x86_64,
            SeccompArch::AARCH64 => Self::aarch64,
            SeccompArch::RISC64 => Self::riscv64,
        }
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seccomp(std::collections::HashMap<SeccompArch, SeccompForArch>);

impl Seccomp {
    pub fn get_for_arch(&self, arch: SeccompArch) -> Option<&SeccompForArch> {
        self.0.get(&arch)
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeccompForArch {
    pub default_action: SeccompAction,
    pub rules_action: SeccompAction,
    pub rules: Vec<SeccompRule>,
}

#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompAction {
    Allow,
    Log,
    Errno(errno::Errno),
    Trap,
    Trace(u32),
    KillThread,
    KillProcess,
}

impl From<SeccompAction> for seccompiler::SeccompAction {
    fn from(value: SeccompAction) -> Self {
        match value {
            SeccompAction::Allow => Self::Allow,
            SeccompAction::Log => Self::Log,
            SeccompAction::Errno(e) => Self::Errno(e as u32),
            SeccompAction::Trap => Self::Trap,
            SeccompAction::Trace(n) => Self::Trace(n),
            SeccompAction::KillThread => Self::KillThread,
            SeccompAction::KillProcess => Self::KillProcess,
        }
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeccompRule {
    pub action: SeccompAction,
    pub syscalls: Vec<String>,
    #[serde(default)]
    pub args: Vec<ArgCondition>,
}

fn resolve(arch: &SeccompArch, name: &str) -> Result<u32, seccompiler::Error> {
    let nr = match arch {
        SeccompArch::AARCH64 => {
            <syscalls::aarch64::Sysno as std::str::FromStr>::from_str(name)
                .map(|s| s.id())
        }
        SeccompArch::X86_64 => {
            <syscalls::x86_64::Sysno as std::str::FromStr>::from_str(name)
                .map(|s| s.id())
        }
        SeccompArch::RISC64 => {
            <syscalls::riscv64::Sysno as std::str::FromStr>::from_str(name)
                .map(|s| s.id())
        }
    };
    nr.map(|n| n as u32).map_err(|_| {
        seccompiler::Error::Seccomp(std::io::Error::other(format!(
            "unknown syscall {name:?} for {arch:?}"
        )))
    })
}

impl SeccompRule {
    pub fn to_seccompiler_structs(
        self: &SeccompRule,
        target_arch: SeccompArch,
    ) -> Result<
        std::collections::HashMap<i64, Vec<seccompiler::SeccompRule>>,
        seccompiler::Error,
    > {
        self.syscalls
            .iter()
            .map(|syscall| {
                resolve(&target_arch, syscall)
                    .map(|s| s as i64)
                    .and_then(|s| {
                        if self.args.is_empty() {
                            Ok((s, None))
                        } else {
                            self.args
                                .iter()
                                .map(TryInto::<seccompiler::SeccompCondition>::try_into)
                                .collect::<Result<Vec<_>, _>>()
                                .and_then(seccompiler::SeccompRule::new)
                                .map_err(Into::into)
                                .map(|rule| (s, Some(rule)))
                        }
                    })
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|rules| {
                rules.into_iter().try_fold(
                    std::collections::HashMap::<
                        i64,
                        Vec<seccompiler::SeccompRule>,
                    >::new(),
                    |mut map, (key, value)| {
                        match value {
                            Some(v) => match map.get_mut(&key) {
                                Some(entry) => if entry.is_empty() {
                                    return Err(seccompiler::Error::Seccomp(
                                        std::io::Error::other(format!("Cannot mix uncondnitional and conditional rules for syscall: {}", key))
                                    ));
                                } else {
                                    entry.push(v);
                                },
                                None => {map.insert(key, vec![v]);}
                            }
                            None => match map.get_mut(&key) {
                                Some(entry) => if !entry.is_empty() {
                                    return Err(seccompiler::Error::Seccomp(
                                        std::io::Error::other(format!("Cannot mix uncondnitional and conditional rules for syscall: {}", key))
                                    ));
                                },
                                None => {map.insert(key, Vec::new());}
                            }
                        }
                        Ok(map)
                    },
                )
            })
    }
}

#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum ArgLen {
    Dword,
    Qword,
}

impl From<ArgLen> for seccompiler::SeccompCmpArgLen {
    fn from(value: ArgLen) -> Self {
        match value {
            ArgLen::Dword => Self::Dword,
            ArgLen::Qword => Self::Qword,
        }
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgCondition {
    pub index: u8, // 0..=5
    pub len: ArgLen,
    pub op: ArgOp,
    pub value: u64,
}

impl TryFrom<&ArgCondition> for seccompiler::SeccompCondition {
    type Error = seccompiler::BackendError;
    fn try_from(
        value: &ArgCondition,
    ) -> Result<Self, seccompiler::BackendError> {
        seccompiler::SeccompCondition::new(
            value.index,
            value.len.into(),
            value.op.into(),
            value.value,
        )
    }
}

#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    MaskedEq { mask: u64 },
}

impl From<ArgOp> for seccompiler::SeccompCmpOp {
    fn from(value: ArgOp) -> Self {
        match value {
            ArgOp::Eq => Self::Eq,
            ArgOp::Ne => Self::Ne,
            ArgOp::Lt => Self::Lt,
            ArgOp::Le => Self::Le,
            ArgOp::Gt => Self::Gt,
            ArgOp::Ge => Self::Ge,
            ArgOp::MaskedEq { mask } => Self::MaskedEq(mask),
        }
    }
}

fn build_rules<'a>(
    target_arch: SeccompArch,
    rules: impl Iterator<Item = &'a SeccompRule>,
) -> seccompiler::Result<
    std::collections::BTreeMap<i64, Vec<seccompiler::SeccompRule>>,
> {
    rules
        .map(|s| s.to_seccompiler_structs(target_arch))
        .collect::<Result<Vec<_>, _>>()
        .and_then(|rules| {
            rules
                .into_iter()
                .try_fold(
                    std::collections::HashMap::<
                        i64,
                        Vec<seccompiler::SeccompRule>,
                    >::new(),
                    |mut acc, map| {
                        for (k, v) in map {
                            acc.entry(k).or_default().extend(v)
                        }
                        Ok(acc)
                    },
                )
                .map(|acc| acc.into_iter().collect())
        })
}

fn build_program(
    target_arch: SeccompArch,
    conf: &SeccompForArch,
) -> seccompiler::Result<seccompiler::BpfProgram> {
    build_rules(target_arch, conf.rules.iter())
        .map(|rules| (conf, rules))
        .and_then(|(c, rules)| {
            seccompiler::SeccompFilter::new(
                rules,
                c.default_action.into(),
                c.rules_action.into(),
                target_arch.into(),
            )
            .and_then(TryInto::try_into)
            .map_err(Into::into)
        })
}

fn serialize_sock_filter<T: std::io::Write>(
    out: &mut T,
    filter: &seccompiler::sock_filter,
) -> std::io::Result<()> {
    out.write_all(&filter.code.to_le_bytes())?;
    out.write_all(&[filter.jt, filter.jf])?;
    out.write_all(&filter.k.to_le_bytes())?;
    Ok(())
}

fn deserialize_sock_filter(buffer: &[u8]) -> seccompiler::sock_filter {
    seccompiler::sock_filter {
        code: u16::from_le_bytes([buffer[0], buffer[1]]),
        jt: buffer[2],
        jf: buffer[3],
        k: u32::from_le_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]),
    }
}

#[derive(Debug)]
pub enum CompileError {
    Compile(seccompiler::Error),
    Write(std::io::Error),
}

impl From<seccompiler::Error> for CompileError {
    fn from(value: seccompiler::Error) -> Self {
        Self::Compile(value)
    }
}

impl From<std::io::Error> for CompileError {
    fn from(value: std::io::Error) -> Self {
        Self::Write(value)
    }
}

pub fn compile(
    target_arch: SeccompArch,
    conf: &SeccompForArch,
) -> Result<Vec<u8>, CompileError> {
    build_program(target_arch, conf)
        .map_err(Into::into)
        .and_then(|program| {
            let mut buffer = Vec::<u8>::new();
            program
                .into_iter()
                .try_for_each(|program| {
                    serialize_sock_filter(&mut buffer, &program)
                        .map_err(Into::into)
                })
                .map(|_| buffer)
        })
}

pub fn decompile(buffer: &[u8]) -> seccompiler::BpfProgram {
    buffer
        .chunks_exact(std::mem::size_of::<seccompiler::sock_filter>())
        .map(deserialize_sock_filter)
        .collect::<Vec<_>>()
}
