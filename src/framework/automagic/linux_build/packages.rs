//! Find distribution debug packages using the release and build in the banner.

use std::io::Read;
use std::sync::LazyLock;

use regex::Regex;

use super::{BuildProgress, MAX_INDEX_BYTES, error, http};
use crate::Result;

pub(super) struct Kernel<'a> {
    pub release: &'a str,
    banner: &'a str,
    distro: Distro,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Distro {
    Ubuntu,
    Debian,
    Parrot,
    Kali,
    Fedora,
    Enterprise,
    Arch,
    Suse,
    Other,
}

impl<'a> Kernel<'a> {
    pub(super) fn parse(banner: &'a str) -> Option<Self> {
        let release = banner
            .strip_prefix("Linux version ")?
            .split_ascii_whitespace()
            .next()?;
        if release.len() > 128 || !release.bytes().next()?.is_ascii_digit() || !token(release) {
            return None;
        }
        let lower = banner.to_ascii_lowercase();
        let distro = if lower.contains("parrot") {
            Distro::Parrot
        } else if lower.contains("kali") {
            Distro::Kali
        } else if lower.contains("ubuntu") {
            Distro::Ubuntu
        } else if release
            .rsplit('.')
            .any(|part| numbered(part, "fc").is_some())
        {
            Distro::Fedora
        } else if release
            .rsplit('.')
            .any(|part| numbered(part, "el").is_some())
        {
            Distro::Enterprise
        } else if lower.contains("debian")
            || release.ends_with("-amd64")
            || release.ends_with("-686-pae")
        {
            Distro::Debian
        } else if release.contains("-arch") || release.ends_with("-lts") {
            Distro::Arch
        } else if lower.contains("suse") || release.ends_with("-default") {
            Distro::Suse
        } else {
            Distro::Other
        };
        Some(Self {
            release,
            banner,
            distro,
        })
    }

    pub(super) fn debuginfod(&self) -> &'static [&'static str] {
        match self.distro {
            Distro::Ubuntu => &[
                "https://debuginfod.ubuntu.com",
                "https://debuginfod.elfutils.org",
            ],
            Distro::Debian | Distro::Parrot | Distro::Kali => &[
                "https://debuginfod.debian.net",
                "https://debuginfod.elfutils.org",
            ],
            Distro::Fedora | Distro::Enterprise => &[
                "https://debuginfod.fedoraproject.org",
                "https://debuginfod.elfutils.org",
            ],
            Distro::Arch => &["https://debuginfod.archlinux.org"],
            Distro::Suse => &["https://debuginfod.opensuse.org"],
            Distro::Other => &["https://debuginfod.elfutils.org"],
        }
    }

    fn debian_version(&self) -> Option<&str> {
        static VERSION: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?:Debian|Parrot|Kali) ([0-9][A-Za-z0-9.+~:-]*) \(").unwrap()
        });
        VERSION
            .captures(self.banner)?
            .get(1)
            .map(|value| value.as_str())
    }

    fn ubuntu_build(&self) -> Option<String> {
        let build = self
            .banner
            .rsplit_once('#')?
            .1
            .split_ascii_whitespace()
            .next()?;
        let (number, suffix) = build.split_once("-Ubuntu")?;
        let build = format!("{number}{suffix}");
        if !build.bytes().next()?.is_ascii_digit() || !token(&build) {
            return None;
        }
        let mut parts = self.release.split('-');
        let base = parts.next()?;
        let abi = parts.next()?;
        Some(format!("{base}-{abi}.{build}"))
    }

    fn debian_arch(&self) -> Option<&str> {
        let target = self.release.rsplit('-').next().unwrap_or(self.release);
        match target {
            "amd64" | "arm64" | "riscv64" | "ppc64el" | "s390x" => Some(target),
            "686" | "pae" => Some("i386"),
            _ if self.banner.contains("x86_64-linux-gnu") => Some("amd64"),
            _ if self.banner.contains("aarch64-linux-gnu") => Some("arm64"),
            _ if self.banner.contains("i686-linux-gnu") => Some("i386"),
            _ => None,
        }
    }

    pub(super) fn package_urls(&self, progress: &mut dyn FnMut(BuildProgress)) -> Vec<Package> {
        let mut packages = Vec::new();
        let roots: &[&str] = match self.distro {
            Distro::Ubuntu => &["https://ddebs.ubuntu.com/pool/main/l/"],
            Distro::Debian => &[
                "https://deb.debian.org/debian/pool/main/l/",
                "https://deb.debian.org/debian-security/pool/updates/main/l/",
                "https://archive.debian.org/debian/pool/main/l/",
            ],
            Distro::Parrot => &["https://deb.parrot.sh/parrot/pool/main/l/"],
            Distro::Kali => &["https://kali.download/kali/pool/main/l/"],
            Distro::Fedora | Distro::Enterprise => return self.rpm_urls(),
            _ => return packages,
        };
        let linux = format!("linux-image-{}", self.release);
        let names = if self.distro == Distro::Ubuntu {
            vec![
                format!("linux-image-unsigned-{}-dbgsym", self.release),
                format!("{linux}-dbgsym"),
            ]
        } else {
            vec![format!("{linux}-dbg")]
        };
        let build = if self.distro == Distro::Ubuntu {
            self.ubuntu_build()
        } else {
            self.debian_version().map(str::to_owned)
        };
        let arch = self.debian_arch();
        for root in roots {
            for pool in self.pools() {
                let url = format!("{root}{pool}/");
                progress(BuildProgress::FindingPackages);
                match read_index(&url) {
                    Ok(index) => {
                        packages.extend(debs_in_index(&index, &url, &names, build.as_deref(), arch))
                    }
                    Err(error) => log::debug!("Debug package index {url}: {error}"),
                }
            }
            if packages.iter().any(|package| package.version_matches) {
                break;
            }
        }
        if self.distro == Distro::Debian
            && !packages.iter().any(|package| package.version_matches)
            && let Some(version) = build.as_deref()
        {
            packages.extend(snapshot_packages(&names[0], version, arch));
        }
        packages.sort_by_key(|package| !package.version_matches);
        packages.dedup_by(|a, b| a.url == b.url);
        packages.truncate(4);
        packages
    }

    fn pools(&self) -> Vec<String> {
        let mut pools = vec!["linux".into()];
        if self.distro != Distro::Ubuntu {
            return pools;
        }
        let series = self
            .release
            .split('.')
            .take(2)
            .collect::<Vec<_>>()
            .join(".");
        if let Some(flavour) = self.release.split('-').nth(2)
            && [
                "aws", "azure", "gcp", "gke", "ibm", "oracle", "oem", "raspi", "kvm",
            ]
            .contains(&flavour)
        {
            pools.insert(0, format!("linux-{flavour}-{series}"));
            pools.insert(0, format!("linux-{flavour}"));
        }
        pools.push(format!("linux-hwe-{series}"));
        pools
    }

    fn rpm_urls(&self) -> Vec<Package> {
        let Some((nvr, arch)) = self.release.rsplit_once('.') else {
            return Vec::new();
        };
        let Some((version, revision)) = nvr.split_once('-') else {
            return Vec::new();
        };
        if !["x86_64", "aarch64", "i686", "ppc64le", "s390x"].contains(&arch) {
            return Vec::new();
        }
        let file = format!("kernel-debuginfo-{}.rpm", self.release);
        let mut urls = Vec::new();
        if self.distro == Distro::Fedora {
            urls.push(format!("https://kojipkgs.fedoraproject.org/packages/kernel/{version}/{revision}/{arch}/{file}"));
            if let Some(major) = revision.split('.').find_map(|part| numbered(part, "fc")) {
                for root in [
                    "https://download.fedoraproject.org/pub/fedora/linux",
                    "https://archives.fedoraproject.org/pub/archive/fedora/linux",
                ] {
                    urls.push(format!(
                        "{root}/updates/{major}/Everything/{arch}/debug/Packages/k/{file}"
                    ));
                    urls.push(format!(
                        "{root}/releases/{major}/Everything/{arch}/debug/tree/Packages/k/{file}"
                    ));
                }
            }
        } else if let Some(major) = revision.split('.').find_map(|part| numbered(part, "el")) {
            if let Some(minor) = revision.split('.').find_map(|part| {
                part.strip_prefix(&format!("el{major}_"))?
                    .parse::<u16>()
                    .ok()
            }) {
                urls.push(format!("https://dl.rockylinux.org/vault/rocky/{major}.{minor}/BaseOS/{arch}/debug/tree/Packages/k/{file}"));
                urls.push(format!("https://vault.almalinux.org/{major}.{minor}/BaseOS/debug/{arch}/Packages/{file}"));
            }
            if major >= 9 {
                urls.push(format!("https://mirror.stream.centos.org/{major}-stream/BaseOS/{arch}/debug/tree/Packages/{file}"));
            }
            urls.extend([
                format!("https://debuginfo.centos.org/{major}/{arch}/{file}"),
                format!("https://debuginfo.centos.org/{major}/{arch}/Packages/{file}"),
                format!("https://vault.centos.org/{major}-stream/BaseOS/{arch}/debug/tree/Packages/{file}"),
            ]);
        }
        urls.into_iter()
            .map(|url| Package {
                url,
                kind: PackageKind::Rpm,
                version_matches: true,
            })
            .collect()
    }
}

fn numbered(part: &str, prefix: &str) -> Option<u16> {
    part.strip_prefix(prefix)?.split('_').next()?.parse().ok()
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+_~-".contains(&byte))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PackageKind {
    Deb,
    Rpm,
}

pub(super) struct Package {
    pub url: String,
    pub kind: PackageKind,
    version_matches: bool,
}

fn read_index(url: &str) -> Result<String> {
    let mut bytes = Vec::new();
    http(url, false)?
        .into_body()
        .into_reader()
        .take(MAX_INDEX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INDEX_BYTES {
        return Err(error("Package index exceeds the download limit"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn debs_in_index(
    index: &str,
    root: &str,
    names: &[String],
    build: Option<&str>,
    arch: Option<&str>,
) -> Vec<Package> {
    static LINKS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"href\s*=\s*["']([^"']+)["']"#).unwrap());
    let mut packages = Vec::new();
    for link in LINKS.captures_iter(index) {
        let file = link.get(1).unwrap().as_str();
        if !token(file) {
            continue;
        }
        let Some((name, details)) = file.split_once('_') else {
            continue;
        };
        let Some((version, suffix)) = details.rsplit_once('_') else {
            continue;
        };
        let Some((target, "deb" | "ddeb")) = suffix.split_once('.') else {
            continue;
        };
        if !names.iter().any(|expected| expected == name) || arch.is_some_and(|arch| arch != target)
        {
            continue;
        }
        let version_matches = build.is_some_and(|build| {
            version == build
                || version
                    .strip_prefix(build)
                    .is_some_and(|rest| rest.starts_with('~') || rest.starts_with('+'))
        });
        packages.push(Package {
            url: format!("{root}{file}"),
            kind: PackageKind::Deb,
            version_matches,
        });
    }
    packages
}

fn snapshot_packages(name: &str, version: &str, arch: Option<&str>) -> Vec<Package> {
    use serde::Deserialize;
    #[derive(Deserialize)]
    struct Index {
        result: Vec<Entry>,
    }
    #[derive(Deserialize)]
    struct Entry {
        architecture: String,
        hash: String,
    }
    if !token(version) {
        return Vec::new();
    }
    let url = format!("https://snapshot.debian.org/mr/binary/{name}/{version}/binfiles");
    let index = read_index(&url).and_then(|body| Ok(serde_json::from_str::<Index>(&body)?));
    match index {
        Ok(index) => index
            .result
            .into_iter()
            .filter(|entry| {
                arch.is_none_or(|arch| arch == entry.architecture)
                    && entry.hash.len() == 40
                    && entry.hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            .map(|entry| Package {
                url: format!("https://snapshot.debian.org/file/{}", entry.hash),
                kind: PackageKind::Deb,
                version_matches: true,
            })
            .collect(),
        Err(error) => {
            log::debug!("Debian snapshot package query: {error}");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_exact_release_and_prefer_the_banner_build() {
        let hwe = Kernel::parse("Linux version 6.8.0-101-generic (buildd@host) (x86_64-linux-gnu-gcc-13) #101~22.04.1-Ubuntu SMP").unwrap();
        assert_eq!(hwe.ubuntu_build().as_deref(), Some("6.8.0-101.101~22.04.1"));
        let kernel = Kernel::parse(
            "Linux version 6.8.0-101-generic (x86_64-linux-gnu-gcc-13) #101-Ubuntu SMP",
        )
        .unwrap();
        assert_eq!(kernel.ubuntu_build().as_deref(), Some("6.8.0-101.101"));
        let index = r#"
            <a href="linux-image-unsigned-6.8.0-101-generic-dbgsym_6.8.0-101.101~22.04.1_amd64.ddeb">
            <a href="linux-image-unsigned-6.8.0-101-generic-dbgsym_6.8.0-101.1010_amd64.ddeb">
            <a href="linux-image-unsigned-6.8.0-101-generic-dbgsym_6.8.0-101.101_arm64.ddeb">
            <a href="//other.example/linux-image-unsigned-6.8.0-101-generic-dbgsym_6.8.0-101.101_amd64.ddeb">
        "#;
        let names = [format!("linux-image-unsigned-{}-dbgsym", kernel.release)];
        let matches = debs_in_index(
            index,
            "https://example.test/",
            &names,
            kernel.ubuntu_build().as_deref(),
            kernel.debian_arch(),
        );
        assert_eq!(matches.len(), 2);
        assert!(matches[0].version_matches);
        assert!(!matches[1].version_matches);
    }

    #[test]
    fn recognize_parrot_and_exact_rpm_names() {
        let parrot = Kernel::parse("Linux version 6.1.0-38-amd64 (team@parrot) #1 SMP PREEMPT_DYNAMIC Debian 6.1.147-1 (2025-08-02)").unwrap();
        assert_eq!(parrot.distro, Distro::Parrot);
        assert_eq!(parrot.debian_version(), Some("6.1.147-1"));
        let centos =
            Kernel::parse("Linux version 3.10.0-1160.119.1.el7.x86_64 (mockbuild@host) #1 SMP")
                .unwrap();
        assert_eq!(
            centos.rpm_urls()[0].url,
            "https://debuginfo.centos.org/7/x86_64/kernel-debuginfo-3.10.0-1160.119.1.el7.x86_64.rpm"
        );
        let fedora =
            Kernel::parse("Linux version 6.14.8-300.fc42.x86_64 (mockbuild@host) #1 SMP").unwrap();
        assert_eq!(
            fedora.rpm_urls()[0].url,
            "https://kojipkgs.fedoraproject.org/packages/kernel/6.14.8/300.fc42/x86_64/kernel-debuginfo-6.14.8-300.fc42.x86_64.rpm"
        );
        assert!(Kernel::parse("Linux version 6.1.0-../../file").is_none());
    }
}
