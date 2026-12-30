%global debug_package %{nil}

Name:           pq-doctor
Version:        0.65.4
Release:        1%{?dist}
Summary:        Post-quantum readiness audit for servers, endpoints, containers and cloud
License:        MIT
URL:            https://fakiolinho.github.io/pq-doctor/
Source0:        https://github.com/fakiolinho/pq-doctor/archive/refs/tags/v%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz

BuildRequires:  cargo
BuildRequires:  rust >= 1.89
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  cmake
BuildRequires:  make
BuildRequires:  pkgconfig

%description
pq-doctor audits hosts, endpoints, containers, Kubernetes, cloud accounts and
source code for post-quantum readiness. It checks whether each layer negotiates
hybrid ML-KEM key exchange, grades certificate/SSH signature algorithms, and
prints a step-by-step fix plan for every layer that is still classical.
Read-only and offline by default; online probing and cloud CLIs are opt-in.

%prep
%autosetup -n %{name}-%{version}
tar -xzf %{SOURCE1}
mkdir -p .cargo
cat > .cargo/config.toml <<CONFIG
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
CONFIG

%build
export CARGO_HOME=%{_builddir}/cargo-home
cargo build --release --locked --offline

%install
install -Dpm 0755 target/release/pq-doctor %{buildroot}%{_bindir}/pq-doctor
install -d %{buildroot}%{_datadir}/bash-completion/completions \
  %{buildroot}%{_datadir}/zsh/site-functions \
  %{buildroot}%{_datadir}/fish/vendor_completions.d \
  %{buildroot}%{_mandir}/man1
%{buildroot}%{_bindir}/pq-doctor completions bash > %{buildroot}%{_datadir}/bash-completion/completions/pq-doctor
%{buildroot}%{_bindir}/pq-doctor completions zsh > %{buildroot}%{_datadir}/zsh/site-functions/_pq-doctor
%{buildroot}%{_bindir}/pq-doctor completions fish > %{buildroot}%{_datadir}/fish/vendor_completions.d/pq-doctor.fish
%{buildroot}%{_bindir}/pq-doctor man | gzip -9n > %{buildroot}%{_mandir}/man1/pq-doctor.1.gz

%check
%{buildroot}%{_bindir}/pq-doctor --version
%{buildroot}%{_bindir}/pq-doctor --brief --offline >/dev/null

%files
%license LICENSE
%doc CHANGELOG.md README.md
%{_bindir}/pq-doctor
%{_datadir}/bash-completion/completions/pq-doctor
%{_datadir}/zsh/site-functions/_pq-doctor
%{_datadir}/fish/vendor_completions.d/pq-doctor.fish
%{_mandir}/man1/pq-doctor.1.gz

%changelog
* Thu Dec 31 2026 Marios Fakiolas <fakiolinho@users.noreply.github.com> - 0.65.4-1
- Update to 0.65.4
* Wed Dec 30 2026 Marios Fakiolas <fakiolinho@users.noreply.github.com> - 0.65.3-1
- Update to 0.65.3
* Wed Dec 30 2026 Marios Fakiolas <fakiolinho@users.noreply.github.com> - 0.65.1-1
- Update to 0.65.1
* Wed Dec 30 2026 Marios Fakiolas <fakiolinho@users.noreply.github.com> - 0.65.0-1
- Update to 0.65.0
* Wed Dec 30 2026 Marios Fakiolas <fakiolinho@users.noreply.github.com> - 0.64.0-1
- Update to 0.64.0
* Fri Dec 25 2026 Marios Fakiolas <fakiolinho@users.noreply.github.com> - 0.61.0-1
- Update to 0.61.0
* Fri Dec 25 2026 Marios Fakiolas <fakiolinho@users.noreply.github.com> - 0.60.0-1
- Initial package for Fedora and EPEL
