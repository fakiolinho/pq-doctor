# FreeBSD port

`security/pq-doctor` is the port skeleton ready for submission to the FreeBSD
ports tree. It builds from the release tag with `USES=cargo`, installs the
binary, bash/zsh/fish completions and the gzip man page, and uses the standard
`Makefile.crates`/`distinfo` checksum layout.

Copy `packaging/freebsd/security/pq-doctor` to `security/pq-doctor` in a
`freebsd-ports` checkout. The CI workflow `Packaging recipes` builds and
installs the port under real FreeBSD (15.1), runs `portlint -AC`, `make
check-plist`, `make package` and a binary smoke test.

To submit:

```bash
# from a freebsd-ports checkout (GitHub fork or git.FreeBSD.org):
git checkout -b pq-doctor
cp -R /path/to/pq-doctor/packaging/freebsd/security/pq-doctor security/pq-doctor
cd security/pq-doctor
portlint -AC
make -V PORTNAME
```

Open a pull request to `freebsd/freebsd-ports` (or a Bugzilla `ports` PR)
with the files from `security/pq-doctor/`: `Makefile`, `Makefile.crates`,
`distinfo`, `pkg-descr` (and no extra files). FreeBSD ports committers review
and commit new ports; a FreeBSD Bugzilla/Phabricator account or GitHub fork
with the PR is needed for the submission itself.

When releasing a new version, bump `DISTVERSION` in `Makefile`, refresh
`Makefile.crates` from the release tag's `Cargo.lock` (the same list as
`cargo-crates` in the ports framework) and refresh `distinfo` with
`make makesum` in the ports tree, then rerun the packaging CI workflow.
