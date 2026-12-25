PORTNAME=	pq-doctor
DISTVERSIONPREFIX=	v
DISTVERSION=	0.61.0
CATEGORIES=	security

MAINTAINER=	fakiolinho@users.noreply.github.com
COMMENT=	Post-quantum readiness audit for servers, endpoints and containers
WWW=		https://fakiolinho.github.io/pq-doctor/

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

USES=		cargo
USE_GITHUB=	yes
GH_ACCOUNT=	fakiolinho

CARGO_BUILD_ARGS=	--locked
CARGO_INSTALL_ARGS=	--locked

PLIST_FILES=	bin/pq-doctor \
		share/bash-completion/completions/pq-doctor \
		share/fish/vendor_completions.d/pq-doctor.fish \
		share/man/man1/pq-doctor.1.gz \
		share/zsh/site-functions/_pq-doctor
PORTDOCS=	CHANGELOG.md README.md
OPTIONS_DEFINE=	DOCS

post-install:
	@${MKDIR} ${STAGEDIR}${PREFIX}/share/bash-completion/completions \
		${STAGEDIR}${PREFIX}/share/zsh/site-functions \
		${STAGEDIR}${PREFIX}/share/fish/vendor_completions.d \
		${STAGEDIR}${PREFIX}/share/man/man1
	${STAGEDIR}${PREFIX}/bin/pq-doctor completions bash > ${STAGEDIR}${PREFIX}/share/bash-completion/completions/pq-doctor
	${STAGEDIR}${PREFIX}/bin/pq-doctor completions zsh > ${STAGEDIR}${PREFIX}/share/zsh/site-functions/_pq-doctor
	${STAGEDIR}${PREFIX}/bin/pq-doctor completions fish > ${STAGEDIR}${PREFIX}/share/fish/vendor_completions.d/pq-doctor.fish
	${STAGEDIR}${PREFIX}/bin/pq-doctor man > ${STAGEDIR}${PREFIX}/share/man/man1/pq-doctor.1
	${GZIP_CMD} ${STAGEDIR}${PREFIX}/share/man/man1/pq-doctor.1

post-install-DOCS-on:
	@${MKDIR} ${STAGEDIR}${DOCSDIR}
	${INSTALL_DATA} ${PORTDOCS:S|^|${WRKSRC}/|} ${STAGEDIR}${DOCSDIR}

.include <bsd.port.mk>
