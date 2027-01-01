FROM ghcr.io/almalinux/10-minimal:10.3

LABEL maintainer="OWASP Foundation" \
      org.opencontainers.image.authors="Team AppThreat <cloud@appthreat.com>" \
      org.opencontainers.image.source="https://github.com/owasp-dep-scan/dep-scan" \
      org.opencontainers.image.url="https://owasp.org/www-project-dep-scan" \
      org.opencontainers.image.version="7.0.x" \
      org.opencontainers.image.vendor="owasp-dep-scan" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.title="dep-scan" \
      org.opencontainers.image.description="Fully open-source security audit tool for project dependencies based on known vulnerabilities and advisories" \
      org.opencontainers.docker.cmd="docker run --rm -v /tmp:/tmp -v $(pwd):/app:rw -t ghcr.io/owasp-dep-scan/dep-scan depscan scan"

ARG TARGETPLATFORM
ARG JAVA_VERSION=27.0.1.1+4-tem
ARG MAVEN_VERSION=3.10.3
ARG GRADLE_VERSION=9.9.4
ARG PYTHON_VERSION=3.14
ARG GO_VERSION=1.27.5
# dosai ships as self-contained single-file builds per architecture; the
# -full assets bundle the .NET runtime, so the image needs no dotnet.
ARG DOSAI_VERSION=5.1.0
# edga is the C and C++ front end atom uses when it is on PATH.
ARG EDGA_VERSION=0.4.1

# atom-parsetools is installed beside cdxgen rather than inside it, so that its
# commands are on PATH. GLOBAL_NODE_MODULES_PATH tells cdxgen to look there.
# atom is installed the same way, at the version cdxgen pins. cdxgen
# prefers a copy of its own, so the build removes that copy.
#
# The build runs the tools as root, and kosi unpacks the JDK into /tmp/kosi-jdk
# with permissions the owasp user cannot read. The build empties /tmp for that
# reason, or kosi's resolved tier would fail in the image.
ENV GOPATH=/opt/app-root/go \
    GO_VERSION=$GO_VERSION \
    JAVA_VERSION=$JAVA_VERSION \
    MAVEN_VERSION=$MAVEN_VERSION \
    GRADLE_VERSION=$GRADLE_VERSION \
    UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    GRADLE_OPTS="-Dorg.gradle.daemon=false" \
    JAVA_HOME="/opt/java/${JAVA_VERSION}" \
    MAVEN_HOME="/opt/maven/${MAVEN_VERSION}" \
    GRADLE_HOME="/opt/gradle/${GRADLE_VERSION}" \
    COMPOSER_ALLOW_SUPERUSER=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING="utf-8" \
    PYTHON_CMD=/usr/bin/python3 \
    CDXGEN_NO_BANNER=true \
    CDXGEN_CMD=cdxgen \
    DOSAI_CMD=/usr/local/bin/dosai-full \
    GLOBAL_NODE_MODULES_PATH=/usr/local/lib/node_modules
ENV PATH=/opt/dep-scan/.venv/bin:${PATH}:${JAVA_HOME}/bin:${MAVEN_HOME}/bin:${GRADLE_HOME}/bin:${GOPATH}/bin:/usr/local/go/bin:/root/.local/bin

COPY . /opt/dep-scan

RUN set -e; \
    ARCH_NAME="$(rpm --eval '%{_arch}')"; \
    url=; \
    case "${ARCH_NAME##*-}" in \
        'x86_64') \
            GOBIN_VERSION='amd64'; \
            DOSAI_SHA256='81bf527ec7117db75da72500b350ebd203f19e9dd1a9d765f8193df7d5ce6f05'; \
            EDGA_SHA256='98da98ef89217dae9fc7a3c8825996c1c86b6263b88b089cfbc850bc8c997f3b'; \
            ;; \
        'aarch64') \
            GOBIN_VERSION='arm64'; \
            DOSAI_SHA256='a9107e329056f7a9fada8e2fc4af9394bcbfaca943ac6e96de5a4df256611d6b'; \
            EDGA_SHA256='77546e8c67be047fac365083b9ab0dc9caf73b6a347f530e000f5a7d43475d69'; \
            ;; \
        *) echo >&2 "error: unsupported architecture: '$ARCH_NAME'"; exit 1 ;; \
    esac; \
    printf 'retry = 5\nretry-delay = 10\nretry-connrefused\n' > /root/.curlrc; \
    microdnf update -y && microdnf install -y php php-curl php-zip php-bcmath php-json php-pear php-mbstring php-devel make gcc git-core \
        python3 python3-devel python3-pip diffutils openssl libicu \
        pcre2 which tar zip unzip sudo nodejs24 nodejs24-npm ncurses glibc-common glibc-all-langpacks \
    && ln -sf /usr/bin/node-24 /usr/local/bin/node \
    && ln -sf /usr/bin/npm-24 /usr/local/bin/npm \
    && ln -sf /usr/bin/npx-24 /usr/local/bin/npx \
    && python3 --version \
    && node --version \
    && curl -s "https://get.sdkman.io" | bash \
    && source "$HOME/.sdkman/bin/sdkman-init.sh" \
    && echo -e "sdkman_auto_answer=true\nsdkman_selfupdate_feature=false\nsdkman_auto_env=true\nsdkman_curl_connect_timeout=20\nsdkman_curl_max_time=0" >> $HOME/.sdkman/etc/config \
    && sdk install java $JAVA_VERSION \
    && sdk install gradle $GRADLE_VERSION \
    && mv /root/.sdkman/candidates/* /opt/ \
    && rm -rf /root/.sdkman \
    && for maven_url in "https://dlcdn.apache.org/maven/maven-3/${MAVEN_VERSION}/binaries" "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries" "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/${MAVEN_VERSION}"; do \
        curl -fsSL --fail-early --connect-timeout 20 --retry 3 -o /tmp/maven.tar.gz "${maven_url}/apache-maven-${MAVEN_VERSION}-bin.tar.gz" -o /tmp/maven.sha512 "${maven_url}/apache-maven-${MAVEN_VERSION}-bin.tar.gz.sha512" && break; \
    done \
    && echo "$(cut -d' ' -f1 /tmp/maven.sha512)  /tmp/maven.tar.gz" | sha512sum -c - \
    && mkdir -p "/opt/maven/${MAVEN_VERSION}" \
    && tar -C "/opt/maven/${MAVEN_VERSION}" --strip-components=1 -xzf /tmp/maven.tar.gz \
    && rm /tmp/maven.tar.gz /tmp/maven.sha512 \
    && "/opt/maven/${MAVEN_VERSION}/bin/mvn" --version \
    && curl -LO "https://dl.google.com/go/go${GO_VERSION}.linux-${GOBIN_VERSION}.tar.gz" \
    && tar -C /usr/local -xzf go${GO_VERSION}.linux-${GOBIN_VERSION}.tar.gz \
    && rm go${GO_VERSION}.linux-${GOBIN_VERSION}.tar.gz \
    && npm install -g --ignore-scripts @cdxgen/cdxgen@13.12.1 @appthreat/atom@4.0.13 @appthreat/atom-parsetools@2.0.9 \
    && rm -rf /usr/local/lib/node_modules/@cdxgen/cdxgen/node_modules/@appthreat/atom* \
    && curl -fsSLo /tmp/dosai-full "https://github.com/owasp-dep-scan/dosai/releases/download/v${DOSAI_VERSION}/Dosai-linux-${GOBIN_VERSION}-full" \
    && echo "${DOSAI_SHA256}  /tmp/dosai-full" | sha256sum -c - \
    && install -m 0755 /tmp/dosai-full /usr/local/bin/dosai-full \
    && rm /tmp/dosai-full \
    && curl -fsSLo /tmp/edga "https://github.com/AppThreat/edga/releases/download/v${EDGA_VERSION}/edga-linux-${GOBIN_VERSION}" \
    && echo "${EDGA_SHA256}  /tmp/edga" | sha256sum -c - \
    && install -m 0755 /tmp/edga /usr/local/bin/edga \
    && rm /tmp/edga \
    && edga --version \
    && cdxgen --version \
    && useradd -ms /bin/bash owasp \
    && pecl channel-update pecl.php.net \
    && pecl install timezonedb \
    && echo 'extension=timezonedb.so' >> /etc/php.ini \
    && curl -Lo composer-setup.php "https://getcomposer.org/installer" \
    && php composer-setup.php \
    && mv composer.phar /usr/local/bin/composer \
    && rm composer-setup.php \
    && python3 -m pip install pipenv certifi \
    && curl -LsSf https://astral.sh/uv/install.sh | sh \
    && cd /opt/dep-scan \
    && uv sync --python ${PYTHON_VERSION} --all-extras --all-packages --no-dev \
    && uv cache clean \
    && depscan --help \
    && cdxgen --help \
    && atom-tools --help \
    && which astgen \
    && which phpastgen \
    && test -z "$(command -v dotnet)" \
    && dosai-full --version \
    && depscan doctor --format json > /tmp/doctor.json \
    && python3 -c 'import json; t = {t["name"]: t for t in json.load(open("/tmp/doctor.json"))["tools"]}; bad = [n for n in ("atom", "edga") if not t[n]["path"] or t[n]["reason"]]; assert not bad, bad; assert t["atom"]["version"] == "4.0.13", t["atom"]; print("edga", t["edga"]["version"], "with atom", t["atom"]["version"])' \
    && rm /tmp/doctor.json \
    && node -e 'import(process.env.GLOBAL_NODE_MODULES_PATH + "/@cdxgen/cdxgen/lib/inventory/atomUtils.js").then((m) => { const found = { "php-parse": m.resolvePhpParseBin(), phpastgen: m.resolvePhpAstgenBin(), "scalasem.js": m.parsetoolsFile("scalasem.js") }; const missing = Object.keys(found).filter((name) => !found[name]); if (m.getAtomCommand() !== "atom") { console.error("cdxgen would start " + m.getAtomCommand()); process.exit(1); } if (missing.length) { console.error("cdxgen cannot find " + missing.join(", ") + " from atom-parsetools"); process.exit(1); } }).catch((e) => { console.error(e); process.exit(1); })' \
    && rm ~/.local/bin/uv ~/.local/bin/uvx \
    && npm cache clean --force \
    && rm -rf /root/.npm /root/.cache /root/.curlrc /tmp/* \
    && chown -R owasp:owasp /opt \
    && chmod a-w -R /opt \
    && rm -rf /var/cache/yum \
    && microdnf clean all
USER owasp
WORKDIR /app
CMD [ "depscan", "scan" ]
