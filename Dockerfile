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
ARG JAVA_VERSION=26.0.2.1+1-tem
ARG MAVEN_VERSION=3.10.3
ARG GRADLE_VERSION=9.9.1
ARG PYTHON_VERSION=3.14
ARG GO_VERSION=1.27.4

# atom-parsetools is installed beside cdxgen rather than inside it, so that its
# commands are on PATH. GLOBAL_NODE_MODULES_PATH tells cdxgen to look there.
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
    GLOBAL_NODE_MODULES_PATH=/usr/local/lib/node_modules
ENV PATH=/opt/dep-scan/.venv/bin:${PATH}:${JAVA_HOME}/bin:${MAVEN_HOME}/bin:${GRADLE_HOME}/bin:${GOPATH}/bin:/usr/local/go/bin:/root/.local/bin

COPY . /opt/dep-scan

RUN set -e; \
    ARCH_NAME="$(rpm --eval '%{_arch}')"; \
    url=; \
    case "${ARCH_NAME##*-}" in \
        'x86_64') \
            GOBIN_VERSION='amd64'; \
            ;; \
        'aarch64') \
            GOBIN_VERSION='arm64'; \
            ;; \
        *) echo >&2 "error: unsupported architecture: '$ARCH_NAME'"; exit 1 ;; \
    esac; \
    microdnf update -y && microdnf install -y php php-curl php-zip php-bcmath php-json php-pear php-mbstring php-devel make gcc git-core \
        python3 python3-devel python3-pip diffutils openssl \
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
    && curl -fsSLo /tmp/maven.tar.gz "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz" \
    && echo "$(curl -fsSL "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz.sha512" | cut -d' ' -f1)  /tmp/maven.tar.gz" | sha512sum -c - \
    && mkdir -p "/opt/maven/${MAVEN_VERSION}" \
    && tar -C "/opt/maven/${MAVEN_VERSION}" --strip-components=1 -xzf /tmp/maven.tar.gz \
    && rm /tmp/maven.tar.gz \
    && "/opt/maven/${MAVEN_VERSION}/bin/mvn" --version \
    && curl -LO "https://dl.google.com/go/go${GO_VERSION}.linux-${GOBIN_VERSION}.tar.gz" \
    && tar -C /usr/local -xzf go${GO_VERSION}.linux-${GOBIN_VERSION}.tar.gz \
    && rm go${GO_VERSION}.linux-${GOBIN_VERSION}.tar.gz \
    && mkdir /tmp/cdxgen-src && git -C /tmp/cdxgen-src init --quiet && git -C /tmp/cdxgen-src fetch --quiet --depth 1 https://github.com/cdxgen/cdxgen.git 8aaa52712e7cf6ae2c1e9666140e658abf196f8d && git -C /tmp/cdxgen-src checkout --quiet FETCH_HEAD && (cd /tmp/cdxgen-src && npm pack --silent --ignore-scripts --pack-destination /tmp >/dev/null) && npm install -g /tmp/cdxgen-cdxgen-*.tgz @appthreat/atom-parsetools@2.0.7 && rm -rf /tmp/cdxgen-src /tmp/cdxgen-cdxgen-*.tgz \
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
    && node -e 'import(process.env.GLOBAL_NODE_MODULES_PATH + "/@cdxgen/cdxgen/lib/inventory/atomUtils.js").then((m) => { const found = { "php-parse": m.resolvePhpParseBin(), phpastgen: m.resolvePhpAstgenBin(), "scalasem.js": m.parsetoolsFile("scalasem.js") }; const missing = Object.keys(found).filter((name) => !found[name]); if (missing.length) { console.error("cdxgen cannot find " + missing.join(", ") + " from atom-parsetools"); process.exit(1); } }).catch((e) => { console.error(e); process.exit(1); })' \
    && rm ~/.local/bin/uv ~/.local/bin/uvx \
    && npm cache clean --force \
    && rm -rf /root/.npm /root/.cache \
    && chown -R owasp:owasp /opt \
    && chmod a-w -R /opt \
    && rm -rf /var/cache/yum \
    && microdnf clean all
USER owasp
WORKDIR /app
CMD [ "depscan", "scan" ]
