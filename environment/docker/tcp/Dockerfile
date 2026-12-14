# Linux/amd64 Ubuntu 24.04 TCP+TLS endpoint.
# Build context: experiments/endpoints/tcp/ with host CA bundle copied as build-ca.crt.
FROM ubuntu:24.04@sha256:77eb101c607d6e3d4f5ad0c8a02c2136c689b98aba1f359e6502ba517e5c57ec

ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1
RUN --mount=type=bind,source=build-ca.crt,target=/tmp/build-ca.crt \
    apt-get -o Acquire::https::CAInfo=/tmp/build-ca.crt -S 20261120T065016Z update \
    && apt-get -o Acquire::https::CAInfo=/tmp/build-ca.crt -S 20261120T065016Z install -y --no-install-recommends \
        nginx python3 python3-h2 openssl ca-certificates \
        iproute2 iputils-ping ethtool tcpdump procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/trp
COPY trp/__init__.py trp/pageload.py trp/schema.py trp/storage.py trp/sweep.py trp/validation.py /opt/trp/trp/
COPY tests/__init__.py tests/adapter_conformance.py tests/loopback_quiche.py tests/loopback_tcp.py /opt/trp/tests/
COPY clients/tcp-adapter/trp-tcp-adapter clients/tcp-adapter/plan.py clients/tcp-adapter/wire.py /opt/trp/clients/tcp-adapter/
COPY clients/tcp-adapter/nginx.conf /etc/trp/tcp-nginx.conf
RUN chmod 0755 /opt/trp/clients/tcp-adapter/trp-tcp-adapter \
    && ln -s /opt/trp/clients/tcp-adapter/trp-tcp-adapter /usr/local/bin/trp-tcp-adapter \
    && trp-tcp-adapter --help >/dev/null && python3 -m tests.loopback_tcp --help >/dev/null

ENTRYPOINT []
CMD ["/bin/bash"]
