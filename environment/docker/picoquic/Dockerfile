FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS builder
ENV DEBIAN_FRONTEND=noninteractive
RUN --mount=type=bind,source=build-ca.crt,target=/tmp/build-ca.crt \
    apt-get -o Acquire::https::CAInfo=/tmp/build-ca.crt -S 20261211T060000Z update \
    && apt-get -o Acquire::https::CAInfo=/tmp/build-ca.crt -S 20261211T060000Z install -y --no-install-recommends \
        build-essential cmake git pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git clone https://github.com/h2o/picotls.git \
    && cd picotls \
    && git checkout --detach e446233b4100ebcdec60901c05bfb7f4cd369c5d \
    && git submodule update --init --recursive \
    && cmake -DWITH_BROTLI=OFF . \
    && make -j"$(nproc)"
RUN git clone https://github.com/private-octopus/picoquic.git \
    && cd picoquic \
    && git checkout --detach 3fc2837696fbd7f618fe7b835aee961dd28290c9 \
    && cmake . \
    && make -j"$(nproc)" picoquicdemo

FROM privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce
COPY --from=builder --chmod=755 /src/picoquic/picoquicdemo /picoquic/picoquicdemo
