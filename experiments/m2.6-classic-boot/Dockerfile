FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends \
    make gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu gcc libc6-dev cmake ninja-build \
    cpio device-tree-compiler libxml2-utils python3 python3-jinja2 python3-yaml python3-ply \
    python3-six python3-setuptools python3-jsonschema python3-pyelftools python3-lxml \
    python3-pip python3-wheel ca-certificates git
RUN apt-get install -y --no-install-recommends g++-aarch64-linux-gnu python3-future python3-packaging python3-typing-extensions python3-libarchive-c
RUN echo "pyfdt==0.3 --hash=sha256:61601c2005ff394a25a6c84c6da2088bbf888328038400d27e4eeb1b04b9f4f0" | pip3 install --break-system-packages --no-cache-dir --no-deps --require-hashes -r /dev/stdin
