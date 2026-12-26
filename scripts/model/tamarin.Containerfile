# Tamarin and Maude for hosts without them: `scripts/model.sh` builds and uses this image when
# tamarin-prover isn't on PATH or in target/tools/bin. The base image is pinned by digest;
# Tamarin and Maude by version and checksum (install-tamarin.sh).
FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip libgmp10 libffi8 zlib1g \
 && rm -rf /var/lib/apt/lists/*
COPY install-tamarin.sh /tmp/install-tamarin.sh
RUN /tmp/install-tamarin.sh /usr/local && rm /tmp/install-tamarin.sh
# Tamarin prints its formulas with Unicode symbols, which fail under the image's POSIX locale.
ENV LANG=C.UTF-8
WORKDIR /src
