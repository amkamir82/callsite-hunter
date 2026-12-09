# callsite-hunter fuzzing image: AFL++ with LLVM, plus what common C libraries need to build.
FROM aflplusplus/aflplusplus:stable
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      cmake make pkg-config autoconf automake libtool autopoint gettext \
      zlib1g-dev libpng-dev libjpeg-dev libfreetype-dev libfontconfig-dev libwebp-dev libtiff-dev \
      liblzma-dev libbz2-dev libzstd-dev liblz4-dev libxml2-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
