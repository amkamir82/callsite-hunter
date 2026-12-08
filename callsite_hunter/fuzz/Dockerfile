# callsite-hunter fuzzing image: AFL++ with LLVM, plus what common C libraries need to build.
FROM aflplusplus/aflplusplus:stable
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      cmake make pkg-config autoconf automake libtool \
      zlib1g-dev libpng-dev libjpeg-dev libfreetype-dev libfontconfig-dev libwebp-dev libtiff-dev \
    && rm -rf /var/lib/apt/lists/*
