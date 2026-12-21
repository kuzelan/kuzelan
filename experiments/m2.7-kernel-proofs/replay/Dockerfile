FROM kuzelan-m26:local
# Poly/ML's polyc links host executables even when the kernel is cross-compiled.
RUN apt-get update && apt-get install -y --no-install-recommends g++ libgmp-dev rsync debianutils \
    && g++ --version
