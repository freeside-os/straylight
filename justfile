# Straylight Package Manager CLI targets
set dotenv-load := false

proj_dir := source_directory()
root_dir := proj_dir + "/.."
root_build := root_dir + "/build"
packages_dir := root_dir + "/packages"

# Build the straylight package manager CLI binary and sync with packages/straylight
build:
    @echo "=== [straylight] Building Straylight CLI ==="
    cargo test
    cargo build --release --bins
    mkdir -p "{{root_build}}"
    sudo chown "$(id -u):$(id -g)" "{{root_build}}" 2>/dev/null || true
    rm -f "{{root_build}}/straylight" "{{root_build}}/straylightd" "{{root_build}}/straylight-registry"
    cp target/release/straylight "{{root_build}}/straylight"
    cp target/release/straylightd "{{root_build}}/straylightd"
    cp target/release/straylight-registry "{{root_build}}/straylight-registry"
    @echo "=== [straylight] Packaging deterministic source tarball ==="
    tar \
        --exclude='.git' \
        --exclude='target' \
        --exclude='.straylight' \
        --exclude='.cargo' \
        --sort=name \
        --owner=0 \
        --group=0 \
        --numeric-owner \
        --mtime='@0' \
        -cf - -C "{{root_dir}}" straylight | gzip -n > "{{packages_dir}}/straylight/straylight-1.1.0.tar.gz"
    find "{{packages_dir}}/straylight" -maxdepth 1 -type f -name 'straylight-*.tar.gz' ! -name 'straylight-1.1.0.tar.gz' -delete
    @echo "=== [straylight] Updating packages/straylight/package.manifest ==="
    @checksum="$(sha256sum "{{packages_dir}}/straylight/straylight-1.1.0.tar.gz" | awk '{print $1}')" && \
        echo "New checksum: $checksum" && \
        sed -i -E "s/value = \"[a-f0-9]{64}\"/value = \"$checksum\"/g" "{{packages_dir}}/straylight/package.manifest"
    @echo "=== Build Completed! Binaries ready at build/straylight and build/straylightd ==="

# Run straylight unit and integration tests
test:
    @echo "=== [straylight] Running Straylight CLI Tests ==="
    cargo test

# Clean straylight build artifacts and target files
clean:
    @echo "=== [straylight] Purging Cargo target and build cache ==="
    cargo clean
    rm -rf .straylight
    rm -f "{{root_build}}/straylight" "{{root_build}}/straylightd" "{{root_build}}/straylight-registry"
