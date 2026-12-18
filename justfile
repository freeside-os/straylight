# Straylight Package Manager CLI targets
set dotenv-load := false

proj_dir := source_directory()
root_dir := proj_dir + "/.."
root_build := root_dir + "/build"

# Build the straylight package manager CLI binary
build:
    @echo "=== [straylight] Building Straylight CLI ==="
    cargo test
    cargo build --release --bins
    mkdir -p "{{root_build}}"
    sudo chown "$(id -u):$(id -g)" "{{root_build}}" 2>/dev/null || true
    rm -f "{{root_build}}/straylight" "{{root_build}}/straylightd"
    cp target/release/straylight "{{root_build}}/straylight"
    cp target/release/straylightd "{{root_build}}/straylightd"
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
    rm -f "{{root_build}}/straylight"
