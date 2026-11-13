# Straylight Package Manager CLI targets
set dotenv-load := false

proj_dir := source_directory()
root_dir := proj_dir + "/.."
root_build := root_dir + "/build"

export RUSTFLAGS := "-L " + proj_dir + "/lib"

# Build the straylight package manager CLI binary
build:
    @echo "=== [straylight] Building Straylight CLI ==="
    cargo test -- --test-threads=1
    cargo build --release
    mkdir -p "{{root_build}}"
    sudo chown "$(id -u):$(id -g)" "{{root_build}}" 2>/dev/null || true
    rm -f "{{root_build}}/straylight"
    cp target/release/straylight "{{root_build}}/straylight"
    @echo "=== Build Completed! Binary ready at build/straylight ==="

# Run straylight unit and integration tests
test:
    @echo "=== [straylight] Running Straylight CLI Tests ==="
    cargo test -- --test-threads=1

# Clean straylight build artifacts and target files
clean:
    @echo "=== [straylight] Purging Cargo target and build cache ==="
    cargo clean
    rm -rf .straylight
    rm -f "{{root_build}}/straylight"
