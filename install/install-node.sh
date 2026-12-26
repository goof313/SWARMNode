#!/usr/bin/env bash
# SWARMNode installer. Three steps:
#   1. curl -sL https://raw.githubusercontent.com/goof313/SWARMNode/main/install/install-node.sh -o install-node.sh
#   2. chmod +x install-node.sh
#   3. ./install-node.sh
set -euo pipefail

PREFIX="${PREFIX:-$HOME/swarmquantum}"
REPO="${REPO:-https://github.com/goof313/SWARMNode}"
BRANCH="${BRANCH:-main}"

echo "SWARMQuantum node and pool installer"
echo "  install to  $PREFIX"
echo

if ! command -v cargo >/dev/null 2>&1; then
  echo "[1/4] installing the Rust toolchain"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
else
  echo "[1/4] Rust toolchain already present: $(cargo --version)"
fi

echo "[2/4] fetching source"
mkdir -p "$PREFIX"
if [ -d "$PREFIX/src/.git" ]; then
  git -C "$PREFIX/src" fetch --depth 1 origin "$BRANCH"
  git -C "$PREFIX/src" reset --hard "origin/$BRANCH"
else
  rm -rf "$PREFIX/src"
  git clone --depth 1 -b "$BRANCH" "$REPO" "$PREFIX/src"
fi

echo "[3/4] building (this takes a few minutes the first time)"
cd "$PREFIX/src"
cargo build --release

echo "[4/4] installing binaries"
mkdir -p "$PREFIX/bin"
for b in swarmnode swarmqpool swarmqwallet-cli; do
  install -m 0755 "target/release/$b" "$PREFIX/bin/$b"
done

cat <<DONE

Installed to $PREFIX/bin

  export PATH="\$PATH:$PREFIX/bin"

Start a node:

  $PREFIX/bin/swarmnode

Create a pool wallet and run a pool:

  $PREFIX/bin/swarmqwallet-cli new pool
  $PREFIX/bin/swarmqpool --key pool --fee 1 --scheme pplns

Run them under systemd instead: see systemd/README.md in the source tree.
DONE
