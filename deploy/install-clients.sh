#!/bin/sh
# Pinned upstream release archives. Run as a user who can write the destination.
set -eu
dest=${1:-/opt/quota-refresh/bin}
case "$(uname -m)" in
  aarch64|arm64)
    codex_arch=aarch64
    agy_arch=arm64
    codex_hash=0b99526c185a4425fe96a2214fb7b6a6a7f7c1471883b7afbebe97e15e83e79e
    agy_hash=561694715657ff8d3e790fd723de0a5e8be624e95f8b839f171cbafdf334ab9b
    claude_arch=arm64
    claude_sha512=aac0e2718a93df2d0a0d58769882747ea4430bf59ed5c1c6f5d3c011c2f895fd15aa7113288413d4105e3e2d15ccfef911b711388d2c65c90f355b032889f632 ;;
  x86_64|amd64)
    codex_arch=x86_64
    agy_arch=x64
    codex_hash=a2342a8f7f68f088be30620ccfe9cb84162c93a6b56177855961cda3ed6be392
    agy_hash=7a29d559fed896471a846e067023eee84e4bed60654f1dd0c9e00f70671565eb
    claude_arch=x64
    claude_sha512=59c7bf0000cf552b17e2dc55b1bb5a8d0f1d1e0a94668e493fa0ec913f750541c432c9f394ee28a1d64c5e973cb2496531f21d8fab37b1de8294643a79b9ce02 ;;
  *) echo "Unsupported architecture" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
install -d "$dest"
fetch() {
    name=$1 url=$2 digest=$3
    curl --fail --silent --show-error --location --retry 3 --max-time 600 "$url" -o "$tmp/$name.tgz"
    (cd "$tmp" && printf '%s  %s.tgz\n' "$digest" "$name" | sha256sum --check)
    mkdir "$tmp/$name"
    tar -xzf "$tmp/$name.tgz" -C "$tmp/$name"
}
codex_name=codex-$codex_arch-unknown-linux-musl
fetch codex "https://github.com/openai/codex/releases/download/rust-v0.172.0/$codex_name.tar.gz" "$codex_hash"
fetch agy "https://github.com/google-antigravity/antigravity-cli/releases/download/1.5.20/agy_cli_linux_$agy_arch.tar.gz" "$agy_hash"
for name in codex agy; do
    path=$(find "$tmp/$name" -type f \( -name "$name" -o -name "$codex_name" -o -name antigravity \) -print -quit)
    test -n "$path" || { find "$tmp/$name" -type f >&2; exit 1; }
    install -m 0755 "$path" "$dest/.$name.new"
    mv -f "$dest/.$name.new" "$dest/$name"
    "$dest/$name" --version
done
# Claude Code native CLI (official npm platform package, pinned by the registry's sha512 integrity).
claude_version=2.1.337
claude_url="https://registry.npmjs.org/@anthropic-ai/claude-code-linux-$claude_arch/-/claude-code-linux-$claude_arch-$claude_version.tgz"
curl --fail --silent --show-error --location --retry 3 --max-time 900 "$claude_url" -o "$tmp/claude.tgz"
(cd "$tmp" && printf '%s  %s\n' "$claude_sha512" claude.tgz | sha512sum --check)
mkdir "$tmp/claude"
tar -xzf "$tmp/claude.tgz" -C "$tmp/claude"
install -m 0755 "$tmp/claude/package/claude" "$dest/.claude.new"
mv -f "$dest/.claude.new" "$dest/claude"
"$dest/claude" --version
