# Homebrew formula template for the dep-scan standalone binaries.
#
# The homebrew workflow (.github/workflows/homebrew.yml) runs
# render_formula.py to fill in the version and the three sha256 placeholders
# from the release assets, and pushes the result to the owasp-dep-scan/homebrew-tap repository, so this
# file is the shape of the formula rather than the formula a brew install
# reads.
#
# There is no Intel macOS binary: cdxgen publishes no
# darwin-amd64 binary from 13.10.0 on, and the standalone dep-scan binaries
# bundle the cdxgen one, so there is nothing to install on an Intel Mac.
# pip and the container images still work there.

class DepScan < Formula
  desc "Security and risk audit for project dependencies and container images"
  homepage "https://github.com/owasp-dep-scan/dep-scan"
  # The macOS binary is the default download and Linux overrides it, so an
  # Intel Mac reads a formula that says arm64 is required.
  version "__DEPSCAN_VERSION__"
  license "MIT"

  # Single-file PyInstaller builds with a bundled cdxgen, so neither Python nor Node.js is needed.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/owasp-dep-scan/dep-scan/releases/download/v#{version}/depscan-darwin-arm64"
      sha256 "__SHA256_DARWIN_ARM64__"
    end
    # There is no Intel build. The formula still names a download there, so
    # that an Intel Mac is told that arm64 is required.
    on_intel do
      url "https://github.com/owasp-dep-scan/dep-scan/releases/download/v#{version}/depscan-darwin-arm64"
      sha256 "__SHA256_DARWIN_ARM64__"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/owasp-dep-scan/dep-scan/releases/download/v#{version}/depscan-linux-arm64"
      sha256 "__SHA256_LINUX_ARM64__"
    end
    on_intel do
      url "https://github.com/owasp-dep-scan/dep-scan/releases/download/v#{version}/depscan-linux-amd64"
      sha256 "__SHA256_LINUX_AMD64__"
    end
  end

  def install
    binary = Dir["depscan-*"].first
    chmod 0755, binary
    bin.install binary => "depscan"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/depscan version")
  end
end
