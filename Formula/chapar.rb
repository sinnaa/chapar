class Chapar < Formula
  desc "Kernel-level split-tunneling utility for macOS to route domestic traffic outside VPN tunnels"
  homepage "https://github.com/sinnaa/chapar"
  version "0.2.0"
  license "MIT"

  if Hardware::CPU.arm?
    url "https://github.com/sinnaa/chapar/releases/download/v0.2.0/chapar-v0.2.0-aarch64-apple-darwin.tar.gz"
    sha256 "UPDATE_WITH_V0_2_0_AARCH64_SHA256"
  else
    url "https://github.com/sinnaa/chapar/releases/download/v0.2.0/chapar-v0.2.0-x86_64-apple-darwin.tar.gz"
    sha256 "UPDATE_WITH_V0_2_0_X86_64_SHA256"
  end

  def install
    bin.install "chapar"
  end

  def caveats
    <<~EOS
      Chapar requires administrator privileges to modify the macOS routing table:
        sudo chapar start
        sudo chapar stop
    EOS
  end

  test do
    assert_match "chapar 0.2.0", shell_output("#{bin}/chapar --version")
  end
end
