class Chapar < Formula
  desc "Kernel-level split-tunneling utility for macOS to route domestic traffic outside VPN tunnels"
  homepage "https://github.com/sinnaa/chapar"
  version "0.2.0"
  license "MIT"

  if Hardware::CPU.arm?
    url "https://github.com/sinnaa/chapar/releases/download/v0.2.0/chapar-v0.2.0-aarch64-apple-darwin.tar.gz"
    sha256 "d58d2c1875dc7a830185f85d9a1e3100109cb3f05bf06432ca91c91efeac185e"
  else
    url "https://github.com/sinnaa/chapar/releases/download/v0.2.0/chapar-v0.2.0-x86_64-apple-darwin.tar.gz"
    sha256 "20e224d3e0f6a5c04b03b41236cc04403cb56cf2ef9c43f95e8f0211a09d07ff"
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
