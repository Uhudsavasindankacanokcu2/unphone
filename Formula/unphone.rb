class Unphone < Formula
  desc "Live egress monitor, telemetry snitch, and local DNS sinkhole"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unphone"
  version "1.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_arm64.tar.gz"
      sha256 "925c7a2794ab9fe4a76e78701afa205a467d6a5e82d6d789f1e434f8cef0d37b"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_amd64.tar.gz"
      sha256 "1fa8320effaf9b35ed89e77b3ffa27a51abcf80ac5cf53c126894d07ff54feb1"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_arm64.tar.gz"
      sha256 "93bb3f3d3f696c0ea6060b3be40c934cf5ba33264c8f2f39f208892567e611ee"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_amd64.tar.gz"
      sha256 "2e2570f3a42143e592b14504240a99c689ac81601fb806cd59702a730cd5e13a"
    end
  end

  def install
    bin.install "unphone"
  end

  test do
    assert_match "dns shield", shell_output("#{bin}/unphone test")
  end
end
