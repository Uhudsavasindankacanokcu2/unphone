class Unphone < Formula
  desc "Live egress monitor, telemetry snitch, and encrypted DNS sinkhole"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unphone"
  version "1.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_arm64.tar.gz"
      sha256 "5915c9ec46148f2fd3db1a857cba5c8df15c424a5aa409094c11b2412b2567ff"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_amd64.tar.gz"
      sha256 "45a1d073b0ca4141f6779da41661f1067f3f936daa4a2b4d4d7751a7e8363089"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_arm64.tar.gz"
      sha256 "f3d955d44abc0c681ad28cc5bb6269b262209cceb48b2dd051388c3cf2a16291"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_amd64.tar.gz"
      sha256 "13ab965f52b8343d3ec3779219b9928357a71263a197144ca70354a9ec2cc5b9"
    end
  end

  def install
    bin.install "unphone"
  end

  test do
    assert_match "dns shield", shell_output("#{bin}/unphone test")
  end
end
