class Unphone < Formula
  desc "Live egress monitor, telemetry snitch, and encrypted DNS sinkhole"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unphone"
  version "1.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_arm64.tar.gz"
      sha256 "de855c0fc0948190b4b03ee68761ff31b9cc3f039633ccbda9f6a0c9cc7cffae"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_amd64.tar.gz"
      sha256 "21d87a5704d3a23caf3a375cfb9ee476fa375f8bc4fb8a282a1600c365438b7d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_arm64.tar.gz"
      sha256 "be65defc34d4173b364777a4edb350d10238216f9e124d4a71982e57c5d991fc"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_amd64.tar.gz"
      sha256 "6cae947b985732a8039b483152ecaa2c6578166af2fb3c32efa4efdea61d1173"
    end
  end

  def install
    bin.install "unphone"
  end

  test do
    assert_match "dns shield", shell_output("#{bin}/unphone test")
  end
end
