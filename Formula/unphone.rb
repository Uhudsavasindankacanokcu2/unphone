class Unphone < Formula
  desc "Live egress monitor, telemetry snitch, and encrypted DNS sinkhole"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unphone"
  version "1.5.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_arm64.tar.gz"
      sha256 "8ed2e23ea7c99d43b3d3b577ab036de07a6c21055b5386bc3e3e728ff4844d25"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_amd64.tar.gz"
      sha256 "b85fcbcb766256ff24dec2fd372e180a14d53e34e5a9ebf5f1325e51786353d2"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_arm64.tar.gz"
      sha256 "2f41af3605cd4d045538b557bcddf957bb6b1c1855024ddf5242f55ec6eef304"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_amd64.tar.gz"
      sha256 "fa931d5b410cc6da09625f05cccd357fa46693bb51618e3faed2301bae6c81a7"
    end
  end

  def install
    bin.install "unphone"
  end

  test do
    assert_match "dns shield", shell_output("#{bin}/unphone test")
  end
end
