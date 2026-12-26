class Unphone < Formula
  desc "Live egress monitor, telemetry snitch, and encrypted DNS sinkhole"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unphone"
  version "1.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_arm64.tar.gz"
      sha256 "43459b75aab89d3f732f4a18c77257884930b160124455a79a9a89ce5dad4b39"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_amd64.tar.gz"
      sha256 "c80c12ebdd6e38b542df592ea448065f39d13860fb3ae8f7d5f7e835b6c35bcd"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_arm64.tar.gz"
      sha256 "338ad005d8bbad356183458012ccc3e0d86c403b055dcd932de3198c0d55984c"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_amd64.tar.gz"
      sha256 "664f4d4b2538fa30a4daaebe962d52db2ab9c8f0ae959b0c95cac2a8f69788d6"
    end
  end

  def install
    bin.install "unphone"
  end

  test do
    assert_match "dns shield", shell_output("#{bin}/unphone test")
  end
end
