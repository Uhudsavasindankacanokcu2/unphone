class Unphone < Formula
  desc "Live egress monitor, telemetry snitch, and encrypted DNS sinkhole"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unphone"
  version "1.5.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_arm64.tar.gz"
      sha256 "27e7fad094421d3b0d5d0c9401c7d364f349b866879067024c35035231471be3"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_darwin_amd64.tar.gz"
      sha256 "a88f5c4895f0f2a3c6f1f8e019cf7c081e997620b0301bcaf37ab9c2aa0b693f"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_arm64.tar.gz"
      sha256 "de326266a8d60c8d63c2cde98a1605ba45f44cb614c8b86b6e7f5e31a1b93a59"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unphone/releases/download/v#{version}/unphone_#{version}_linux_amd64.tar.gz"
      sha256 "f8f5dff301e440ed18bca54ebcc0f7966aad7d1c1c8d50d74a748f88e2fdeed2"
    end
  end

  def install
    bin.install "unphone"
  end

  test do
    assert_match "dns shield", shell_output("#{bin}/unphone test")
  end
end
