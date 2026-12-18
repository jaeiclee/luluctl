class Luluctl < Formula
  desc "Report LuLu firewall blocks and review incidents on macOS"
  homepage "https://github.com/jaeiclee/luluctl"
  url "https://github.com/jaeiclee/luluctl/archive/refs/tags/v0.3.1.tar.gz"
  sha256 "9a1fa123f9746279095f0f5f3e387287ef89e1492e959afbf11351d5b1a86446"
  license "GPL-3.0-only"

  depends_on macos: :tahoe
  depends_on "python@3.15"

  def install
    python = Formula["python@3.15"].opt_bin/"python3.15"
    system "make", "bundle", "PYTHON=#{python}"
    libexec.install "build/luluctl.app"
    (bin/"luluctl").write <<~SH
      #!/bin/sh
      exec "#{libexec}/luluctl.app/Contents/MacOS/luluctl" "$@"
    SH
  end

  service do
    run [opt_bin/"luluctl", "events", "tail", "--notify", "--names",
         "--state", "#{Dir.home}/Library/Application Support/luluctl"]
    keep_alive false
    run_at_load true
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/luluctl --version")
  end
end
