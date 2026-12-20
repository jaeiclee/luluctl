class Luluctl < Formula
  desc "Report LuLu firewall blocks and review incidents on macOS"
  homepage "https://github.com/jaeiclee/luluctl"
  url "https://github.com/jaeiclee/luluctl/archive/refs/tags/v0.16.1.tar.gz"
  sha256 "f36c5369643ece8976b6852a35b85818fbb6e74f790e7c7f84071d96ccf98abc"
  license "GPL-3.0-only"

  depends_on macos: :tahoe
  depends_on "python@3.15"

  def install
    python = formula_opt_bin("python@3.15")/"python3.15"
    system "make", "bundle", "PYTHON=#{python}"
    libexec.install "build/luluctl.app"
    (bin/"luluctl").write <<~SH
      #!/bin/sh
      exec "#{libexec}/luluctl.app/Contents/MacOS/luluctl" "$@"
    SH
  end

  service do
    run [opt_bin/"luluctl", "monitor", "--managed"]
    keep_alive successful_exit: false
    throttle_interval 10
    run_at_load true
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/luluctl --version")
    assert_match '"installed":true', shell_output("#{bin}/luluctl setup")
    assert_match "--reset-guard", shell_output("#{bin}/luluctl monitor --help")
  end
end
