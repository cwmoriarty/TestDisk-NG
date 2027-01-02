class TestdiskNg < Formula
  desc "Partition recovery, filesystem browsing, and file carving tool"
  homepage "https://cwmoriarty.github.io/TestDisk-NG/"
  url "https://github.com/cwmoriarty/TestDisk-NG/archive/refs/tags/v7.14.0-ng.tar.gz"
  sha256 "a57016cd1bd1f53da6be74365b3a7e6cc4efdb3f7b6ba951518297fe4409a499"
  license "GPL-2.0-or-later"
  head "https://github.com/cwmoriarty/TestDisk-NG.git", branch: "main"

  conflicts_with "testdisk", because: "both install fidentify and overlapping man pages"

  depends_on "autoconf" => :build
  depends_on "automake" => :build
  depends_on "pkgconf" => :build

  uses_from_macos "ncurses"
  uses_from_macos "zlib"

  on_macos do
    depends_on "jpeg-turbo" => :build
  end

  on_linux do
    depends_on "e2fsprogs"
    depends_on "jpeg-turbo"
    depends_on "util-linux"
  end

  def install
    system "./autogen.sh"
    args = std_configure_args + [
      "--disable-silent-rules",
      "--disable-qt",
      "--without-ewf",
      "--without-ntfs3g",
    ]
    if OS.mac?
      args << "--with-jpeg-lib=#{Formula["jpeg-turbo"].opt_lib}"
      args << "--with-jpeg-includes=#{Formula["jpeg-turbo"].opt_include}"
    end
    system "./configure", *args
    system "make", "install"
  end

  test do
    assert_match "TestDisk-NG", shell_output("#{bin}/testdisk-ng --version")
    assert_match "TestDisk-NG", shell_output("#{bin}/testdisk --version")
    ph_ver = shell_output("#{bin}/photorec-ng --version")
    assert_match "PhotoRec-NG", ph_ver
    assert_match "PhotoRec-NG", shell_output("#{bin}/photorec --version")
    refute_match "libjpeg: none", ph_ver
    assert_match "fidentify", shell_output("#{bin}/fidentify --version")
    assert_match '"command": "doctor"', shell_output("#{bin}/testdisk-ng --doctor --json")
    assert_match '"presets":', shell_output("#{bin}/photorec-ng --list-formats --json")
    (testpath/"sample.pdf").write("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
    assert_match '"format": "pdf"', shell_output("#{bin}/fidentify --json #{testpath}/sample.pdf")
  end
end
