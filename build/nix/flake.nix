{
  description = "Pinned Caution CLI release toolchains";
  inputs.nixpkgs.url = "tarball+https://releases.nixos.org/nixpkgs/nixpkgs-27.05pre1144026.1e69be93f906/nixexprs.tar.xz";
  outputs = { nixpkgs, ... }: {
    # Intel macOS is a Rust cross target on Apple Silicon, not a Nix host.
    devShells = nixpkgs.lib.genAttrs [ "aarch64-linux" "aarch64-darwin" ] (system:
      let
        pkgs = import nixpkgs { inherit system; };
        linux = pkgs.stdenv.hostPlatform.isLinux;
        crypto = pkgs.openssl.override { static = true; };
      in {
        default = pkgs.mkShell ({
          nativeBuildInputs = with pkgs; [ git pkg-config perl ] ++
            # openssl-sys uses libclang and needs the Nix libc include paths.
            (if linux then [ cargo rustc patchelf binutils rustPlatform.bindgenHook ] else [ rustup ]);
          buildInputs = with pkgs; lib.optionals linux [ crypto pcsclite systemdMinimal ];
          LIBCLANG_PATH = "${pkgs.lib.getLib pkgs.llvmPackages.libclang}/lib";
        } // pkgs.lib.optionalAttrs linux {
          CAUTION_OPENSSL_STATIC = "${crypto.out}";
          CAUTION_OPENSSL_DEV = "${crypto.dev}";
        });
      });
  };
}
