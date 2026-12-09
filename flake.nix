{
  # Resolved through the global flake registry (DeterminateSystems/nixpkgs-weekly
  # pin on this host); the lock file freezes it for reproducibility.
  inputs = {
    nixpkgs.url = "nixpkgs";
    # Same overlay pin that builds mcpx on this machine.
    moonbit-overlay.url = "github:moonbit-community/moonbit-overlay/v0.10.22+124d61d05+738607b";
  };

  outputs = { self, nixpkgs, moonbit-overlay }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ moonbit-overlay.overlays.default ];
      };
      baseMoonHome = pkgs.moonbit-bin.latest;

      # moonbit-overlay replaces the upstream Linux internal/tcc with nixpkgs
      # tinycc. MoonBit native tests execute tcc in -run mode via rspfiles;
      # tinycc may emit helper symbols such as __mzerodf before libtcc1.a is
      # pulled from its archive. Provide tinycc's lib path and inject a tiny
      # source file defining the missing zero constants.
      # (Pattern lifted from the upstream yatainc/mcpx flake, which builds and
      # tests on this very host.)
      moonHome = pkgs.runCommand "mbw-moonHome-with-tcc-libs" { } ''
        cp -rL ${baseMoonHome} "$out"
        chmod -R u+w "$out"

        cat > "$out/bin/moon" <<EOF
        #!${pkgs.runtimeShell}
        export MOON_TOOLCHAIN_ROOT='$out'
        exec -a "\$0" "$out/bin/.moon-wrapped" "\$@"
        EOF
        chmod +x "$out/bin/moon"

        cat > "$out/lib/tcc-mzero.c" <<'EOF'
        const float __mzerosf = -0.0f;
        const double __mzerodf = -0.0;
        EOF

        rm -f "$out/bin/internal/tcc"
        cat > "$out/bin/internal/tcc" <<'EOF'
        #!/bin/sh
        set -e

        self_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
        tcc_mzero="$self_dir/../../lib/tcc-mzero.c"
        args=()
        inserted_global=0

        for arg in "$@"; do
          case "$arg" in
            -run)
              if [ "$inserted_global" = 0 ]; then
                args+=("$tcc_mzero")
                inserted_global=1
              fi
              args+=("$arg")
              ;;
            @*)
              rsp="''${arg#@}"
              if [ -f "$rsp" ]; then
                tmp="$(mktemp)"
                inserted=0
                printf '%s\n' "$tcc_mzero" >> "$tmp"
                while IFS= read -r line || [ -n "$line" ]; do
                  if [ "$line" = "-run" ]; then
                    inserted=1
                  fi
                  printf '%s\n' "$line" >> "$tmp"
                done < "$rsp"

                if [ "$inserted" = 1 ]; then
                  inserted_global=1
                  args+=("@$tmp")
                else
                  rm -f "$tmp"
                  args+=("$arg")
                fi
              else
                args+=("$arg")
              fi
              ;;
            *)
              args+=("$arg")
              ;;
          esac
        done

        exec ${pkgs.tinycc.out}/bin/tcc -B${pkgs.tinycc.lib}/lib/tcc "''${args[@]}"
        EOF
        chmod +x "$out/bin/internal/tcc"
      '';
    in
    {
      devShells.aarch64-darwin.default = let
        mac = import nixpkgs {
          system = "aarch64-darwin";
          overlays = [ moonbit-overlay.overlays.default ];
        };
      in mac.mkShell {
        packages = [ mac.moonbit-bin.latest mac.openssl ];
      };
      devShells.${system}.default = pkgs.mkShell {
        env = {
          MOON_TOOLCHAIN_ROOT = "${moonHome}";
        };
        packages = [ moonHome ] ++ (with pkgs; [
          git
          ripgrep
          openssl
          openssh
          util-linux
          vaultwarden
          rbw
          curl
        ]);
      };
    };
}

# Note: For a full nix build with registry deps, use:
#   moonDeps = pkgs.stdenv.mkDerivation {
#     pname = "mbw-moondeps";
#     version = "0.1.0";
#     src = pkgs.fetchgit {
#       url = "https://github.com/moonbitstack/mooncrypt";
#       rev = "..."; # pin to mooncrypt@0.5.2
#       sha256 = "...";
#     };
#     ...
#   };
# For now, devShell with `moon install` is the supported approach.
