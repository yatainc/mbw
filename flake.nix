{
  # flake.lock pins the registry resolution and the MoonBit toolchain.
  inputs = {
    nixpkgs.url = "nixpkgs";
    moonbit-overlay.url = "github:moonbit-community/moonbit-overlay/v0.10.22+124d61d05+738607b";
  };

  outputs = { self, nixpkgs, moonbit-overlay }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ moonbit-overlay.overlays.default ];
      };
      mac = import nixpkgs {
        system = "aarch64-darwin";
        overlays = [ moonbit-overlay.overlays.default ];
      };
      baseMoonHome = pkgs.moonbit-bin.latest;

      # Pin the complete Mooncakes graph. The compiler runs with --frozen,
      # without a registry checkout, a user cache or network access.
      package = p: compiler:
        let
          inherit (p) lib;
          darwin = p.stdenv.hostPlatform.isDarwin;
          dep = name: version: hash: let
            zip = p.fetchurl {
              name = "${baseNameOf name}-${version}.zip";
              url = "https://download.mooncakes.io/user/${name}/${version}.zip";
              inherit hash;
            };
          in ''unzip -q ${zip} -d vendor/${name}'';
          deps = [
            (dep "moonbitlang/x" "0.5.7" "sha256-1edonOoPy1bGmyzXDNP+gNCKUKYYaJv80Vq39dg2fdw=")
            (dep "moonbitstack/moonbase" "0.5.1" "sha256-2jST+YnwK4YPfq47IBzsyNm7hAv5C+gLku8UGVwrrs0=")
            (dep "moonbitstack/mooncrypt" "0.5.2" "sha256-A2se48frY5v4YH+kptskpuS8sdJeqJCtYo0LVrmzWPQ=")
            (dep "moonbitstack/moondate" "0.2.1" "sha256-zkprX3TxOAoeVUHNI9M1WgMrCKuClW4A9D4rhmx1YA8=")
            (dep "moonbitstack/moonmime" "0.3.1" "sha256-dwCZKA8/yIWdvbWzr9jTK+RvtS4/wTGLF8MvDZJQPRg=")
            (dep "moonbitstack/moonseed" "0.2.1" "sha256-HfNkuphyHCmce7Kem8JdmgsR7hz6vvfpiWk+aR/gw4Y=")
            (dep "moonbitstack/moonucd" "0.2.1" "sha256-/PgHEKqlKUFztfQ22O4NTUihchGDWK7m0md54U+bSAg=")
            (dep "moonbitstack/moonurl" "0.3.1" "sha256-ZT4D4vLqvQZM/FWxCy10fktD3ofLcfrlDiXew31m1iA=")
          ];
          # Do not strip, patch or re-sign the linker's Secure Enclave helper.
          helper = p.stdenv.mkDerivation {
            name = "mbw-se-helper";
            nativeBuildInputs = [ p.swift ];
            dontUnpack = true;
            dontFixup = true;
            buildPhase = ''
              export HOME="$TMPDIR"
              # Match Darwin stdenv instead of inheriting the build host's OS version.
              swiftc -target arm64-apple-macosx${p.stdenv.hostPlatform.darwinMinVersion} \
                -warnings-as-errors -O -module-name mbw_se_helper \
                -o mbw-se-helper ${./cmd/mbw-se-helper/main.swift}
            '';
            installPhase = "install -Dm755 mbw-se-helper $out/bin/mbw-se-helper";
          };
          # Separate outputs: a self-reference to $out in MoonBit's UTF-16
          # strings cannot be rewritten by Nix during a reproducibility check.
          native = tool: extra: p.stdenv.mkDerivation ({
            pname = tool;
            version = "0.1.0";
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [ ./moon.mod ./src ./cmd ./LICENSE ];
            };
            nativeBuildInputs = [ compiler p.unzip ];
            # Avoid a build-directory-dependent Mach-O UUID on native executables.
            env = lib.optionalAttrs darwin { NIX_LDFLAGS = "-no_uuid"; };
            buildPhase = ''
              runHook preBuild
              export HOME="$TMPDIR"
              mkdir -p vendor/{moonbitstack,moonbitlang}
              ${lib.concatStringsSep "\n" deps}
              moon work init . vendor/*/*
              # Workspace overrides otherwise only warn about stale version pins.
              sha256sum moon.mod vendor/*/*/moon.mod > "$TMPDIR/manifests"
              moon work sync
              sha256sum --check --quiet "$TMPDIR/manifests" || {
                echo 'Mooncakes versions disagree with the workspace; update the pins in flake.nix' >&2
                exit 1
              }
              moon build --frozen --release --target native cmd/${tool}
              runHook postBuild
            '';
            installPhase = ''
              runHook preInstall
              install -Dm755 _build/native/release/build/mbw/mbw/cmd/${tool}/${tool}.exe "$out/bin/${tool}"
              runHook postInstall
            '';
          } // extra);
          agent = native "mbw-agent" {
            postPatch = lib.optionalString darwin ''
              substituteInPlace src/runtime/biometry/helper.mbt \
                --replace-fail '["/usr/local/bin/mbw-se-helper", "/opt/homebrew/bin/mbw-se-helper"]' '["${helper}/bin/mbw-se-helper"]'
            '';
            postInstall = lib.optionalString darwin ''
              ln -s ${helper}/bin/mbw-se-helper "$out/bin/mbw-se-helper"
            '';
            # Linux MoonBit dlopens libssl.so.3; Darwin uses the system library.
            postFixup = lib.optionalString (!darwin) ''
              patchelf --add-rpath ${lib.getLib p.openssl}/lib "$out/bin/mbw-agent"
            '';
          };
        in native "mbw" {
          postPatch = ''
            substituteInPlace cmd/mbw/main.mbt --replace-fail '/usr/local/bin/mbw-agent' '${agent}/bin/mbw-agent'
          '';
          postInstall = ''
            ln -s ${agent}/bin/mbw-agent "$out/bin/mbw-agent"
            ${lib.optionalString darwin ''ln -s ${helper}/bin/mbw-se-helper "$out/bin/mbw-se-helper"''}
            install -Dm644 LICENSE "$out/share/licenses/mbw/LICENSE"
          '';
          meta = { mainProgram = "mbw"; license = lib.licenses.asl20; };
        };

      # moonbit-overlay replaces the upstream Linux internal/tcc with nixpkgs
      # tinycc. MoonBit native tests execute tcc in -run mode via rspfiles;
      # tinycc may emit helper symbols such as __mzerodf before libtcc1.a is
      # pulled from its archive. Provide tinycc's lib path and inject a tiny
      # source file defining the missing zero constants.
      # Adapted from the yatainc/mcpx flake.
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
      packages.aarch64-darwin.default = package mac mac.moonbit-bin.latest;
      packages.${system}.default = package pkgs moonHome;
      devShells.aarch64-darwin.default = mac.mkShell {
        packages = [ mac.moonbit-bin.latest mac.openssl ];
      };
      devShells.${system}.default = pkgs.mkShell {
        env = {
          MOON_TOOLCHAIN_ROOT = "${moonHome}";
          # The native E2E client also dlopens libssl before starting mbw-agent.
          # Embed the path in dev builds, not in the packaged agent's environment.
          NIX_LDFLAGS = "-rpath ${pkgs.lib.getLib pkgs.openssl}/lib";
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
