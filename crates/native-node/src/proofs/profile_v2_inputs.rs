// The retained proof profile predates Cargo's dependency ordering and the
// independent RandomX package. Normalize only inputs outside the retained
// proof closure so transport and directory dependencies cannot alter it.
{
    const NON_PROOF_PACKAGES: [&str; 8] = [
        "attohttpc",
        "base64",
        "bech32",
        "http",
        "siworld-directory-wire",
        "siworld-native-wallet-core",
        "siworld-recipient-directory",
        "xml-rs",
    ];

    fn package_name(package: &str) -> Option<&str> {
        package
            .lines()
            .find_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'))
    }

    fn remove_dependency_lines(package: &str, names: &[&str]) -> String {
        let mut output = String::with_capacity(package.len());
        let mut in_dependencies = false;
        for line in package.split_inclusive('\n') {
            if line == "dependencies = [\n" {
                in_dependencies = true;
                output.push_str(line);
                continue;
            }
            if in_dependencies && line == "]\n" {
                in_dependencies = false;
                output.push_str(line);
                continue;
            }
            if in_dependencies {
                let dependency = line
                    .strip_prefix(" \"")
                    .and_then(|line| line.split_once('"'))
                    .map(|(name, _)| name);
                if dependency.is_some_and(|name| names.contains(&name)) {
                    continue;
                }
            }
            output.push_str(line);
        }
        output
    }

    fn normalize_lock(source: &[u8]) -> Vec<u8> {
        let source = std::str::from_utf8(source).expect("proof lock is UTF-8");
        let mut output = source
            .split_once("[[package]]\n")
            .map_or_else(|| source.to_owned(), |(header, _)| header.to_owned());
        for package in source.split("[[package]]\n").skip(1) {
            let package = format!("[[package]]\n{package}");
            let name = package_name(&package).expect("proof lock package has a name");
            if name == "siworld-randomx-pow" || NON_PROOF_PACKAGES.contains(&name) {
                continue;
            }
            let package = remove_dependency_lines(&package, &NON_PROOF_PACKAGES);
            let package = if name == "siworld-native-node" {
                remove_dependency_lines(&package, &["siworld-randomx-pow", "url"])
            } else if name == "url" {
                remove_dependency_lines(&package, &["serde"])
            } else if name == "getrandom"
                && package.lines().any(|line| line == "version = \"0.4.3\"")
            {
                // The directory wallet core enables these browser-only edges.
                remove_dependency_lines(&package, &["js-sys", "wasm-bindgen"])
            } else {
                package
            };
            output.push_str(&package);
        }
        output
            .replacen(
                " \"postcard\",\n \"rand\",\n \"rayon\",\n",
                " \"postcard\",\n \"rayon\",\n \"rand\",\n",
                1,
            )
            .into_bytes()
    }

    fn normalize_adapter(source: &[u8]) -> Vec<u8> {
        std::str::from_utf8(source)
            .expect("proof adapter is UTF-8")
            .replacen(
                "for source in &include!(\"profile_v2_inputs.rs\")([",
                "for source in [",
                1,
            )
            .replacen(
                "        ]) {\n            hash.update(&(source.len()",
                "        ] {\n            hash.update(&(source.len()",
                1,
            )
            .into_bytes()
    }

    fn normalize(sources: [&[u8]; 31]) -> Vec<Vec<u8>> {
        sources
            .iter()
            .enumerate()
            .map(|(index, &source)| {
                if index == 14 {
                    normalize_lock(source)
                } else if index == 15 {
                    normalize_adapter(source)
                } else {
                    source.to_vec()
                }
            })
            .collect()
    }

    normalize
}
