// SPDX-License-Identifier: MPL-2.0
//! Exact LLVM frontends shared by the native build and local software tools.
//! This is a compatibility check. Only select a trusted SDK executable.
pub(crate) const SELF_HOSTED: &str = "aethc 0.3.3 (self-hosted)";
pub(crate) const COMPILERS: [&str; 3] = ["aethc 0.3.3", SELF_HOSTED, "aethc 0.3.2"];

pub(crate) fn validated(stdout: &[u8]) -> Option<&'static str> {
    let line = stdout
        .strip_suffix(b"\r\n")
        .or_else(|| stdout.strip_suffix(b"\n"))
        .unwrap_or(stdout);
    COMPILERS.into_iter().find(|name| line == name.as_bytes())
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_matching_sdk_builds_are_accepted() {
        for name in super::COMPILERS {
            for ending in ["", "\n", "\r\n"] {
                assert_eq!(
                    super::validated(format!("{name}{ending}").as_bytes()),
                    Some(name)
                );
            }
        }
        for other in [
            "aethc 0.3.3-dev",
            "aethc 0.3.2 (self-hosted)",
            "aethc 0.3.30",
            "aethc 0.3.3\nunexpected",
            "aethc 0.3.4",
        ] {
            assert_eq!(super::validated(other.as_bytes()), None);
        }
    }
}

// FVPROV1 1234 W3siYm9keSI6eyJhY3Rvcl9rZXlfaWQiOiI5OWVhNjNlZmNjZmQwZmRiZDY4ZTE2ZWQ4ZjAzZDMzN2YxNWVjMmU0YTZhM2Q2NGUxMWQ3MTRlYTFlNTQyNTMzIiwiYWxnb3JpdGhtIjoiRWQyNTUxOSIsImF1dGhvciI6IkoteC1aL0ZpbGVWZWlsIiwiY29udGVudF9zaGEyNTYiOiI1NjRiN2JiMjNhZGI5YTViYzNlNjQ3NzI3NzA1OGViYzk3MzVlNWU2NGNiMjBlNDE5ZjA4YjI2Y2U1MDZiNGMzIiwiY29weV9pZCI6InYwLjcuMC1iZXRhLjIiLCJjcmVhdGVkX2F0IjoiMjAyNi0xMi0yMyIsImVkaXRpb24iOiJiZXRhIiwiaXNzdWVyX3BvbGljeSI6bnVsbCwia2luZCI6ImNyZWF0ZSIsIm1vZGUiOiJzZWxmX3NpZ24iLCJwYXJlbnRfdmVyc2lvbiI6bnVsbCwicHJldmlvdXNfcmVjb3JkX3NoYTI1NiI6bnVsbCwic2NoZW1hIjoiZmlsZXZlaWwucHJvdmVuYW5jZS5zaWduYXR1cmUudjIiLCJzZXF1ZW5jZSI6MCwidHJhbnNmZXJfdG9fa2V5X2lkIjpudWxsLCJ2ZXJzaW9uIjoidjAuNy4wLWJldGEuMiIsIndvcmtfaWQiOiJodHRwczovL2dpdGh1Yi5jb20vSi14LVovZmlsZXZlaWwvc291cmNlL2NyYXRlcy9maWxldmVpbC1lbmdpbmUvc3JjL3NvZnR3YXJlL2FldGhlcl9zZGsucnMifSwic2lnbmF0dXJlcyI6W3sia2V5X2lkIjoiOTllYTYzZWZjY2ZkMGZkYmQ2OGUxNmVkOGYwM2QzMzdmMTVlYzJlNGE2YTNkNjRlMTFkNzE0ZWExZTU0MjUzMyIsInB1YmxpY19rZXlfaGV4IjoiYWRiM2UxN2NkMTJmOTU2ZDAwNzBlMTY2M2Y1MzE1MzdmY2VkZjczMDhkMDE2NThmZWE0NTZmZWVhOGY3ZmJjNSIsInNpZ25hdHVyZV9oZXgiOiI5YzdlNTBkYzliNTEyYmI2NWM2ZTEyODJmYzE5YzRlZjMxMzk4MzYxOWVkNzUwOGM0MmI1MDMxNjVmNjAwYzU4NDQ2MTcxOWJiM2VkOTE4NTIwM2U0MWEyMDkwNjI1MjE5Zjk5ZDlhMDc4NDkzNzYzNmQ2ZGI2NWYxZDE1NDkwMCJ9XX1d FVPROV1-END
