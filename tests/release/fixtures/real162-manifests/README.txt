Real files from the Firefox 162.0 linux-x64 build (obj-openbook-linux-x64/dist/bin) and from the omni.ja
files `mach package` produced from it (Stream F candidate archive, sha256 8159ef07...). Used by
tests/release/test_real_archive_shape.py to prove the omni.ja manifest flattening rule against the real
transformation. dist/ = loose manifests in the build tree; omni/ = chrome.manifest + merged sub-manifests
inside the GRE omni.ja; omni-browser/ = the same inside browser/omni.ja. Mozilla MPL-2.0 files, unmodified.
