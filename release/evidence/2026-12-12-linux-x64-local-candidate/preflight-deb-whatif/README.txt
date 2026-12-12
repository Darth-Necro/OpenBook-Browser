DIAGNOSTIC, NOT EVIDENCE. component-gates.json here is the document of ../component-gates-deb with the row's own
source_revision added at its top level by rb/preflight-whatif.sh, which is what the release-gate.sh of ADR-0067 writes. It
was not produced by a gate run, and it is signed only with this build's disposable key. It shows which refusals remain
once that field is present. The preflight of record is ../preflight-deb.
