"""scpipe - a small, testable software supply-chain pipeline.

Stages (one module each):
    sbom        CycloneDX SBOM of a Python project            (scpipe.sbom)
    sign        detached signatures over artifacts / SBOMs    (scpipe.sign)
    provenance  SLSA v1 in-toto provenance statement          (scpipe.provenance)
    gate        admission policy: verify everything or deny   (scpipe.gate)
                (+ Kyverno ClusterPolicy rendered from the same policy)

Everything is pure Python so each check can be unit-tested offline; the CI
workflow runs the real tools (syft, cosign, slsa-github-generator, Kyverno)
on the same artifact and the results are compared.
"""

__version__ = "1.0.0"
