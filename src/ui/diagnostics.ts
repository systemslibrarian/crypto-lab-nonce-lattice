// Report the observed outcome for the analysis path.
export function getDiagnostic(mode: 'defender' | 'reuse' | 'lattice'): string {
  switch (mode) {
    case 'defender':
      return 'This RFC 6979 control supplied no side-channel nonce bits and skipped key recovery. Deterministic signing does not itself prevent implementation leakage.';
    case 'reuse':
      return 'The nonce-reuse check did not confirm a matching key for this run.';
    case 'lattice':
      return 'The lattice run did not confirm a matching key. The settings alone do not identify why. The bit-count guide is a classroom heuristic.';
  }
}
