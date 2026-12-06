import Lake
open Lake DSL

package «qvault_proofs» where
  -- Standalone pure Lean 4 formal proofs for QVault WOTS+C-128 + XMSS (zero external dependencies)

@[default_target]
lean_lib «QVaultProofs» where
  roots := #[`QVaultProofs, `YulEquiv]
