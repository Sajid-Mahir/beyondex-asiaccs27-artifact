# Reproduction details

## CryptoGuard comparison ledger

The ledger was reconstructed from the saved original CryptoGuard JSON outputs and original domestic finding records, joined by finding ID. It covers the 25 inclusive findings in completed runs. Each row represents one app/source-class/CWE combination, with an algorithm category and finding multiplicity. Class IDs are local to each app. Detector-record IDs refer to the original JSON issue IDs within that app. Only qualifying diagnostic identifiers are released, without literal values or original paths.

CWE-327 maps to CryptoGuard rule 1, CWE-328 to rule 2, and CWE-329 to rule 10. Cipher matching requires the corresponding transformation: D1/D2 DESede/CBC/noPadding, D3 AES/ECB/PKCS5Padding, D4/D14 bare DESede. D7 requires SHA-1. Direct matches use the class corresponding to the source path. Associated matches additionally map compiled `$` inner classes to the enclosing source file. Matches are capped at finding multiplicity. Each of the three D3 classes has two finding records and two qualifying CryptoGuard diagnostics.

The verifier checks linkage, multiplicity, subset membership, distinct diagnostic IDs within each row, and the direct/associated totals. This supports independent aggregate reconstruction and inspection of correspondence decisions. Verifying the original class association or precise instruction identity requires the restricted raw outputs, source, and binaries. The separate 19 protocol, 21 checksum, and CG-only aggregate rows are not substantiated by this ledger.

## Sampling frame

The frame contains all 1,092 obfuscated and SDK records, with opaque frame IDs, stratum, CWE, and within-CWE draw order. Selected records link to `Sample_Index` in the existing 150-record CSV. The original sort used package, file, integer line, and snippet; their ordering is preserved as an integer without releasing those fields.

The original sampler uses one Python `random.Random(20261211)` instance, advancing through OBF_BANK3 (20 of 295), OBF_OTHER_60APPS (55 of 204), and THIRD_PARTY_SDK (75 of 593). Within each stratum it uses proportional CWE allocation, a minimum of one, and the original integer adjustment. Sampling is without replacement within each ordered CWE list. `reproduce_sample.py` reconstructs exactly the released selection and prints inclusion probabilities n_h/N_h.

Probabilities differ by CWE, including certainty sampling of singleton categories. Reported Wilson intervals describe unweighted sample proportions; they are not design-adjusted population bounds and do not account for app clustering. No population duplicate count is inferred from 19/20.

## Runtime units and scope

All runtime matrix columns named Sites count finding records. There are 91 overall records, 89 eligible for the implemented hooks, 78 in apps where attachment succeeded, and 76 meeting both conditions. Nine records match startup execution: six misuse records and three identifier digests. EARLY_EXIT is an observed outcome with no established cause. Offline sessions provide positive startup evidence; lack of observation leaves later reachability and exploitability unresolved.

## Remaining scope limits

The released crawler omits the original identifying seed list. Full APK analysis, archive extraction, and runtime runs need restricted inputs. The sampling frame reproduces selection, and the ledger reconstructs comparison totals; neither regenerates the original binary analysis. Independent initial adjudicator labels were not established from retained files, so no agreement statistic is claimed. A dedicated JavaScript detector-accuracy evaluation and controlled CCA-Droid comparison remain gaps.
