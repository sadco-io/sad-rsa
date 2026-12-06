# Marvin attack timing analysis: 2026-12-05, 0.10.7, OAEP, 200M, bare metal

See [`../README.md`](../README.md) for the method, the environment, how to reproduce the run,
and how this run fits with the others.

## Configuration

- **Code under test:** 0.10.7 source tree (commit in `../README.md`)
- **Operation:** RSA-2048, `RsaPrivateKey::decrypt` with `Oaep::<Sha256>::new()` (MGF1-SHA-256,
  empty label), no blinding
- **Repetitions:** 200,002,500 per class, eleven classes (2,200,027,500 decryptions)
- **Classes:** nine that OAEP decryption rejects (the toolkit's OAEP set) and two valid OAEP
  ciphertexts, with 32-byte and 190-byte messages
- **Layout:** 90 processes, each pinned to its own core, 50 rounds of 44,445 repetitions per
  process, one key shared by all and with the PKCS#1 v1.5 run of the same day
  (`marvin-toolkit/parallel-run.sh -c 2-91 -n 200002500 -b 50 -m oaep`)
- **Run:** 2026-12-04 23:16 UTC to 2026-12-05 08:21 UTC

## Result

The question for OAEP is whether two ciphertexts that are both rejected can be told apart,
because that is what Manger's attack needs. Whether a ciphertext is accepted is not secret:
OAEP decryption returns an error for a rejected one.

**Among the nine rejected classes: no timing side channel detected.** This is the verdict of
the run, and the harness exited with status 0.

```
Friedman test over the nine rejected classes: p = 0.914 (threshold: 0.05)
Sign test, lowest p-value of their 36 pairs: 0.18
Wilcoxon signed-rank test, lowest p-value: 0.16
Paired t-test, lowest p-value: 0.052
Worst pair: no_structure vs too_short_payload_0_3
  mean difference 0.4 ns, 95% CI -1.1 to 2.0 ns
  median difference 0 ns
Largest mean difference: no_padding_48 vs too_short_payload_0_15, 1.6 ns
```

The toolkit's line for these classes is "Large confidence intervals detected, collecting more
data necessary", with a leak smaller than 1.1 ns not excluded.

**Valid against rejected: 16 to 18 ns, expected.** In 0.10.6 it was 33 to 36 ns.

```
Friedman test over all eleven classes: p = 0 (the toolkit reports VULNERABLE)
valid_oaep_32: 16.1 to 17.7 ns slower than each rejected class
valid_oaep_190: 15.7 to 17.3 ns slower than each rejected class
valid_oaep_32 vs valid_oaep_190: -0.4 ns, sign-test p = 0.10
```

0.10.7 makes OAEP decryption take the same steps for valid and rejected ciphertexts up to the
final decision, which is why the difference is about half of what it was. What remains comes
after that decision: the caller receives a buffer on success and an error on failure, and the
harness drops the returned plaintext inside the timed region. The 16 to 18 ns has not been
attributed between these by measurement.

The two valid classes, with messages of 32 and 190 bytes, do not differ from each other.

## Notes on the data

- **Not a controlled comparison with 0.10.6.** This run used another machine of the same type
  and a new key.
- **An earlier, smaller run agrees.** A run of 20,000,700 repetitions per class on the first
  machine, on the same commit, gave a Friedman p of 0.964 over the rejected classes. Its
  files are not in the repository.
- **Clock resolution.** The clock on this machine advances in steps of 10 ns.
- **Plots.** The confidence-interval, scatter and ECDF plots were skipped.
- **Exit status.** The analysis of all eleven classes exits with status 1 because of the
  valid-against-rejected difference. The harness reports that for information and takes its
  own exit status from the analysis of the rejected classes.

## Files

- `rejected-only/`: the toolkit's analysis of the nine rejected classes, which is the verdict
  - `report.txt`: the toolkit's summary
  - `report.csv`: all 36 pairwise comparisons
  - `legend.csv`, `sample_stats.csv`, `box_plot.png`, `worst_pair_diff_heatmap.png`
- `report.txt`: the toolkit's summary, all eleven classes (for information)
- `report.csv`: all 55 pairwise comparisons
- `legend.csv`: class numbers and names
- `sample_stats.csv`: mean, median and MAD per class
- `harness-deps.txt`: the crate the harness was built against (the source tree still carried
  the version number 0.10.6 when it was measured)
- `box_plot.png`, `worst_pair_diff_heatmap.png`: two of the toolkit's plots

The raw timings are 35 GB uncompressed and are not in the repository.
